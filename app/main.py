
import logging
from pathlib import Path

from fastapi.staticfiles import StaticFiles
from fastapi import (
    FastAPI,
    Request,
    Form,
    Depends,
    HTTPException
)
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from sqlalchemy.orm import Session
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from starlette.middleware.sessions import SessionMiddleware

# Database
from app.database.database import Base, engine, get_db

# Models
from app.models.user import User
from app.models.incident import Incident
from app.models.comment import IncidentComment
from app.models.audit_log import AuditLog
from app.models.email_verification import EmailVerificationToken
from app.models.password_reset import PasswordResetToken

# Services
from app.services.incident_service import (
    get_incident_by_id,
    update_incident_status
)
from app.services.email_verification_service import (
    send_verification_link,
    verify_email_token
)
from app.services.password_reset_service import (
    send_password_reset_link,
    get_valid_password_reset_token,
    reset_user_password
)

# Design Patterns
from app.analysis.risk_scorer import AnalysisContext
from app.patterns.analyzer_factory import get_analyzer_creator
from app.patterns.audit_decorator import AuditDecorator
from app.patterns.incident_observer import publish_incident_event

# Authentication and Security
from app.auth.config import (
    SESSION_SECRET_KEY,
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE,
    SESSION_HTTPS_ONLY
)
from app.auth.security import hash_password, verify_password
from app.auth.rate_limiter import RateLimiter
from app.auth.csrf import get_csrf_token, validate_csrf_token


# Security hardening

from app.security.request_limits import RequestSizeLimitMiddleware
from app.security.text_checks import has_control_chars

# --------------------------------------------------
# Application setup
# --------------------------------------------------

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="PhishGuard",
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)

login_limiter = RateLimiter()
resend_limiter = RateLimiter()
password_reset_limiter = RateLimiter()
BASE_DIR = Path(__file__).resolve().parent

app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static"
)

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET_KEY,
    session_cookie=SESSION_COOKIE_NAME,
    max_age=SESSION_MAX_AGE,
    same_site="lax",
    https_only=SESSION_HTTPS_ONLY
)

templates = Jinja2Templates(directory=BASE_DIR / "templates")
STAFF_ROLES = ("Analyst", "Admin")


# --------------------------------------------------
# Security Headers
# --------------------------------------------------

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    return response


app.add_middleware(RequestSizeLimitMiddleware)

# --------------------------------------------------
# Helper functions
# --------------------------------------------------

def get_logged_in_user(request: Request, db: Session):
    """Return the authenticated active user."""

    user_id = request.session.get("user_id")

    if user_id is None:
        return None

    try:
        user_id = int(user_id)
    except (TypeError, ValueError):
        request.session.clear()
        return None

    user = db.get(User, user_id)

    if user is None or not user.is_active:
        request.session.clear()
        return None

    return user


def render_auth_page(
    request: Request,
    db: Session,
    template_name: str,
    context: dict,
    status_code: int = 200
):
    """Render authentication pages with common context."""

    current_user = get_logged_in_user(request, db)

    return templates.TemplateResponse(
        request=request,
        name=template_name,
        context={
            **context,
            "current_user": current_user,
            "csrf_token": get_csrf_token(request)
        },
        status_code=status_code
    )


def require_login(request: Request, db: Session):
    return get_logged_in_user(request, db)


def require_staff(request: Request, db: Session):
    user = require_login(request, db)

    if user is None:
        return None

    if user.role not in STAFF_ROLES:
        raise HTTPException(
            status_code=403,
            detail="You do not have permission to perform this action."
        )

    return user


def check_incident_access(user: User, incident: Incident):
    """Check whether a user can access an incident."""

    if user.role == "Reporter" and incident.user_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="You cannot access this incident."
        )

    if user.role not in ("Reporter", "Analyst", "Admin"):
        raise HTTPException(
            status_code=403,
            detail="Access denied."
        )


# --------------------------------------------------
# Dashboard
# --------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def home(
    request: Request,
    db: Session = Depends(get_db)
):
    user = get_logged_in_user(request, db)

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "current_user": user,
            "csrf_token": get_csrf_token(request)
        }
    )


# --------------------------------------------------
# Registration
# --------------------------------------------------

@app.get("/register", response_class=HTMLResponse)
async def register_page(
    request: Request,
    db: Session = Depends(get_db)
):
    return render_auth_page(
        request,
        db,
        "register.html",
        {"error": None}
    )


@app.post("/register", response_class=HTMLResponse)
async def register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    if not login_limiter.is_allowed(
        client_ip,
        limit=5,
        window_seconds=60
    ):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "error": "Too many login attempts. Please try again in 60 seconds.",
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=429,
            headers={"Retry-After": "60"}
        )

    validate_csrf_token(request, csrf_token)

    username = username.strip()
    email = email.strip().lower()

    error = None

    if len(username) < 3 or len(username) > 50:
        error = "Username must contain between 3 and 50 characters."

    elif (
        len(email) > 255
        or "@" not in email
        or email.startswith("@")
        or email.endswith("@")
    ):
        error = "Please enter a valid email address."

    elif len(password) < 8 or len(password) > 128:
        error = "Password must contain between 8 and 128 characters."

    elif password != confirm_password:
        error = "Passwords do not match."

    elif db.query(User).filter(
        or_(
            User.username == username,
            User.email == email
        )
    ).first():
        error = "Username or email is already registered."

    if error:
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={
                "error": error,
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=400
        )

    user = User(
        username=username,
        email=email,
        hashed_password=hash_password(password),
        role="Reporter",
        is_active=True,
        email_verified=False
    )

    db.add(user)

    try:
        db.commit()
        db.refresh(user)

    except IntegrityError:
        db.rollback()

        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={
                "error": "Username or email is already registered.",
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=400
        )

    try:
        send_verification_link(db, user)

    except Exception:
        logging.exception(
            "Failed to send verification email to %s",
            user.email
        )

        return templates.TemplateResponse(
            request=request,
            name="verify_pending.html",
            context={
                "email": user.email,
                "message": None,
                "error": (
                    "Your account was created, but the verification "
                    "email could not be sent. Please try again."
                ),
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=503
        )

    return templates.TemplateResponse(
        request=request,
        name="verify_pending.html",
        context={
            "email": user.email,
            "message": "Verification email sent successfully.",
            "error": None,
            "current_user": None,
            "csrf_token": get_csrf_token(request)
        }
    )


# --------------------------------------------------
# Email verification
# --------------------------------------------------

@app.get("/verify-email", response_class=HTMLResponse)
async def verify_email(
    request: Request,
    token: str,
    db: Session = Depends(get_db)
):
    if not token or len(token) > 200:
        raise HTTPException(
            status_code=400,
            detail="Invalid verification link."
        )

    success = verify_email_token(db, token)

    if not success:
        return HTMLResponse(
            """
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <title>Verification Failed</title>
            </head>
            <body>
                <h1>Verification Failed</h1>
                <p>
                    This link is invalid, expired,
                    or has already been used.
                </p>
                <a href="/login">Go to Sign In</a>
            </body>
            </html>
            """,
            status_code=400
        )

    return templates.TemplateResponse(
        request=request,
        name="email_verified.html",
        context={
            "current_user": None,
            "csrf_token": get_csrf_token(request)
        }
    )


# --------------------------------------------------
# Resend verification email
# --------------------------------------------------

@app.post("/resend-verification", response_class=HTMLResponse)
async def resend_verification(
    request: Request,
    email: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    if not resend_limiter.is_allowed(
        client_ip,
        limit=3,
        window_seconds=900
    ):
        return templates.TemplateResponse(
            request=request,
            name="verify_pending.html",
            context={
                "email": email.strip().lower(),
                "message": None,
                "error": "Too many requests. Please try again in 15 minutes.",
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=429,
            headers={"Retry-After": "900"}
        )

    validate_csrf_token(request, csrf_token)

    email = email.strip().lower()

    message = (
        "If the account exists and needs verification, "
        "a new verification email will be sent."
    )

    user = db.query(User).filter(User.email == email).first()

    if user and not user.email_verified:
        try:
            send_verification_link(db, user)
        except Exception:
            logging.exception("Failed to resend verification email.")

    return templates.TemplateResponse(
        request=request,
        name="verify_pending.html",
        context={
            "email": email,
            "message": message,
            "error": None,
            "current_user": None,
            "csrf_token": get_csrf_token(request)
        }
    )

# --------------------------------------------------
# Password reset
# --------------------------------------------------

@app.get("/forgot-password", response_class=HTMLResponse)
async def forgot_password_page(
    request: Request,
    db: Session = Depends(get_db)
):
    return render_auth_page(
        request,
        db,
        "forgot_password.html",
        {
            "error": None,
            "message": None,
            "email": ""
        }
    )


@app.post("/forgot-password", response_class=HTMLResponse)
async def forgot_password(
    request: Request,
    email: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    validate_csrf_token(request, csrf_token)

    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    if not password_reset_limiter.is_allowed(
        client_ip,
        limit=3,
        window_seconds=900
    ):
        return templates.TemplateResponse(
            request=request,
            name="forgot_password.html",
            context={
                "email": email.strip().lower(),
                "message": None,
                "error": (
                    "Too many requests. "
                    "Please try again in 15 minutes."
                ),
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=429,
            headers={"Retry-After": "900"}
        )

    email = email.strip().lower()

    message = (
        "If an account with that email exists, "
        "a password reset link will be sent."
    )

    user = db.query(User).filter(
        User.email == email
    ).first()

    if (
        user
        and user.is_active
        and user.email_verified
    ):
        try:
            send_password_reset_link(db, user)
        except Exception:
            logging.exception(
                "Failed to send password reset email."
            )

    return templates.TemplateResponse(
        request=request,
        name="forgot_password.html",
        context={
            "email": email,
            "message": message,
            "error": None,
            "current_user": None,
            "csrf_token": get_csrf_token(request)
        }
    )


@app.get("/reset-password", response_class=HTMLResponse)
async def reset_password_page(
    request: Request,
    token: str = "",
    db: Session = Depends(get_db)
):
    valid_token = get_valid_password_reset_token(
        db,
        token
    )

    response = templates.TemplateResponse(
        request=request,
        name="reset_password.html",
        context={
            "token": token if valid_token else "",
            "valid_token": valid_token is not None,
            "error": None,
            "success": None,
            "current_user": None,
            "csrf_token": get_csrf_token(request)
        },
        headers={
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store"
        }
    )

    return response


@app.post("/reset-password", response_class=HTMLResponse)
async def reset_password(
    request: Request,
    token: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    validate_csrf_token(request, csrf_token)

    error = None

    if len(new_password) < 8:
        error = "Password must contain at least 8 characters."
    elif len(new_password) > 128:
        error = "Password must not exceed 128 characters."
    elif new_password != confirm_password:
        error = "Passwords do not match."

    if error:
        valid_token = get_valid_password_reset_token(
            db,
            token
        )

        return templates.TemplateResponse(
            request=request,
            name="reset_password.html",
            context={
                "token": token if valid_token else "",
                "valid_token": valid_token is not None,
                "error": error,
                "success": None,
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=400,
            headers={
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store"
            }
        )

    success = reset_user_password(
        db,
        token,
        new_password
    )

    if not success:
        return templates.TemplateResponse(
            request=request,
            name="reset_password.html",
            context={
                "token": "",
                "valid_token": False,
                "error": (
                    "This password reset link is invalid, "
                    "expired, or has already been used. "
                    "Please request a new one."
                ),
                "success": None,
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=400,
            headers={
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store"
            }
        )

    request.session.clear()

    return RedirectResponse(
        "/login?password_reset=success",
        status_code=303
    )
# --------------------------------------------------
# Login
# --------------------------------------------------

@app.get("/login", response_class=HTMLResponse)
async def login_page(
    request: Request,
    db: Session = Depends(get_db)
):
    password_reset_success = (
        request.query_params.get("password_reset") == "success"
    )

    return render_auth_page(
        request,
        db,
        "login.html",
        {
            "error": None,
            "password_reset_success": password_reset_success
        }
    )

@app.post("/login", response_class=HTMLResponse)
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    if not login_limiter.is_allowed(
        client_ip,
        limit=5,
        window_seconds=60
    ):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "error": "Too many login attempts. Please try again in 60 seconds.",
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=429,
            headers={"Retry-After": "60"}
        )

    validate_csrf_token(request, csrf_token)

    username = username.strip()

    user = db.query(User).filter(
        or_(
            User.username == username,
            User.email == username.lower()
        )
    ).first()

    if (
        user is None
        or not user.is_active
        or not verify_password(password, user.hashed_password)
    ):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "error": "Invalid username/email or password.",
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=401
        )

    if not user.email_verified:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "error": (
                    "Please verify your email address "
                    "before signing in."
                ),
                "current_user": None,
                "csrf_token": get_csrf_token(request)
            },
            status_code=403
        )

    request.session.clear()
    request.session["user_id"] = user.id

    return RedirectResponse("/", status_code=303)


# --------------------------------------------------
# Logout
# --------------------------------------------------

@app.post("/logout")
async def logout(
    request: Request,
    csrf_token: str = Form(...)
):
    validate_csrf_token(request, csrf_token)
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# --------------------------------------------------
# Submit incident
# --------------------------------------------------

@app.post("/report", response_class=HTMLResponse)
async def submit_report(
    request: Request,
    title: str = Form(...),
    report_type: str = Form(...),
    content: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    validate_csrf_token(request, csrf_token)

    user = require_login(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    title = title.strip()
    content = content.strip()

    if not title or not content:
        raise HTTPException(
            status_code=400,
            detail="Title and message cannot be empty."
        )

    if len(title) > 100:
        raise HTTPException(
            status_code=400,
            detail="Title must not exceed 100 characters."
        )

    if len(content) > 10000:
        raise HTTPException(
            status_code=400,
            detail="Content must not exceed 10000 characters."
        )

    if report_type not in ("email", "url"):
        raise HTTPException(
            status_code=400,
            detail="Invalid report type."
        )
    
    if has_control_chars(title) or has_control_chars(content):
        raise HTTPException(
            status_code=400,
            detail="Title and content must not contain control characters."
        )

    # Factory Method Pattern
    creator = get_analyzer_creator(report_type)
    analyzer = creator.create_analyzer()

    audited_analyzer = AuditDecorator(analyzer)

    analysis_context = AnalysisContext(audited_analyzer)
    analysis_result = analysis_context.run(content)
    new_incident = Incident(
        user_id=user.id,
        title=title,
        report_type=report_type,
        content=content,
        risk_level=analysis_result.level
    )

    db.add(new_incident)
    db.commit()
    db.refresh(new_incident)

    publish_incident_event(
        db,
        new_incident.id,
        "Incident Created",
        f"A new incident was submitted by {user.username}.",
        user_id=user.id
    )

    return templates.TemplateResponse(
        request=request,
        name="result.html",
        context={
            "title": new_incident.title,
            "report_type": new_incident.report_type,
            "content": new_incident.content,
            "incident_id": new_incident.id,
            "status": new_incident.status,
            "score": analysis_result.score,
            "level": analysis_result.level,
            "reasons": analysis_result.reasons,
            "current_user": user,
            "csrf_token": get_csrf_token(request)
        }
    )


# --------------------------------------------------
# View reports
# --------------------------------------------------

@app.get("/reports", response_class=HTMLResponse)
async def view_reports(
    request: Request,
    db: Session = Depends(get_db)
):
    user = require_login(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    query = db.query(Incident)

    if user.role == "Reporter":
        query = query.filter(Incident.user_id == user.id)

    elif user.role not in STAFF_ROLES:
        raise HTTPException(
            status_code=403,
            detail="Access denied."
        )

    incidents = query.order_by(Incident.created_at.desc()).all()

    # Reporter identity is loaded only for staff roles.
    # Reporters never receive other users' contact information.
    reporters = {}

    if user.role in STAFF_ROLES:
        reporter_ids = {
            incident.user_id
            for incident in incidents
            if incident.user_id is not None
        }

        if reporter_ids:
            reporter_users = db.query(User).filter(
                User.id.in_(reporter_ids)
            ).all()
            reporters = {
                reporter_user.id: reporter_user
                for reporter_user in reporter_users
            }

    return templates.TemplateResponse(
        request=request,
        name="my_reports.html",
        context={
            "incidents": incidents,
            "reporters": reporters,
            "current_user": user,
            "csrf_token": get_csrf_token(request)
        }
    )


# --------------------------------------------------
# Incident details
# --------------------------------------------------

@app.get("/incidents/{incident_id}", response_class=HTMLResponse)
async def view_incident(
    request: Request,
    incident_id: int,
    db: Session = Depends(get_db)
):
    user = require_login(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    incident = get_incident_by_id(db, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found."
        )

    check_incident_access(user, incident)

    comments = (
        db.query(IncidentComment)
        .filter(IncidentComment.incident_id == incident_id)
        .order_by(IncidentComment.created_at.desc())
        .all()
    )

    audit_logs = (
        db.query(AuditLog)
        .filter(AuditLog.incident_id == incident_id)
        .order_by(AuditLog.created_at.desc())
        .all()
    )

    # Only Analyst/Admin receive the reporter object in template context.
    reporter = None
    if user.role in STAFF_ROLES and incident.user_id is not None:
        reporter = db.get(User, incident.user_id)

    return templates.TemplateResponse(
        request=request,
        name="incident_detail.html",
        context={
            "incident": incident,
            "reporter": reporter,
            "comments": comments,
            "audit_logs": audit_logs,
            "current_user": user,
            "csrf_token": get_csrf_token(request)
        }
    )


# --------------------------------------------------
# Add analyst comment
# --------------------------------------------------

@app.post("/incidents/{incident_id}/comments")
async def add_incident_comment(
    request: Request,
    incident_id: int,
    content: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    validate_csrf_token(request, csrf_token)

    user = require_staff(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    incident = get_incident_by_id(db, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found."
        )

    content = content.strip()

    if not content or len(content) > 5000:
        raise HTTPException(
            status_code=400,
            detail=(
                "Comment must contain between "
                "1 and 5000 characters."
            )
        )

    comment = IncidentComment(
        incident_id=incident_id,
        user_id=user.id,
        author=user.username,
        content=content
    )

    db.add(comment)
    db.commit()

    publish_incident_event(
        db,
        incident_id,
        "Comment Added",
        f"A comment was added by {user.username}.",
        user_id=user.id
    )

    return RedirectResponse(
        url=f"/incidents/{incident_id}",
        status_code=303
    )


# --------------------------------------------------
# Change incident status
# --------------------------------------------------

@app.post("/incidents/{incident_id}/status")
async def change_incident_status(
    request: Request,
    incident_id: int,
    new_status: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    validate_csrf_token(request, csrf_token)

    user = require_staff(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    existing_incident = get_incident_by_id(db, incident_id)

    if existing_incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found."
        )

    old_status = existing_incident.status

    try:
        incident = update_incident_status(
            db,
            incident_id,
            new_status
        )
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid status transition."
        )

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found."
        )

    publish_incident_event(
        db,
        incident_id,
        "Status Changed",
        (
            f"Status changed from {old_status} to "
            f"{new_status} by {user.username}."
        ),
        user_id=user.id
    )

    return RedirectResponse(
        url=f"/incidents/{incident_id}",
        status_code=303
    )


# --------------------------------------------------
# Admin Panel — User Management
# --------------------------------------------------

@app.get("/admin/users", response_class=HTMLResponse)
async def admin_users(
    request: Request,
    search: str = "",
    db: Session = Depends(get_db)
):
    user = require_login(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user.role != "Admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator access required."
        )

    query = db.query(User)
    search = search.strip()[:100]

    if search:
        term = f"%{search}%"
        query = query.filter(
            or_(
                User.username.ilike(term),
                User.email.ilike(term)
            )
        )

    users = query.order_by(User.created_at.desc()).all()

    return templates.TemplateResponse(
        request=request,
        name="admin_users.html",
        context={
            "current_user": user,
            "users": users,
            "search": search,
            "csrf_token": get_csrf_token(request),
            "total_users": db.query(User).count(),
            "active_users": db.query(User).filter(
                User.is_active.is_(True)
            ).count(),
            "admin_count": db.query(User).filter(
                User.role == "Admin",
                User.is_active.is_(True)
            ).count()
        }
    )


@app.post("/admin/users/{user_id}/role")
async def update_user_role(
    request: Request,
    user_id: int,
    role: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    validate_csrf_token(request, csrf_token)

    admin = require_login(request, db)

    if admin is None:
        return RedirectResponse("/login", status_code=303)

    if admin.role != "Admin":
        raise HTTPException(
            status_code=403,
            detail="Admin access required."
        )

    target = db.get(User, user_id)

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="User not found."
        )

    if role not in ("Reporter", "Analyst", "Admin"):
        raise HTTPException(
            status_code=400,
            detail="Invalid role."
        )

    if target.id == admin.id and role != "Admin":
        raise HTTPException(
            status_code=400,
            detail="You cannot remove your own administrator role."
        )

    if (
        target.role == "Admin"
        and target.is_active
        and role != "Admin"
    ):
        active_admins = db.query(User).filter(
            User.role == "Admin",
            User.is_active.is_(True)
        ).count()

        if active_admins <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot demote the last active administrator."
            )

    target.role = role
    db.commit()

    return RedirectResponse("/admin/users", status_code=303)


@app.post("/admin/users/{user_id}/status")
async def update_user_status(
    request: Request,
    user_id: int,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    validate_csrf_token(request, csrf_token)

    admin = require_login(request, db)

    if admin is None:
        return RedirectResponse("/login", status_code=303)

    if admin.role != "Admin":
        raise HTTPException(
            status_code=403,
            detail="Admin access required."
        )

    target = db.get(User, user_id)

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="User not found."
        )

    if target.id == admin.id:
        raise HTTPException(
            status_code=400,
            detail="You cannot deactivate your own account."
        )

    if target.is_active and target.role == "Admin":
        active_admins = db.query(User).filter(
            User.role == "Admin",
            User.is_active.is_(True)
        ).count()

        if active_admins <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot deactivate the last active administrator."
            )

    target.is_active = not target.is_active
    db.commit()

    return RedirectResponse("/admin/users", status_code=303)


# --------------------------------------------------
# Health check
# --------------------------------------------------

@app.get("/health")
async def health_check():
    return {"status": "healthy"}


