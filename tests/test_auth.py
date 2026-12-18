
import re
from app.models.comment import IncidentComment
from app.auth.security import hash_password
from app.models.user import User
from app.models.incident import Incident


# =========================
# Test helpers
# =========================

def create_test_user(
    db,
    *,
    username="testuser",
    email="test@example.com",
    password="TestPassword123!",
    role="Reporter",
    is_active=True,
    email_verified=True
):
    user = User(
        username=username,
        email=email,
        hashed_password=hash_password(password),
        role=role,
        is_active=is_active,
        email_verified=email_verified
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


def create_test_incident(db, user, title="Test incident"):
    incident = Incident(
        user_id=user.id,
        title=title,
        report_type="email",
        content="Suspicious email content",
        status="New",
        risk_level="Medium"
    )

    db.add(incident)
    db.commit()
    db.refresh(incident)

    return incident


def get_csrf_token(client):
    response = client.get("/login")

    assert response.status_code == 200

    match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        response.text
    )

    assert match is not None

    return match.group(1)


def login_test_user(client, user):
    csrf_token = get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 303


# =========================
# Authentication tests
# =========================

def test_login_success(client, db):
    user = create_test_user(db)
    csrf_token = get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/"


def test_login_rejects_wrong_password(client, db):
    user = create_test_user(db)
    csrf_token = get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "WrongPassword123!",
            "csrf_token": csrf_token
        }
    )

    assert response.status_code == 401
    assert "Invalid username/email or password." in response.text


def test_login_rejects_unverified_email(client, db):
    user = create_test_user(db, email_verified=False)
    csrf_token = get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        }
    )

    assert response.status_code == 403
    assert "verify your email" in response.text.lower()


def test_login_rejects_inactive_user(client, db):
    user = create_test_user(db, is_active=False)
    csrf_token = get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        }
    )

    assert response.status_code == 401


def test_login_rejects_invalid_csrf_token(client, db):
    user = create_test_user(db)
    get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": "invalid-csrf-token"
        }
    )

    assert response.status_code == 403


# =========================
# Logout tests
# =========================

def test_logout_success(client, db):
    user = create_test_user(db)
    csrf_token = get_csrf_token(client)

    login_response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert login_response.status_code == 303

    logout_csrf_token = get_csrf_token(client)

    response = client.post(
        "/logout",
        data={"csrf_token": logout_csrf_token},
        follow_redirects=False
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/login"

    protected_response = client.get(
        "/reports",
        follow_redirects=False
    )

    assert protected_response.status_code == 303
    assert protected_response.headers["location"] == "/login"


def test_logout_rejects_invalid_csrf_token(client, db):
    user = create_test_user(db)
    csrf_token = get_csrf_token(client)

    client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    response = client.post(
        "/logout",
        data={"csrf_token": "invalid-csrf-token"},
        follow_redirects=False
    )

    assert response.status_code == 403


# =========================
# Incident access / IDOR tests
# =========================

def test_reporter_can_view_own_incident(client, db):
    reporter = create_test_user(db)
    incident = create_test_incident(db, reporter)

    login_test_user(client, reporter)

    response = client.get(f"/incidents/{incident.id}")

    assert response.status_code == 200
    assert incident.title in response.text


def test_reporter_cannot_view_other_incident(client, db):
    owner = create_test_user(
        db,
        username="owner",
        email="owner@example.com"
    )

    reporter = create_test_user(
        db,
        username="reporter",
        email="reporter@example.com"
    )

    incident = create_test_incident(db, owner)

    login_test_user(client, reporter)

    response = client.get(f"/incidents/{incident.id}")

    assert response.status_code == 403


def test_analyst_can_view_other_incident(client, db):
    owner = create_test_user(
        db,
        username="owner",
        email="owner@example.com"
    )

    analyst = create_test_user(
        db,
        username="analyst",
        email="analyst@example.com",
        role="Analyst"
    )

    incident = create_test_incident(db, owner)

    login_test_user(client, analyst)

    response = client.get(f"/incidents/{incident.id}")

    assert response.status_code == 200


def test_admin_can_view_other_incident(client, db):
    owner = create_test_user(
        db,
        username="owner",
        email="owner@example.com"
    )

    admin = create_test_user(
        db,
        username="admin",
        email="admin@example.com",
        role="Admin"
    )

    incident = create_test_incident(db, owner)

    login_test_user(client, admin)

    response = client.get(f"/incidents/{incident.id}")

    assert response.status_code == 200


def test_anonymous_user_cannot_view_incident(client, db):
    reporter = create_test_user(db)
    incident = create_test_incident(db, reporter)

    response = client.get(
        f"/incidents/{incident.id}",
        follow_redirects=False
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/login"

# =========================
# Comment permission tests
# =========================

def test_reporter_cannot_add_comment(client, db):
    reporter = create_test_user(db)
    incident = create_test_incident(db, reporter)

    login_test_user(client, reporter)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/incidents/{incident.id}/comments",
        data={
            "content": "Unauthorized comment",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 403


def test_analyst_can_add_comment(client, db):
    owner = create_test_user(db)

    analyst = create_test_user(
        db,
        username="analyst",
        email="analyst@example.com",
        role="Analyst"
    )

    incident = create_test_incident(db, owner)

    login_test_user(client, analyst)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/incidents/{incident.id}/comments",
        data={
            "content": "Incident reviewed by analyst.",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 303

    comment = db.query(IncidentComment).filter_by(
        incident_id=incident.id
    ).first()

    assert comment is not None
    assert comment.content == "Incident reviewed by analyst."


# =========================
# Incident status permission tests
# =========================

def test_reporter_cannot_change_incident_status(client, db):
    reporter = create_test_user(db)
    incident = create_test_incident(db, reporter)

    login_test_user(client, reporter)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/incidents/{incident.id}/status",
        data={
            "new_status": "Under Review",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 403

    db.refresh(incident)
    assert incident.status == "New"


def test_analyst_can_change_incident_status(client, db):
    owner = create_test_user(db)

    analyst = create_test_user(
        db,
        username="analyst",
        email="analyst@example.com",
        role="Analyst"
    )

    incident = create_test_incident(db, owner)

    login_test_user(client, analyst)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/incidents/{incident.id}/status",
        data={
            "new_status": "Under Review",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 303

    db.refresh(incident)
    assert incident.status == "Under Review"


def test_invalid_status_transition_is_rejected(client, db):
    owner = create_test_user(db)

    analyst = create_test_user(
        db,
        username="analyst",
        email="analyst@example.com",
        role="Analyst"
    )

    incident = create_test_incident(db, owner)

    login_test_user(client, analyst)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/incidents/{incident.id}/status",
        data={
            "new_status": "Resolved",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 400

    db.refresh(incident)
    assert incident.status == "New"


# =========================
# Admin permission tests
# =========================

def test_reporter_cannot_access_admin_users(client, db):
    reporter = create_test_user(db)

    login_test_user(client, reporter)

    response = client.get("/admin/users")

    assert response.status_code == 403


def test_reporter_cannot_change_user_role(client, db):
    reporter = create_test_user(db)

    target = create_test_user(
        db,
        username="target",
        email="target@example.com"
    )

    login_test_user(client, reporter)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/admin/users/{target.id}/role",
        data={
            "role": "Admin",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 403

    db.refresh(target)
    assert target.role == "Reporter"


def test_admin_can_change_user_role(client, db):
    admin = create_test_user(
        db,
        username="admin",
        email="admin@example.com",
        role="Admin"
    )

    target = create_test_user(
        db,
        username="target",
        email="target@example.com"
    )

    login_test_user(client, admin)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/admin/users/{target.id}/role",
        data={
            "role": "Analyst",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 303

    db.refresh(target)
    assert target.role == "Analyst"


def test_admin_cannot_demote_self(client, db):
    admin = create_test_user(
        db,
        username="admin",
        email="admin@example.com",
        role="Admin"
    )

    login_test_user(client, admin)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/admin/users/{admin.id}/role",
        data={
            "role": "Reporter",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 400

    db.refresh(admin)
    assert admin.role == "Admin"


def test_admin_cannot_deactivate_self(client, db):
    admin = create_test_user(
        db,
        username="admin",
        email="admin@example.com",
        role="Admin"
    )

    login_test_user(client, admin)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/admin/users/{admin.id}/status",
        data={
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 400

    db.refresh(admin)
    assert admin.is_active is True


def test_admin_can_deactivate_other_user(client, db):
    admin = create_test_user(
        db,
        username="admin",
        email="admin@example.com",
        role="Admin"
    )

    target = create_test_user(
        db,
        username="target",
        email="target@example.com"
    )

    login_test_user(client, admin)
    csrf_token = get_csrf_token(client)

    response = client.post(
        f"/admin/users/{target.id}/status",
        data={
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 303

    db.refresh(target)
    assert target.is_active is False
