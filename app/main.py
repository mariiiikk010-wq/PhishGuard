
from fastapi import FastAPI, Request, Form, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database.database import Base, engine, get_db
from app.models.incident import Incident
from app.models.comment import IncidentComment
from app.models.audit_log import AuditLog

from app.services.incident_service import (
    get_all_incidents,
    get_incident_by_id,
    update_incident_status
)

# Observer Pattern
from app.patterns.incident_observer import publish_incident_event

# Factory Method and Decorator Patterns
from app.patterns.analyzer_factory import get_analyzer_creator
from app.patterns.audit_decorator import AuditDecorator


Base.metadata.create_all(bind=engine)

app = FastAPI(title="PhishGuard")
templates = Jinja2Templates(directory="app/templates")


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={}
    )


@app.post("/report", response_class=HTMLResponse)
async def submit_report(
    request: Request,
    title: str = Form(...),
    report_type: str = Form(...),
    content: str = Form(...),
    db: Session = Depends(get_db)
):
    title = title.strip()
    content = content.strip()

    if not title or not content:
        return HTMLResponse(
            content="Title and message cannot be empty.",
            status_code=400
        )

    # Server-side length validation
    if len(title) > 100:
        return HTMLResponse(
            content="Title must not exceed 100 characters.",
            status_code=400
        )

    if len(content) > 10000:
        return HTMLResponse(
            content="Content must not exceed 10000 characters.",
            status_code=400
        )

    if report_type not in ["email", "url"]:
        return HTMLResponse(
            content="Invalid report type.",
            status_code=400
        )

    # Factory Method Pattern
    creator = get_analyzer_creator(report_type)
    analyzer = creator.create_analyzer()

    # Decorator Pattern
    audited_analyzer = AuditDecorator(analyzer)

    # Run the selected analyzer
    analysis_result = audited_analyzer.analyze(content)

    # Create incident and save analysis risk level
    new_incident = Incident(
        title=title,
        report_type=report_type,
        content=content,
        risk_level=analysis_result.level
    )

    db.add(new_incident)
    db.commit()
    db.refresh(new_incident)

    # Observer Pattern
    publish_incident_event(
        db,
        new_incident.id,
        "Incident Created",
        "A new incident was submitted."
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
            "reasons": analysis_result.reasons
        }
    )


@app.get("/reports", response_class=HTMLResponse)
async def view_reports(
    request: Request,
    db: Session = Depends(get_db)
):
    incidents = get_all_incidents(db)

    return templates.TemplateResponse(
        request=request,
        name="my_reports.html",
        context={"incidents": incidents}
    )


@app.get("/incidents/{incident_id}", response_class=HTMLResponse)
async def view_incident(
    request: Request,
    incident_id: int,
    db: Session = Depends(get_db)
):
    incident = get_incident_by_id(db, incident_id)

    if incident is None:
        return HTMLResponse(
            content="Incident not found",
            status_code=404
        )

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

    return templates.TemplateResponse(
        request=request,
        name="incident_detail.html",
        context={
            "incident": incident,
            "comments": comments,
            "audit_logs": audit_logs
        }
    )


@app.post("/incidents/{incident_id}/comments")
async def add_incident_comment(
    incident_id: int,
    author: str = Form(...),
    content: str = Form(...),
    db: Session = Depends(get_db)
):
    incident = get_incident_by_id(db, incident_id)

    if incident is None:
        return HTMLResponse(
            content="Incident not found",
            status_code=404
        )

    author = author.strip()
    content = content.strip()

    if not author or not content:
        return HTMLResponse(
            content="Author and comment cannot be empty.",
            status_code=400
        )

    comment = IncidentComment(
        incident_id=incident_id,
        author=author,
        content=content
    )

    db.add(comment)
    db.commit()

    # Observer Pattern
    publish_incident_event(
        db,
        incident_id,
        "Comment Added",
        f"A comment was added by {author}."
    )

    return RedirectResponse(
        url=f"/incidents/{incident_id}",
        status_code=303
    )


@app.post("/incidents/{incident_id}/status")
async def change_incident_status(
    incident_id: int,
    new_status: str = Form(...),
    db: Session = Depends(get_db)
):
    existing_incident = get_incident_by_id(db, incident_id)

    if existing_incident is None:
        return HTMLResponse(
            content="Incident not found",
            status_code=404
        )

    old_status = existing_incident.status

    try:
        incident = update_incident_status(
            db,
            incident_id,
            new_status
        )
    except ValueError:
        return HTMLResponse(
            content="Invalid status transition",
            status_code=400
        )

    if incident is None:
        return HTMLResponse(
            content="Incident not found",
            status_code=404
        )

    # Observer Pattern
    publish_incident_event(
        db,
        incident_id,
        "Status Changed",
        f"Status changed from {old_status} to {new_status}."
    )

    return RedirectResponse(
        url=f"/incidents/{incident_id}",
        status_code=303
    )


@app.get("/health")
async def health_check():
    return {"status": "healthy"}
