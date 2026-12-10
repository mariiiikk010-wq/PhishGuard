
from fastapi import FastAPI, Request, Form, Depends
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from app.services.incident_service import (
    get_all_incidents,
    get_incident_by_id,
    update_incident_status
)
from fastapi.responses import RedirectResponse

from app.database.database import Base, engine, get_db
from app.models.incident import Incident


# Create database tables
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

    if report_type not in ["email", "url"]:
        return HTMLResponse(
            content="Invalid report type.",
            status_code=400
        )

    new_incident = Incident(
        title=title,
        report_type=report_type,
        content=content
    )

    db.add(new_incident)
    db.commit()
    db.refresh(new_incident)

    return templates.TemplateResponse(
        request=request,
        name="result.html",
        context={
            "title": new_incident.title,
            "report_type": new_incident.report_type,
            "content": new_incident.content,
            "incident_id": new_incident.id,
            "status": new_incident.status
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

    return templates.TemplateResponse(
        request=request,
        name="incident_detail.html",
        context={"incident": incident}
    )


@app.post("/incidents/{incident_id}/status")
async def change_incident_status(
    incident_id: int,
    new_status: str = Form(...),
    db: Session = Depends(get_db)
):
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

    return RedirectResponse(
        url=f"/incidents/{incident_id}",
        status_code=303
    )
@app.get("/health")
async def health_check():
    return {"status": "healthy"}
