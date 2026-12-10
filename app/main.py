
from fastapi import FastAPI, Request, Form, Depends
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from sqlalchemy.orm import Session

from app.database.database import Base, engine, get_db
from app.models.incident import Incident


# Create database tables
Base.metadata.create_all(bind=engine)


# Create the application
app = FastAPI(title="PhishGuard")

# Connect HTML templates
templates = Jinja2Templates(directory="app/templates")


# Main page
@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={}
    )


# Receive and save a suspicious message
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

    # Create a new incident
    new_incident = Incident(
        title=title,
        report_type=report_type,
        content=content
    )

    # Save it to the database
    db.add(new_incident)
    db.commit()

    # Refresh to get the generated ID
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


# Health check
@app.get("/health")
async def health_check():
    return {"status": "healthy"}
