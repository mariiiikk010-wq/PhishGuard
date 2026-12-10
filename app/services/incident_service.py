
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.incident import Incident
from app.patterns.incident_state import IncidentStatus


def get_all_incidents(db: Session):
    statement = select(Incident).order_by(
        Incident.created_at.desc()
    )

    return db.scalars(statement).all()


def get_incident_by_id(db: Session, incident_id: int):
    return db.get(Incident, incident_id)


def update_incident_status(
    db: Session,
    incident_id: int,
    new_status: str
):
    incident = db.get(Incident, incident_id)

    if incident is None:
        return None

    current_state = IncidentStatus(incident.status)
    current_state.change_status(new_status)

    incident.status = new_status

    db.commit()
    db.refresh(incident)

    return incident
