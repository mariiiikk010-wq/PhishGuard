
from abc import ABC, abstractmethod
from dataclasses import dataclass
import logging

from app.models.audit_log import AuditLog


@dataclass
class IncidentEvent:
    incident_id: int
    action: str
    details: str
    db: object
    user_id: int | None = None


class Observer(ABC):
    @abstractmethod
    def update(self, event: IncidentEvent):
        pass


class IncidentEventManager:
    def __init__(self):
        self._observers = []

    def attach(self, observer: Observer):
        if observer not in self._observers:
            self._observers.append(observer)

    def detach(self, observer: Observer):
        if observer in self._observers:
            self._observers.remove(observer)

    def notify(self, event: IncidentEvent):
        for observer in self._observers:
            observer.update(event)


class AuditLogObserver(Observer):
    def update(self, event: IncidentEvent):
        log = AuditLog(
            incident_id=event.incident_id,
            user_id=event.user_id,
            action=event.action,
            details=event.details
        )

        event.db.add(log)
        event.db.commit()


class NotificationObserver(Observer):
    def update(self, event: IncidentEvent):
        logging.info(
            "PhishGuard notification: Incident #%s — %s",
            event.incident_id,
            event.action
        )


incident_events = IncidentEventManager()
incident_events.attach(AuditLogObserver())
incident_events.attach(NotificationObserver())


def publish_incident_event(
    db,
    incident_id: int,
    action: str,
    details: str,
    user_id: int | None = None
):
    event = IncidentEvent(
        incident_id=incident_id,
        action=action,
        details=details,
        db=db,
        user_id=user_id
    )

    incident_events.notify(event)
