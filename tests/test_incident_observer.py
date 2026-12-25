
import logging
from unittest.mock import Mock

from app.models.audit_log import AuditLog
from app.patterns.incident_observer import (
    IncidentEvent,
    IncidentEventManager,
    Observer,
    AuditLogObserver,
    NotificationObserver,
    publish_incident_event,
)


class DummyObserver(Observer):
    def __init__(self):
        self.received_events = []

    def update(self, event):
        self.received_events.append(event)


def test_observer_receives_event():
    manager = IncidentEventManager()
    observer = DummyObserver()
    manager.attach(observer)

    event = IncidentEvent(
        incident_id=1,
        action="Incident Created",
        details="Test incident",
        db=None
    )

    manager.notify(event)

    assert len(observer.received_events) == 1
    assert observer.received_events[0] is event


def test_detached_observer_does_not_receive_event():
    manager = IncidentEventManager()
    observer = DummyObserver()

    manager.attach(observer)
    manager.detach(observer)

    event = IncidentEvent(
        incident_id=1,
        action="Comment Added",
        details="Test comment",
        db=None
    )

    manager.notify(event)

    assert observer.received_events == []


def test_multiple_observers_receive_event():
    manager = IncidentEventManager()
    observer1 = DummyObserver()
    observer2 = DummyObserver()

    manager.attach(observer1)
    manager.attach(observer2)

    event = IncidentEvent(
        incident_id=1,
        action="Status Changed",
        details="New to Under Review",
        db=None
    )

    manager.notify(event)

    assert observer1.received_events == [event]
    assert observer2.received_events == [event]


def test_duplicate_observer_is_not_attached_twice():
    manager = IncidentEventManager()
    observer = DummyObserver()

    manager.attach(observer)
    manager.attach(observer)

    event = IncidentEvent(
        incident_id=1,
        action="Incident Created",
        details="Test",
        db=None
    )

    manager.notify(event)

    assert len(observer.received_events) == 1


def test_audit_log_observer_saves_event():
    db = Mock()
    observer = AuditLogObserver()

    event = IncidentEvent(
        incident_id=10,
        action="Incident Created",
        details="New incident submitted",
        db=db,
        user_id=5
    )

    observer.update(event)

    db.add.assert_called_once()
    db.commit.assert_called_once()

    saved_log = db.add.call_args.args[0]

    assert isinstance(saved_log, AuditLog)
    assert saved_log.incident_id == 10
    assert saved_log.user_id == 5
    assert saved_log.action == "Incident Created"
    assert saved_log.details == "New incident submitted"


def test_notification_observer_logs_message(caplog):
    observer = NotificationObserver()

    event = IncidentEvent(
        incident_id=15,
        action="Status Changed",
        details="New to Under Review",
        db=None
    )

    with caplog.at_level(logging.INFO):
        observer.update(event)

    assert "PhishGuard notification" in caplog.text
    assert "15" in caplog.text
    assert "Status Changed" in caplog.text


def test_publish_incident_event_notifies_observers(monkeypatch):
    manager = IncidentEventManager()
    observer = DummyObserver()
    manager.attach(observer)

    monkeypatch.setattr(
        "app.patterns.incident_observer.incident_events",
        manager
    )

    db = Mock()

    publish_incident_event(
        db=db,
        incident_id=20,
        action="Comment Added",
        details="A comment was added",
        user_id=7
    )

    assert len(observer.received_events) == 1

    event = observer.received_events[0]

    assert event.incident_id == 20
    assert event.action == "Comment Added"
    assert event.details == "A comment was added"
    assert event.user_id == 7
    assert event.db is db
