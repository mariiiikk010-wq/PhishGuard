
from app.patterns.incident_observer import (
    IncidentEvent,
    IncidentEventManager,
    Observer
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
    assert observer.received_events[0].action == "Incident Created"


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

    assert len(observer.received_events) == 0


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

    assert len(observer1.received_events) == 1
    assert len(observer2.received_events) == 1
