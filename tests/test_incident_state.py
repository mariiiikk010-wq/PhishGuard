
import pytest

from app.patterns.incident_state import (
    IncidentStatus,
    NewState,
    UnderReviewState,
    ResolvedState,
)


def test_new_to_under_review():
    status = IncidentStatus("New")

    status.change_status("Under Review")

    assert isinstance(status.state, UnderReviewState)


def test_under_review_to_resolved():
    status = IncidentStatus("Under Review")

    status.change_status("Resolved")

    assert isinstance(status.state, ResolvedState)


def test_under_review_to_new():
    status = IncidentStatus("Under Review")

    status.change_status("New")

    assert isinstance(status.state, NewState)


def test_invalid_transition():
    status = IncidentStatus("New")

    with pytest.raises(ValueError):
        status.change_status("Resolved")

    assert isinstance(status.state, NewState)


def test_resolved_cannot_be_changed():
    status = IncidentStatus("Resolved")

    with pytest.raises(ValueError):
        status.change_status("New")

    assert isinstance(status.state, ResolvedState)
