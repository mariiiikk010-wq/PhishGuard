
import pytest

from app.patterns.incident_state import IncidentStatus


def test_new_to_under_review():
    status = IncidentStatus("New")

    status.change_status("Under Review")

    assert isinstance(
        status.state.__class__.__name__,
        str
    )
    assert status.state.__class__.__name__ == "UnderReviewState"


def test_under_review_to_resolved():
    status = IncidentStatus("Under Review")

    status.change_status("Resolved")

    assert status.state.__class__.__name__ == "ResolvedState"


def test_under_review_to_new():
    status = IncidentStatus("Under Review")

    status.change_status("New")

    assert status.state.__class__.__name__ == "NewState"


def test_invalid_transition():
    status = IncidentStatus("New")

    with pytest.raises(ValueError):
        status.change_status("Resolved")


def test_resolved_cannot_be_changed():
    status = IncidentStatus("Resolved")

    with pytest.raises(ValueError):
        status.change_status("New")
