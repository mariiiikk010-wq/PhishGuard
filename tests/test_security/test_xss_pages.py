import pytest
from markupsafe import escape

from app.models.incident import Incident

XSS_PAYLOADS = [
    "<script>alert(1337)</script>",
    "<img src=x onerror=alert(1337)>",
    "<svg onload=alert(1337)>",
    '"><script>alert(1337)</script>',
]


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_incident_page_escapes_title_and_content(logged_in_client, get_token, db, payload):
    response = logged_in_client.post(
        "/report",
        data={
            "title": payload,
            "report_type": "email",
            "content": payload,
            "csrf_token": get_token(),
        },
        follow_redirects=False,
    )
    assert response.status_code in (200, 303)

    if response.status_code == 200:
        assert payload not in response.text

    db.expire_all()
    incident = (
        db.query(Incident)
        .filter(Incident.title == payload)
        .order_by(Incident.id.desc())
        .first()
    )
    assert incident is not None

    page = logged_in_client.get(f"/incidents/{incident.id}")
    assert page.status_code == 200
    assert payload not in page.text
    assert str(escape(payload)) in page.text