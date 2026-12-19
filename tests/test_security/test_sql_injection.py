import pytest

from app.models.incident import Incident
from app.models.user import User

LOGIN_PAYLOADS = [
    "' OR '1'='1",
    "admin' --",
    "'; DROP TABLE users; --",
]


@pytest.mark.parametrize("payload", LOGIN_PAYLOADS)
def test_login_rejects_sql_injection(client, db, get_token, payload):
    users_before = db.query(User).count()

    response = client.post(
        "/login",
        data={"username": payload, "password": payload, "csrf_token": get_token()},
        follow_redirects=False,
    )

    assert response.status_code == 401
    assert db.query(User).count() == users_before


def test_sql_payload_in_report_is_stored_as_plain_text(logged_in_client, get_token, db):
    payload = "'; DROP TABLE incidents; --"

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

    db.expire_all()
    stored = db.query(Incident).filter(Incident.title == payload).all()
    assert len(stored) == 1
    assert stored[0].content == payload
    assert db.query(Incident).count() >= 1