
import re
from html import escape

from app.models.incident import Incident
from app.models.user import User
from app.auth.security import hash_password


def create_xss_test_user(db):
    user = User(
        username="xsstest",
        email="xsstest@example.com",
        hashed_password=hash_password("TestPassword123!"),
        role="Reporter",
        is_active=True,
        email_verified=True
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


def get_csrf_token(client):
    response = client.get("/login")

    match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        response.text
    )

    assert match is not None
    return match.group(1)


def login_user(client, user):
    csrf_token = get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 303


def test_incident_details_escape_user_content(client, db):
    user = create_xss_test_user(db)

    payload = '<img src=x onerror=alert(1)>'

    incident = Incident(
        user_id=user.id,
        title="XSS test incident",
        report_type="email",
        content=payload,
        status="New",
        risk_level="Medium"
    )

    db.add(incident)
    db.commit()
    db.refresh(incident)

    login_user(client, user)

    response = client.get(f"/incidents/{incident.id}")

    assert response.status_code == 200
    assert "XSS test incident" in response.text

    escaped_payload = escape(payload)

    assert escaped_payload in response.text
    assert payload not in response.text
