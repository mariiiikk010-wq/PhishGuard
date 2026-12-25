import pytest
from markupsafe import escape

from app.models.incident import Incident

XSS_PAYLOADS = [
    "<script>alert(1337)</script>",
    "<img src=x onerror=alert(1337)>",
    "<svg onload=alert(1337)>",
    '"><script>alert(1337)</script>',
]


def send_report(client, token, title, content="Please confirm your password"):
    response = client.post(
        "/report",
        data={
            "title": title,
            "report_type": "email",
            "content": content,
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert response.status_code in (200, 303)


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_reports_list_escapes_title(logged_in_client, get_token, payload):
    send_report(logged_in_client, get_token(), title=payload)

    page = logged_in_client.get("/reports")
    assert page.status_code == 200
    assert payload not in page.text
    assert str(escape(payload)) in page.text


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_comment_is_escaped_on_incident_page(make_user, login_as, get_token, db, payload):
    owner = make_user(role="Reporter")
    incident = Incident(
        user_id=owner.id,
        title="Comment XSS check",
        report_type="email",
        content="text",
        status="New",
        risk_level="Low",
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    analyst = make_user(role="Analyst")
    client = login_as(analyst)

    response = client.post(
        f"/incidents/{incident.id}/comments",
        data={"content": payload, "csrf_token": get_token()},
        follow_redirects=False,
    )
    assert response.status_code in (200, 303)

    page = client.get(f"/incidents/{incident.id}")
    assert page.status_code == 200
    assert payload not in page.text
    assert str(escape(payload)) in page.text


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_admin_users_page_escapes_username(make_user, login_as, payload):
    admin = make_user(role="Admin")
    make_user(role="Reporter", username=payload)
    client = login_as(admin)

    page = client.get("/admin/users")
    assert page.status_code == 200
    assert payload not in page.text
    assert str(escape(payload)) in page.text