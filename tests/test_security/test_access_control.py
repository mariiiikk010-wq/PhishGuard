import pytest

from app.models.incident import Incident
from app.models.user import User


@pytest.mark.parametrize("path", ["/reports", "/admin/users", "/incidents/1"])
def test_anonymous_cannot_open_private_pages(client, path):
    response = client.get(path, follow_redirects=False)
    assert response.status_code in (303, 401, 403, 404)


def test_reporter_cannot_open_admin_page(logged_in_client):
    response = logged_in_client.get("/admin/users", follow_redirects=False)
    assert response.status_code != 200


def test_reporter_cannot_read_another_users_incident(logged_in_client, make_user, db):
    owner = make_user(role="Reporter")
    incident = Incident(
        user_id=owner.id,
        title="Private report",
        report_type="email",
        content="secret-content-123",
        status="New",
        risk_level="Low",
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    response = logged_in_client.get(f"/incidents/{incident.id}", follow_redirects=False)
    assert "secret-content-123" not in response.text


def test_reporter_cannot_change_roles(logged_in_client, get_token, make_user, db):
    target = make_user(role="Reporter")

    logged_in_client.post(
        f"/admin/users/{target.id}/role",
        data={"role": "Admin", "csrf_token": get_token()},
        follow_redirects=False,
    )

    db.expire_all()
    assert db.get(User, target.id).role == "Reporter"
 

def test_reporter_cannot_post_comments(logged_in_client, get_token, db):
    from app.models.comment import IncidentComment

    response = logged_in_client.post(
        "/report",
        data={
            "title": "Own report",
            "report_type": "email",
            "content": "text",
            "csrf_token": get_token(),
        },
        follow_redirects=False,
    )
    assert response.status_code in (200, 303)

    incident = db.query(Incident).order_by(Incident.id.desc()).first()
    before = db.query(IncidentComment).count()

    logged_in_client.post(
        f"/incidents/{incident.id}/comments",
        data={"content": "hello", "csrf_token": get_token()},
        follow_redirects=False,
    )

    db.expire_all()
    assert db.query(IncidentComment).count() == before   