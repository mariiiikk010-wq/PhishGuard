import pytest

from app.main import app

FORMS = [
    ("/report", {"title": "t", "report_type": "email", "content": "c"}),
    ("/login", {"username": "u", "password": "p"}),
    (
        "/register",
        {
            "username": "csrfuser",
            "email": "csrf@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
    ),
    ("/resend-verification", {"email": "csrf@example.com"}),
]


@pytest.mark.parametrize("path, data", FORMS)
def test_post_without_csrf_token_is_rejected(client, path, data):
    response = client.post(path, data=data, follow_redirects=False)
    assert response.status_code in (403, 422)


@pytest.mark.parametrize("path, data", FORMS)
def test_post_with_wrong_csrf_token_is_rejected(client, get_token, path, data):
    get_token()
    response = client.post(
        path,
        data={**data, "csrf_token": "x" * 43},
        follow_redirects=False,
    )
    assert response.status_code == 403


def test_every_post_route_requires_csrf_token():
    missing = []
    for route in app.routes:
        if "POST" in getattr(route, "methods", set()):
            names = {param.name for param in route.dependant.body_params}
            if "csrf_token" not in names:
                missing.append(route.path)
    assert missing == []