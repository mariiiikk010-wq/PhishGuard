import pytest
from app.main import app


FORMS = [
    ("/report", {"title": "t", "report_type": "email", "content": "c"}),
    ("/login", {"username": "u", "password": "p"}),
    ("/register", {
        "username": "csrfuser",
        "email": "csrf@example.com",
        "password": "Password123!",
        "confirm_password": "Password123!",
    }),
    ("/resend-verification", {"email": "csrf@example.com"}),
    ("/logout", {}),
    ("/incidents/1/comments", {"content": "Test comment"}),
    ("/incidents/1/status", {"new_status": "Closed"}),
    ("/admin/users/1/role", {"role": "Analyst"}),
    ("/admin/users/1/status", {}),
]


# POST-маршруты без CSRF: путь -> причина. Сейчас таких нет.
EXEMPT = {}

def _body_param_names(dependant):
    names = {p.name for p in dependant.body_params}
    for sub in dependant.dependencies:
        names |= _body_param_names(sub)
    return names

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


def test_post_with_valid_csrf_token_is_not_rejected(client, get_token):
    token = get_token()
    response = client.post(
        "/login",
        data={"username": "u", "password": "p", "csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code != 403


def test_every_post_route_requires_csrf_token():
    missing = []
    for route in app.routes:
        if "POST" not in getattr(route, "methods", set()):
            continue
        if route.path in EXEMPT:
            continue
        dependant = getattr(route, "dependant", None)
        if dependant is None:
            missing.append(route.path)
            continue
        names = _body_param_names(dependant)
        if "csrf_token" not in names:
            missing.append(route.path)
    assert missing == []