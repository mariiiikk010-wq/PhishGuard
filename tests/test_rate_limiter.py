
import re


def get_csrf_token(client, page="/login"):
    response = client.get(page)
    assert response.status_code == 200

    match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        response.text
    )

    assert match is not None
    return match.group(1)


def test_login_rate_limit(client):
    csrf_token = get_csrf_token(client)

    for _ in range(5):
        response = client.post(
            "/login",
            data={
                "username": "unknown_user",
                "password": "WrongPassword123!",
                "csrf_token": csrf_token
            }
        )
        assert response.status_code == 401

    response = client.post(
        "/login",
        data={
            "username": "unknown_user",
            "password": "WrongPassword123!",
            "csrf_token": csrf_token
        }
    )

    assert response.status_code == 429
    assert response.headers["Retry-After"] == "60"


def test_resend_verification_rate_limit(client):
    csrf_token = get_csrf_token(client, "/register")

    for _ in range(3):
        response = client.post(
            "/resend-verification",
            data={
                "email": "unknown@example.com",
                "csrf_token": csrf_token
            }
        )
        assert response.status_code == 200

    response = client.post(
        "/resend-verification",
        data={
            "email": "unknown@example.com",
            "csrf_token": csrf_token
        }
    )

    assert response.status_code == 429
    assert response.headers["Retry-After"] == "900"
