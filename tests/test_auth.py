
import re

from app.auth.security import hash_password
from app.models.user import User


def create_test_user(
    db,
    *,
    username="testuser",
    email="test@example.com",
    password="TestPassword123!",
    role="Reporter",
    is_active=True,
    email_verified=True
):
    user = User(
        username=username,
        email=email,
        hashed_password=hash_password(password),
        role=role,
        is_active=is_active,
        email_verified=email_verified
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


def get_csrf_token(client):
    response = client.get("/login")

    assert response.status_code == 200

    match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        response.text
    )

    assert match is not None

    return match.group(1)


def test_login_success(client, db):
    user = create_test_user(db)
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
    assert response.headers["location"] == "/"


def test_login_rejects_wrong_password(client, db):
    user = create_test_user(db)
    csrf_token = get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "WrongPassword123!",
            "csrf_token": csrf_token
        }
    )

    assert response.status_code == 401
    assert "Invalid username/email or password." in response.text


def test_login_rejects_unverified_email(client, db):
    user = create_test_user(
        db,
        email_verified=False
    )

    csrf_token = get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        }
    )

    assert response.status_code == 403
    assert "verify your email" in response.text.lower()


def test_login_rejects_inactive_user(client, db):
    user = create_test_user(
        db,
        is_active=False
    )

    csrf_token = get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        }
    )

    assert response.status_code == 401


def test_login_rejects_invalid_csrf_token(client, db):
    user = create_test_user(db)

    get_csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": "invalid-csrf-token"
        }
    )

    assert response.status_code == 403


def test_logout_success(client, db):
    user = create_test_user(db)
    csrf_token = get_csrf_token(client)

    login_response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert login_response.status_code == 303

    logout_csrf_token = get_csrf_token(client)

    response = client.post(
        "/logout",
        data={
            "csrf_token": logout_csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/login"

    protected_response = client.get(
        "/reports",
        follow_redirects=False
    )

    assert protected_response.status_code == 303
    assert protected_response.headers["location"] == "/login"

def test_logout_rejects_invalid_csrf_token(client, db):
    user = create_test_user(db)
    csrf_token = get_csrf_token(client)

    client.post(
        "/login",
        data={
            "username": user.username,
            "password": "TestPassword123!",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    response = client.post(
        "/logout",
        data={
            "csrf_token": "invalid-csrf-token"
        },
        follow_redirects=False
    )

    assert response.status_code == 403
