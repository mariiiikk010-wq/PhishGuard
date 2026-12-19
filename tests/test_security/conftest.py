import re
import uuid

import pytest

from app.auth.security import hash_password
from app.models.user import User

PASSWORD = "TestPassword123!"
TOKEN_PATTERN = re.compile(r'name="csrf_token"\s+value="([^"]+)"')
TOKEN_PAGES = ("/login", "/", "/register")


@pytest.fixture
def get_token(client):
    def _get_token() -> str:
        for page in TOKEN_PAGES:
            response = client.get(page)
            match = TOKEN_PATTERN.search(response.text)
            if match:
                return match.group(1)
        raise AssertionError("CSRF token not found on any known page")

    return _get_token


@pytest.fixture
def logged_in_client(client, db, get_token):
    suffix = uuid.uuid4().hex[:8]
    user = User(
        username=f"qa_{suffix}",
        email=f"qa_{suffix}@example.com",
        hashed_password=hash_password(PASSWORD),
        role="Reporter",
        is_active=True,
        email_verified=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    response = client.post(
        "/login",
        data={
            "username": user.username,
            "password": PASSWORD,
            "csrf_token": get_token(),
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    return client


@pytest.fixture(autouse=True)
def reset_rate_limiters():
    from app.main import login_limiter, resend_limiter

    login_limiter.reset()
    resend_limiter.reset()
    yield
    login_limiter.reset()
    resend_limiter.reset()
    

@pytest.fixture
def make_user(db):
    def _make(role="Reporter", username=None):
        suffix = uuid.uuid4().hex[:8]
        user = User(
            username=username or f"u_{suffix}",
            email=f"u_{suffix}@example.com",
            hashed_password=hash_password(PASSWORD),
            role=role,
            is_active=True,
            email_verified=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    return _make


@pytest.fixture
def login_as(client, get_token):
    def _login(user):
        response = client.post(
            "/login",
            data={
                "username": user.username,
                "password": PASSWORD,
                "csrf_token": get_token(),
            },
            follow_redirects=False,
        )
        assert response.status_code == 303
        return client

    return _login