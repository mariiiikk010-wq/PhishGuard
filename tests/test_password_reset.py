
import re
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timedelta, timezone

from app.models.user import User
from app.models.password_reset import PasswordResetToken
from app.auth.security import hash_password, verify_password


# =========================
# Test helpers
# =========================

def create_test_user(
    db,
    *,
    username="resetuser",
    email="reset@example.com",
    password="OldPassword123!",
    is_active=True,
    email_verified=True
):
    user = User(
        username=username,
        email=email,
        hashed_password=hash_password(password),
        role="Reporter",
        is_active=is_active,
        email_verified=email_verified
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


def get_csrf_token(client, page="/forgot-password"):
    response = client.get(page)

    assert response.status_code == 200

    match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        response.text
    )

    assert match is not None

    return match.group(1)


def extract_reset_token(reset_url):
    parsed_url = urlparse(reset_url)
    return parse_qs(parsed_url.query)["token"][0]


def request_password_reset(client, email):
    csrf_token = get_csrf_token(client)

    return client.post(
        "/forgot-password",
        data={
            "email": email,
            "csrf_token": csrf_token
        }
    )


# =========================
# Forgot password page tests
# =========================

def test_forgot_password_page_loads(client):
    response = client.get("/forgot-password")

    assert response.status_code == 200
    assert "csrf_token" in response.text.lower()


def test_forgot_password_sends_email(
    client,
    db,
    monkeypatch
):
    user = create_test_user(db)
    sent_emails = []

    def fake_send_email(to_email, reset_url):
        sent_emails.append({
            "email": to_email,
            "url": reset_url
        })

    monkeypatch.setattr(
        "app.services.password_reset_service.send_password_reset_email",
        fake_send_email
    )

    response = request_password_reset(
        client,
        user.email
    )

    assert response.status_code == 200
    assert len(sent_emails) == 1
    assert sent_emails[0]["email"] == user.email

    assert "/reset-password?token=" in sent_emails[0]["url"]

    # The raw token must not be stored in the database.
    token_record = db.query(PasswordResetToken).filter_by(
        user_id=user.id
    ).first()

    assert token_record is not None
    assert token_record.token_hash != extract_reset_token(
        sent_emails[0]["url"]
    )


def test_forgot_password_does_not_reveal_unknown_email(
    client,
    db,
    monkeypatch
):
    # Create a real, active and verified account.
    create_test_user(
        db,
        email="existing@example.com"
    )

    sent_emails = []

    def fake_send_email(to_email, reset_url):
        sent_emails.append(to_email)

    monkeypatch.setattr(
        "app.services.password_reset_service.send_password_reset_email",
        fake_send_email
    )

    existing_response = request_password_reset(
        client,
        "existing@example.com"
    )

    unknown_response = request_password_reset(
        client,
        "unknown@example.com"
    )

    assert existing_response.status_code == 200
    assert unknown_response.status_code == 200

    # Extract the generic message from both pages.
    existing_message = re.search(
        r'<div class="message">(.*?)</div>',
        existing_response.text,
        re.DOTALL
    )

    unknown_message = re.search(
        r'<div class="message">(.*?)</div>',
        unknown_response.text,
        re.DOTALL
    )

    assert existing_message is not None
    assert unknown_message is not None

    # Both users must see exactly the same message.
    assert existing_message.group(1).strip() == (
        unknown_message.group(1).strip()
    )

    # Email is sent only for the existing account.
    assert sent_emails == ["existing@example.com"]


def test_forgot_password_rejects_invalid_csrf(client):
    response = client.post(
        "/forgot-password",
        data={
            "email": "test@example.com",
            "csrf_token": "invalid-token"
        }
    )

    assert response.status_code == 403


def test_forgot_password_does_not_send_email_to_unverified_user(
    client,
    db,
    monkeypatch
):
    user = create_test_user(
        db,
        email_verified=False
    )

    sent_emails = []

    def fake_send_email(to_email, reset_url):
        sent_emails.append(to_email)

    monkeypatch.setattr(
        "app.services.password_reset_service.send_password_reset_email",
        fake_send_email
    )

    response = request_password_reset(
        client,
        user.email
    )

    assert response.status_code == 200
    assert len(sent_emails) == 0


def test_forgot_password_does_not_send_email_to_inactive_user(
    client,
    db,
    monkeypatch
):
    user = create_test_user(
        db,
        is_active=False
    )

    sent_emails = []

    def fake_send_email(to_email, reset_url):
        sent_emails.append(to_email)

    monkeypatch.setattr(
        "app.services.password_reset_service.send_password_reset_email",
        fake_send_email
    )

    response = request_password_reset(
        client,
        user.email
    )

    assert response.status_code == 200
    assert len(sent_emails) == 0


# =========================
# Reset password page tests
# =========================

def test_reset_password_page_accepts_valid_token(
    client,
    db,
    monkeypatch
):
    user = create_test_user(db)
    sent_emails = []

    def fake_send_email(to_email, reset_url):
        sent_emails.append(reset_url)

    monkeypatch.setattr(
        "app.services.password_reset_service.send_password_reset_email",
        fake_send_email
    )

    request_password_reset(client, user.email)

    token = extract_reset_token(sent_emails[0])

    response = client.get(
        "/reset-password",
        params={"token": token}
    )

    assert response.status_code == 200
    assert "new_password" in response.text

    # Opening the link must not consume the token.
    token_record = db.query(PasswordResetToken).filter_by(
        user_id=user.id
    ).first()

    assert token_record.used_at is None


def test_reset_password_page_rejects_invalid_token(client):
    response = client.get(
        "/reset-password",
        params={"token": "invalid-token"}
    )

    assert response.status_code == 200
    assert "new_password" not in response.text


# =========================
# Password reset tests
# =========================

def test_password_reset_success(
    client,
    db,
    monkeypatch
):
    user = create_test_user(db)
    sent_emails = []

    def fake_send_email(to_email, reset_url):
        sent_emails.append(reset_url)

    monkeypatch.setattr(
        "app.services.password_reset_service.send_password_reset_email",
        fake_send_email
    )

    request_password_reset(client, user.email)

    token = extract_reset_token(sent_emails[0])

    csrf_token = get_csrf_token(
        client,
        page=f"/reset-password?token={token}"
    )

    response = client.post(
        "/reset-password",
        data={
            "token": token,
            "new_password": "NewPassword123!",
            "confirm_password": "NewPassword123!",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/login?password_reset=success"

    db.refresh(user)

    assert verify_password(
        "NewPassword123!",
        user.hashed_password
    )

    assert not verify_password(
        "OldPassword123!",
        user.hashed_password
    )

    token_record = db.query(PasswordResetToken).filter_by(
        user_id=user.id
    ).first()

    assert token_record.used_at is not None


def test_password_reset_token_cannot_be_reused(
    client,
    db,
    monkeypatch
):
    user = create_test_user(db)
    sent_emails = []

    def fake_send_email(to_email, reset_url):
        sent_emails.append(reset_url)

    monkeypatch.setattr(
        "app.services.password_reset_service.send_password_reset_email",
        fake_send_email
    )

    request_password_reset(client, user.email)

    token = extract_reset_token(sent_emails[0])

    csrf_token = get_csrf_token(
        client,
        page=f"/reset-password?token={token}"
    )

    first_response = client.post(
        "/reset-password",
        data={
            "token": token,
            "new_password": "NewPassword123!",
            "confirm_password": "NewPassword123!",
            "csrf_token": csrf_token
        },
        follow_redirects=False
    )

    assert first_response.status_code == 303

    # The successful reset clears the session.
    # Get a fresh CSRF token before testing token reuse.
    new_csrf_token = get_csrf_token(
        client,
        page="/login"
    )

    second_response = client.post(
        "/reset-password",
        data={
            "token": token,
            "new_password": "AnotherPassword123!",
            "confirm_password": "AnotherPassword123!",
            "csrf_token": new_csrf_token
        },
        follow_redirects=False
    )

    assert second_response.status_code == 400


def test_expired_reset_token_is_rejected(
    client,
    db,
    monkeypatch
):
    user = create_test_user(db)
    sent_emails = []

    def fake_send_email(to_email, reset_url):
        sent_emails.append(reset_url)

    monkeypatch.setattr(
        "app.services.password_reset_service.send_password_reset_email",
        fake_send_email
    )

    request_password_reset(client, user.email)

    token = extract_reset_token(sent_emails[0])

    token_record = db.query(PasswordResetToken).filter_by(
        user_id=user.id
    ).first()

    token_record.expires_at = (
        datetime.now(timezone.utc) - timedelta(minutes=5)
    )
    db.commit()

    response = client.get(
        "/reset-password",
        params={"token": token}
    )

    assert "new_password" not in response.text


# =========================
# Login success message test
# =========================

def test_login_shows_password_reset_success_message(client):
    response = client.get(
        "/login?password_reset=success"
    )

    assert response.status_code == 200
    assert "Your password has been successfully changed." in response.text
