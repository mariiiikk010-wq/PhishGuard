import hashlib
import os
import secrets

from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.orm import Session

from app.models.user import User
from app.models.password_reset import PasswordResetToken
from app.auth.security import hash_password
from app.services.email_service import send_password_reset_email


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

TOKEN_EXPIRATION_MINUTES = 30


def create_password_reset_token(db: Session, user: User) -> str:
    raw_token = secrets.token_urlsafe(32)

    token_hash = hashlib.sha256(
        raw_token.encode("utf-8")
    ).hexdigest()

    now = datetime.now(timezone.utc)

    previous_tokens = (
        db.query(PasswordResetToken)
        .filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None)
        )
        .all()
    )

    for previous_token in previous_tokens:
        previous_token.used_at = now

    token = PasswordResetToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=now + timedelta(
            minutes=TOKEN_EXPIRATION_MINUTES
        )
    )

    db.add(token)
    db.commit()

    return raw_token


def send_password_reset_link(db: Session, user: User):
    raw_token = create_password_reset_token(db, user)

    base_url = os.getenv(
        "APP_BASE_URL",
        "http://127.0.0.1:8000"
    ).rstrip("/")

    reset_url = (
        f"{base_url}/reset-password?token={raw_token}"
    )

    try:
        send_password_reset_email(
            to_email=user.email,
            reset_url=reset_url
        )
    except Exception:
        # Do not leave a usable token if email delivery fails.
        token_hash = hashlib.sha256(
            raw_token.encode("utf-8")
        ).hexdigest()

        token_record = (
            db.query(PasswordResetToken)
            .filter(
                PasswordResetToken.token_hash == token_hash
            )
            .first()
        )

        if token_record:
            token_record.used_at = datetime.now(timezone.utc)
            db.commit()

        raise


def get_valid_password_reset_token(
    db: Session,
    raw_token: str
):
    if not raw_token or len(raw_token) > 200:
        return None

    token_hash = hashlib.sha256(
        raw_token.encode("utf-8")
    ).hexdigest()

    token_record = (
        db.query(PasswordResetToken)
        .filter(
            PasswordResetToken.token_hash == token_hash
        )
        .first()
    )

    if token_record is None or token_record.used_at is not None:
        return None

    now = datetime.now(timezone.utc)
    expires_at = token_record.expires_at

    # SQLite may return timezone-naive datetimes.
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if expires_at <= now:
        return None

    user = db.get(User, token_record.user_id)

    if user is None or not user.is_active:
        return None

    return token_record


def reset_user_password(
    db: Session,
    raw_token: str,
    new_password: str
) -> bool:
    token_record = get_valid_password_reset_token(
        db,
        raw_token
    )

    if token_record is None:
        return False

    user = db.get(User, token_record.user_id)

    if user is None:
        return False

    now = datetime.now(timezone.utc)

    user.hashed_password = hash_password(new_password)
    token_record.used_at = now

    # Invalidate any other outstanding reset tokens.
    other_tokens = (
        db.query(PasswordResetToken)
        .filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.id != token_record.id,
            PasswordResetToken.used_at.is_(None)
        )
        .all()
    )

    for other_token in other_tokens:
        other_token.used_at = now

    db.commit()

    return True
