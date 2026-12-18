
import hashlib
import os
import secrets

from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.orm import Session

from app.models.user import User
from app.models.email_verification import EmailVerificationToken
from app.services.email_service import send_verification_email


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

TOKEN_EXPIRATION_MINUTES = 30


def create_verification_token(db: Session, user: User) -> str:
    """Create a secure one-time email verification token."""

    raw_token = secrets.token_urlsafe(32)

    token_hash = hashlib.sha256(
        raw_token.encode("utf-8")
    ).hexdigest()

    now = datetime.now(timezone.utc)

    # Invalidate all previous unused tokens.
    existing_tokens = (
        db.query(EmailVerificationToken)
        .filter(
            EmailVerificationToken.user_id == user.id,
            EmailVerificationToken.used_at.is_(None)
        )
        .all()
    )

    for existing_token in existing_tokens:
        existing_token.used_at = now

    expires_at = now + timedelta(
        minutes=TOKEN_EXPIRATION_MINUTES
    )

    verification_token = EmailVerificationToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=expires_at
    )

    db.add(verification_token)
    db.commit()

    return raw_token


def send_verification_link(db: Session, user: User):
    """Generate a verification link and send it to the user."""

    raw_token = create_verification_token(db, user)

    base_url = os.getenv(
        "APP_BASE_URL",
        "http://127.0.0.1:8000"
    ).rstrip("/")

    verification_url = (
        f"{base_url}/verify-email?token={raw_token}"
    )

    send_verification_email(
        to_email=user.email,
        verification_url=verification_url
    )


def verify_email_token(db: Session, raw_token: str) -> bool:
    """Verify a token and activate the user's email address."""

    if not raw_token or len(raw_token) > 200:
        return False

    token_hash = hashlib.sha256(
        raw_token.encode("utf-8")
    ).hexdigest()

    token_record = (
        db.query(EmailVerificationToken)
        .filter(
            EmailVerificationToken.token_hash == token_hash
        )
        .first()
    )

    if token_record is None:
        return False

    if token_record.used_at is not None:
        return False

    now = datetime.now(timezone.utc)
    expires_at = token_record.expires_at

    # SQLite may return timezone-naive datetimes.
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(
            tzinfo=timezone.utc
        )

    if expires_at <= now:
        return False

    user = db.get(User, token_record.user_id)

    if user is None:
        return False

    user.email_verified = True
    token_record.used_at = now

    db.commit()

    return True
