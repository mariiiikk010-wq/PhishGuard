import secrets

from fastapi import HTTPException, Request, status


CSRF_SESSION_KEY = "csrf_token"


def get_csrf_token(request: Request) -> str:
    """Get or create a CSRF token for the current session."""

    token = request.session.get(CSRF_SESSION_KEY)

    if not token:
        token = secrets.token_urlsafe(32)
        request.session[CSRF_SESSION_KEY] = token

    return token


def validate_csrf_token(request: Request, submitted_token: str | None):
    """Validate the submitted CSRF token."""

    expected_token = request.session.get(CSRF_SESSION_KEY)

    if (
        not expected_token
        or not submitted_token
        or not secrets.compare_digest(expected_token, submitted_token)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token."
        )
