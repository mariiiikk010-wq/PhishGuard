from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.user import User


def get_current_user(
    request: Request,
    db: Session = Depends(get_db)
) -> User | None:
    """Return the authenticated active user, if one exists."""

    user_id = request.session.get("user_id")

    if user_id is None:
        return None

    try:
        user_id = int(user_id)
    except (TypeError, ValueError):
        request.session.clear()
        return None

    user = db.get(User, user_id)

    if user is None or not user.is_active:
        request.session.clear()
        return None

    return user


def require_roles(*allowed_roles: str):
    """Create a dependency that allows only selected user roles."""

    def role_checker(
        current_user: User | None = Depends(get_current_user)
    ) -> User:
        if current_user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required."
            )

        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action."
            )

        return current_user

    return role_checker
