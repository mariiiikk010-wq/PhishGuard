
import argparse

from app.database.database import SessionLocal
from app.models.user import User


ALLOWED_ROLES = ("Reporter", "Analyst", "Admin")


def set_user_role(username: str, role: str):
    db = SessionLocal()

    try:
        user = (
            db.query(User)
            .filter(User.username == username)
            .first()
        )

        if user is None:
            print(f"Error: User '{username}' was not found.")
            return

        old_role = user.role
        user.role = role

        db.commit()

        print(f"Role updated successfully!")
        print(f"Username: {user.username}")
        print(f"Previous role: {old_role}")
        print(f"New role: {user.role}")

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Assign a role to a PhishGuard user."
    )

    parser.add_argument(
        "--username",
        required=True,
        help="Username of the existing user."
    )

    parser.add_argument(
        "--role",
        required=True,
        choices=ALLOWED_ROLES,
        help="Role to assign."
    )

    args = parser.parse_args()

    set_user_role(args.username, args.role)
