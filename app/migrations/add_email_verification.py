
from sqlalchemy import inspect, text

from app.database.database import engine


def migrate():
    inspector = inspect(engine)
    columns = [
        column["name"]
        for column in inspector.get_columns("users")
    ]

    with engine.begin() as connection:
        if "email_verified" not in columns:
            connection.execute(
                text(
                    "ALTER TABLE users "
                    "ADD COLUMN email_verified BOOLEAN "
                    "NOT NULL DEFAULT 1"
                )
            )

            print("Added email_verified column.")

        else:
            print("email_verified column already exists.")

    print("Email verification migration completed.")


if __name__ == "__main__":
    migrate()
