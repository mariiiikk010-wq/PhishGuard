
from sqlalchemy import inspect, text

from app.database.database import engine


def migrate():
    tables_to_update = {
        "incidents": "ix_incidents_user_id",
        "incident_comments": "ix_incident_comments_user_id",
        "audit_logs": "ix_audit_logs_user_id"
    }

    with engine.begin() as connection:
        inspector = inspect(connection)
        existing_tables = inspector.get_table_names()

        if "users" not in existing_tables:
            raise RuntimeError(
                "Users table does not exist. "
                "Create the users table before running this migration."
            )

        for table_name, index_name in tables_to_update.items():
            if table_name not in existing_tables:
                raise RuntimeError(
                    f"Required table '{table_name}' does not exist."
                )

            columns = {
                column["name"]
                for column in inspect(connection).get_columns(table_name)
            }

            if "user_id" not in columns:
                connection.execute(
                    text(
                        f"ALTER TABLE {table_name} "
                        "ADD COLUMN user_id INTEGER "
                        "REFERENCES users(id)"
                    )
                )

                print(f"Added user_id to {table_name}.")
            else:
                print(f"user_id already exists in {table_name}.")

            connection.execute(
                text(
                    f"CREATE INDEX IF NOT EXISTS {index_name} "
                    f"ON {table_name} (user_id)"
                )
            )

    print("User ownership migration completed.")


if __name__ == "__main__":
    migrate()
