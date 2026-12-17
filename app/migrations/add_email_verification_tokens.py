from app.database.database import Base, engine
from app.models.email_verification import EmailVerificationToken


def migrate():
    EmailVerificationToken.__table__.create(
        bind=engine,
        checkfirst=True
    )
    print("Email verification tokens table is ready.")


if __name__ == "__main__":
    migrate()