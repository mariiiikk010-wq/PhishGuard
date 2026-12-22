
import atexit
import os
import tempfile

import pytest
from fastapi.testclient import TestClient

# Create a separate temporary database for tests.
fd, TEST_DB_PATH = tempfile.mkstemp(
    prefix="phishguard_test_",
    suffix=".db"
)
os.close(fd)

# These variables must be set BEFORE importing the application.
os.environ["DATABASE_URL"] = (
    "sqlite:///" + TEST_DB_PATH.replace("\\", "/")
)
os.environ["SESSION_SECRET_KEY"] = "test-only-secret-key"
os.environ["SESSION_HTTPS_ONLY"] = "false"

from app.database.database import (
    Base,
    engine,
    SessionLocal,
    get_db
)

# Import all models so SQLAlchemy registers their tables.
import app.models

from app.main import (
    app,
    login_limiter,
    resend_limiter,
    password_reset_limiter
)

# Use the test database for application requests.
def override_get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db


# Reset database tables before every test.
@pytest.fixture(autouse=True)
def clean_database():
    login_limiter.reset()
    resend_limiter.reset()
    password_reset_limiter.reset()

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    yield

    Base.metadata.drop_all(bind=engine)

    login_limiter.reset()
    resend_limiter.reset()
    password_reset_limiter.reset()


# Database session for tests.
@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


# FastAPI test client.
@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


# Remove the temporary database after the test process exits.
def cleanup_test_database():
    engine.dispose()

    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)


atexit.register(cleanup_test_database)
