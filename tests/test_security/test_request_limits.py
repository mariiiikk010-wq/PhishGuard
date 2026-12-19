from fastapi import FastAPI, Form
from fastapi.testclient import TestClient

from app.security.request_limits import RequestSizeLimitMiddleware

LIMIT = 1024


def make_client() -> TestClient:
    app = FastAPI()
    app.add_middleware(RequestSizeLimitMiddleware, max_body_bytes=LIMIT)

    @app.post("/echo")
    async def echo(text: str = Form(...)):
        return {"length": len(text)}

    @app.get("/ping")
    async def ping():
        return {"ok": True}

    return TestClient(app)


def test_small_request_is_allowed():
    response = make_client().post("/echo", data={"text": "hello"})
    assert response.status_code == 200
    assert response.json() == {"length": 5}


def test_get_request_is_not_affected():
    assert make_client().get("/ping").status_code == 200


def test_body_exactly_at_limit_is_allowed():
    response = make_client().post("/echo", data={"text": "a" * (LIMIT - 5)})
    assert response.status_code == 200


def test_body_over_limit_is_rejected_by_content_length():
    response = make_client().post("/echo", data={"text": "a" * LIMIT})
    assert response.status_code == 413


def test_chunked_body_without_content_length_is_rejected():
    def chunks():
        for _ in range(10):
            yield b"a" * 200

    response = make_client().post(
        "/echo",
        content=chunks(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 413