def test_oversized_declared_body_returns_413(client):
    r = client.post(
        "/login",
        data={"username": "u", "password": "a" * 200_000},
        follow_redirects=False,
    )
    assert r.status_code == 413


def test_oversized_chunked_body_returns_413(client):
    def chunks():
        for _ in range(40):
            yield b"a" * 8192

    r = client.post(
        "/login",
        content=chunks(),
        headers={"content-type": "application/x-www-form-urlencoded"},
        follow_redirects=False,
    )
    assert r.status_code == 413, r.text


def test_normal_body_is_not_limited(client):
    r = client.post(
        "/login",
        data={"username": "u", "password": "p"},
        follow_redirects=False,
    )
    assert r.status_code != 413