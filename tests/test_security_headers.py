
def test_security_headers_on_login_page(client):
    response = client.get("/login")

    assert response.status_code == 200

    headers = response.headers

    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"

    assert (
        headers["Referrer-Policy"]
        == "strict-origin-when-cross-origin"
    )

    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert "style-src 'self' 'unsafe-inline'" in headers["Content-Security-Policy"]
    assert "object-src 'none'" in headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]

    assert (
        headers["Permissions-Policy"]
        == "camera=(), microphone=(), geolocation=()"
    )


def test_security_headers_on_static_files(client):
    response = client.get("/static/favicon.png")

    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
