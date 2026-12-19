import pytest

TITLE_LIMIT = 100
CONTENT_LIMIT = 10000


def submit_report(client, token, **overrides):
    data = {
        "title": "Suspicious email",
        "report_type": "email",
        "content": "Please confirm your password",
        "csrf_token": token,
    }
    data.update(overrides)
    return client.post("/report", data=data, follow_redirects=False)


def test_valid_report_is_accepted(logged_in_client, get_token):
    response = submit_report(logged_in_client, get_token())
    assert response.status_code in (200, 303)


def test_values_exactly_at_limits_are_accepted(logged_in_client, get_token):
    response = submit_report(
        logged_in_client,
        get_token(),
        title="a" * TITLE_LIMIT,
        content="a" * CONTENT_LIMIT,
    )
    assert response.status_code in (200, 303)


@pytest.mark.parametrize(
    "field, value",
    [
        ("title", ""),
        ("title", "   "),
        ("title", "a" * (TITLE_LIMIT + 1)),
        ("content", ""),
        ("content", "   "),
        ("content", "a" * (CONTENT_LIMIT + 1)),
        ("report_type", "sms"),
        ("report_type", "' OR 1=1 --"),
    ],
)
def test_invalid_input_is_rejected(logged_in_client, get_token, field, value):
    response = submit_report(logged_in_client, get_token(), **{field: value})
    assert response.status_code in (400, 422)


def test_report_requires_login(client, get_token):
    response = submit_report(client, get_token())
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


@pytest.mark.xfail(reason="No control-character check yet", strict=False)
def test_null_byte_in_content_is_rejected(logged_in_client, get_token):
    response = submit_report(logged_in_client, get_token(), content="abc\x00def")
    assert response.status_code in (400, 422)