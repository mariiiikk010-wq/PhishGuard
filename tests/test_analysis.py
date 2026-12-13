import pytest

from app.analysis.base import AnalysisResult, BaseAnalyzer
from app.analysis.email_analyzer import EmailAnalyzer
from app.analysis.url_analyzer import UrlAnalyzer
from app.analysis.risk_scorer import AnalysisContext, build_result, score_to_level


def test_base_analyzer_is_abstract():
    with pytest.raises(TypeError):
        BaseAnalyzer()


@pytest.mark.parametrize(
    "score, level",
    [(0, "Low"), (24, "Low"), (25, "Medium"), (49, "Medium"),
     (50, "High"), (74, "High"), (75, "Critical"), (100, "Critical")],
)
def test_score_to_level(score, level):
    assert score_to_level(score) == level


def test_build_result_limits_score():
    assert build_result(150, ["x"]).score == 100
    assert build_result(-5, ["x"]).score == 0


def test_email_safe_message():
    result = EmailAnalyzer().analyze("Hi, the lecture is moved to room 305 tomorrow.")
    assert result.level == "Low"
    assert result.score == 0


def test_email_phishing_english():
    text = "URGENT: your account will be blocked. Confirm your password at http://uni-secure.xyz/login"
    result = EmailAnalyzer().analyze(text)
    assert result.level in ("High", "Critical")
    assert "Link found in message" in result.reasons


def test_email_phishing_russian():
    result = EmailAnalyzer().analyze("Срочно подтвердите пароль")
    assert result.level == "High"


def test_url_safe():
    result = UrlAnalyzer().analyze("https://www.google.com")
    assert result.level == "Low"


def test_url_without_scheme_is_not_flagged_as_http():
    result = UrlAnalyzer().analyze("example.com")
    assert result.score == 0


def test_url_suspicious():
    result = UrlAnalyzer().analyze("http://secure-login.university-account.xyz/verify")
    assert result.level == "High"


def test_url_ip_address():
    result = UrlAnalyzer().analyze("http://192.168.1.1/login")
    assert result.score >= 50


def test_url_shortener():
    result = UrlAnalyzer().analyze("http://bit.ly/abc123")
    assert result.level != "Low"


def test_url_malformed_does_not_crash():
    result = UrlAnalyzer().analyze("http://[")
    assert isinstance(result, AnalysisResult)


def test_strategy_can_be_switched():
    context = AnalysisContext(EmailAnalyzer())
    assert isinstance(context.run("hello"), AnalysisResult)
    context.set_analyzer(UrlAnalyzer())
    assert context.run("https://www.google.com").level == "Low"