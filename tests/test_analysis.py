import logging
import pytest
from unittest.mock import Mock

from app.analysis.base import AnalysisResult, BaseAnalyzer
from app.analysis.email_analyzer import EmailAnalyzer
from app.analysis.url_analyzer import UrlAnalyzer
from app.analysis.risk_scorer import (
    AnalysisContext,
    build_result,
    score_to_level,
)
from app.patterns.analyzer_factory import (
    get_analyzer_creator,
    EmailAnalyzerCreator,
    UrlAnalyzerCreator,
)
from app.patterns.audit_decorator import AuditDecorator


def test_base_analyzer_is_abstract():
    with pytest.raises(TypeError):
        BaseAnalyzer()


@pytest.mark.parametrize(
    "score, level",
    [
        (0, "Low"),
        (24, "Low"),
        (25, "Medium"),
        (49, "Medium"),
        (50, "High"),
        (74, "High"),
        (75, "Critical"),
        (100, "Critical"),
    ],
)
def test_score_to_level(score, level):
    assert score_to_level(score) == level


def test_build_result_limits_score():
    assert build_result(150, ["x"]).score == 100
    assert build_result(-5, ["x"]).score == 0


def test_email_safe_message():
    result = EmailAnalyzer().analyze(
        "Hi, the lecture is moved to room 305 tomorrow."
    )
    assert result.level == "Low"
    assert result.score == 0


def test_email_phishing_english():
    text = (
        "URGENT: your account will be blocked. "
        "Confirm your password at http://uni-secure.xyz/login"
    )
    result = EmailAnalyzer().analyze(text)
    assert result.level in ("High", "Critical")
    assert "Link found in message" in result.reasons


def test_email_phishing_russian():
    result = EmailAnalyzer().analyze("Срочно подтвердите пароль")
    assert result.level == "High"


def test_email_phishing_urgent_credentials():
    result = EmailAnalyzer().analyze(
        "Urgent! Please confirm your password immediately."
    )
    assert result.level == "High"


def test_url_safe():
    result = UrlAnalyzer().analyze("https://www.google.com")
    assert result.level == "Low"


def test_url_without_scheme_is_not_flagged_as_http():
    result = UrlAnalyzer().analyze("example.com")
    assert result.score == 0


def test_url_suspicious():
    result = UrlAnalyzer().analyze(
        "http://secure-login.university-account.xyz/verify"
    )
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


def test_strategy_switches_and_calls_selected_analyzer():
    email_analyzer = Mock(spec=BaseAnalyzer)
    email_analyzer.analyze.return_value = build_result(
        10, ["Email test"]
    )

    url_analyzer = Mock(spec=BaseAnalyzer)
    url_analyzer.analyze.return_value = build_result(
        80, ["URL test"]
    )

    context = AnalysisContext(email_analyzer)

    email_result = context.run("test email")

    assert email_result.level == "Low"
    email_analyzer.analyze.assert_called_once_with("test email")
    url_analyzer.analyze.assert_not_called()

    context.set_analyzer(url_analyzer)

    url_result = context.run("test url")

    assert url_result.level == "Critical"
    url_analyzer.analyze.assert_called_once_with("test url")
    email_analyzer.analyze.assert_called_once()


def test_factory_method_creates_correct_analyzers():
    email_creator = get_analyzer_creator("email")
    url_creator = get_analyzer_creator("url")

    assert isinstance(email_creator, EmailAnalyzerCreator)
    assert isinstance(url_creator, UrlAnalyzerCreator)

    assert isinstance(email_creator.create_analyzer(), EmailAnalyzer)
    assert isinstance(url_creator.create_analyzer(), UrlAnalyzer)


def test_factory_method_rejects_unsupported_report_type():
    with pytest.raises(ValueError, match="Unsupported report type"):
        get_analyzer_creator("unknown")


def test_audit_decorator_logs_analysis_details(caplog, monkeypatch):
    analyzer = EmailAnalyzer()
    content = "Hello, have a nice day."

    expected_result = analyzer.analyze(content)
    analyzer.analyze = Mock(return_value=expected_result)

    decorated_analyzer = AuditDecorator(analyzer)

    times = iter([10.0, 10.25])
    monkeypatch.setattr(
        "app.patterns.audit_decorator.time.perf_counter",
        lambda: next(times),
    )

    with caplog.at_level(logging.INFO):
        result = decorated_analyzer.analyze(content)

    assert result == expected_result
    analyzer.analyze.assert_called_once_with(content)
    assert "Analysis completed" in caplog.text
    assert "Analyzer: EmailAnalyzer" in caplog.text
    assert f"Score: {result.score}" in caplog.text
    assert f"Level: {result.level}" in caplog.text
    assert "Time: 0.2500 seconds" in caplog.text


def test_audit_decorator_logs_and_reraises_exception(caplog, monkeypatch):
    analyzer = EmailAnalyzer()

    def failing_analyze(content):
        raise RuntimeError("Analysis failed")

    monkeypatch.setattr(analyzer, "analyze", failing_analyze)

    decorated_analyzer = AuditDecorator(analyzer)

    with caplog.at_level(logging.ERROR):
        with pytest.raises(RuntimeError, match="Analysis failed"):
            decorated_analyzer.analyze("test content")

    assert "Analysis failed" in caplog.text
    assert "Analyzer: EmailAnalyzer" in caplog.text
