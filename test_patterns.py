
import logging
import pytest
from unittest.mock import Mock

from app.analysis.email_analyzer import EmailAnalyzer
from app.analysis.url_analyzer import UrlAnalyzer

from app.patterns.analyzer_factory import (
    AnalyzerCreator,
    EmailAnalyzerCreator,
    UrlAnalyzerCreator,
    get_analyzer_creator,
)

from app.patterns.audit_decorator import AuditDecorator

# FACTORY METHOD TESTS

def test_factory_creates_email_analyzer():
    creator = get_analyzer_creator("email")

    assert isinstance(creator, EmailAnalyzerCreator)
    assert isinstance(creator, AnalyzerCreator)
    assert isinstance(creator.create_analyzer(), EmailAnalyzer)

def test_factory_creates_url_analyzer():
    creator = get_analyzer_creator("url")

    assert isinstance(creator, UrlAnalyzerCreator)
    assert isinstance(creator, AnalyzerCreator)
    assert isinstance(creator.create_analyzer(), UrlAnalyzer)

def test_factory_rejects_invalid_report_type():
    with pytest.raises(ValueError):
        get_analyzer_creator("invalid")

# DECORATOR TESTS

def test_decorator_delegates_analysis():
    expected_result = Mock()
    analyzer = Mock()
    analyzer.analyze.return_value = expected_result

    decorator = AuditDecorator(analyzer)
    result = decorator.analyze("test content")

    assert result is expected_result
    analyzer.analyze.assert_called_once_with("test content")

def test_decorator_logs_success(caplog):
    caplog.set_level(logging.INFO)

    analyzer = Mock()
    analyzer.analyze.return_value = Mock(
        score=80,
        level="Critical"
    )

    decorator = AuditDecorator(analyzer)
    result = decorator.analyze("test content")

    assert result.score == 80
    assert result.level == "Critical"
    assert "Analysis completed" in caplog.text
    assert "Critical" in caplog.text

def test_decorator_logs_and_reraises_exception(caplog):
    caplog.set_level(logging.ERROR)

    analyzer = Mock()
    analyzer.analyze.side_effect = RuntimeError("Analysis failed")

    decorator = AuditDecorator(analyzer)

    with pytest.raises(RuntimeError, match="Analysis failed"):
        decorator.analyze("test content")

    assert "Analysis failed" in caplog.text





def test_decorator_preserves_analysis_result():
    expected_result = Mock(
        score=85,
        level="Critical",
        reasons=["Suspicious link"]
    )

    analyzer = Mock()
    analyzer.analyze.return_value = expected_result

    decorator = AuditDecorator(analyzer)
    result = decorator.analyze("test content")

    assert result is expected_result
    assert result.score == 85
    assert result.level == "Critical"
    assert result.reasons == ["Suspicious link"]