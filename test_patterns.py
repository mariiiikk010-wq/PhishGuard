
from app.patterns.analyzer_factory import get_analyzer_creator
from app.patterns.audit_decorator import AuditDecorator


def test_email_analyzer():
    creator = get_analyzer_creator("email")
    analyzer = creator.create_analyzer()

    audited_analyzer = AuditDecorator(analyzer)

    result = audited_analyzer.analyze(
        "Please verify your password immediately"
    )

    print("\nEMAIL ANALYSIS")
    print("Score:", result.score)
    print("Level:", result.level)
    print("Reasons:", result.reasons)


def test_url_analyzer():
    creator = get_analyzer_creator("url")
    analyzer = creator.create_analyzer()

    audited_analyzer = AuditDecorator(analyzer)

    result = audited_analyzer.analyze(
        "http://secure-login-account.xyz"
    )

    print("\nURL ANALYSIS")
    print("Score:", result.score)
    print("Level:", result.level)
    print("Reasons:", result.reasons)


if __name__ == "__main__":
    test_email_analyzer()
    test_url_analyzer()
