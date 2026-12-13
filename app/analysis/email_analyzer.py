import re

from app.analysis.base import AnalysisResult, BaseAnalyzer
from app.analysis.risk_scorer import build_result

URGENT_PHRASES = [
    "urgent", "immediately", "act now", "within 24 hours",
    "will be blocked", "will be suspended",
    "срочно", "немедленно", "будет заблокирован",
]
CREDENTIAL_PHRASES = [
    "password", "confirm your", "verify your", "login",
    "пароль", "подтвердите",
]
ATTACHMENT_HINTS = ["attachment", "вложение", ".exe", ".scr", ".zip"]
URL_PATTERN = re.compile(r"https?://\S+", re.IGNORECASE)


class EmailAnalyzer(BaseAnalyzer):
    def analyze(self, content: str) -> AnalysisResult:
        text = content.lower()
        score = 0
        reasons: list[str] = []

        if any(phrase in text for phrase in URGENT_PHRASES):
            score += 25
            reasons.append("Urgent language detected")

        if any(phrase in text for phrase in CREDENTIAL_PHRASES):
            score += 30
            reasons.append("Request for credentials or confirmation detected")

        if URL_PATTERN.search(content):
            score += 20
            reasons.append("Link found in message")

        if any(hint in text for hint in ATTACHMENT_HINTS):
            score += 15
            reasons.append("Attachment mentioned")

        if not reasons:
            reasons.append("No suspicious indicators found")

        return build_result(score, reasons)