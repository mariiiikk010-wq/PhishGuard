import re
from urllib.parse import urlparse

from app.analysis.base import AnalysisResult, BaseAnalyzer
from app.analysis.risk_scorer import build_result

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd"}
RISKY_TLDS = (".xyz", ".top", ".click", ".tk", ".gq", ".work")
SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update", "password", "confirm"]
IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


class UrlAnalyzer(BaseAnalyzer):
    def analyze(self, content: str) -> AnalysisResult:
        url = content.strip()

        try:
            parsed = urlparse(url if "://" in url else "http://" + url)
            host = (parsed.hostname or "").lower()
        except ValueError:
            return build_result(20, ["Malformed URL"])

        if not host:
            return build_result(20, ["Could not read a domain from the URL"])

        score = 0
        reasons: list[str] = []

        if url.lower().startswith("http://"):
            score += 15
            reasons.append("Connection is not encrypted (http)")

        if IP_PATTERN.match(host):
            score += 35
            reasons.append("IP address used instead of a domain name")

        if parsed.username is not None:
            score += 25
            reasons.append("Link contains '@' (the real site is after it)")

        if host in SHORTENERS:
            score += 20
            reasons.append("URL shortener hides the real destination")

        if host.endswith(RISKY_TLDS):
            score += 15
            reasons.append("Domain zone is often used in phishing")

        if host.count("-") >= 2:
            score += 10
            reasons.append("Many hyphens in the domain")

        if host.count(".") >= 3:
            score += 15
            reasons.append("Many subdomains")

        if "xn--" in host:
            score += 25
            reasons.append("Punycode domain (possible look-alike characters)")

        if any(word in url.lower() for word in SUSPICIOUS_WORDS):
            score += 15
            reasons.append("Suspicious words in the URL")

        if len(url) > 75:
            score += 10
            reasons.append("Very long URL")

        if not reasons:
            reasons.append("No suspicious indicators found")

        return build_result(score, reasons)