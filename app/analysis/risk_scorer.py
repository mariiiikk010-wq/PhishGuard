from app.analysis.base import AnalysisResult, BaseAnalyzer


def score_to_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def build_result(score: int, reasons: list[str]) -> AnalysisResult:
    score = max(0, min(score, 100))
    return AnalysisResult(score=score, level=score_to_level(score), reasons=reasons)


class AnalysisContext:
    def __init__(self, analyzer: BaseAnalyzer):
        self._analyzer = analyzer

    def set_analyzer(self, analyzer: BaseAnalyzer) -> None:
        self._analyzer = analyzer

    def run(self, content: str) -> AnalysisResult:
        return self._analyzer.analyze(content)