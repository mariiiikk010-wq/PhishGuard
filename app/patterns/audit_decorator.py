import logging
import time

from app.analysis.base import AnalysisResult, BaseAnalyzer


class AuditDecorator(BaseAnalyzer):
    def __init__(self, analyzer: BaseAnalyzer):
        self._analyzer = analyzer

    def analyze(self, content: str) -> AnalysisResult:
        analyzer_name = type(self._analyzer).__name__
        start_time = time.perf_counter()

        try:
            result = self._analyzer.analyze(content)
            execution_time = time.perf_counter() - start_time

            logging.info(
                "Analysis completed | Analyzer: %s | "
                "Score: %s | Level: %s | Time: %.4f seconds",
                analyzer_name,
                result.score,
                result.level,
                execution_time
            )

            return result

        except Exception:
            logging.exception(
                "Analysis failed | Analyzer: %s",
                analyzer_name
            )
            raise