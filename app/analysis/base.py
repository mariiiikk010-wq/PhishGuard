from dataclasses import dataclass
from abc import ABC, abstractmethod


@dataclass
class AnalysisResult:
    score: int
    level: str
    reasons: list[str]


class BaseAnalyzer(ABC):
    @abstractmethod
    def analyze(self, content: str) -> AnalysisResult:
        pass