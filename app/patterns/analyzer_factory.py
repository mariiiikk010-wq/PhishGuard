
from abc import ABC, abstractmethod

from app.analysis.base import BaseAnalyzer
from app.analysis.email_analyzer import EmailAnalyzer
from app.analysis.url_analyzer import UrlAnalyzer


# Abstract Creator
class AnalyzerCreator(ABC):

    @abstractmethod
    def create_analyzer(self) -> BaseAnalyzer:
        pass


# Concrete Creator: Email
class EmailAnalyzerCreator(AnalyzerCreator):

    def create_analyzer(self) -> BaseAnalyzer:
        return EmailAnalyzer()


# Concrete Creator: URL
class UrlAnalyzerCreator(AnalyzerCreator):

    def create_analyzer(self) -> BaseAnalyzer:
        return UrlAnalyzer()


# Select creator by report type
def get_analyzer_creator(report_type: str) -> AnalyzerCreator:

    if report_type == "email":
        return EmailAnalyzerCreator()

    if report_type == "url":
        return UrlAnalyzerCreator()

    raise ValueError(f"Unsupported report type: {report_type}")
