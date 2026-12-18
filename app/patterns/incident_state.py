
from abc import ABC, abstractmethod


class IncidentState(ABC):

    @abstractmethod
    def move_to(self, new_status: str):
        pass


class NewState(IncidentState):

    def move_to(self, new_status: str):
        if new_status == "Under Review":
            return UnderReviewState()

        raise ValueError("Invalid status transition")


class UnderReviewState(IncidentState):

    def move_to(self, new_status: str):
        if new_status == "Resolved":
            return ResolvedState()

        if new_status == "New":
            return NewState()

        raise ValueError("Invalid status transition")


class ResolvedState(IncidentState):

    def move_to(self, new_status: str):
        raise ValueError("Resolved incidents cannot be changed")


class IncidentStatus:

    def __init__(self, current_status: str):
        states = {
            "New": NewState,
            "Under Review": UnderReviewState,
            "Resolved": ResolvedState
        }

        if current_status not in states:
            raise ValueError("Unknown incident status")

        self.state = states[current_status]()

    def change_status(self, new_status: str):
        self.state = self.state.move_to(new_status)
