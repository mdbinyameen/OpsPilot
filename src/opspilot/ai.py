from typing import Protocol


class Investigator(Protocol):
    def investigate(self, evidence: dict) -> str:
        raise NotImplementedError


class DisabledAI:
    def investigate(self, evidence: dict) -> str:
        raise RuntimeError("AI assistance is not configured")
