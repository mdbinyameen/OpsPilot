"""Optional AI integration boundary. Core OpsPilot does not import an AI SDK."""
from typing import Protocol


class Investigator(Protocol):
    def investigate(self, evidence: dict) -> str:
        """Return a clearly labelled hypothesis summary from supplied evidence."""


class DisabledAI:
    def investigate(self, evidence: dict) -> str:
        raise RuntimeError(
            "AI assistance is not configured. Use deterministic reports or implement "
            "an explicit Investigator adapter."
        )
