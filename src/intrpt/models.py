"""Data models: an attack hypothesis (what `audit` works on) and the triage verdicts."""

from enum import StrEnum

from pydantic import BaseModel, Field


class Hypothesis(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9_]+$")  # file and contract names derive from it
    description: str  # short title
    hypothesis: str  # the attack idea: named functions, what a permissionless attacker tries
    kb_classes: list[str] = []  # knowledge/classes ids it relates to


class Triage(StrEnum):
    INVARIANT_WRONG = "invariant_wrong"
    HANDLER_UNREALISTIC = "handler_unrealistic"
    SETUP_BROKEN = "setup_broken"
    REAL_BUG = "real_bug"
