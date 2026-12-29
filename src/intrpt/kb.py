"""Exploit knowledge base: vulnerability classes (curated, knowledge/classes/*.toml) + incidents (knowledge/incidents.json).
Read-only: `audit` uses it as a checklist when it plans attack ideas. Its text goes into prompts, so it only changes by hand."""

import json
import tomllib
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field

KB_DIR = Path(__file__).resolve().parents[2] / "knowledge"


class ProtocolType(StrEnum):
    VAULT = "vault"
    LENDING = "lending"
    AMM = "amm"
    STAKING = "staking"
    REWARDS = "rewards"
    STABLECOIN = "stablecoin"
    BRIDGE = "bridge"
    GOVERNANCE = "governance"
    LAUNCHPAD = "launchpad"
    NFT = "nft"
    DERIVATIVES = "derivatives"
    TOKEN = "token"
    ORACLE = "oracle"
    ANY = "any"


class Capability(StrEnum):
    """What an attacker needs to exploit a class of bugs."""

    DONATE = "donate"
    FLASH_CAPITAL = "flash_capital"
    REENTRANT_RECEIVER = "reentrant_receiver"
    HOOK_TOKEN = "hook_token"
    FEE_ON_TRANSFER_TOKEN = "fee_on_transfer_token"
    REBASING_TOKEN = "rebasing_token"
    LOW_DECIMALS_TOKEN = "low_decimals_token"
    ORACLE_MOVE = "oracle_move"
    TIME_WARP = "time_warp"
    EXTREME_VALUES = "extreme_values"
    SAME_BLOCK = "same_block"
    MULTI_ACTOR = "multi_actor"
    SIGNATURE_REPLAY = "signature_replay"
    MALICIOUS_EXTERNAL_CONTRACT = "malicious_external_contract"
    ROUTINE_ADMIN = "routine_admin"


class KBClass(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9_]+$")
    title: str
    status: str = "active"
    owasp: list[str] = []
    swc: list[str] = []
    protocol_types: list[ProtocolType]
    capabilities: list[Capability] = []
    root_cause: str
    invariants: list[str]
    hunting_hints: list[str] = []
    sources: list[str] = []


class Incident(BaseModel):
    key: str  # "<date> <name>"
    date: str = Field(pattern=r"^\d{8}$")
    name: str = Field(max_length=60)
    class_ids: list[str]
    poc: str | None = Field(default=None, pattern=r"^src/test/[\w./-]+\.sol$")
    lost: str | None = Field(default=None, max_length=40)
    source: str = "DeFiHackLabs"


# ---------- storage ----------


def load_classes(kb: Path = KB_DIR) -> list[KBClass]:
    out = [KBClass.model_validate(tomllib.loads(p.read_text())) for p in sorted((kb / "classes").glob("*.toml"))]
    return [c for c in out if c.status == "active"]


def load_incidents(kb: Path = KB_DIR) -> list[Incident]:
    path = kb / "incidents.json"
    return [Incident.model_validate(i) for i in json.loads(path.read_text())] if path.exists() else []


# ---------- selection for prompts ----------


def render_class(c: KBClass, incidents: list[Incident]) -> str:
    recent = [f"{i.name} ({i.date[:4]})" for i in incidents[:4]]
    lines = [
        f"### {c.id}: {c.title}",
        f"types: {', '.join(c.protocol_types)} | attacker capabilities: {', '.join(c.capabilities) or '-'}",
        f"root cause: {c.root_cause}",
        "invariants: " + " | ".join(c.invariants),
    ]
    if c.hunting_hints:
        lines.append("look for: " + " | ".join(c.hunting_hints))
    if incidents:
        lines.append(f"real incidents: {len(incidents)} (e.g. {', '.join(recent)})")
    return "\n".join(lines)


def select(types: list[str], max_chars: int = 30_000, kb: Path = KB_DIR) -> tuple[str, list[str]]:
    """Render the classes relevant to the protocol types, most specific and most exploited first."""
    wanted = set(types) - {"any"}
    by_class: dict[str, list[Incident]] = {}
    for inc in load_incidents(kb):
        for cid in inc.class_ids:
            by_class.setdefault(cid, []).append(inc)

    def score(c: KBClass) -> tuple:
        # specificity: a vault-only class beats a class listed for every protocol type
        specific = len(wanted & set(c.protocol_types)) / len(c.protocol_types)
        return (-specific, -len(by_class.get(c.id, [])), c.id)

    picked = [c for c in load_classes(kb) if wanted & set(c.protocol_types) or "any" in c.protocol_types]
    out, ids, size = [], [], 0
    for c in sorted(picked, key=score):
        block = render_class(c, by_class.get(c.id, []))
        if size + len(block) > max_chars:
            continue
        out.append(block)
        ids.append(c.id)
        size += len(block) + 2
    return "\n\n".join(out), ids
