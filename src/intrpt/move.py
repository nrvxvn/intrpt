"""Move.toml dialect classification, shared between Aptos and Sui so neither ecosystem imports the other.

`MoveStdlib` alone is NOT a signal: every Move dialect, Sui included, has one. Aptos and Sui are told apart by their
own framework names/URLs, with a fallback for Sui's implicit framework dependency (see `_implicit_sui`).
"""

import re
import tomllib
from pathlib import Path

# Compiled output and both ecosystems' dependency caches (the cache dir names are literals, not imports, so this
# module never depends on aptos.py or sui.py): also intrpt's own generated package.
SKIP_DIRS = {"build", ".move_home", ".sui_home", "intrpt_attacker"}


class GeneratedCodeError(ValueError):
    """The one static-scan error type both Move harnesses raise (`aptos/harness.py`/`sui/harness.py`)."""


def _addresses_and_deps(manifest: Path) -> tuple[dict, dict]:
    try:
        data = tomllib.loads(manifest.read_text(errors="replace"))
    except tomllib.TOMLDecodeError:
        return {}, {}
    return data.get("addresses", {}), data.get("dependencies", {})


def _dep_urls(deps: dict) -> list[str]:
    return [v["git"] for v in deps.values() if isinstance(v, dict) and "git" in v]


def is_aptos(manifest: Path) -> bool:
    """Only `AptosFramework`/`AptosStdlib` (names no other dialect uses) and the aptos-core URL/address shapes are
    Aptos-specific."""
    addrs, deps = _addresses_and_deps(manifest)
    if {"AptosFramework", "AptosStdlib"} & deps.keys():
        return True
    if any("aptos-labs" in u or "aptos-core" in u for u in _dep_urls(deps)):
        return True
    return "aptos_framework" in addrs or "aptos_std" in addrs


def is_sui(manifest: Path) -> bool:
    addrs, deps = _addresses_and_deps(manifest)
    if {"Sui", "SuiSystem"} & deps.keys():
        return True
    if any("mystenlabs" in u.lower() for u in _dep_urls(deps)):
        return True
    return "sui" in addrs and "std" in addrs and "aptos_std" not in addrs


_USE_SUI_FRAMEWORK = re.compile(r"\bsui::")


def _implicit_sui(manifest: Path) -> bool:
    """A real, common Sui shape neither `is_sui` nor `is_aptos` can see: the framework fetched implicitly, so a
    package can depend on *other*, third-party things in `[dependencies]` and still name no Sui/Aptos framework
    entry at all (confirmed by hand). Decided from the package's own `.move` sources instead -- callers only reach
    this once `is_aptos`/`is_sui` already said no, regardless of whether `[dependencies]` is empty or not."""
    pkg = manifest.parent
    for p in pkg.rglob("*.move"):
        if not SKIP_DIRS.isdisjoint(p.relative_to(pkg).parts):
            continue
        if not p.is_file():
            continue  # `*.move` also matches a directory literally named ".move" (e.g. a git cache) -- not a source file
        if _USE_SUI_FRAMEWORK.search(p.read_text(errors="replace")):
            return True
    return False
