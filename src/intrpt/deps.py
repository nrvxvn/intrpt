"""Missing-dependency resolver (network phase, never runs repo code).

Sourcify and similar sources give every file a contract *imports*, not the code of the contracts it *talks to*
(e.g. the v4 hook imports IPoolManager, the generated test needs PoolManager). When `forge build` reports
`Unable to resolve imports`, this copies the missing file plus its import closure from a pinned checkout of an
allowlisted upstream repo. Rules: URLs come only from ALLOWLIST (never from remappings or metadata, which are
untrusted), files that already exist are never overwritten (the verified bytes win), the ref is chosen by matching
the blob hashes of the files already present, and nothing is guessed: an unresolvable import is reported.
"""

import contextlib
import os
import re
import subprocess
import tomllib
from pathlib import Path, PurePosixPath

ALLOWLIST = {
    "v4-core": "https://github.com/Uniswap/v4-core",
    "v4-periphery": "https://github.com/Uniswap/v4-periphery",
    "permit2": "https://github.com/Uniswap/permit2",
    "universal-router": "https://github.com/Uniswap/universal-router",
    "openzeppelin-contracts": "https://github.com/OpenZeppelin/openzeppelin-contracts",
    "openzeppelin-uniswap-hooks": "https://github.com/OpenZeppelin/uniswap-hooks",
    "solady": "https://github.com/Vectorized/solady",
    "solmate": "https://github.com/transmissions11/solmate",
    "v2-core": "https://github.com/Uniswap/v2-core",
    "v2-periphery": "https://github.com/Uniswap/v2-periphery",
    "v3-core": "https://github.com/Uniswap/v3-core",
    "v3-periphery": "https://github.com/Uniswap/v3-periphery",
    "openzeppelin-contracts-upgradeable": "https://github.com/OpenZeppelin/openzeppelin-contracts-upgradeable",
    "safe-contracts": "https://github.com/safe-global/safe-contracts",
    "aave-v3-core": "https://github.com/aave/aave-v3-core",
    "chainlink": "https://github.com/smartcontractkit/chainlink",
    "layerzero": "https://github.com/LayerZero-Labs/solidity-examples",
    "pyth-sdk-solidity": "https://github.com/pyth-network/pyth-sdk-solidity",
    "morpho-blue": "https://github.com/morpho-org/morpho-blue",
    "balancer-v2-interfaces": "https://github.com/balancer/balancer-v2-monorepo",
    "balancer-v2-vault": "https://github.com/balancer/balancer-v2-monorepo",
}
CACHE = Path.home() / ".cache" / "intrpt" / "deps"
MAX_TAGS = 40
MAX_FILES = 400  # closure size cap: a runaway import graph is an error, not a download of the whole repo

IMPORT = re.compile(r"""^\s*import\s+(?:[^"';]*?\s+from\s+)?["']([^"']+)["']""", re.M)
_UNRESOLVED = re.compile(r'"([^"\n]+)" in "')


class DepsError(RuntimeError):
    pass


def _git(*args: str, cwd: Path | None = None, timeout: int = 600) -> str:
    env = {"PATH": os.environ.get("PATH", ""), "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null", "HOME": str(CACHE.parent)}
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    if r.returncode != 0:
        raise DepsError(f"git {' '.join(args[:2])} failed: {(r.stderr or r.stdout)[-300:]}")
    return r.stdout


def missing_imports(forge_output: str) -> list[str]:
    """Import paths from forge's `Unable to resolve imports` message."""
    if "Unable to resolve imports" not in forge_output:
        return []
    return list(dict.fromkeys(_UNRESOLVED.findall(forge_output.split("Unable to resolve imports", 1)[1])))


def remappings(workdir: Path) -> list[tuple[str, str]]:
    """(prefix, target) pairs from the project's foundry.toml, longest prefix first; the context part is dropped."""
    cfg = tomllib.loads((workdir / "foundry.toml").read_text()).get("profile", {}).get("default", {})
    pairs = []
    for m in cfg.get("remappings", []):
        left, _, target = m.partition("=")
        pairs.append((left.split(":", 1)[-1], target))
    return sorted(pairs, key=lambda p: -len(p[0]))


def to_path(import_path: str, maps: list[tuple[str, str]]) -> str | None:
    """Workdir-relative path an import resolves to (via remappings), or None if no remapping applies."""
    for prefix, target in maps:
        if import_path.startswith(prefix):
            return str(PurePosixPath(target + import_path[len(prefix):]))
    return None


def split_lib(path: str) -> tuple[str, str, str] | None:
    """(name, rel, prefix) for the innermost `lib/<name>/` in a workdir-relative path: nested checkouts such as
    lib/v4-core/lib/openzeppelin-contracts/contracts/X.sol belong to openzeppelin-contracts, not v4-core."""
    parts = PurePosixPath(path).parts
    for i in range(len(parts) - 3, -1, -1):
        if parts[i] == "lib":
            return parts[i + 1], PurePosixPath(*parts[i + 2:]).as_posix(), PurePosixPath(*parts[: i + 2]).as_posix()
    return None


def _safe(workdir: Path, rel: str) -> Path:
    p = (workdir / rel).resolve()
    if not p.is_relative_to((workdir / "lib").resolve()):
        raise DepsError(f"refusing path outside lib/: {rel}")
    return p


def _checkout(name: str, url: str, cache: Path) -> Path:
    repo = cache / name
    if not (repo / ".git").exists():
        cache.mkdir(parents=True, exist_ok=True)
        _git("clone", "--filter=blob:none", "--no-checkout", url, str(repo))
    return repo


def pick_ref(repo: Path, present: dict[str, Path]) -> tuple[str, bool]:
    """Ref (newest tags and HEAD) whose blobs match the most files already present under lib/<name>
    (rel path -> local file). Returns (ref, exact); exact only if every sampled file matches."""
    sample = list(present.items())[:30]
    if not sample:  # nothing to match against: no way to pin a version, take HEAD and say so
        return "HEAD", False
    local = {rel: _git("hash-object", str(f)).strip() for rel, f in sample}
    best, best_n = "HEAD", -1
    for ref in [*_git("tag", "--sort=-creatordate", cwd=repo).split()[:MAX_TAGS], "HEAD"]:
        n = 0
        for rel, h in local.items():
            with contextlib.suppress(DepsError):
                n += _git("rev-parse", f"{ref}:{rel}", cwd=repo).strip() == h
        if n > best_n:
            best, best_n = ref, n
    return best, bool(sample) and best_n == len(sample)


def resolve_missing(workdir: Path, forge_output: str, allowlist: dict[str, str] | None = None, cache: Path | None = None, log=print) -> list[str]:
    """Copy missing files (and their import closure) into workdir/lib. Returns the relative paths added.
    Raises DepsError with a reason when the dependency is not allowlisted or cannot be resolved."""
    allowlist = ALLOWLIST if allowlist is None else allowlist
    cache = cache or CACHE
    maps = remappings(workdir)
    wanted: list[str] = []
    for imp in missing_imports(forge_output):
        path = to_path(imp, maps)
        if not path:
            raise DepsError(f"import {imp!r} has no remapping: cannot resolve")
        wanted.append(path)
    if not wanted:
        return []
    added: list[str] = []
    refs: dict[str, str] = {}
    repos: dict[str, Path] = {}
    queue = list(wanted)
    seen: set[str] = set()
    while queue:
        path = queue.pop()
        if path in seen:
            continue
        seen.add(path)
        if _safe(workdir, path).exists():
            continue
        split = split_lib(path)
        if not split:
            raise DepsError(f"{path}: not under lib/<name>/")
        name, rel, prefix = split
        if name not in allowlist:
            raise DepsError(f"missing dependency {name} (not allowlisted)")
        if name not in repos:
            repos[name] = _checkout(name, allowlist[name], cache)
            # files already present for blob matching: the nested checkout if it exists, else the top-level lib/<name>
            base = next((b for b in (workdir / prefix, workdir / "lib" / name) if b.is_dir()), workdir / prefix)
            present = {p.relative_to(base).as_posix(): p for p in base.rglob("*.sol")} if base.is_dir() else {}
            refs[name], exact = pick_ref(repos[name], present)
            log(f"deps: {name} @ {refs[name]}{'' if exact else ' (best match: not all files present are identical upstream)'}")
        try:
            source = _git("show", f"{refs[name]}:{rel}", cwd=repos[name])
        except DepsError as e:
            raise DepsError(f"{path} not found in {name}@{refs[name]}") from e
        dest = _safe(workdir, path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(source)
        added.append(path)
        if len(added) > MAX_FILES:
            raise DepsError(f"import closure larger than {MAX_FILES} files: stopping")
        for imp in IMPORT.findall(source):
            if imp.startswith("."):
                queue.append(str(PurePosixPath(os.path.normpath(PurePosixPath(path).parent / imp))))
            else:
                target = to_path(imp, maps)
                if not target:
                    raise DepsError(f"{path} imports {imp!r}, which no remapping resolves")
                queue.append(target)
    return added
