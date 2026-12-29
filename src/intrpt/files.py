"""Reading a Foundry repo: which files are sources, docs and test setup, and the protocol profile used to pick the checklist."""

import re
import tomllib
from pathlib import Path

from intrpt import deps

MAX_CONTEXT_CHARS = 400_000  # ponytail: raw sources with a hard cap; prune with a call graph if real repos exceed it.


def _inside(repo: Path, folder: str) -> Path:
    """A folder named by the repo's (untrusted) foundry.toml; it must stay inside the repo."""
    path = repo / folder
    if not path.resolve().is_relative_to(repo.resolve()):
        raise ValueError(f"foundry.toml points outside the project: {folder!r}")
    return path


def _src_dir(repo: Path) -> Path:
    config = tomllib.loads((repo / "foundry.toml").read_text())
    return _inside(repo, config.get("profile", {}).get("default", {}).get("src", "src"))


# When foundry.toml says src = "." (Sourcify exports) rglob would also read dependencies and tests.
NON_SOURCE_DIRS = {"lib", "node_modules", "test", "tests", "script", "out", "cache", "broadcast"}


def collect_files(repo: Path) -> list[Path]:
    src = _src_dir(repo)
    sources = sorted(p for p in src.rglob("*.sol") if p.is_file())
    sources += sorted(p for p in src.rglob("*.vy") if p.is_file())
    if src.resolve() == repo.resolve():
        sources = [p for p in sources if not NON_SOURCE_DIRS & set(p.relative_to(repo).parts[:-1])]
    return sources + doc_files(repo)


def doc_files(repo: Path) -> list[Path]:
    """README + hand-written docs (generated `forge doc` markdown excluded). One definition for every stage that sends docs."""
    return sorted(p for p in [repo / "README.md", *(repo / "docs").glob("**/*.md")] if p.is_file() and not _generated_doc(repo, p))


def _generated_doc(repo: Path, p: Path) -> bool:
    """`forge doc` output (docs/src/src/X.sol/contract.X.md) repeats the sources and can push the context over the limit."""
    return any(part.endswith(".sol") for part in p.relative_to(repo).parts[:-1])


def setup_files(repo: Path) -> list[Path]:
    """Existing tests/deploy scripts and remappings: the model copies their setup."""
    config = tomllib.loads((repo / "foundry.toml").read_text()).get("profile", {}).get("default", {})
    found = [repo / "remappings.txt"]
    for key, default, suffix in (("test", "test", ".sol"), ("script", "script", ".s.sol")):  # test/: mocks too
        base = _inside(repo, config.get(key, default))
        if base.is_dir():
            found += sorted(p for p in base.rglob(f"*{suffix}") if "intrpt" not in p.parts)
    return [p for p in found if p.is_file()]


def render_files(repo: Path, paths: list[Path], max_chars: int | None = None) -> str:
    """Wrap files in <file> tags (untrusted data), failing loudly instead of truncating. A symlink that leaves the repo is skipped."""
    root = repo.resolve()
    paths = [p for p in paths if p.resolve().is_relative_to(root)]
    max_chars = max_chars or MAX_CONTEXT_CHARS
    files = "\n\n".join(f'<file path="{p.relative_to(repo)}">\n{p.read_text(errors="replace")}\n</file>' for p in paths)
    if len(files) > max_chars:
        raise ValueError(f"context too large ({len(files)} chars > {max_chars}): repo too big for raw extraction")
    return files


# Keyword heuristic for the protocol profile: deterministic, free, good enough to pick the KB slice.
PROFILE = {
    "vault": r"ERC4626|convertToShares|totalAssets|previewDeposit|previewRedeem|totalShares|sharesOf",
    "lending": r"\bborrow|liquidat|collateral|healthFactor|debtShares",
    "amm": r"\bswap\(|getReserves|addLiquidity|sqrtPrice|\btick|amountOutMin",
    "staking": r"\bstake\(|\bunstake|\bstaking",
    "rewards": r"\breward|harvest|\bemission|claimable",
    "stablecoin": r"stablecoin|\bpeg\b|redemption",
    "bridge": r"\bbridge|lzReceive|crossChain|messenger|\brelayer",
    "governance": r"\bpropose\(|castVote|quorum|getVotes|getPastVotes",
    "launchpad": r"\blaunch|\bsale\b|participat|vesting|allocation",
    "nft": r"ERC721|ERC1155|tokenURI",
    "derivatives": r"\bperp|fundingRate|\bmargin|leverage",
    "token": r"_rOwned|reflection|\btax|function transfer\(",
    "oracle": r"latestRoundData|\boracle|TWAP|observe\(",
}


def profile(repo: Path) -> list[str]:
    text = "\n".join(p.read_text(errors="replace") for p in collect_files(repo))
    return [t for t, pattern in PROFILE.items() if len(re.findall(pattern, text, re.I)) >= 3] or ["any"]


IMPORT = deps.IMPORT
_INTERFACE = re.compile(r"^I[A-Z]\w*$")


def resolve_import(root: Path, imp: str, importer: Path | None, maps: list[tuple[str, str]]) -> Path | None:
    """The project file an import points to, or None (a dependency under lib/ or node_modules/, a missing file, a path that leaves the
    repo). `importer` None = a generated test in <test dir>/intrpt/, whose `../../src/X.sol` is root-relative."""
    if imp.startswith("../../") and importer is None:
        path = root / imp[len("../../"):]
    elif imp.startswith("."):
        if importer is None:
            return None
        path = importer.parent / imp
    else:
        path = root / (deps.to_path(imp, maps) or imp)
    path = path.resolve()
    rel = path.parts[len(root.resolve().parts):] if path.is_relative_to(root.resolve()) else None
    if rel is None or {"lib", "node_modules"} & set(rel) or not path.is_file():
        return None
    return path


def imported_files(source: str, root: Path, root_rel: str = ".") -> list[str]:
    """Repo-relative paths of the project files a generated test imports."""
    maps = deps.remappings(root) if (root / "foundry.toml").is_file() else []
    out = [(Path(root_rel) / p.relative_to(root.resolve())).as_posix() for imp in IMPORT.findall(source) if (p := resolve_import(root, imp, None, maps))]
    return list(dict.fromkeys(out))


def triage_files(repo: Path, test_source: str, budget: int = MAX_CONTEXT_CHARS) -> str:
    """What the triage reads: the whole project if it fits, else README + the files the test imports + THEIR direct imports (pure
    interfaces I*.sol only when the test imports them itself), until `budget` chars. The cut is announced to the model."""
    try:
        return render_files(repo, collect_files(repo), budget)
    except ValueError:
        pass
    maps = deps.remappings(repo)
    direct = [p for imp in IMPORT.findall(test_source) if (p := resolve_import(repo, imp, None, maps))]
    second = [q for p in direct for imp in IMPORT.findall(p.read_text(errors="replace")) if (q := resolve_import(repo, imp, p, maps)) and not _INTERFACE.match(q.stem)]
    readme = [repo / "README.md"] if (repo / "README.md").is_file() else []
    chosen, size = [], 0
    for p in dict.fromkeys([*readme, *direct, *second]):
        n = len(p.read_text(errors="replace")) + 60
        if size + n <= budget:
            chosen.append(p)
            size += n
    shown = render_files(repo, chosen, budget * 2)
    return shown + (f"\n\n[intrpt: the repository is too large to show whole. Shown: README, the files the test imports and their direct imports "
                    f"({len(chosen)} files). Read the rest of the logic from the trace; do not assume code you cannot see.]")
