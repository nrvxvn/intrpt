"""Where everything about a target lives: one folder per target under `work/` (override with INTRPT_HOME).

    work/<slug>/target.json    reference, kind, pinned commit, project root, notes
    work/<slug>/repo/          snapshot of the code (forge runs on copies of it, never on it)
    work/<slug>/audit/         hypotheses.json (the attack plan, editable), audit.md, audit.json
    work/<slug>/poc/           <id>.t.sol, <id>.md and <id>.json for each candidate that went through `intrpt poc`
    work/<slug>/spend.json     LLM spend in USD, where the backend reports it
"""

import contextlib
import fcntl
import json
import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path

def default_home(module: Path) -> Path:
    """`work/` next to the code in a source checkout; `~/.intrpt/work` when installed from a package, where "next to the
    code" is inside the Python environment and is lost on upgrade, uninstall or a cache cleanup."""
    checkout = module.resolve().parents[2]
    return checkout / "work" if (checkout / "pyproject.toml").is_file() else Path.home() / ".intrpt" / "work"


HOME = Path(os.environ.get("INTRPT_HOME") or default_home(Path(__file__)))  # never depends on the cwd


def target_of(path: Path) -> str:
    """The target name owning this path, when it sits under the data folder."""
    try:
        return path.resolve().relative_to(HOME.resolve()).parts[0]
    except (ValueError, IndexError, OSError):
        return ""


def tempdir(prefix: str, near: Path | None = None) -> Path:
    """A throwaway folder under the data folder: Docker must be able to mount it (some runtimes share only $HOME), and
    `intrpt rm` must be able to remove it with the rest of a target. `near`: a path of the target this is for, so the
    folder lands under work/<slug>/.tmp instead of the shared work/.tmp."""
    base = (tdir(t) if near and (t := target_of(near)) else HOME) / ".tmp"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=base))


def tdir(slug: str) -> Path:
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", slug):
        raise ValueError(f"invalid target name: {slug!r}")
    return HOME / slug


class TargetBusy(RuntimeError):
    """Another `audit`/`poc`/`scan` is already running on this target."""


@contextlib.contextmanager
def lock(slug: str):
    """Exclusive per-target lock for the duration of `audit`/`poc`: two runs on the SAME target sharing one
    `run_dir/.work2`-style scratch path (confirmed by hand -- running `intrpt audit sui-vault` twice at once, the
    second's `confirm_and_triage` `rmtree`s the first's still-in-use second copy mid-vendor, surfacing as a
    confusing, unrelated-looking sandbox error) can corrupt each other's result, not just waste quota. `flock` is
    per-process-and-file-descriptor: held only as long as this context manager is, released automatically if the
    process crashes or is killed, no stale-lock cleanup ever needed. Two *different* targets never block each
    other (their lock files are different inodes)."""
    d = tdir(slug)
    d.mkdir(parents=True, exist_ok=True)
    with open(d / ".lock", "w") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise TargetBusy(f"another audit/poc/scan is already running on {slug!r}: wait for it to finish, or stop it, before starting another") from None
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def slugify(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60] or "target"


def load_meta(slug: str) -> dict | None:
    p = tdir(slug) / "target.json"
    return json.loads(p.read_text()) if p.exists() else None


def save_meta(slug: str, meta: dict) -> Path:
    p = tdir(slug) / "target.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n")
    return p


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _candidates(d: Path) -> int | None:
    """Number of candidates of the last audit, or None if the target was never audited."""
    p = d / "audit" / "audit.json"
    return sum(r.get("status") == "candidate" for r in json.loads(p.read_text())) if p.exists() else None


def _poc_states(d: Path) -> list[str]:
    return [json.loads(f.read_text()).get("status") for f in (d / "poc").glob("*.json")]


def local_status(slug: str) -> str:
    """How far we got with this target on this machine."""
    d = tdir(slug)
    if states := _poc_states(d):
        n = states.count("verified")
        return f"poc: {n} verified" if n else "poc"
    if (n := _candidates(d)) is not None:
        return f"audit: {n} candidates"
    return "fetched" if (d / "repo").is_dir() else ""


def next_action(slug: str) -> str:
    """The command that moves this target one step on, or "-" when there is nothing left to do."""
    d, meta = tdir(slug), load_meta(slug) or {}
    if not (d / "repo").is_dir():
        return f"intrpt fetch {meta.get('ref') or slug}"
    cands, states = _candidates(d), _poc_states(d)
    if cands is None:
        return f"intrpt audit {slug}"
    if not cands:
        return "-"
    if not states:
        return f"intrpt poc {slug}"
    return f"intrpt poc {slug} --validate" if "candidate" in states else "-"


def local_slugs() -> list[str]:
    return sorted(p.parent.name for p in HOME.glob("*/target.json")) if HOME.is_dir() else []


def all_dirs() -> list[str]:
    """Every target folder, `target.json` or not: an interrupted `fetch` leaves one `status` cannot show."""
    if not HOME.is_dir():
        return []
    return sorted(p.name for p in HOME.iterdir() if p.is_dir() and not p.is_symlink() and re.fullmatch(r"[a-z0-9][a-z0-9._-]*", p.name))


def spent(slug: str) -> dict:
    p = tdir(slug) / "spend.json"
    return json.loads(p.read_text()) if p.exists() else {}


def add_spend(slug: str, kind: str, usd: float) -> None:
    """LLM spend per target, summed over runs: kind = audit | poc. Read by `status`."""
    if usd <= 0:
        return
    d = spent(slug)
    d[kind] = round(d.get(kind, 0.0) + usd, 4)
    (tdir(slug) / "spend.json").write_text(json.dumps(d) + "\n")
