"""Run cargo-build-sbf on untrusted Anchor/Solana repos: vendor dependencies with network, then build and test fully
offline. A Rust build runs the target's build.rs and proc macros, so unlike forge build/install this has no safe
networked phase: vendoring itself must never execute target code (see prepare_workdir).

Everything runs from the project root (the workspace), never from a single program's folder: a release profile,
`workspace = true` dependencies and a committed Cargo.lock only apply from there.
"""

import re
import shutil
import subprocess
import tomllib
from pathlib import Path

from intrpt import sandbox

DOCKERFILE = sandbox.SOLANA_DOCKERFILE
ENV = {"HOME": "/home/intrpt", "CARGO_HOME": "/home/intrpt/.cargo"}  # /tmp and /home/intrpt are the only writable paths

# Untrusted config that could redirect cargo (a build wrapper, a custom runner, a toolchain directory in the repo) or
# scripts Anchor's own CLI would run. intrpt never calls `anchor`; only `cargo`/`cargo build-sbf` touch the copy.
_UNTRUSTED_CONFIG = ["Anchor.toml", "rust-toolchain", "rust-toolchain.toml", ".cargo"]  # the whole .cargo dir: vendor() writes a fresh one
_SKIP_DIRS = {"target", ".anchor", "test-ledger", "vendor"}  # build output, validator state, and any vendor/ the repo
# itself ships: `vendor()` always creates its own, and a repo-provided one could smuggle a malicious "dependency" past
# the source-replacement config (same reasoning as `out`/`cache` for a Foundry repo).

# Forbidden in model-written Rust tests: process/network/filesystem/env escape, unsafe, and anything that would
# execute code outside the LiteSVM sandbox (a build script, a foreign function, a path-based module). Identifier-level
# (word boundaries only, no literal `::`) so `use std::{fs, process}` and `include! !` spacing cannot slip through.
FORBIDDEN = re.compile(
    r"\bstd\s*::\s*(process|net|fs|env)\b"  # std::fs::...
    r"|\bstd\s*::\s*\{[^}]*\b(process|net|fs|env)\b"  # use std::{fs, process};
    r"|\bunsafe\b|extern\s+\"|include\s*!|include_str\s*!|include_bytes\s*!|#\s*\[\s*path\b"
)


class GeneratedCodeError(ValueError):
    pass


def check_generated(source: str) -> None:
    if hits := sorted({m.group(0) for m in FORBIDDEN.finditer(source)}):
        raise GeneratedCodeError(f"forbidden pattern in generated code: {', '.join(hits)}")


def detect(repo: Path) -> bool:
    """An Anchor/Solana program: Anchor.toml anywhere, or a Cargo.toml naming anchor-lang or solana-program."""
    if any(repo.rglob("Anchor.toml")):
        return True
    for p in repo.rglob("Cargo.toml"):
        if _SKIP_DIRS & set(p.relative_to(repo).parts):
            continue
        try:
            deps = tomllib.loads(p.read_text(errors="replace")).get("dependencies", {})
        except tomllib.TOMLDecodeError:
            continue
        if {"anchor-lang", "solana-program"} & deps.keys():
            return True
    return False


def project_root(repo: Path, hint: str = "") -> Path:
    """The Anchor project inside the snapshot. Without `hint` (no URL subfolder requested), the only sensible guess
    is the one Anchor.toml anywhere in the repo, or the alphabetically-first of several (a monorepo with no path
    asked for). With `hint`, a monorepo can hold many unrelated programs: it must win, by, in order, an Anchor.toml
    under it, one at it or an ancestor of it, or (no Anchor.toml at all) a Cargo.toml directly at it. A hint that
    matches none of these raises, rather than silently falling back to an unrelated program."""
    repo = repo.resolve()
    if not hint:
        found = sorted(p.parent for p in repo.rglob("Anchor.toml"))
        return found[0] if found else repo
    base = (repo / hint).resolve()
    if not base.is_relative_to(repo):
        raise ValueError(f"{hint} is outside the repository")
    base = base.parent if base.is_file() else base
    if base.is_dir():
        found = sorted(p.parent for p in base.rglob("Anchor.toml"))
        if found:
            return found[0]
    for d in (base, *base.parents):
        if (d / "Anchor.toml").is_file():
            return d
        if d == repo:
            break
    if base.is_dir() and (base / "Cargo.toml").is_file():
        return base
    raise ValueError(f"no Anchor.toml (or Cargo.toml at {hint} itself) found under or above {hint}")


def programs(root: Path) -> list[Path]:
    """Program crates inside `root` (never a symlink escape): programs/*/Cargo.toml (Anchor layout), or the root
    itself if it has none. Each path is root-relative, for `--manifest-path`."""
    root = root.resolve()
    found = sorted(p.parent for p in root.glob("programs/*/Cargo.toml") if p.resolve().is_relative_to(root))
    return found or ([root] if (root / "Cargo.toml").is_file() else [])


_DECLARE_ID = re.compile(r'\bdeclare_id!\s*\(\s*"([1-9A-HJ-NP-Za-km-z]{32,44})"\s*\)')


def crate_name(crate: Path) -> str:
    """The name cargo builds this crate's .so under: `[lib] name` if set (what `cargo build-sbf` actually uses),
    else `[package] name`, as a Rust identifier (hyphens become underscores)."""
    import tomllib

    manifest = tomllib.loads((crate / "Cargo.toml").read_text(errors="replace"))
    name = manifest.get("lib", {}).get("name") or manifest.get("package", {}).get("name")
    if not name:
        raise GeneratedCodeError(f"no [package] or [lib] name in {crate / 'Cargo.toml'}")
    return name.replace("-", "_")


def program_id(crate: Path) -> str:
    """The program id a crate's `declare_id!(...)` declares: what Anchor itself checks instructions against, so
    it is what intrpt must load the program under and build instructions for. Fails if there is not exactly one."""
    ids = {m[1] for p in crate.rglob("*.rs") if not (_SKIP_DIRS & set(p.relative_to(crate).parts)) for m in _DECLARE_ID.finditer(p.read_text(errors="replace"))}
    if len(ids) != 1:
        raise GeneratedCodeError(f"expected exactly one declare_id!(...) in {crate}, found {len(ids)}")
    return ids.pop()


def _copy_ignore(directory: str, names: list[str]) -> set[str]:
    # None of these are legitimate Rust source directory names, so skipping them at any depth is always safe,
    # unlike EVM's out/cache which must survive when they sit under src/.
    return ({".git"} | _SKIP_DIRS) & set(names)


def _remove(path: Path) -> None:
    """Remove a file, directory or symlink: the symlink entry itself is always safe to remove, whatever it points
    to (a target outside the copy is never read or written through it)."""
    if path.is_symlink() or path.is_file():
        path.unlink()
    else:
        shutil.rmtree(path)


def prepare_workdir(repo: Path, workdir: Path) -> Path:
    """Copy the repo (without git metadata or build output) and strip config that could redirect cargo, before any
    cargo command runs."""
    shutil.copytree(repo, workdir, symlinks=True, ignore=_copy_ignore)
    for rel in _UNTRUSTED_CONFIG:
        for p in workdir.rglob(rel):
            if not (_SKIP_DIRS & set(p.relative_to(workdir).parts)):
                _remove(p)
    return workdir


def run_cargo(workdir: Path, cmd: list[str], network: bool, timeout: int, env: dict[str, str] | None = None, **kw) -> subprocess.CompletedProcess[str]:
    full = ["env", *(f"{k}={v}" for k, v in (env or {}).items()), *cmd] if env else cmd
    return sandbox.run(full, workdir, network=network, timeout=timeout, dockerfile=DOCKERFILE, **kw)


def vendor(root: Path, timeout: int = 900) -> None:
    """Fetch phase (network, writable copy): resolve (only if there is no committed lockfile) and vendor the
    workspace's dependencies, then point it at the vendored copy. No target code runs here: `cargo generate-lockfile`
    and `cargo vendor` only resolve and download."""
    lock = "" if (root / "Cargo.lock").is_file() else "cargo generate-lockfile -q && "
    r = run_cargo(root, ["sh", "-c", f"{lock}cargo vendor --locked vendor"], True, timeout, env=ENV)
    if r.returncode != 0:
        raise RuntimeError(f"cargo vendor failed: {(r.stderr or r.stdout)[-1500:]}")
    cargo_dir = root / ".cargo"
    if cargo_dir.is_symlink() or cargo_dir.is_file():
        _remove(cargo_dir)
    cargo_dir.mkdir(exist_ok=True)
    (cargo_dir / "config.toml").write_text('[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "vendor"\n')


def build(root: Path, crate: Path) -> str | None:
    """Compile `crate` (from `programs()`) offline in a hardened, non-root container; return the error output
    (truncated) or None on success. Runs from the workspace root so its profile and lockfile apply."""
    manifest = crate.resolve().relative_to(root.resolve()) / "Cargo.toml"
    r = run_cargo(root, ["cargo", "build-sbf", "--offline", "--skip-tools-install", "--manifest-path", str(manifest)], False, 1800, env=ENV)
    if r.returncode == 0:
        return None
    return (r.stderr + "\n" + r.stdout).strip()[-6000:]


def preflight(repo: Path, log=print) -> dict:
    """Checks that cost no LLM quota: whether every program builds. `audit` is wired (see solana/audit.py); `poc`
    is not yet: `fetch` and `audit` work, `poc` does not."""
    from intrpt import workspace

    problems: list[str] = []
    tmp = workspace.tempdir("intrpt-solana-preflight-", near=repo)
    try:
        work = prepare_workdir(repo, tmp / "work")
        root = project_root(work)
        crates = programs(root)
        if not crates:
            problems.append("no Solana program found (expected programs/*/Cargo.toml or a top-level Cargo.toml)")
        else:
            log("solana: vendoring dependencies")
            vendor(root)
            for crate in crates:
                log(f"solana: cargo build-sbf {crate.name}")
                if error := build(root, crate):
                    lines = error.splitlines()
                    shown = next((l for l in lines if l.lstrip().startswith("error")), lines[-1] if lines else "")
                    problems.append(f"{crate.name}: build fails: {shown[:300]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"ok": not problems, "problems": problems, "info": {"ecosystem": "solana"}}
