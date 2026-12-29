"""Compile untrusted Aptos Move repos offline: fetch dependencies (network) once into a cache that lives inside the
project copy itself, then compile/test fully offline against that cache (see vendor()).

Move's own unit-test framework has no cryptographic signer: `account::create_signer_for_test(addr)` mints a signer
for *any* address for free, and a plain (non-test-only) compile makes that specific call unreachable (confirmed by
hand: it is simply not found, since `#[test_only]` items are excluded from a non-test build). That is necessary but
NOT sufficient for privilege separation: `#[test_only]`/`#[test(...)]` items are *stripped silently*, not rejected,
by a plain compile, so a model could smuggle its own `#[test(victim = @...)]` function into what looks like a
harmless attack module -- it would compile fine (the smuggled function is just excluded), then run as an ordinary
Move unit test the moment the same file is compiled in test mode. aptos_harness.py (not written yet) must therefore
also statically reject any attribute (`#[`), and `module`/`script`/`friend` declarations, in a model-supplied
fragment: the compile-mode split handles the *signer* backdoor, not a hidden test smuggled in alongside it.
"""

import re
import shutil
import subprocess
import tomllib
from pathlib import Path

from intrpt import sandbox

DOCKERFILE = sandbox.APTOS_DOCKERFILE
HOME_DIR = ".move_home"  # inside the project copy itself, so the git-dependency cache survives offline reuse
ENV = {"APTOS_DISABLE_TELEMETRY": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https"}

# Config that could point `aptos` at credentials or a different registry/profile than the one intrpt sets up.
_UNTRUSTED_CONFIG = [".aptos"]  # `aptos init`'s profile dir: can hold a real testnet/mainnet private key
_SKIP_DIRS = {"build", HOME_DIR, ".sui_home", "intrpt_attacker"}  # compiled output, both ecosystems' dependency caches
# (".sui_home" duplicates sui.HOME_DIR as a literal: sui.py imports this module, so importing back would cycle), and
# intrpt's own generated package -- is_aptos/is_sui/_implicit_sui are called by sui.py too, sometimes against an
# ALREADY-VENDORED Sui workdir (confirmed by hand: a real crash, IsADirectoryError on a directory literally named
# ".move" inside the vendored Sui framework's own git cache, `*.move` matching any name ending in ".move", the bare
# directory name included -- without this, _implicit_sui's rglob had no reason to skip that whole cache tree).


class GeneratedCodeError(ValueError):
    pass


def _addresses_and_deps(manifest: Path) -> tuple[dict, dict]:
    try:
        data = tomllib.loads(manifest.read_text(errors="replace"))
    except tomllib.TOMLDecodeError:
        return {}, {}
    return data.get("addresses", {}), data.get("dependencies", {})


def _dep_urls(deps: dict) -> list[str]:
    return [v["git"] for v in deps.values() if isinstance(v, dict) and "git" in v]


def is_aptos(manifest: Path) -> bool:
    """`MoveStdlib` alone is NOT a signal: every Move dialect, Sui included, has one -- only `AptosFramework`/
    `AptosStdlib` (names no other dialect uses) and the aptos-core URL/address shapes are Aptos-specific."""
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
        if not _SKIP_DIRS.isdisjoint(p.relative_to(pkg).parts):
            continue
        if not p.is_file():
            continue  # `*.move` also matches a directory literally named ".move" (e.g. a git cache) -- not a source file
        if _USE_SUI_FRAMEWORK.search(p.read_text(errors="replace")):
            return True
    return False


def detect(repo: Path) -> bool:
    """An Aptos Move package: some Move.toml identifies Aptos (not Sui) framework dependencies."""
    return any(is_aptos(p) for p in repo.rglob("Move.toml") if _SKIP_DIRS.isdisjoint(p.relative_to(repo).parts))


def has_sui_package(repo: Path) -> bool:
    """For a clear error message: a Move.toml that is Sui, not Aptos, so sources.fetch doesn't fall through to a
    confusing generic failure."""
    for p in repo.rglob("Move.toml"):
        if not _SKIP_DIRS.isdisjoint(p.relative_to(repo).parts) or is_aptos(p):
            continue
        if is_sui(p) or _implicit_sui(p):
            return True
    return False


def project_root(repo: Path, hint: str = "") -> Path:
    """The Aptos Move package inside the snapshot. Without `hint`, the alphabetically-first Aptos Move.toml anywhere
    in the repo (a monorepo with no path asked for). With `hint`, it must resolve, by an Aptos Move.toml under it,
    at it, or at an ancestor of it; a hint matching none of these raises rather than guessing."""
    repo = repo.resolve()
    if not hint:
        found = sorted(p.parent for p in repo.rglob("Move.toml") if _SKIP_DIRS.isdisjoint(p.relative_to(repo).parts) and is_aptos(p))
        if not found:
            raise ValueError("no Aptos Move.toml found")
        return found[0]
    base = (repo / hint).resolve()
    if not base.is_relative_to(repo):
        raise ValueError(f"{hint} is outside the repository")
    base = base.parent if base.is_file() else base
    if base.is_dir():
        found = sorted(p.parent for p in base.rglob("Move.toml") if _SKIP_DIRS.isdisjoint(p.relative_to(base).parts) and is_aptos(p))
        if found:
            return found[0]
    for d in (base, *base.parents):
        if (d / "Move.toml").is_file() and is_aptos(d / "Move.toml"):
            return d
        if d == repo:
            break
    raise ValueError(f"no Aptos Move.toml found under or above {hint}")


def package_name(root: Path) -> str:
    manifest = tomllib.loads((root / "Move.toml").read_text(errors="replace"))
    name = manifest.get("package", {}).get("name")
    if not name:
        raise GeneratedCodeError(f"no [package] name in {root / 'Move.toml'}")
    return name


_MOVE_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _walk_local_deps(root: Path, workdir: Path) -> list[Path]:
    """Every Move.toml reachable from `root`'s, transitively, through `local = "..."` dependencies, `root`'s own
    included -- bounded to `workdir` (a path resolving outside it, or a loop, is silently skipped rather than
    followed, the same reasoning as `sources.strip_escaping_symlinks`, just for a declared dependency path instead
    of a symlink). Deterministic order: as found, `root` first."""
    boundary = workdir.resolve()
    seen: set[Path] = set()
    found: list[Path] = []
    stack = [root / "Move.toml"]
    while stack:
        manifest = stack.pop(0)
        try:
            manifest = manifest.resolve()
        except OSError:
            continue
        if manifest in seen or not manifest.is_relative_to(boundary) or not manifest.is_file():
            continue
        seen.add(manifest)
        found.append(manifest)
        _, deps = _addresses_and_deps(manifest)
        for v in deps.values():
            if isinstance(v, dict) and isinstance(v.get("local"), str):
                stack.append(manifest.parent / v["local"] / "Move.toml")
    return found


def local_dep_packages(package: Path, workdir: Path) -> list[Path]:
    """`package` itself plus every sibling package it reaches transitively through a `local = "..."` dependency,
    bounded to `workdir` -- the set of directories a monorepo split into packages (e.g. Aave's `AavePool` locally
    depending on `AaveAcl`/`AaveConfig`/...) needs the model to see, instead of either the one package alone (blind
    to a bug that is only visible across packages) or the whole project copy (noisy: an unrelated package sitting
    in the same repo, never on `package`'s own dependency path, is not part of its attack surface)."""
    return [m.parent for m in _walk_local_deps(package, workdir)]


def placeholder_addresses(root: Path, workdir: Path | None = None) -> dict[str, str]:
    """Names left as `_` (common: a real deployer address, assigned at publish time, not meant to be hardcoded),
    collected from `root`'s own Move.toml AND, transitively, every `local = "..."` dependency's own Move.toml --
    Move requires every placeholder to be fixed by the *importing* package, never by the dependency itself, so a
    monorepo split into sibling packages needs every sibling's own `_` names resolved here too, not just `root`'s.
    `workdir` bounds the walk to the project copy (defaults to `root` itself, the strictest bound, when the caller
    has no wider copy to allow). Each name must also look like a Move identifier before it is handed to
    `--named-addresses` or a generated Move.toml: a crafted name (e.g. one containing `,` or `=`) could otherwise
    inject an unrelated address assignment or a stray CLI flag into that comma-joined argument."""
    names: set[str] = set()
    for manifest in _walk_local_deps(root, workdir or root):
        addrs, _ = _addresses_and_deps(manifest)
        names.update(n for n, v in addrs.items() if v == "_" and _MOVE_IDENT.match(n))
    return {n: hex(0x1000 + i) for i, n in enumerate(sorted(names))}


_UNSAFE_GIT_ARG = re.compile(r"^\s*-")


def check_dependencies(root: Path) -> None:
    """Move.toml is untrusted: a `git`/`rev` value starting with `-` could be read as a flag by the `git` the CLI
    shells out to (argument injection), and `ENV` already restricts the protocol it may use."""
    for manifest in [root / "Move.toml", *root.rglob("Move.toml")]:
        if not manifest.is_file():
            continue
        _, deps = _addresses_and_deps(manifest)
        for name, v in deps.items():
            if not isinstance(v, dict):
                continue
            for key in ("git", "rev", "subdir"):
                if isinstance(v.get(key), str) and _UNSAFE_GIT_ARG.match(v[key]):
                    raise GeneratedCodeError(f"dependency {name!r}: {key} starts with '-' in {manifest}")


def _copy_ignore(directory: str, names: list[str]) -> set[str]:
    return ({".git"} | _SKIP_DIRS) & set(names)


def _remove(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    else:
        shutil.rmtree(path)


def prepare_workdir(repo: Path, workdir: Path) -> Path:
    """Copy the repo (without git metadata, build output or a stale dependency cache) and strip config that could
    point `aptos` at real credentials, before any `aptos` command runs."""
    shutil.copytree(repo, workdir, symlinks=True, ignore=_copy_ignore)
    for rel in _UNTRUSTED_CONFIG:
        for p in workdir.rglob(rel):
            if _SKIP_DIRS.isdisjoint(p.relative_to(workdir).parts):
                _remove(p)
    return workdir


def _named_address_flags(package: Path, workdir: Path) -> list[str]:
    overrides = placeholder_addresses(package, workdir)
    return ["--named-addresses", ",".join(f"{n}={a}" for n, a in overrides.items())] if overrides else []


def run_aptos(workdir: Path, cmd: list[str], network: bool, timeout: int, **kw) -> subprocess.CompletedProcess[str]:
    """`workdir` is the whole project copy, mounted 1:1 (not just the one Move package: a `{ local = "../x" }`
    dependency needs to see outside it). HOME is a directory inside it (HOME_DIR), so the dependency cache
    `vendor()` fetches survives into the later offline run -- the container's own /home is a fresh tmpfs every run."""
    full = ["env", f"HOME={workdir.resolve() / HOME_DIR}", *(f"{k}={v}" for k, v in ENV.items()), *cmd]
    return sandbox.run(full, workdir, network=network, timeout=timeout, dockerfile=DOCKERFILE, **kw)


def vendor(workdir: Path, package: Path, timeout: int = 900) -> None:
    """Fetch phase (network, writable copy): resolve and cache git dependencies (AptosFramework and friends) under
    `workdir/HOME_DIR/.move`, then strip each cached dependency's `.git` (shrinks it roughly 3x; never read again,
    since every later call passes --skip-fetch-latest-git-deps). A nonzero exit here is not necessarily a vendoring
    problem -- `aptos move compile` type-checks in the same step -- so this does not raise: a real compile error
    surfaces, correctly, from the offline `build()`/`test()` call that follows."""
    check_dependencies(workdir)
    (workdir / HOME_DIR).mkdir(exist_ok=True)
    pkg = str(package.resolve().relative_to(workdir.resolve()))
    run_aptos(workdir, ["aptos", "move", "compile", "--package-dir", pkg, *_named_address_flags(package, workdir)], True, timeout)
    move_cache = workdir / HOME_DIR / ".move"
    if move_cache.is_dir():
        for git_dir in move_cache.glob("*/.git"):
            _remove(git_dir)


def test(workdir: Path, package: Path, timeout: int = 1800, filter: str = "", extra_mounts: list[str] = ()) -> subprocess.CompletedProcess[str]:
    """Offline (network=False): run the package's Move unit tests against the cache `vendor()` already populated."""
    pkg = str(package.resolve().relative_to(workdir.resolve()))
    cmd = ["aptos", "move", "test", "--package-dir", pkg, "--skip-fetch-latest-git-deps", *_named_address_flags(package, workdir)]
    if filter:
        cmd += ["--filter", filter]
    return run_aptos(workdir, cmd, False, timeout, extra_mounts=extra_mounts)


def build(workdir: Path, package: Path) -> str | None:
    """Compile-only offline check (no test run): the error output (truncated) or None on success."""
    pkg = str(package.resolve().relative_to(workdir.resolve()))
    r = run_aptos(workdir, ["aptos", "move", "compile", "--package-dir", pkg, "--skip-fetch-latest-git-deps", *_named_address_flags(package, workdir)], False, 1800)
    if r.returncode == 0:
        return None
    return (r.stderr + "\n" + r.stdout).strip()[-6000:]


def preflight(repo: Path, log=print, hint: str = "") -> dict:
    """Checks that cost no LLM quota: whether the package builds offline once its dependencies are vendored.
    `hint`: the Move package's own path inside `repo` (sources.fetch's `package_hint`), so a monorepo with more
    than one Aptos Move.toml checks the one that was actually picked, not whichever sorts first alphabetically.
    `audit`/`poc` are not wired yet (see aptos_audit.py's absence), and neither is value-flow measurement."""
    from intrpt import workspace

    problems: list[str] = []
    tmp = workspace.tempdir("intrpt-aptos-preflight-", near=repo)
    try:
        work = prepare_workdir(repo, tmp / "work")
        try:
            package = project_root(work, hint)
        except ValueError:
            problems.append("no Aptos Move package found (expected a Move.toml)")
        else:
            log("aptos: vendoring dependencies")
            vendor(work, package)
            log(f"aptos: move compile {package_name(package)}")
            if error := build(work, package):
                lines = error.splitlines()
                shown = next((l for l in lines if "error" in l.lower()), lines[-1] if lines else "")
                problems.append(f"{package_name(package)}: build fails: {shown[:300]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"ok": not problems, "problems": problems, "info": {"ecosystem": "aptos"}}
