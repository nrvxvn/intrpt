"""Compile untrusted Sui Move repos offline: fetch dependencies (network) once into a cache that lives inside the
project copy itself, then compile/test fully offline against that cache (see vendor()) -- the same two-phase shape
`aptos.py` uses, not the two-container compile-write/execute-read split Solana needs.

Confirmed by hand before any of this was written (see docs/ROADMAP.md for the full proof): the Sui framework is an
*implicit* dependency -- a plain `Move.toml` with no `[dependencies]` entry at all still fetches it, pinned by a
`rev`, the first time a build sees `use sui::...`. Detection (`aptos.is_sui`/`_implicit_sui`) therefore cannot
assume a `Sui`/`SuiSystem` entry is there. A plain (non-`#[test_only]`) module cannot `use sui::test_scenario` at
all -- it is itself a test-only module of a dependency, invisible outside test mode -- which is what gives Sui the
same compile-mode privilege split Aptos has, for an `attack` fragment that must live in its own sibling package
(`sui_harness.py`, not written yet) rather than the target's own, since a same-package attack could otherwise call
a `public(package)` function a real external attacker never could.
"""

import re
import shutil
import subprocess
import tomllib
from pathlib import Path

from intrpt import aptos, sandbox

DOCKERFILE = sandbox.SUI_DOCKERFILE
HOME_DIR = ".sui_home"  # inside the project copy itself, so the git-dependency cache survives offline reuse
BUILD_ENV = "mainnet"  # `sui move build/test` silently defaults to testnet without --build-env; always pin it

# A directory holding only `sui` and `git` (Dockerfile.sui's /opt/intrpt-bin), not the system PATH: confirmed by
# hand that plain /usr/bin, even alone, still has bash/perl/curl and hundreds more -- not a real restriction at
# all. This one structurally blocks a custom resolver binary (`r.<name> = ...`, possibly in a *transitive*
# dependency's Move.toml, past what `check_dependencies` can see by scanning text) from running, even by a path
# containing a slash (`r."./evil"`), which a bare name lookup alone would not stop.
_PATH = "/opt/intrpt-bin"

# `sui move build` creates this on first use, with its own generated keystore and secret recovery phrase; HOME_DIR
# is always a fresh directory intrpt creates, never copied from the target repo, but a target could still ship its
# own top-level `.sui/` -- stripped before use, the same reasoning as aptos.py's `.aptos`.
_UNTRUSTED_CONFIG = [".sui"]
_SKIP_DIRS = {"build", HOME_DIR, "intrpt_attacker"}  # compiled output, a stale cache, and intrpt's own generated package

GeneratedCodeError = aptos.GeneratedCodeError  # same meaning, same class: one static-scan error type across ecosystems


def detect(repo: Path) -> bool:
    """A Sui (not Aptos) Move package: reuses aptos.py's shared Move.toml classification, including the implicit-
    framework fallback, so the two ecosystems can never both claim (or both miss) the same manifest."""
    for p in repo.rglob("Move.toml"):
        if not _SKIP_DIRS.isdisjoint(p.relative_to(repo).parts) or aptos.is_aptos(p):
            continue
        if aptos.is_sui(p) or aptos._implicit_sui(p):
            return True
    return False


def _is_sui_manifest(p: Path) -> bool:
    return not aptos.is_aptos(p) and (aptos.is_sui(p) or aptos._implicit_sui(p))


def project_root(repo: Path, hint: str = "") -> Path:
    """The Sui Move package inside the snapshot. Without `hint`, the alphabetically-first Sui Move.toml anywhere in
    the repo. With `hint`, it must resolve, by a Sui Move.toml under it, at it, or at an ancestor of it."""
    repo = repo.resolve()
    if not hint:
        found = sorted(p.parent for p in repo.rglob("Move.toml") if _SKIP_DIRS.isdisjoint(p.relative_to(repo).parts) and _is_sui_manifest(p))
        if not found:
            raise ValueError("no Sui Move.toml found")
        return found[0]
    base = (repo / hint).resolve()
    if not base.is_relative_to(repo):
        raise ValueError(f"{hint} is outside the repository")
    base = base.parent if base.is_file() else base
    if base.is_dir():
        found = sorted(p.parent for p in base.rglob("Move.toml") if _SKIP_DIRS.isdisjoint(p.relative_to(base).parts) and _is_sui_manifest(p))
        if found:
            return found[0]
    for d in (base, *base.parents):
        if (d / "Move.toml").is_file() and _is_sui_manifest(d / "Move.toml"):
            return d
        if d == repo:
            break
    raise ValueError(f"no Sui Move.toml found under or above {hint}")


def package_name(root: Path) -> str:
    manifest = tomllib.loads((root / "Move.toml").read_text(errors="replace"))
    name = manifest.get("package", {}).get("name")
    if not name:
        raise GeneratedCodeError(f"no [package] name in {root / 'Move.toml'}")
    return name


_UNSAFE_GIT_ARG = re.compile(r"^\s*-")


def _find_resolver_entries(data: object, path: str = "") -> list[str]:
    """Recurse the whole parsed TOML tree (not just `[dependencies]`, which only sees this one manifest's direct
    entries): an `r = { ... }` external-resolver table can sit anywhere a dependency table can, including under a
    nested `[dependencies.x.r]`. Confirmed by hand that a resolver name itself cannot contain `/` at all (Sui's own
    manifest parser rejects it, `r = { "./evil" = ... }` and an absolute path both fail to even parse) and that a
    restricted PATH (see `_PATH`) makes a plain resolver name like `mvr` unfindable -- this scan is a clear, early,
    pre-network error message on top of those two structural blocks, not the only thing stopping one."""
    if isinstance(data, dict):
        hits = [f"{path}.r" if path else "r" for k in data if k == "r"]
        for k, v in data.items():
            hits += _find_resolver_entries(v, f"{path}.{k}" if path else k)
        return hits
    return []


def _dep_tables(data: object, path: str = "") -> list[tuple[str, dict]]:
    """Every dependency-shaped table anywhere in a parsed Move.toml (declares `git`, `rev`, `subdir` or `local`),
    found by walking the whole tree -- not just `[dependencies]`/`[dev-dependencies]`'s own direct entries. Walking
    the full tree (the same shape `_find_resolver_entries` already uses) instead of merging `dependencies` and
    `dev-dependencies` into one dict by name matters: a dict merge lets a same-named, harmless `dev-dependencies`
    entry silently shadow a malicious `dependencies` one with the same key, hiding it from every check below."""
    out: list[tuple[str, dict]] = []
    if isinstance(data, dict):
        if any(k in data for k in ("git", "rev", "subdir", "local")):
            out.append((path, data))
        for k, v in data.items():
            out += _dep_tables(v, f"{path}.{k}" if path else k)
    return out


def _dep_tables_in(manifest: Path) -> list[tuple[str, dict]]:
    try:
        data = tomllib.loads(manifest.read_text(errors="replace"))
    except tomllib.TOMLDecodeError:
        return []
    return _dep_tables(data)


def _dep_graph(package: Path, workdir: Path) -> list[Path]:
    """Every Move.toml transitively reachable from `package`'s own manifest through a `local = "../x"` dependency
    (the only kind already on disk before `vendor()` ever runs a git fetch) -- not every Move.toml in the whole
    fetched snapshot, which can hold manifests belonging to an entirely unrelated package (confirmed on a real
    repo, `MystenLabs/sui`'s own monorepo, where an unrelated Move compiler test fixture deep in a different
    subtree has a banned `r = ...` entry that has nothing to do with the package actually being audited, and would
    otherwise fail a legitimate build). Raises if a `local` path resolves outside `workdir` -- a different git
    repository intrpt never cloned (`circlefin/sui-cctp`'s packages depend on a sibling `stablecoin-sui` repo two
    directories up, a relative path with no URL of its own to follow) -- naming the missing path and the manifest
    that declared it, instead of whatever confusing error `sui move build` would give deep inside the sandbox."""
    boundary = workdir.resolve()
    seen: set[Path] = set()
    found: list[Path] = []
    stack: list[tuple[Path, Path | None]] = [(package / "Move.toml", None)]
    while stack:
        manifest, declared_by = stack.pop(0)
        try:
            resolved = manifest.resolve()
        except OSError:
            resolved = manifest
        if not resolved.is_relative_to(boundary):
            where = f" (declared in {declared_by})" if declared_by else ""
            raise GeneratedCodeError(
                f"local dependency at {manifest}{where} lives outside the fetched repository, in a different git "
                "repository intrpt never cloned -- fetch and vendor both repositories together, as siblings on "
                "disk, before auditing this package"
            )
        if resolved in seen:
            continue
        seen.add(resolved)
        if not resolved.is_file():
            continue
        found.append(resolved)
        for _, v in _dep_tables_in(resolved):
            if isinstance(v.get("local"), str):
                stack.append((resolved.parent / v["local"] / "Move.toml", resolved))
    return found


def check_dependencies(package: Path, workdir: Path) -> None:
    """Move.toml is untrusted: a `git`/`rev` value starting with `-` could be read as a flag by the `git` the CLI
    shells out to (argument injection) -- same defense as aptos.py's. Also rejects any external-resolver entry
    outright (see `_find_resolver_entries`): no vendoring the project does needs one. Scoped to `package`'s own
    local-dependency graph (see `_dep_graph`), not the whole fetched snapshot. A manifest that fails to parse
    raises here instead of being silently skipped -- untrusted TOML that doesn't parse is not the same as TOML
    with no dependencies at all."""
    for manifest in _dep_graph(package, workdir):
        try:
            data = tomllib.loads(manifest.read_text(errors="replace"))
        except tomllib.TOMLDecodeError as e:
            raise GeneratedCodeError(f"cannot parse {manifest}: {e}") from e
        if hits := _find_resolver_entries(data):
            raise GeneratedCodeError(f"external dependency resolver ({', '.join(hits)}) not allowed in {manifest}")
        for path, v in _dep_tables(data):
            for key in ("git", "rev", "subdir"):
                if isinstance(v.get(key), str) and _UNSAFE_GIT_ARG.match(v[key]):
                    raise GeneratedCodeError(f"dependency {path!r}: {key} starts with '-' in {manifest}")


def check_local_deps_reachable(root: Path, workdir: Path) -> None:
    """A `local = "../x"` dependency pointing outside the fetched snapshot (`workdir`) is a different git
    repository intrpt never cloned -- see `_dep_graph`, which raises the same way `check_dependencies` does."""
    _dep_graph(root, workdir)


def _copy_ignore(directory: str, names: list[str]) -> set[str]:
    return ({".git"} | _SKIP_DIRS) & set(names)


def _remove(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    else:
        shutil.rmtree(path)


def prepare_workdir(repo: Path, workdir: Path) -> Path:
    """Copy the repo (without git metadata, build output or a stale dependency cache) and strip config that could
    point `sui` at a real keystore, before any `sui` command runs."""
    shutil.copytree(repo, workdir, symlinks=True, ignore=_copy_ignore)
    for rel in _UNTRUSTED_CONFIG:
        for p in workdir.rglob(rel):
            if _SKIP_DIRS.isdisjoint(p.relative_to(workdir).parts):
                _remove(p)
    return workdir


def run_sui(workdir: Path, cmd: list[str], network: bool, timeout: int, **kw) -> subprocess.CompletedProcess[str]:
    """`workdir` is the whole project copy, mounted 1:1 (not just the one Move package: a `{ local = "../x" }`
    dependency needs to see outside it). HOME is a directory inside it (HOME_DIR), a fresh `env -i` environment
    with a restricted PATH (see `_PATH`), so the dependency cache `vendor()` fetches survives into the later
    offline run and no stray host variable or extra binary ever reaches the untrusted `Move.toml`/sources."""
    env = {"HOME": str(workdir.resolve() / HOME_DIR), "PATH": _PATH, "NO_COLOR": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https"}
    full = ["env", "-i", *(f"{k}={v}" for k, v in env.items()), *cmd]
    return sandbox.run(full, workdir, network=network, timeout=timeout, dockerfile=DOCKERFILE, **kw)


_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def clean_output(text: str) -> str:
    """Compiler errors arrive with ANSI color codes even when `NO_COLOR=1` is set (confirmed by hand) -- strip them
    before an error reaches a model or the terminal, the same untrusted-text handling `ui.clean` gives everywhere
    else."""
    return _ANSI.sub("", text)


_MODULE_DECL = re.compile(r"\bmodule\s+([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)\b")
_RESERVED_ADDRS = {1, 2}  # 0x1 (MoveStdlib), 0x2 (Sui framework) under the pinned CLI -- confirmed by hand
_ADDR_SECTION = re.compile(r"(?m)^\[addresses\]\s*$")
_ADDR_ENTRY = re.compile(r'(?m)^(\w+)\s*=\s*"([^"]*)"')


def _addr_value(v: str) -> int | None:
    try:
        return int(v, 16) if v.lower().startswith("0x") else int(v, 10)
    except ValueError:
        return None


def _own_module_addresses(package: Path) -> set[str]:
    """Every named address a module under `package`'s own sources is declared under -- never `std`/`sui`
    themselves, which the package can legitimately depend on but never declares a module under."""
    src = package / "sources"
    names: set[str] = set()
    for p in sorted((src if src.is_dir() else package).rglob("*.move")):
        for m in _MODULE_DECL.finditer(p.read_text(errors="replace")):
            names.add(m[1])
    return names


def fix_reserved_addresses(package: Path) -> list[str]:
    """A real package can name its own `[addresses]` entry `0x1`/`0x2` -- reserved under the pinned Sui CLI for
    MoveStdlib/Sui themselves (confirmed by hand on a real fetched package, `circlefin/sui-cctp`'s
    `message_transmitter = "0x1"`: fails to build with an original-ID conflict; `"0x0"` compiles clean). Normally
    unreachable in practice -- Sui's own tooling picks a fresh address -- but a real package can still ship one.
    Rewritten to `0x0` in the WORKING COPY's own `Move.toml` only (never the user's original), and only for a name
    the package's own sources actually declare a module under (`_own_module_addresses`): `std`/`sui` are never
    touched even if somehow listed under `[addresses]` with a reserved value, since that value is the whole point
    of those two names. Returns the names rewritten, for a one-line log note; `[]` when nothing needed changing."""
    manifest = package / "Move.toml"
    text = manifest.read_text(errors="replace")
    section = _ADDR_SECTION.search(text)
    if not section:
        return []
    start = section.end()
    rest = re.search(r"(?m)^\[", text[start:])
    end = start + rest.start() if rest else len(text)
    own = _own_module_addresses(package)
    rewritten: list[str] = []

    def repl(m: re.Match) -> str:
        if m[1] in own and _addr_value(m[2]) in _RESERVED_ADDRS:
            rewritten.append(m[1])
            return f'{m[1]} = "0x0"'
        return m[0]

    new_section = _ADDR_ENTRY.sub(repl, text[start:end])
    if rewritten:
        manifest.write_text(text[:start] + new_section + text[end:])
    return rewritten


def vendor(workdir: Path, package: Path, timeout: int = 900) -> None:
    """Fetch phase (network, writable copy): resolve and cache the Sui framework (implicit or explicit) and any
    git/local dependency under `workdir/HOME_DIR/.move`. Must run against the *complete* package graph that will
    ever be built offline afterward -- confirmed by hand that vendoring `package` alone, then adding a sibling
    package that relies on the *implicit* framework, fails offline (the implicit and an explicit pinned dependency
    can resolve to different commits, and only one ends up cached). Callers that will later generate a sibling
    attacker package must vendor only once that sibling already exists, not on the bare target first."""
    check_dependencies(package, workdir)  # also proves local deps are reachable: `_dep_graph` raises the same way
    (workdir / HOME_DIR).mkdir(exist_ok=True)
    pkg = str(package.resolve().relative_to(workdir.resolve()))
    r = run_sui(workdir, ["sui", "move", "build", "--force", "--silence-warnings", "--path", pkg, "--build-env", BUILD_ENV], True, timeout)
    if r.returncode != 0:
        raise GeneratedCodeError(f"vendoring failed (network phase): {clean_output(r.stderr + r.stdout).strip()[-4000:]}")


def test(workdir: Path, package: Path, timeout: int = 1800, extra_mounts: list[str] = ()) -> subprocess.CompletedProcess[str]:
    """Offline (network=False): run the package's Move unit tests against the cache `vendor()` already populated."""
    pkg = str(package.resolve().relative_to(workdir.resolve()))
    cmd = ["sui", "move", "test", "--force", "--silence-warnings", "--path", pkg, "--build-env", BUILD_ENV]
    return run_sui(workdir, cmd, False, timeout, extra_mounts=extra_mounts)


def build(workdir: Path, package: Path) -> str | None:
    """Compile-only offline check (no test run, so test-only items are excluded): the error output (truncated,
    ANSI stripped) or None on success. This is also the build gate: confirmed by hand that this rejects an attack
    package calling a `public(package)` function of its dependency, or a test-only function (`mint_for_testing`,
    or intrpt's own generated init wrapper), with a nonzero exit -- `move test` would accept all three."""
    pkg = str(package.resolve().relative_to(workdir.resolve()))
    r = run_sui(workdir, ["sui", "move", "build", "--force", "--silence-warnings", "--path", pkg, "--build-env", BUILD_ENV], False, 1800)
    if r.returncode == 0:
        return None
    return clean_output(r.stderr + "\n" + r.stdout).strip()[-6000:]


def preflight(repo: Path, log=print, hint: str = "") -> dict:
    """Checks that cost no LLM quota: whether the package builds offline once its dependencies are vendored.
    `audit`/`poc` are not wired yet (see sui_audit.py's absence), and neither is value-flow measurement."""
    from intrpt import workspace

    problems: list[str] = []
    tmp = workspace.tempdir("intrpt-sui-preflight-", near=repo)
    try:
        work = prepare_workdir(repo, tmp / "work")
        try:
            package = project_root(work, hint)
        except ValueError:
            problems.append("no Sui Move package found (expected a Move.toml)")
        else:
            if rewritten := fix_reserved_addresses(package):
                log(f"sui: rewrote reserved address(es) {', '.join(rewritten)} to 0x0 in the working copy")
            log("sui: vendoring dependencies")
            vendor(work, package)
            log(f"sui: move build {package_name(package)}")
            if error := build(work, package):
                lines = error.splitlines()
                shown = next((l for l in lines if "error" in l.lower()), lines[-1] if lines else "")
                problems.append(f"{package_name(package)}: build fails: {shown[:300]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"ok": not problems, "problems": problems, "info": {"ecosystem": "sui"}}
