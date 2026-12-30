"""`intrpt fetch <reference>`: turn a reference into a Foundry project snapshot in work/<slug>/repo/.

A reference is a local directory or contract file, a GitHub URL, `<chain>:<address>`, or a block explorer URL. Projects that
are not Foundry ones (Hardhat, Truffle, loose files) get a minimal foundry.toml written into the snapshot.
"""

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import tomli_w

from intrpt import aptos, files, solana, sui, workspace
from intrpt.evm import chain, forge

_GITHUB = re.compile(r"(?:https?://|git@)?(?:www\.)?github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/(?:tree|blob|commit)/([^/?#]+)(/[^?#]*)?)?/?(?:[?#].*)?$")
CONTRACT_SUFFIXES = (".sol", ".vy", ".vyi")
# Common packages a loose contract imports: intrpt fetches the missing files from these (deps.py allowlist) at build time.
DEFAULT_REMAPPINGS = [
    "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/",
    "openzeppelin-contracts/=lib/openzeppelin-contracts/",
    "solady/=lib/solady/src/",
    "solmate/=lib/solmate/src/",
    "@uniswap/v4-core/=lib/v4-core/",
    "v4-core/=lib/v4-core/",
    "@uniswap/v4-periphery/=lib/v4-periphery/",
    "permit2/=lib/permit2/",
    "@uniswap/v2-core/=lib/v2-core/",
    "@uniswap/v2-periphery/=lib/v2-periphery/",
    "@uniswap/v3-core/=lib/v3-core/",
    "@uniswap/v3-periphery/=lib/v3-periphery/",
    "@openzeppelin/contracts-upgradeable/=lib/openzeppelin-contracts-upgradeable/contracts/",
    "@safe-global/safe-contracts/=lib/safe-contracts/contracts/",
    "@aave/core-v3/=lib/aave-v3-core/contracts/",
    "@chainlink/contracts/=lib/chainlink/contracts/",
    "@layerzerolabs/solidity-examples/=lib/layerzero/",
    "@pythnetwork/pyth-sdk-solidity/=lib/pyth-sdk-solidity/",
    "@morpho-org/morpho-blue/=lib/morpho-blue/",
    "@balancer-labs/v2-interfaces/=lib/balancer-v2-interfaces/pkg/interfaces/",
    "@balancer-labs/v2-vault/=lib/balancer-v2-vault/pkg/vault/",
]


def parse(ref: str) -> dict:
    """{kind: local|github|chain, slug, ...}. Raises ValueError with what is accepted."""
    if found := chain.parse_ref(ref):
        chain_id, address = found
        return {"kind": "chain", "slug": f"{chain.chain_name(chain_id)}-{address[2:10].lower()}", "chain_id": chain_id, "address": address}
    if m := _GITHUB.match(ref):
        owner, name = m[1], m[2]
        path = (m[4] or "").strip("/")
        # A monorepo subfolder is a different target from its repo root or from a sibling subfolder (different
        # root/package_hint, different build): without the path, two such fetches would collide on one slug and
        # share one work/<slug> directory (target.json, spend.json, audit/, poc/ all overwritten or mixed between
        # unrelated packages). A path-less URL (by far the common case) keeps today's plain owner-name slug.
        slug = workspace.slugify(f"{owner}-{name}")
        if path:
            # slugify truncates at 60 chars, so two different long paths sharing a prefix (a real shape: a deep
            # monorepo like aptos-core's move-examples/fungible_asset vs move-examples/token_objects) would still
            # collide on the same truncated slug -- a short hash of the full path, appended after truncation,
            # disambiguates regardless of how long or how similar the path is.
            slug = f"{slug[:40]}-{hashlib.sha256(path.encode()).hexdigest()[:8]}"
        return {"kind": "github", "slug": slug, "url": f"https://github.com/{owner}/{name}", "ref": m[3], "path": path}
    path = Path(ref).expanduser()
    if path.is_dir() or (path.is_file() and path.suffix in CONTRACT_SUFFIXES):
        path = path.resolve()
        slug = workspace.slugify(path.stem if path.is_file() else path.name)
        old = workspace.load_meta(slug)
        if old and old.get("ref") != str(path):  # another target with the same name
            slug = f"{slug}-{hashlib.sha256(str(path).encode()).hexdigest()[:6]}"
        return {"kind": "local", "slug": slug, "path": str(path)}
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", ref):
        raise ValueError(f"which chain is {ref} on? Give <chain>:<address>, e.g. ethereum:{ref}")
    if "github.com" in ref:
        raise ValueError(f"cannot read {ref!r}: of a GitHub repository give its URL, or a /tree/, /blob/ or /commit/ URL")
    raise ValueError(f"cannot read {ref!r}: give a local directory or .sol/.vy file, a GitHub URL, <chain>:<address> or a block explorer URL")


def _git(*args: str, cwd: Path | None = None, timeout: int = 900) -> str:
    """git against an untrusted remote: no prompts, no hooks, no local-file or ext transports, no user config."""
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(Path.home()), "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    safe = ["-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never"]
    r = subprocess.run(["git", *safe, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(f"git {args[0]}: {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout.strip()


def strip_escaping_symlinks(root: Path, log=print) -> list[str]:
    """Git can commit a symlink (mode 120000) pointing anywhere, including outside the repo or absolute on the
    host. Every later host-side read of the snapshot -- `file_index`, `read_files`, `triage_files`, the EVM/
    Solana/Aptos/Sui source collectors -- opens whatever path a file names and follows a symlink exactly like any
    other file, so an attacker's repo could ship, say, `sources/x.move` symlinked to `~/.ssh/id_rsa` or
    `~/.aws/credentials` and have its content read straight into the audit prompt sent to the LLM backend. Walk
    the tree by hand with `os.scandir`, checking `DirEntry.is_symlink()` (an `lstat`, never follows) before ever
    asking whether an entry is a directory -- `os.walk`'s own classification calls `is_dir()`, which DOES follow a
    symlink and raises on a loop even with `followlinks=False`, confirmed by hand. A symlinked directory is never
    descended into either way, so its contents can never be listed through it. Delete any symlink whose target
    resolves outside `root`, dangling ones included (pathlib's own `resolve()` does not raise for a missing
    target, only for a loop, so a dangling symlink to an outside path is still caught here). A genuine loop is
    left alone: it can never successfully dereference to real content for intrpt any more than for the repo's own
    attacker, so it is not a confidentiality risk, only a reader that must expect `OSError`/`RuntimeError` the
    same way it already must for a merely unreadable file. Call this right
    after a snapshot lands on disk, before any other code reads from it -- used by both `clone()` and
    `_copy_local()`'s directory branch, so this is the single choke point for every ecosystem and every later
    `sources.clone()` call (the `poc` modules' own upstream-HEAD clones included), not something each one must
    remember to call separately. Returns the escaping paths removed, relative to `root`, for the caller to warn
    about -- being silent here would hide that part of the repo was skipped, not analysed."""
    root_real = root.resolve()
    removed = []
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for entry in entries:
            p = Path(entry.path)
            if entry.is_symlink():  # DirEntry.is_symlink() is an lstat, never follows -- a loop is never reached
                try:
                    target = p.resolve()
                except (OSError, RuntimeError):  # a symlink loop (pathlib raises RuntimeError, not OSError, for
                    target = None                # one it detects itself) or dangling; nothing legitimate needs one
                if target is None or not target.is_relative_to(root_real):
                    removed.append(str(p.relative_to(root)))
                    p.unlink()
                continue  # never descend into a symlinked directory either way: os.walk's own is_dir() check
                          # (which DOES follow a symlink to classify it) is exactly what raises on a loop
            if entry.is_dir(follow_symlinks=False):
                stack.append(p)
    if removed:
        log(f"  removed {len(removed)} symlink(s) pointing outside the project, not analysed: {', '.join(removed[:5])}" + (", ..." if len(removed) > 5 else ""))
    return removed


def clone(url: str, dest: Path, commit: str | None = None, ref: str | None = None, log=print) -> str:
    """Shallow checkout of `commit` (or of `ref`, or of HEAD) with submodules; returns the commit sha."""
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    _git("init", "-q", cwd=dest)
    _git("fetch", "-q", "--depth", "1", "--", url, commit or ref or "HEAD", cwd=dest)  # `--`: a ref is never an option
    _git("-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD", cwd=dest)
    _git("submodule", "update", "--init", "--recursive", "--depth", "1", cwd=dest, timeout=1800)
    strip_escaping_symlinks(dest, log)
    return _git("rev-parse", "HEAD", cwd=dest)


def split_ref(url: str, ref: str, path: str) -> tuple[str, str]:
    """A URL does not say where a branch name ends and the folder starts (`tree/release/v5/contracts`): ask the remote
    which of the possible names exists. Unchanged when none does (a commit sha, or a wrong name: the fetch reports it)."""
    full = f"{ref}/{path}" if path else ref
    try:
        names = {line.split("refs/", 1)[1].split("/", 1)[1].removesuffix("^{}") for line in _git("ls-remote", "--heads", "--tags", url).splitlines()}
    except (RuntimeError, IndexError, OSError):
        return ref, path
    best = max((n for n in names if full == n or full.startswith(n + "/")), key=len, default="")
    return (best, full[len(best) + 1 :]) if best else (ref, path)


def remote_head(url: str) -> str | None:
    try:
        return _git("ls-remote", url, "HEAD").split()[0]
    except (RuntimeError, IndexError, OSError):
        return None


def commit_date(repo: Path) -> str:
    return _git("log", "-1", "--format=%cI", cwd=repo)


def _project_of(file: Path) -> Path:
    """The folder relative imports of a loose file may not leave: the enclosing project, else the file's parent folder."""
    for d in file.parents:
        if d == Path.home() or d.parent == d:
            break
        if any((d / m).exists() for m in (".git", "foundry.toml", "package.json")):
            return d
    return file.parent.parent if file.parent != Path.home() else file.parent


def _closure(start: Path) -> list[Path]:
    """A contract file plus the files it imports by relative path, never outside its project."""
    bound = _project_of(start)
    seen, queue = [], [start]
    while queue:
        p = queue.pop()
        if p in seen:
            continue
        seen.append(p)
        for imp in files.IMPORT.findall(p.read_text(errors="replace")):
            target = (p.parent / imp).resolve()
            if imp.startswith(".") and target.is_relative_to(bound) and target.is_file() and target.suffix in CONTRACT_SUFFIXES:
                queue.append(target)
    return seen


def _copy_local(source: Path, dest: Path) -> None:
    if source.is_dir() and workspace.HOME.resolve().is_relative_to(source):
        raise ValueError(f"{source} contains intrpt's own data folder {workspace.HOME}: fetch the project folder, or set INTRPT_HOME elsewhere")
    shutil.rmtree(dest, ignore_errors=True)
    if source.is_dir():
        # secrets and build outputs never enter the snapshot
        def ignore(directory: str, names: list[str]) -> list[str]:
            skip = {".git", "out", "cache"} if Path(directory).resolve() == source else {".git"}  # src/cache/*.sol must survive
            return [n for n in names if n in skip or n.startswith(".env")]

        shutil.copytree(source, dest, symlinks=True, ignore=ignore)
        strip_escaping_symlinks(dest)
        return
    closure = _closure(source)
    base = Path(os.path.commonpath([p.parent for p in closure]))
    for p in closure:
        target = dest / "src" / p.relative_to(base)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, target)


def project_root(repo: Path, hint: str = "") -> tuple[Path, bool]:
    """The Foundry project inside the snapshot: `hint` (the path of a URL), the root, or one level down (monorepos).
    Without any foundry.toml one is written. Returns (root, generated)."""
    base = repo / hint if hint and (repo / hint).resolve().is_relative_to(repo.resolve()) else repo
    base = base if base.is_dir() else repo
    for d in (base, repo):
        if (d / "foundry.toml").is_file():
            return d, False
    found = sorted(p.parent for p in repo.glob("*/foundry.toml") if not {"lib", "node_modules"} & set(p.parts))
    if found:
        return found[0], False
    if not any(p for s in CONTRACT_SUFFIXES for p in repo.rglob(f"*{s}") if "node_modules" not in p.parts):
        raise ValueError("no supported project found (Solidity/Vyper, Solana/Anchor, Aptos Move or Sui Move)")
    root = base if (base / "package.json").is_file() else repo
    src = next((n for n in ("contracts", "src") if (root / n).is_dir()), ".")
    profile = {"src": src, "libs": ["lib", "node_modules"]}
    if not (root / "package.json").is_file():
        profile["remappings"] = DEFAULT_REMAPPINGS
    (root / "foundry.toml").unlink(missing_ok=True)  # a dangling symlink would be written through
    (root / "foundry.toml").write_text(tomli_w.dumps({"profile": {"default": profile}}))
    return root, True


_HASHED_SUFFIXES = CONTRACT_SUFFIXES + (".rs", ".move", ".toml", ".lock")


def _tree_hash(repo: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(repo.rglob("*")):
        if p.suffix in _HASHED_SUFFIXES and p.is_file() and not p.is_symlink() and "target" not in p.relative_to(repo).parts:
            h.update(p.relative_to(repo).as_posix().encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


def fetch(ref: str, commit: str = "", note: str = "", log=print) -> dict:
    """Snapshot the code of `ref` into work/<slug>/repo and return the target metadata (not yet saved).

    Downloaded aside and swapped in only when complete: a failed re-fetch (no network, mistyped branch) must not
    destroy the snapshot the target already has."""
    info = parse(ref)
    repo = workspace.tdir(info["slug"]) / "repo"
    new = repo.with_name("repo.new")
    shutil.rmtree(new, ignore_errors=True)  # left by a killed run
    try:
        meta = _snapshot(ref, info, new, commit, note, log)
        shutil.rmtree(repo, ignore_errors=True)
        new.rename(repo)
        return meta
    finally:
        shutil.rmtree(new, ignore_errors=True)


def _snapshot(ref: str, info: dict, dest: Path, commit: str, note: str, log) -> dict:
    slug, kind = info["slug"], info["kind"]
    meta = {"slug": slug, "ref": info.get("path") if kind == "local" else ref, "kind": kind, "repo_url": None, "fetched_at": workspace.now()}
    notes = [note] if note else []
    hint = ""
    if kind == "chain":
        log(f"Downloading verified sources of {info['address']} (chain {info['chain_id']}) from Sourcify ...")
        details, proxy = chain.resolve(info["chain_id"], info["address"])
        meta["commit"] = chain.write_project(details, dest)
        meta |= {"chain_id": info["chain_id"], "address": info["address"], "proxy": proxy, "name": (details[0].get("compilation") or {}).get("name")}
        if proxy:
            log(f"  {proxy['type'] or 'proxy'}: following {len(proxy['implementations'])} implementation(s)")
            notes.append(f"The contract is deployed behind a proxy ({proxy['type']}): state lives in the proxy and is set up through initializers, not constructors.")
    elif kind == "github":
        if commit and not re.fullmatch(r"[0-9a-fA-F]{40}", commit):
            raise ValueError(f"--commit needs the full 40-character commit sha, not {commit!r}")
        branch, hint = info["ref"], info["path"]
        if branch and hint:
            branch, hint = split_ref(info["url"], branch, hint)
        log(f"Cloning {info['url']} ({'commit ' + commit if commit else branch or 'HEAD'}) ...")
        meta["commit"] = clone(info["url"], dest, commit or None, branch)
        meta["repo_url"] = info["url"]
        if hint and not (dest / hint).exists():  # would silently audit the whole repository instead
            raise ValueError(f"the repository has no {hint!r} at {commit or branch or 'HEAD'}")
        if hint.endswith(CONTRACT_SUFFIXES):
            notes.append(f"Focus the audit on {hint}.")
    else:
        log(f"Copying {info['path']} ...")
        _copy_local(Path(info["path"]), dest)
        meta["commit"] = _tree_hash(dest)
    # With a hint, try Move *before* EVM/Solana: `project_root`'s own EVM fallback (and solana.detect) scan the
    # *whole* repo, not just where the hint points -- in a monorepo with Solidity or Anchor code anywhere, a hint
    # aimed at an unrelated Move package would otherwise still be routed to EVM (confirmed by hand on two real
    # GitHub repos: MystenLabs/sui's `examples/move/basics` and circlefin/sui-cctp's `message_transmitter`, both
    # misrouted to a Solidity build elsewhere in the same repo before this check existed). Still require the
    # resolved Move package itself to hold no Solidity/Vyper/Anchor marker, in case project_root's own hint
    # resolution ever walked past the intended package.
    if hint and (found := _detect_move_package(dest, hint)) and _move_package_is_clean(found[1]):
        name, package = found
        if package != dest:
            notes.append(f"Focus the audit on the Move package at {package.relative_to(dest)}.")
        meta |= {"ecosystem": name, "root": ".", "package_hint": package.relative_to(dest).as_posix(), "generated_config": False, "notes": "\n".join(notes)}
        return meta
    evm_error_text = ""
    try:
        root, generated = project_root(dest, hint)
        forge.ensure_npm(root)  # once, in the snapshot: every later copy carries node_modules
        meta |= {"ecosystem": "evm", "root": root.relative_to(dest).as_posix(), "generated_config": generated, "notes": "\n".join(notes)}
        return meta
    except ValueError as evm_error:
        evm_error_text = str(evm_error)
    if solana.detect(dest):
        root = solana.project_root(dest, hint)
        meta |= {"ecosystem": "solana", "root": root.relative_to(dest).as_posix(), "generated_config": False, "notes": "\n".join(notes)}
        return meta
    if (found := _detect_move_package(dest, hint)) and _move_package_is_clean(found[1]):
        name, package = found
        if package != dest:
            notes.append(f"Focus the audit on the Move package at {package.relative_to(dest)}.")
        # root "." (the whole snapshot, not just the Move package): a `{ local = "../x" }` dependency needs to see
        # outside the package too, so aptos.py/sui.py mount and vendor the whole copy, not a truncated subtree.
        meta |= {"ecosystem": name, "root": ".", "package_hint": package.relative_to(dest).as_posix(), "generated_config": False, "notes": "\n".join(notes)}
        return meta
    raise ValueError(evm_error_text or "no supported project found (Foundry/Hardhat, Anchor/Solana, Aptos Move, or Sui Move)")


def _move_package_is_clean(package: Path) -> bool:
    """A Move package resolution is only trusted when nothing Solidity/Vyper or Anchor sits inside it too -- a
    hint that actually pointed at EVM/Solana code must never be misread as Move just because project_root's own
    hint-walk (up through ancestors) happened to land on a Move.toml somewhere above it."""
    if any(p for s in CONTRACT_SUFFIXES for p in package.rglob(f"*{s}")):
        return False
    return not any(package.rglob("Anchor.toml"))


def _detect_move_package(dest: Path, hint: str) -> tuple[str, Path] | None:
    """Which Move ecosystem (if any) `dest` is, and its package. With `hint`, try each ecosystem's own
    `project_root(dest, hint)` directly and take whichever one resolves (never `detect()`, which scans the *whole*
    repo and so would misfire in a monorepo holding both an Aptos and a Sui package -- `hint` must pick the
    ecosystem, not just the package inside the one `detect()` happens to find first). Without `hint`, `detect()`
    is the whole-repo scan, same order (Aptos before Sui) as before."""
    if hint:
        for mod, name in ((aptos, "aptos"), (sui, "sui")):
            try:
                return name, mod.project_root(dest, hint)
            except ValueError:
                continue
        return None
    if aptos.detect(dest):
        return "aptos", aptos.project_root(dest)
    if sui.detect(dest):
        return "sui", sui.project_root(dest)
    return None
