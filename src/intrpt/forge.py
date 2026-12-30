"""Run forge on untrusted repos: a copy of the repo, a hardened foundry.toml, a container (sandbox.py).

Verified on forge 1.10.1: FOUNDRY_FFI / FOUNDRY_FS_PERMISSIONS env vars do NOT override the
values in the repo's foundry.toml, so the config file of the copy is rewritten instead.
"""

import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import tomli_w

from intrpt import sandbox

# Read access to the build artifacts only (`vm.getCode("out/X.sol/X.json")`: many repos deploy through it).
# Everything else stays unreadable and nothing is writable.
LOCKED = {"ffi": False, "fs_permissions": [{"access": "read", "path": "./out"}]}
FORGE_STD = "foundry-rs/forge-std@v1.17.0"
FORGE_STD_OLD = "foundry-rs/forge-std@v1.9.7"  # pragma >=0.6.2: for a project pinned below what FORGE_STD accepts
GEN_DIR = "intrpt"  # generated files live in <test dir>/intrpt/

# Cheatcodes/patterns generated code must never use (escape, network, env, state forging).
FORBIDDEN = re.compile(
    r"\bvm\.(ffi|createFork|createSelectFork|selectFork|rpc\w*|env\w*|setEnv|readFile\w*|readLine|writeFile\w*|"
    r"writeLine|removeFile|closeFile|copyFile|createDir|removeDir|readDir|fsMetadata|projectRoot|etch|store|"
    r"mockCall\w*|mockFunction|setNonce\w*|broadcast|startBroadcast|tryFfi)\b"
)

# Subcommands that only compile or fetch (no code of the repo runs: ffi is off) keep the network. Everything else, and
# above all `test`, runs with none.
NETWORK = {"build", "install"}


class GeneratedCodeError(ValueError):
    pass


def strip_comments(src: str) -> str:
    """Remove // and /* */ comments, leaving string literals untouched (a `//` inside "http://x" does not start a comment, so
    nothing can hide behind it)."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i : j + 1])
            i = j + 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check_generated(source: str) -> None:
    hits = sorted({m.group(0) for m in FORBIDDEN.finditer(strip_comments(source))})
    if hits:
        raise GeneratedCodeError(f"forbidden cheatcodes in generated code: {', '.join(hits)}")


def _load(toml_path: Path) -> dict:
    try:
        return tomllib.loads(toml_path.read_text())
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"the project's {toml_path.name} is not valid TOML: {e}") from e


def _dump(toml_path: Path, data: dict) -> None:
    toml_path.unlink()  # if it was a symlink, never write through it to a file outside the copy
    toml_path.write_text(tomli_w.dumps(data))


def harden_config(toml_path: Path) -> None:
    """Force LOCKED values into every profile (and drop them from the top level)."""
    data = _load(toml_path)
    for key in LOCKED:
        data.pop(key, None)
    profiles = data.setdefault("profile", {})
    profiles.setdefault("default", {})
    for profile in profiles.values():
        profile.update(LOCKED)
        # a compiler given as a path would execute a binary shipped by the repo during the build phase (which has network)
        for key in ("solc", "solc_version"):
            if key in profile and not re.fullmatch(r"\d+\.\d+\.\d+", str(profile[key])):
                profile.pop(key)
        profile.pop("vyper", None)
    _dump(toml_path, data)


VYPER_DEFAULT = {"3": "0.3.10", "4": "0.4.3"}  # for a range pragma such as ^0.4.0
_VY_PRAGMA = re.compile(r"^#\s*(?:pragma\s+version|@version)\s*([\^~<>=]*)\s*0\.(\d+)\.(\d+)", re.M)


def vyper_version(workdir: Path) -> str | None:
    """The compiler a project's Vyper sources ask for (first pragma found), None without Vyper sources."""
    sources = [p for p in sorted(workdir.rglob("*.vy")) if not p.is_symlink() and not {"lib", "node_modules"} & set(p.relative_to(workdir).parts)]
    if not sources:
        return None
    for p in sources:
        if m := _VY_PRAGMA.search(p.read_text(errors="replace")):
            operator, minor, patch = m[1], m[2], m[3]
            if minor not in VYPER_DEFAULT:
                raise RuntimeError(f"Vyper 0.{minor}.{patch} is not supported (0.3 and 0.4 only)")
            return f"0.{minor}.{patch}" if operator in ("", "==") else VYPER_DEFAULT[minor]
    return VYPER_DEFAULT["4"]


def _vyper_path(version: str) -> str:
    return f"/home/intrpt/.svm/vyper-{version}/bin/vyper"  # in the compiler volume: kept between runs, read-only during tests


def _set_vyper(workdir: Path) -> None:
    if sandbox.disabled() or not (version := vyper_version(workdir)):
        return
    path = workdir / "foundry.toml"
    data = _load(path)
    data["profile"]["default"]["vyper"] = {"path": _vyper_path(version)}
    _dump(path, data)


def ensure_vyper(workdir: Path) -> None:
    """Fetch phase (network): install the exact Vyper compiler from PyPI into the compiler volume."""
    if sandbox.disabled() or not (version := vyper_version(workdir)):
        return
    venv = _vyper_path(version).removesuffix("/bin/vyper")
    script = f"test -x {venv}/bin/vyper || (python -m venv {venv} && {venv}/bin/pip install -q --no-cache-dir vyper=={version})"
    r = _run(workdir.resolve(), ["sh", "-c", script], True, 900)  # `version` is digits and dots (_VY_PRAGMA)
    if r.returncode != 0:
        raise RuntimeError(f"cannot install vyper {version}: {(r.stderr or r.stdout)[-800:]}")


def prepare_workdir(repo: Path, workdir: Path) -> Path:
    """Copy the repo (without git metadata and top-level build outputs) and harden its config."""
    root = repo.resolve()

    def ignore(directory: str, names: list[str]) -> set[str]:
        skip = {".git"}
        if Path(directory).resolve() == root:
            skip |= {"out", "cache"}  # only the build dirs at the root; src/cache/*.sol must survive
        return skip & set(names)

    shutil.copytree(repo, workdir, symlinks=True, ignore=ignore)
    harden_config(workdir / "foundry.toml")
    _set_vyper(workdir)
    return workdir


def gen_dir(workdir: Path) -> Path:
    """Directory for generated files; refuses a test dir that resolves outside the workdir (symlinks)."""
    test = _load(workdir / "foundry.toml")["profile"]["default"].get("test", "test")
    root = workdir.resolve()
    path = (workdir / test / GEN_DIR).resolve()
    if not path.is_relative_to(root):
        raise GeneratedCodeError(f"test dir resolves outside the workdir: {path}")
    path.mkdir(parents=True, exist_ok=True)
    return path


def write_generated(workdir: Path, name: str, source: str) -> Path:
    check_generated(source)
    path = gen_dir(workdir) / name
    if path.is_symlink():
        path.unlink()
    path.write_text(source)
    return path


def safe_env() -> dict[str, str]:
    # Host mode only (INTRPT_NO_SANDBOX=1). HOME is needed for the solc cache; nothing else from the caller's env is passed on.
    return {"PATH": "/usr/bin:/bin", "HOME": str(Path.home())}


def forge_bin() -> str:
    return shutil.which("forge") or str(Path.home() / ".foundry" / "bin" / "forge")


def _run(workdir: Path, cmd: list[str], network: bool, timeout: int) -> subprocess.CompletedProcess[str]:
    if sandbox.disabled():
        if cmd[0] == "forge":
            cmd = [forge_bin(), *cmd[1:]]
        return subprocess.run(cmd, cwd=workdir, env=safe_env(), capture_output=True, text=True, timeout=timeout)
    return sandbox.run(cmd, workdir, network=network, timeout=timeout)


def run_forge(workdir: Path, *args: str, timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    # --root pins the project: without it forge uses the enclosing git repo root, i.e. another foundry.toml.
    # Absolute: a relative --root would be resolved against cwd (= workdir) a second time.
    root = workdir.resolve()
    return _run(root, ["forge", *args, "--root", str(root)], bool(args) and args[0] in NETWORK, timeout)


def _forge_std_for(workdir: Path) -> str:
    """The forge-std release the project's pinned compiler can build (v1.17 needs 0.8.13)."""
    profile = _load(workdir / "foundry.toml").get("profile", {}).get("default", {}) if (workdir / "foundry.toml").is_file() else {}
    pinned = str(profile.get("solc") or profile.get("solc_version") or "")
    old = re.fullmatch(r"\d+\.\d+\.\d+", pinned) and tuple(map(int, pinned.split("."))) < (0, 8, 13)
    return FORGE_STD_OLD if old else FORGE_STD


def ensure_forge_std(workdir: Path) -> None:
    """Fetch phase (network): install a pinned forge-std if the repo does not vendor one."""
    if not (workdir / "lib" / "forge-std" / "src" / "Test.sol").is_file():
        std = _forge_std_for(workdir)
        partial = workdir / "lib" / "forge-std"  # e.g. verified sources holding a few of its files: the install needs it gone
        if partial.is_symlink():
            partial.unlink()
        else:
            shutil.rmtree(partial, ignore_errors=True)
        r = run_forge(workdir, "install", std, "--no-git", "--shallow", timeout=600)
        if r.returncode != 0:
            raise RuntimeError(f"forge install {std} failed: {(r.stderr or r.stdout)[-1000:]}")
    # forge-std's own tests are never needed, but a project with `src = "."` compiles them: under via_ir they hit
    # Yul stack-too-deep, and they need a solc the project may not pin. Only the workdir copy is touched.
    shutil.rmtree(workdir / "lib" / "forge-std" / "test", ignore_errors=True)


def ensure_npm(workdir: Path) -> None:
    """Fetch phase: npm dependencies of Hardhat-style projects. Install scripts never run."""
    if not (workdir / "package.json").is_file() or (workdir / "node_modules").is_dir():
        return
    r = _run(workdir.resolve(), ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--legacy-peer-deps"], True, 900)
    if r.returncode != 0:
        raise RuntimeError(f"npm install failed: {(r.stderr or r.stdout)[-1000:]}")


def ensure_deps(workdir: Path) -> None:
    """Everything the fetch phase installs before a build."""
    ensure_forge_std(workdir)
    ensure_npm(workdir)
    ensure_vyper(workdir)


def build(workdir: Path) -> str | None:
    """Compile; return the error output (truncated) or None on success."""
    r = run_forge(workdir, "build")
    # old solc releases have no ARM build (e.g. 0.4.x): switch to x86_64 emulation and try again
    if r.returncode != 0 and "No compiler version exists" in r.stderr + r.stdout and not sandbox.disabled() and sandbox.switch_to_amd64():
        ensure_vyper(workdir)
        r = run_forge(workdir, "build")
    if r.returncode == 0:
        return None
    return (r.stderr + "\n" + r.stdout).strip()[-6000:]


def test_json(workdir: Path, *args: str, timeout: int = 1800) -> dict:
    """`forge test --json` restricted to the generated dir; the repo's own tests never run."""
    gen = gen_dir(workdir).relative_to(workdir.resolve())
    r = run_forge(workdir, "test", "--json", "--match-path", f"{gen}/*", *args, timeout=timeout)
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"forge test failed: {(r.stderr + r.stdout)[-3000:]}") from None
