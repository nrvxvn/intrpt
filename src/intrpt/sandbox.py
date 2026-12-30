"""Where untrusted code runs: a throwaway Docker container that sees only one working copy.

Two phases. `network=True` (forge build/install, npm install --ignore-scripts) only compiles and downloads: no code of the
target runs there. `network=False` (forge test) executes the target's code with no network at all. In both, the root
filesystem is read-only, all capabilities are dropped, no host secret or environment variable is passed in, and the only
writable host path is the working copy. The image is built locally from each ecosystem's own Dockerfile (evm/, solana/, aptos/, sui/).
"""

import hashlib
import os
import platform
import shutil
import subprocess
import uuid
from pathlib import Path

from intrpt import workspace

DOCKERFILE = Path(__file__).with_name("evm") / "Dockerfile"
SOLANA_DOCKERFILE = Path(__file__).with_name("solana") / "Dockerfile"
APTOS_DOCKERFILE = Path(__file__).with_name("aptos") / "Dockerfile"
SUI_DOCKERFILE = Path(__file__).with_name("sui") / "Dockerfile"
SVM_VOLUME = "intrpt-svm"  # solc downloads, filled in the network phase and read-only while code executes
MEMORY, CPUS, PIDS = "4g", "4", "512"  # ponytail: fixed limits; make them env vars if a big repo needs more


class SandboxError(RuntimeError):
    pass


def disabled() -> bool:
    """INTRPT_NO_SANDBOX=1: run on the host. Only for code you wrote yourself."""
    return bool(os.environ.get("INTRPT_NO_SANDBOX"))


_amd64 = False  # set on an ARM host when a contract needs a solc that only exists for x86_64


def switch_to_amd64() -> bool:
    """Run the rest of this process under x86_64 emulation. False if already there, or the host is not ARM.
    image_tag() folds `_amd64` into the tag, so the two architectures never share a cache entry."""
    global _amd64
    if _amd64 or platform.machine().lower() not in ("arm64", "aarch64"):
        return False
    _amd64 = True
    return True


def _platform() -> list[str]:
    return ["--platform", "linux/amd64"] if _amd64 else []


def image_tag(dockerfile: Path = DOCKERFILE) -> str:
    name = "intrpt-sandbox" if dockerfile == DOCKERFILE else f"intrpt-sandbox-{dockerfile.parent.name}"
    return f"{name}:" + hashlib.sha256(dockerfile.read_bytes()).hexdigest()[:12] + ("-amd64" if _amd64 else "")


_ready_tags: set[str] = set()


def require_docker() -> None:
    if not shutil.which("docker"):
        raise SandboxError("docker not found: install Docker (or OrbStack/Colima), it is required to run untrusted code")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=60).returncode != 0:
        raise SandboxError("the Docker daemon is not running: start it and retry")


def ensure_image(dockerfile: Path = DOCKERFILE, log=print) -> str:
    """Build the image on first use (and again whenever its Dockerfile changes)."""
    tag = image_tag(dockerfile)
    if tag in _ready_tags:
        return tag
    require_docker()
    if subprocess.run(["docker", "image", "inspect", tag], capture_output=True, timeout=60).returncode != 0:
        log(f"sandbox: building image {tag} (first run only, a few minutes) ...")
        r = subprocess.run(["docker", "build", *_platform(), "-t", tag, "-"], input=dockerfile.read_bytes(), capture_output=True, timeout=1800)
        if r.returncode != 0:
            raise SandboxError(f"docker build failed: {r.stderr.decode(errors='replace')[-1500:]}")
    _check_mount(tag)
    _ready_tags.add(tag)
    return tag


def _check_mount(tag: str) -> None:
    """A runtime that does not share the data folder mounts an empty directory: say so instead of failing inside forge."""
    probe = workspace.tempdir("mount-")
    try:
        (probe / "probe").touch()
        r = subprocess.run(["docker", "run", "--rm", "--network", "none", *_platform(), "-v", f"{probe.resolve()}:/probe:ro", tag, "test", "-f", "/probe/probe"], capture_output=True, timeout=300)
        if r.returncode != 0:
            raise SandboxError(f"Docker cannot see {workspace.HOME}: share that folder with your Docker runtime, or set INTRPT_HOME to a shared one")
    finally:
        shutil.rmtree(probe, ignore_errors=True)


def command(cmd: list[str], workdir: Path, network: bool, name: str, tag: str, extra_mounts: list[str] = (), container_path: str | None = None, workdir_ro: bool = False) -> list[str]:
    """`container_path`: mount `workdir` there instead of at its own (host-identical) path; `cmd` must then use that
    path. Needed for `workdir_ro` (see run()): some Docker Desktop/OrbStack setups serve a stale, pre-creation
    listing for a *read-only* bind mount at the same path a container just wrote through moments earlier, but not
    for one mounted at a different path (confirmed empirically; not explained by any documented caching rule)."""
    work = container_path or str(workdir.resolve())  # identity by default: forge output needs no translation
    user = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    labels = ["--label", "intrpt=1"] + (["--label", f"intrpt.target={t}"] if (t := workspace.target_of(workdir)) else [])
    svm = ["-v", f"{SVM_VOLUME}{'-amd64' if _amd64 else ''}:/home/intrpt/.svm" + ("" if network else ":ro")] if tag.startswith("intrpt-sandbox:") else []
    return [
        "docker", "run", "--rm", "--init", "--name", name, *labels, *_platform(),
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
        "--pids-limit", PIDS, "--memory", MEMORY, "--cpus", CPUS,
        "--network", "bridge" if network else "none", *user,
        "--tmpfs", "/tmp", "--tmpfs", "/home/intrpt:mode=1777,exec",
        *svm, *extra_mounts,
        "-v", f"{workdir.resolve()}:{work}" + (":ro" if workdir_ro else ""), "-w", work,
        tag, *cmd,
    ]  # fmt: skip


def purge() -> list[str]:
    """Remove every intrpt sandbox image (all ecosystems, both architectures) and the compiler-download volume
    (SVM_VOLUME) -- the shared environment itself, not any one target's data (that's `rm`/`rm --all`). Returns
    what was actually removed, for the caller to report; silently does nothing per-item that was already gone."""
    if not shutil.which("docker"):
        return []
    removed = []
    r = subprocess.run(["docker", "images", "--filter", "reference=intrpt-sandbox*", "--format", "{{.Repository}}:{{.Tag}}"], capture_output=True, text=True, timeout=30)
    for tag in r.stdout.split():
        if subprocess.run(["docker", "rmi", "-f", tag], capture_output=True, timeout=60).returncode == 0:
            removed.append(f"image {tag}")
    if subprocess.run(["docker", "volume", "inspect", SVM_VOLUME], capture_output=True, timeout=30).returncode == 0:
        if subprocess.run(["docker", "volume", "rm", "-f", SVM_VOLUME], capture_output=True, timeout=60).returncode == 0:
            removed.append(f"volume {SVM_VOLUME}")
    _ready_tags.clear()
    return removed


def cleanup(target: str) -> None:
    """Force-remove any container left over for `target` (crash, killed process): nothing should outlive a deleted target."""
    if not shutil.which("docker"):
        return
    r = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=intrpt.target={target}"], capture_output=True, text=True, timeout=30)
    if ids := r.stdout.split():
        subprocess.run(["docker", "rm", "-f", *ids], capture_output=True, timeout=60)


def cleanup_all(keep: set[str]) -> int:
    """Force-remove every intrpt container, also those with no target (a killed test run), except those of the `keep` targets."""
    if not shutil.which("docker"):
        return 0
    r = subprocess.run(["docker", "ps", "-a", "--filter", "label=intrpt=1", "--format", '{{.ID}} {{.Label "intrpt.target"}}'], capture_output=True, text=True, timeout=30)
    ids = [p[0] for line in r.stdout.splitlines() if (p := line.split()) and not (len(p) > 1 and p[1] in keep)]
    if ids:
        subprocess.run(["docker", "rm", "-f", *ids], capture_output=True, timeout=60)
    return len(ids)


def run(cmd: list[str], workdir: Path, network: bool = False, timeout: int = 1800, dockerfile: Path = DOCKERFILE, extra_mounts: list[str] = (), workdir_ro: bool = False) -> subprocess.CompletedProcess[str]:
    """`workdir_ro`: mount `workdir` read-only at a fixed container path (`/w`), not at its own path — see
    `command()`'s docstring for why. `cmd` must use `/w` for anything under `workdir` when this is set."""
    tag = ensure_image(dockerfile)
    name = f"intrpt-{uuid.uuid4().hex[:12]}"
    cmd_args = command(cmd, workdir, network, name, tag, extra_mounts, container_path="/w" if workdir_ro else None, workdir_ro=workdir_ro)
    try:
        return subprocess.run(cmd_args, capture_output=True, text=True, errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True, timeout=60)  # killing the client leaves the container running
        raise
