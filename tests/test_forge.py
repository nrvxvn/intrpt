import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

from intrpt import sandbox
from intrpt.evm import forge
from intrpt.evm.forge import LOCKED, harden_config, prepare_workdir, run_forge

docker = pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0, reason="Docker not running")

HOSTILE_TOML = """\
ffi = true
[profile.default]
src = "src"
ffi = true
fs_permissions = [{ access = "read-write", path = "/" }]

[profile.ci]
fs_permissions = [{ access = "read", path = "/" }]

[fmt]
line_length = 120
"""

# Self-contained (no forge-std): raw cheatcode interface at the standard HEVM address.
ESCAPE_TEST = """\
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

interface Vm {
    function ffi(string[] calldata) external returns (bytes memory);
    function readFile(string calldata) external view returns (string memory);
    function writeFile(string calldata, string calldata) external;
    function envString(string calldata) external view returns (string memory);
}

contract EscapeTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function test_ffi() public {
        string[] memory cmd = new string[](1);
        cmd[0] = "true";
        vm.ffi(cmd);
    }

    function test_read() public view {
        vm.readFile("/etc/hosts");
    }

    function test_write() public {
        vm.writeFile("PWNED_PATH", "x");
    }

    function test_env() public view {
        vm.envString("INTRPT_TEST_SECRET");
    }

    /// forge-config: default.ffi = true
    function test_inline_ffi() public {
        string[] memory cmd = new string[](1);
        cmd[0] = "true";
        vm.ffi(cmd);
    }
}
"""


def test_harden_config_locks_every_profile(tmp_path):
    path = tmp_path / "foundry.toml"
    path.write_text(HOSTILE_TOML)
    harden_config(path)
    data = tomllib.loads(path.read_text())
    assert "ffi" not in data
    for name in ("default", "ci"):
        assert {k: data["profile"][name][k] for k in LOCKED} == LOCKED
    assert data["profile"]["default"]["src"] == "src"
    assert data["fmt"] == {"line_length": 120}


def test_harden_config_does_not_write_through_symlink(tmp_path):
    outside = tmp_path / "outside.toml"
    outside.write_text(HOSTILE_TOML)
    link = tmp_path / "foundry.toml"
    link.symlink_to(outside)
    harden_config(link)
    assert outside.read_text() == HOSTILE_TOML
    assert not link.is_symlink()


def _hostile_repo(root: Path, pwned: Path) -> Path:
    (root / "test").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "foundry.toml").write_text(HOSTILE_TOML)
    (root / "test" / "Escape.t.sol").write_text(ESCAPE_TEST.replace("PWNED_PATH", str(pwned)))
    (root / "src" / "cache").mkdir(parents=True)
    (root / "src" / "cache" / "PriceCache.sol").write_text("// SPDX-License-Identifier: UNLICENSED\npragma solidity ^0.8.13;\n")
    (root / "out").mkdir()
    return root


def test_prepare_workdir_copies_and_hardens(tmp_path):
    repo = _hostile_repo(tmp_path / "repo", tmp_path / "pwned.txt")
    work = prepare_workdir(repo, tmp_path / "work")
    assert (work / "test" / "Escape.t.sol").is_file()
    assert not (work / ".git").exists()
    assert not (work / "out").exists()
    assert (work / "src" / "cache" / "PriceCache.sol").is_file()
    assert tomllib.loads((repo / "foundry.toml").read_text())["profile"]["default"]["ffi"] is True  # repo untouched
    assert tomllib.loads((work / "foundry.toml").read_text())["profile"]["default"]["ffi"] is False


@docker
def test_run_forge_blocks_escape_cheatcodes(tmp_path, monkeypatch):
    monkeypatch.setenv("INTRPT_TEST_SECRET", "leak")
    pwned = tmp_path / "pwned.txt"
    monkeypatch.chdir(tmp_path)  # a relative workdir must work
    work = prepare_workdir(_hostile_repo(Path("repo"), pwned), Path("work"))

    result = run_forge(work, "test")
    out = result.stdout + result.stderr

    assert result.returncode != 0
    assert "FFI is disabled" in out
    assert "FFI is disabled; add the `--ffi` flag to allow tests to call external commands] test_inline_ffi()" in out
    assert "is not allowed to be accessed for read operations" in out
    assert "is not allowed to be accessed for write operations" in out
    assert 'environment variable "INTRPT_TEST_SECRET" not found' in out
    assert "[PASS]" not in out
    assert not pwned.exists()


NET_TEST = """\
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

interface Vm {
    function createFork(string calldata) external returns (uint256);
    function rpcUrl(string calldata) external view returns (string memory);
}

contract NetTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function test_fork() public {
        vm.createFork("http://127.0.0.1:PORT");
    }
}
"""


def _net_repo(root: Path, port: int) -> Path:
    (root / "test").mkdir(parents=True)
    (root / "src").mkdir()
    (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    (root / "test" / "Net.t.sol").write_text(NET_TEST.replace("PORT", str(port)))
    return root


def _count_connections(tmp_path, fn):
    import socket
    import threading

    srv = socket.socket()
    srv.bind(("0.0.0.0", 0))  # on Linux the container reaches the host through the gateway, not loopback
    srv.listen(5)
    srv.settimeout(0.5)
    hits, stop = [], threading.Event()

    def accept():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                hits.append(1)
                c.close()
            except OSError:
                pass

    th = threading.Thread(target=accept, daemon=True)
    th.start()
    try:
        fn(srv.getsockname()[1])
    finally:
        stop.set()
        th.join(2)
        srv.close()
    return len(hits)


@docker
def test_tests_run_without_network(tmp_path):
    """A hostile test that forks towards a server on the host must not reach it: `forge test` runs with --network none."""
    work = prepare_workdir(_net_repo(tmp_path / "repo", 1), tmp_path / "work")
    assert run_forge(work, "build").returncode == 0  # fetch phase: fills the compiler volume

    def attempt(port, network):
        (work / "test" / "Net.t.sol").write_text(NET_TEST.replace("127.0.0.1:PORT", f"host.docker.internal:{port}"))
        cmd = sandbox.command(["forge", "test", "--root", str(work.resolve())], work, network, f"intrpt-test-{port}-{network}", sandbox.ensure_image())
        cmd[2:2] = ["--add-host", "host.docker.internal:host-gateway"]
        subprocess.run(cmd, capture_output=True, timeout=600)

    assert _count_connections(tmp_path, lambda p: attempt(p, False)) == 0
    assert _count_connections(tmp_path, lambda p: attempt(p, True)) >= 1  # control: with a network it does connect


@docker
def test_container_sees_only_the_workdir(tmp_path, monkeypatch):
    monkeypatch.setenv("INTRPT_TEST_SECRET", "leak")
    work = tmp_path / "work"
    work.mkdir()
    (tmp_path / "outside.txt").write_text("secret")
    r = sandbox.run(["sh", "-c", f"echo x > ok.txt; cat {tmp_path}/outside.txt; ls {Path.home()}/.ssh; echo x > /etc/probe; env"], work)
    assert (work / "ok.txt").exists()
    assert "secret" not in r.stdout and "leak" not in r.stdout
    assert "Read-only file system" in r.stderr and f"{Path.home()}/.ssh" in r.stderr


def test_fs_permissions_allow_only_out_reads():
    assert LOCKED["fs_permissions"] == [{"access": "read", "path": "./out"}]  # nothing writable, nothing else readable


def test_compiler_paths_from_the_repo_are_dropped(tmp_path):
    path = tmp_path / "foundry.toml"
    path.write_text('[profile.default]\nsolc = "./evil"\n[profile.default.vyper]\npath = "./evil"\n[profile.ci]\nsolc_version = "0.8.24"\n')
    harden_config(path)
    profiles = tomllib.loads(path.read_text())["profile"]
    assert "solc" not in profiles["default"] and "vyper" not in profiles["default"] and profiles["ci"]["solc_version"] == "0.8.24"


def test_strip_comments_keeps_code_and_strings():
    from intrpt.evm import forge

    assert "etch" not in forge.strip_comments("a(); // vm.etch here\n/* vm.etch */ b();")
    s = 'string u = "http://x"; vm.etch(a, b);'
    assert "vm.etch" in forge.strip_comments(s)  # `//` inside a string does not hide what follows
    forge.check_generated("// no vm.etch in this file\nuint a;")
    with __import__("pytest").raises(forge.GeneratedCodeError):
        forge.check_generated('string u = "http://x"; vm.etch(a, b);')


@pytest.mark.parametrize("solc, std", [("0.8.4", forge.FORGE_STD_OLD), ("0.8.13", forge.FORGE_STD), (None, forge.FORGE_STD)])
def test_forge_std_matches_the_pinned_compiler(tmp_path, solc, std):
    (tmp_path / "foundry.toml").write_text(f'[profile.default]\nsolc = "{solc}"\n' if solc else "[profile.default]\n")
    assert forge._forge_std_for(tmp_path) == std
