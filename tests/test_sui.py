"""Docker-gated: offline vendor/build of the sui_vault fixture pair through the real Dockerfile.sui sandbox, and a
real `sources.fetch`-level run (not just direct sui.py calls)."""

import shutil
import subprocess
from pathlib import Path

import pytest

from intrpt import aptos, sources, sui, workspace

docker = pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0, reason="Docker not running")

FIXTURES = Path(__file__).parent / "fixtures"


def test_detect_finds_a_sui_move_package():
    assert sui.detect(FIXTURES / "sui_vault")


def test_detect_rejects_an_aptos_move_package():
    assert not sui.detect(FIXTURES / "aptos_vault")


def test_project_root_with_hint_resolves_inside_a_monorepo(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "Move.toml").write_text('[package]\nname = "x"\nedition = "2024.beta"\n\n[addresses]\nx = "0x0"\n')
    (tmp_path / "pkg" / "sources").mkdir()
    (tmp_path / "pkg" / "sources" / "x.move").write_text("module x::x { use sui::object::UID; }\n")
    assert sui.project_root(tmp_path, "pkg/sources/x.move") == tmp_path / "pkg"


def test_project_root_with_no_hint_raises_when_nothing_matches(tmp_path):
    with pytest.raises(ValueError, match="no Sui Move.toml found"):
        sui.project_root(tmp_path)


def test_check_dependencies_rejects_an_argument_injection_attempt(tmp_path):
    (tmp_path / "Move.toml").write_text(
        '[package]\nname = "x"\n\n[addresses]\nx = "0x0"\n\n'
        '[dependencies]\nSui = { git = "--upload-pack=evil", rev = "mainnet" }\n'
    )
    with pytest.raises(sui.GeneratedCodeError, match="starts with '-'"):
        sui.check_dependencies(tmp_path, tmp_path)


def test_check_dependencies_rejects_an_external_resolver_entry(tmp_path):
    (tmp_path / "Move.toml").write_text(
        '[package]\nname = "x"\n\n[addresses]\nx = "0x0"\n\n'
        '[dependencies.evilpkg]\nr = { "evil" = "@example/evilpkg" }\n'
    )
    with pytest.raises(sui.GeneratedCodeError, match="external dependency resolver"):
        sui.check_dependencies(tmp_path, tmp_path)


def test_check_dependencies_rejects_a_resolver_in_a_transitive_local_dependency(tmp_path):
    """Not just the target's own Move.toml -- every manifest reachable through a `local = "../x"` dependency is
    checked too, including a nested one a dependency itself depends on."""
    (tmp_path / "pool").mkdir()
    (tmp_path / "pool" / "Move.toml").write_text(
        '[package]\nname = "pool"\n\n[addresses]\npool = "0x0"\n\n[dependencies.dep]\nlocal = "../dep"\n'
    )
    (tmp_path / "dep").mkdir()
    (tmp_path / "dep" / "Move.toml").write_text(
        '[package]\nname = "dep"\n\n[dependencies.evilpkg]\nr = { "evil" = "@example/evilpkg" }\n'
    )
    with pytest.raises(sui.GeneratedCodeError, match="external dependency resolver"):
        sui.check_dependencies(tmp_path / "pool", tmp_path)


def test_check_dependencies_does_not_let_a_dev_dependency_shadow_a_malicious_one(tmp_path):
    """A same-named entry in `[dev-dependencies]` must never hide a check on the one with the same key under
    `[dependencies]` -- an earlier version of this scope fix merged the two sections into one dict by name, which
    would have let exactly this happen."""
    (tmp_path / "Move.toml").write_text(
        '[package]\nname = "x"\n\n[addresses]\nx = "0x0"\n\n'
        '[dependencies]\nSui = { git = "--upload-pack=evil", rev = "mainnet" }\n\n'
        '[dev-dependencies]\nSui = { git = "https://example.com/benign.git", rev = "main" }\n'
    )
    with pytest.raises(sui.GeneratedCodeError, match="starts with '-'"):
        sui.check_dependencies(tmp_path, tmp_path)


def test_check_dependencies_ignores_a_resolver_in_an_unrelated_manifest(tmp_path):
    """The real gap this scoping fixes: a Move.toml sitting elsewhere in the fetched snapshot, not reachable from
    the target package through any `local` dependency (e.g. an unrelated Move compiler test fixture in a monorepo,
    the real shape found in `MystenLabs/sui` itself), must not fail a legitimate, unrelated package's build."""
    (tmp_path / "pool").mkdir()
    (tmp_path / "pool" / "Move.toml").write_text('[package]\nname = "pool"\n\n[addresses]\npool = "0x0"\n')
    (tmp_path / "unrelated").mkdir()
    (tmp_path / "unrelated" / "Move.toml").write_text(
        '[package]\nname = "other"\n\n[dependencies.evilpkg]\nr = { "evil" = "@example/evilpkg" }\n'
    )
    sui.check_dependencies(tmp_path / "pool", tmp_path)  # must not raise


def test_check_local_deps_reachable_passes_for_a_package_fully_inside_the_snapshot(tmp_path):
    (tmp_path / "pool").mkdir()
    (tmp_path / "pool" / "Move.toml").write_text(
        '[package]\nname = "pool"\n\n[addresses]\npool = "0x0"\n\n'
        '[dependencies.oracle]\nlocal = "../oracle"\n'
    )
    (tmp_path / "oracle").mkdir()
    (tmp_path / "oracle" / "Move.toml").write_text('[package]\nname = "oracle"\n\n[addresses]\noracle = "0x0"\n')
    sui.check_local_deps_reachable(tmp_path / "pool", tmp_path)  # must not raise


def test_check_local_deps_reachable_rejects_a_dependency_outside_the_fetched_repository(tmp_path):
    """Real shape: circlefin/sui-cctp's packages `local`-depend on a sibling `stablecoin-sui` repo two directories
    up, which intrpt never cloned (only one repo URL is fetched). Must fail with a clear, actionable message, not
    whatever confusing error `sui move build` would give deep inside the sandbox."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pool").mkdir()
    (repo / "pool" / "Move.toml").write_text(
        '[package]\nname = "pool"\n\n[addresses]\npool = "0x0"\n\n'
        '[dependencies.sui_extensions]\nlocal = "../../stablecoin-sui/packages/sui_extensions"\n'
    )
    with pytest.raises(sui.GeneratedCodeError, match="different git repository intrpt never cloned"):
        sui.check_local_deps_reachable(repo / "pool", repo)


def test_fix_reserved_addresses_rewrites_only_the_packages_own_reserved_name(tmp_path):
    """A real package can name its own address 0x1/0x2 (reserved under the pinned CLI for MoveStdlib/Sui
    themselves) -- confirmed by hand on circlefin/sui-cctp's message_transmitter. Rewritten to 0x0, and only for a
    name the package's own sources declare a module under -- never std/sui, even if listed with the same value."""
    pkg = tmp_path / "pkg"
    (pkg / "sources").mkdir(parents=True)
    pkg_toml = pkg / "Move.toml"
    pkg_toml.write_text(
        '[package]\nname = "x"\n\n[addresses]\nmessage_transmitter = "0x1"\nstd = "0x1"\nsui = "0x2"\n\n'
        "[dependencies.Sui]\ngit = \"https://github.com/MystenLabs/sui.git\"\n"
    )
    (pkg / "sources" / "x.move").write_text("module message_transmitter::x { }\n")
    rewritten = sui.fix_reserved_addresses(pkg)
    assert rewritten == ["message_transmitter"]
    text = pkg_toml.read_text()
    assert 'message_transmitter = "0x0"' in text
    assert 'std = "0x1"' in text and 'sui = "0x2"' in text  # never touched: no module declared under either


def test_fix_reserved_addresses_is_a_no_op_when_nothing_is_reserved(tmp_path):
    pkg = tmp_path / "pkg"
    (pkg / "sources").mkdir(parents=True)
    pkg_toml = pkg / "Move.toml"
    original = '[package]\nname = "x"\n\n[addresses]\nx = "0x1234"\n'
    pkg_toml.write_text(original)
    (pkg / "sources" / "x.move").write_text("module x::x { }\n")
    assert sui.fix_reserved_addresses(pkg) == []
    assert pkg_toml.read_text() == original


def test_clean_output_strips_ansi_codes():
    assert sui.clean_output("\x1b[1;31merror\x1b[0m: bad") == "error: bad"


def test_is_sui_detects_an_implicit_framework_alongside_an_unrelated_dependency(tmp_path):
    """Real packages often depend on something else (another local/third-party package) and still name no Sui
    framework entry of their own -- `_implicit_sui` must not give up just because `[dependencies]` isn't empty."""
    (tmp_path / "Move.toml").write_text(
        '[package]\nname = "x"\nedition = "2024.beta"\n\n[addresses]\nx = "0x0"\n\n'
        '[dependencies]\nSomeLib = { local = "../somelib" }\n'
    )
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text("module x::x { use sui::object::UID; }\n")
    assert aptos._implicit_sui(tmp_path / "Move.toml")
    assert sui.detect(tmp_path)


def test_detect_move_package_lets_a_hint_choose_the_ecosystem_in_a_mixed_monorepo(tmp_path):
    """A monorepo with both an Aptos and a Sui package: without a hint, whichever ecosystem `detect()` checks first
    (Aptos) wins a whole-repo scan -- with a hint pointing at the Sui package, it must not."""
    (tmp_path / "aptos_pkg" / "sources").mkdir(parents=True)
    (tmp_path / "aptos_pkg" / "Move.toml").write_text(
        '[package]\nname = "a"\n\n[addresses]\na = "0x100"\n\n'
        '[dependencies]\nAptosFramework = { git = "https://github.com/aptos-labs/aptos-framework.git", rev = "mainnet", subdir = "aptos-framework" }\n'
    )
    (tmp_path / "aptos_pkg" / "sources" / "a.move").write_text("module a::a {}\n")
    (tmp_path / "sui_pkg" / "sources").mkdir(parents=True)
    (tmp_path / "sui_pkg" / "Move.toml").write_text('[package]\nname = "s"\nedition = "2024.beta"\n\n[addresses]\ns = "0x0"\n')
    (tmp_path / "sui_pkg" / "sources" / "s.move").write_text("module s::s { use sui::object::UID; }\n")
    # no hint: a whole-repo scan finds the Aptos package first
    assert sources._detect_move_package(tmp_path, "")[0] == "aptos"
    # a hint pointing at the Sui package must not fall back to the repo-wide Aptos match
    name, package = sources._detect_move_package(tmp_path, "sui_pkg/sources/s.move")
    assert name == "sui"
    assert package == tmp_path / "sui_pkg"


@docker
def test_real_vendor_and_build_on_the_buggy_and_fixed_vault(tmp_path):
    for name in ("sui_vault", "sui_vault_fixed"):
        tmp = tmp_path / name
        work = sui.prepare_workdir(FIXTURES / name, tmp)
        package = sui.project_root(work)
        sui.vendor(work, package)
        assert sui.build(work, package) is None, f"{name} should compile clean"


@docker
def test_run_sui_path_blocks_a_resolver_binary_even_past_check_dependencies(tmp_path):
    """Proves the PATH layer itself (`_PATH`), not `check_dependencies`' static rejection -- calls `run_sui`
    directly with a manifest naming a plain-name external resolver, the same one `check_dependencies` would catch
    first in the real flow. A resolver name containing a path separator was tried by hand (see sui.py's
    `_find_resolver_entries` docstring) and found to be rejected by Sui's own manifest parser before this would
    even matter; this test is only for the plain-name case the restricted PATH is meant to stop."""
    (tmp_path / "Move.toml").write_text(
        '[package]\nname = "x"\n\n[addresses]\nx = "0x0"\n\n[dependencies.evilpkg]\nr = { "evil" = "@example/evilpkg" }\n'
    )
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text("module x::x {}\n")
    (tmp_path / sui.HOME_DIR).mkdir()
    r = sui.run_sui(tmp_path, ["sui", "move", "build", "--force", "--path", ".", "--build-env", sui.BUILD_ENV], True, 120)
    assert r.returncode != 0
    assert "External resolver `evil` not found" in sui.clean_output(r.stderr + r.stdout)


@docker
def test_fetch_a_sui_package_end_to_end(tmp_path, monkeypatch):
    """Real `sources.fetch`, not just direct sui.py calls -- `fetch` itself had never been run on Sui before."""
    monkeypatch.setattr(workspace, "HOME", tmp_path / "work")
    meta = sources.fetch(str(FIXTURES / "sui_vault"), log=lambda *a: None)
    assert meta["ecosystem"] == "sui"
    root = workspace.tdir(meta["slug"]) / "repo" / meta["root"]
    pf = sui.preflight(root, log=lambda *a: None, hint=meta.get("package_hint", ""))
    assert pf["ok"], pf["problems"]


def _mixed_repo(tmp_path, evm_shape):
    """A monorepo holding both a Sui package (`sui_pkg/`) and some EVM shape (`evm_shape`, one of "foundry",
    "loose", "anchor") elsewhere -- the exact layout that misrouted real GitHub fetches to EVM before fetch()
    tried Move first when a hint is given (see sources._detect_move_package/_move_package_is_clean)."""
    repo = tmp_path / "repo"
    (repo / "sui_pkg" / "sources").mkdir(parents=True)
    (repo / "sui_pkg" / "Move.toml").write_text('[package]\nname = "s"\nedition = "2024.beta"\n\n[addresses]\ns = "0x0"\n')
    (repo / "sui_pkg" / "sources" / "s.move").write_text("module s::s { use sui::object::UID; }\n")
    if evm_shape == "foundry":
        (repo / "evm" / "src").mkdir(parents=True)
        (repo / "evm" / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n")
        (repo / "evm" / "src" / "C.sol").write_text("contract C {}\n")
    elif evm_shape == "loose":
        (repo / "evm").mkdir(parents=True)
        (repo / "evm" / "C.sol").write_text("contract C {}\n")
    elif evm_shape == "anchor":
        (repo / "evm").mkdir(parents=True)
        (repo / "evm" / "Anchor.toml").write_text("[programs.localnet]\n")
    return repo


def _fake_clone(repo):
    def clone(url, dest, commit=None, ref=None):
        shutil.copytree(repo, dest)
        return "deadbeef"

    return clone


@pytest.mark.parametrize("evm_shape", ["foundry", "loose", "anchor"])
def test_fetch_routes_a_hinted_sui_package_past_unrelated_evm_or_anchor_code(tmp_path, monkeypatch, evm_shape):
    monkeypatch.setattr(workspace, "HOME", tmp_path / "work")
    repo = _mixed_repo(tmp_path, evm_shape)
    monkeypatch.setattr(sources, "clone", _fake_clone(repo))
    meta = sources.fetch("https://github.com/x/y/tree/main/sui_pkg/sources/s.move", log=lambda *a: None)
    assert meta["ecosystem"] == "sui"
    assert meta["package_hint"] == "sui_pkg"


def test_fetch_routes_a_hinted_evm_file_to_evm_in_the_same_mixed_repo(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, "HOME", tmp_path / "work")
    repo = _mixed_repo(tmp_path, "loose")
    monkeypatch.setattr(sources, "clone", _fake_clone(repo))
    meta = sources.fetch("https://github.com/x/y/tree/main/evm/C.sol", log=lambda *a: None)
    assert meta["ecosystem"] == "evm"
