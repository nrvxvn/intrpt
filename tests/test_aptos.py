"""Docker-gated: offline vendor/build/test of the aptos_vault fixture pair through the real Dockerfile.aptos sandbox,
the two-compile privilege-separation check the whole aptos_harness design (not yet written) depends on, and a real
`sources.fetch`-level run (not just direct aptos.py calls)."""

import shutil
import subprocess
from pathlib import Path

import pytest

from intrpt import aptos, sources, workspace

docker = pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0, reason="Docker not running")

FIXTURES = Path(__file__).parent / "fixtures"

_PASS = "[ PASS    ] 0x100::exploit::test_steal"
_EXPLOIT = """
#[test_only]
module vault_addr::exploit {
    use std::signer;
    use aptos_framework::coin;
    use aptos_framework::aptos_coin::{Self, AptosCoin};
    use aptos_framework::aptos_account;
    use vault_addr::vault;

    #[test(admin = @vault_addr, victim = @0x200, attacker = @0x300, fw = @aptos_framework)]
    fun test_steal(admin: &signer, victim: &signer, attacker: &signer, fw: &signer) {
        let (burn_cap, mint_cap) = aptos_coin::initialize_for_test(fw);
        aptos_account::create_account(signer::address_of(victim));
        aptos_account::create_account(signer::address_of(attacker));
        vault::init(admin);
        aptos_coin::mint(fw, signer::address_of(victim), 1000);
        vault::deposit(victim, signer::address_of(admin), 500);
        vault::withdraw(attacker, signer::address_of(admin), 500);
        assert!(coin::balance<AptosCoin>(signer::address_of(attacker)) == 500, 1);
        coin::destroy_burn_cap(burn_cap);
        coin::destroy_mint_cap(mint_cap);
    }
}
"""


def test_detect_finds_an_aptos_move_package():
    assert aptos.detect(FIXTURES / "aptos_vault")


def test_detect_rejects_a_sui_move_package(tmp_path):
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[dependencies]\nSui = { git = "https://github.com/MystenLabs/sui.git" }\n')
    assert not aptos.detect(tmp_path)
    assert aptos.has_sui_package(tmp_path)


def test_is_aptos_does_not_misfire_on_a_bare_movestdlib_dependency(tmp_path):
    """MoveStdlib is common to every Move dialect, Sui included -- not an Aptos-specific signal by itself."""
    (tmp_path / "Move.toml").write_text(
        '[package]\nname = "x"\n\n[dependencies]\nMoveStdlib = { git = "https://github.com/some/fork.git" }\n'
    )
    assert not aptos.is_aptos(tmp_path / "Move.toml")


def test_has_sui_package_finds_a_sui_manifest_with_no_dependencies_entry(tmp_path):
    """A real Sui CLI feature, not a fabricated scenario: the compiler itself prints "[NOTE] Dependencies on Sui...
    are automatically added" (confirmed by hand) when `[dependencies]` names none. Two live production packages
    were fetched by hand through `intrpt fetch` itself (circlefin/sui-cctp's message_transmitter -- correctly
    routed to the Sui ecosystem past an unrelated `evm-cctp-contracts` Solidity folder elsewhere in the same repo,
    though its own build then failed: its `[addresses]` entry `message_transmitter = "0x1"` collides with
    MoveStdlib's reserved `0x1` under the pinned 1.86.1 CLI (confirmed by hand: `0x0` in a scratch copy compiles
    clean), a real intrpt compatibility gap for a fixed-address package, not an upstream issue, see ROADMAP;
    circlefin/stablecoin-sui's sui_extensions -- vendored and compiled clean). Both pinned Sui explicitly
    instead of using this implicit path, so is_sui() (not _implicit_sui) is what's confirmed against a real,
    found-in-the-wild third-party package so far. Decided from the package's own sources instead."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "vault"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "vault.move").write_text("module vault::vault {\n    use sui::object::UID;\n}\n")
    assert not aptos.detect(tmp_path)
    assert aptos.has_sui_package(tmp_path)


def test_implicit_sui_skips_a_vendored_sui_cache_directory_literally_named_dot_move(tmp_path):
    """Regression: a real crash the first live Sui `audit` run surfaced. `_implicit_sui`'s own `rglob("*.move")`
    is filtered by `aptos._SKIP_DIRS`, which only ever knew Aptos's own cache dir name (`.move_home`) -- called
    against an ALREADY-VENDORED Sui workdir (new in sui_audit.py's `_prepare`), it recursed into Sui's vendor cache
    (`.sui_home`) and `*.move` matched a directory literally named `.move` inside it (the git-clone cache root),
    crashing with `IsADirectoryError` on `.read_text()`. `_SKIP_DIRS` must also know Sui's cache dir name."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "vault"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "vault.move").write_text("module vault::vault {\n    use sui::object::UID;\n}\n")
    cache = tmp_path / ".sui_home" / ".move" / "git" / "somehash"
    cache.mkdir(parents=True)
    assert aptos.has_sui_package(tmp_path)  # must not raise IsADirectoryError


def test_has_sui_package_ignores_a_plain_manifest_with_no_framework_signal(tmp_path):
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\nx = "0x0"\n')
    assert not aptos.has_sui_package(tmp_path)


def test_check_dependencies_rejects_an_argument_injection_attempt(tmp_path):
    (tmp_path / "Move.toml").write_text(
        '[package]\nname = "x"\n\n[addresses]\nvault_addr = "0x100"\n\n'
        '[dependencies]\nAptosFramework = { git = "--upload-pack=evil", rev = "mainnet", subdir = "aptos-framework" }\n'
    )
    with pytest.raises(aptos.GeneratedCodeError, match="starts with '-'"):
        aptos.check_dependencies(tmp_path)


def test_placeholder_addresses_are_assigned_distinct_values(tmp_path):
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\nvault_addr = "_"\nother_addr = "_"\n')
    overrides = aptos.placeholder_addresses(tmp_path)
    assert overrides.keys() == {"vault_addr", "other_addr"}
    assert len(set(overrides.values())) == 2


def test_placeholder_addresses_walks_local_dependencies_transitively(tmp_path):
    """A monorepo split into sibling Move packages (e.g. Aave's `AavePool` locally depending on `AaveAcl`) needs
    every sibling's own `_` names resolved by the importing package too, not just the target's own."""
    (tmp_path / "pool").mkdir()
    (tmp_path / "pool" / "Move.toml").write_text(
        '[package]\nname = "Pool"\n\n[addresses]\naave_pool = "_"\n\n[dependencies.Acl]\nlocal = "../acl"\n'
    )
    (tmp_path / "acl").mkdir()
    (tmp_path / "acl" / "Move.toml").write_text(
        '[package]\nname = "Acl"\n\n[addresses]\naave_acl = "_"\n\n[dependencies.Config]\nlocal = "../config"\n'
    )
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "Move.toml").write_text('[package]\nname = "Config"\n\n[addresses]\naave_config = "0x9"\n')

    overrides = aptos.placeholder_addresses(tmp_path / "pool", tmp_path)

    assert overrides.keys() == {"aave_pool", "aave_acl"}  # aave_config already has a fixed value, left alone


def test_placeholder_addresses_does_not_walk_a_local_dependency_outside_the_project_copy(tmp_path):
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "pool").mkdir()
    (tmp_path / "project" / "pool" / "Move.toml").write_text(
        '[package]\nname = "Pool"\n\n[addresses]\naave_pool = "_"\n\n[dependencies.Outside]\nlocal = "../../outside"\n'
    )
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "Move.toml").write_text('[package]\nname = "Outside"\n\n[addresses]\nescaped = "_"\n')

    overrides = aptos.placeholder_addresses(tmp_path / "project" / "pool", tmp_path / "project")

    assert overrides.keys() == {"aave_pool"}  # "escaped" is outside the project copy, never followed


def test_placeholder_addresses_rejects_a_crafted_address_name(tmp_path):
    """A name must look like a Move identifier before it is joined into `--named-addresses`: one containing `,` or
    `=` could otherwise inject an unrelated address assignment or a stray CLI flag into that argument."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\n"a,b=0x1 --flag" = "_"\nnormal = "_"\n')
    overrides = aptos.placeholder_addresses(tmp_path)
    assert overrides.keys() == {"normal"}


@docker
def test_vendor_then_offline_build_on_the_buggy_vault(tmp_path):
    work = aptos.prepare_workdir(FIXTURES / "aptos_vault", tmp_path / "work")
    package = aptos.project_root(work)
    aptos.vendor(work, package)
    assert not list((work / aptos.HOME_DIR / ".move").glob("*/.git")), ".git must be stripped after vendor()"
    assert aptos.build(work, package) is None


@docker
def test_fixed_vault_also_builds_offline(tmp_path):
    work = aptos.prepare_workdir(FIXTURES / "aptos_vault_fixed", tmp_path / "work")
    package = aptos.project_root(work)
    aptos.vendor(work, package)
    assert aptos.build(work, package) is None


@docker
def test_exploit_passes_on_the_buggy_vault_and_aborts_on_the_fixed_one(tmp_path):
    """Not yet exercised through `aptos_harness.py` (doesn't exist): a committed exploit module, run through the
    real sandbox, standing in for the harness's own pass/fail check until it exists. Checks the exact `[ PASS ]`
    line for the expected test, not just a zero exit code: a file with zero tests discovered also exits 0."""
    buggy = aptos.prepare_workdir(FIXTURES / "aptos_vault", tmp_path / "buggy")
    buggy_pkg = aptos.project_root(buggy)
    (buggy_pkg / "sources" / "exploit.move").write_text(_EXPLOIT)
    aptos.vendor(buggy, buggy_pkg)
    r = aptos.test(buggy, buggy_pkg)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _PASS in r.stdout

    fixed = aptos.prepare_workdir(FIXTURES / "aptos_vault_fixed", tmp_path / "fixed")
    fixed_pkg = aptos.project_root(fixed)
    (fixed_pkg / "sources" / "exploit.move").write_text(_EXPLOIT)
    aptos.vendor(fixed, fixed_pkg)
    r = aptos.test(fixed, fixed_pkg)
    assert r.returncode != 0
    assert _PASS not in r.stdout


@docker
def test_non_test_only_attack_code_cannot_forge_a_signer(tmp_path):
    """The privilege-separation design `aptos_harness.py` will rely on: a plain (non-test-only) module cannot name
    a test-only item like `account::create_signer_for_test`, so an attack fragment can never mint a victim's
    signer -- only the one the (privileged, intrpt-written) test driver explicitly hands it. This closes the
    *signer* backdoor only, not a hidden `#[test(...)]` smuggled alongside it (see docs/ROADMAP.md)."""
    work = aptos.prepare_workdir(FIXTURES / "aptos_vault", tmp_path / "work")
    package = aptos.project_root(work)
    toml = (package / "Move.toml").read_text().replace('vault_addr = "0x100"', 'vault_addr = "0x100"\nattacker_addr = "0x300"')
    (package / "Move.toml").write_text(toml)
    (package / "sources" / "attack.move").write_text("""
module attacker_addr::attack {
    use aptos_framework::account;
    public fun run(_attacker: &signer, victim_addr: address) {
        let _forged = account::create_signer_for_test(victim_addr);
    }
}
""")
    aptos.vendor(work, package)  # does not raise: a real compile error is build()'s/test()'s to report
    error = aptos.build(work, package)
    assert error is not None
    assert "create_signer_for_test" in error


@docker
def test_fetch_end_to_end_on_the_buggy_and_fixed_vault(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, "HOME", tmp_path / "work")
    for name in ("aptos_vault", "aptos_vault_fixed"):
        meta = sources.fetch(str(FIXTURES / name), log=lambda *a: None)
        assert meta["ecosystem"] == "aptos"
        assert meta["root"] == "."
        pf = aptos.preflight(workspace.tdir(meta["slug"]) / "repo")
        assert pf["ok"], pf["problems"]


@docker
def test_fetch_detects_a_sui_package_as_sui_not_aptos(tmp_path, monkeypatch):
    """Sui is wired in now (test_sui.py has the real Sui-side coverage) -- this just confirms the Aptos/Sui
    detection boundary from the Aptos side: fetch must route a Sui package to "sui", never misfire as "aptos"."""
    monkeypatch.setattr(workspace, "HOME", tmp_path / "work")
    pkg = tmp_path / "sui_pkg"
    pkg.mkdir()
    (pkg / "Move.toml").write_text(
        '[package]\nname = "x"\nedition = "2024.beta"\n\n[addresses]\nx = "0x0"\n\n'
        '[dependencies]\nSui = { git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "framework/mainnet" }\n'
    )
    (pkg / "sources").mkdir()
    (pkg / "sources" / "x.move").write_text("module x::x {}\n")
    meta = sources.fetch(str(pkg), log=lambda *a: None)
    assert meta["ecosystem"] == "sui"


def test_fetch_gives_a_clear_error_for_no_supported_project(tmp_path, monkeypatch):
    """Exercises the evm_error_text fallback: an empty folder matches no ecosystem, so the EVM branch's own
    error (not an UnboundLocalError, the bug fixed this round) must surface."""
    monkeypatch.setattr(workspace, "HOME", tmp_path / "work")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match="no Solidity or Vyper source found"):
        sources.fetch(str(empty), log=lambda *a: None)
