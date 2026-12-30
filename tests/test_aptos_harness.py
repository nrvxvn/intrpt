"""Docker-gated: assemble and run a real exploit against the aptos_vault fixture pair through aptos/harness.py's
privilege-separated assembly (state+condition in a plain sibling module, attack compiled alongside them as a plain,
non-test-only module, setup alone in a #[test_only] driver), not just a hand-written test file. Also the bypass
attempts the design is meant to stop (a smuggled #[test], a SignerCapability stashed in S, a call from setup into
the attack module, a friend-only target function) -- each must be rejected or reported as ok=False."""

import shutil
import subprocess
from pathlib import Path

import pytest

from intrpt import aptos
from intrpt.aptos import harness as aptos_harness

docker = pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0, reason="Docker not running")

FIXTURES = Path(__file__).parent / "fixtures"

STATE = """struct S has copy, drop { vault: address }
public fun vault(s: &S): address { s.vault }
public fun new(vault: address): S { S { vault } }"""
SETUP = """
fun setup(admin: &signer, victim: &signer, fw: &signer): S {
    let (burn_cap, mint_cap) = aptos_framework::aptos_coin::initialize_for_test(fw);
    aptos_framework::aptos_account::create_account(std::signer::address_of(victim));
    aptos_framework::aptos_account::create_account(@0x999999);
    0x100::vault::init(admin);
    aptos_framework::aptos_coin::mint(fw, std::signer::address_of(victim), 1000);
    0x100::vault::deposit(victim, std::signer::address_of(admin), 500);
    aptos_framework::coin::destroy_burn_cap(burn_cap);
    aptos_framework::coin::destroy_mint_cap(mint_cap);
    intrpt_state::new(std::signer::address_of(admin))
}
"""
CONDITION = "public fun condition(_s: &S): bool { aptos_framework::coin::balance<aptos_framework::aptos_coin::AptosCoin>(@0x999999) == 0 }"
ATTACK = "public fun run(attacker: &signer, s: &S) { 0x100::vault::withdraw(attacker, intrpt_state::vault(s), 500); }"
PARTS = {"state": STATE, "setup": SETUP, "condition": CONDITION, "attack": ATTACK}


def _run(fixture, tmp_path, parts=PARTS):
    work = aptos.prepare_workdir(FIXTURES / fixture, tmp_path / "work")
    package = aptos.project_root(work)
    aptos.vendor(work, package)
    attacker_pkg = work / "intrpt_attacker"
    target_rel = str(package.relative_to(work)) or "."
    return aptos_harness.run_single(work, package, attacker_pkg, target_rel, parts)


@docker
def test_assembled_attack_passes_on_the_buggy_vault(tmp_path):
    ok, reason, trace, reached = _run("aptos_vault", tmp_path)
    assert ok, reason
    assert reached
    assert "exploit_test" in trace


@docker
def test_assembled_attack_is_rejected_by_the_fixed_vault(tmp_path):
    """The normal, expected outcome: the target's own owner check rejects the attack. `reached` stays true (setup
    and condition are sound), only `ok` is false -- not misread as "setup itself is broken"."""
    ok, reason, trace, reached = _run("aptos_vault_fixed", tmp_path)
    assert not ok
    assert reached
    assert "exploit_test" in trace


def test_check_generated_rejects_a_smuggled_test_attribute():
    parts = PARTS | {"attack": PARTS["attack"] + "\n#[test(victim = @0x200)] fun secret() {}"}
    with pytest.raises(aptos_harness.GeneratedCodeError):
        aptos_harness.check_generated(parts)


def test_check_generated_rejects_a_nested_module():
    parts = PARTS | {"attack": "module evil::m {}"}
    with pytest.raises(aptos_harness.GeneratedCodeError):
        aptos_harness.check_generated(parts)


def test_check_generated_rejects_a_friend_declaration():
    parts = PARTS | {"attack": PARTS["attack"] + "\nfriend 0x100::vault;"}
    with pytest.raises(aptos_harness.GeneratedCodeError):
        aptos_harness.check_generated(parts)


def test_check_generated_rejects_key_ability_in_state():
    parts = PARTS | {"state": "struct S has key, drop { vault: address }"}
    with pytest.raises(aptos_harness.GeneratedCodeError, match="key"):
        aptos_harness.check_generated(parts)


def test_check_generated_rejects_key_ability_in_condition():
    """state and condition share one module: a `key` struct smuggled from condition's own text is just as live a
    route to stash a SignerCapability as one smuggled from state's."""
    parts = PARTS | {"condition": "struct Evil has key { cap: u64 }\n" + CONDITION}
    with pytest.raises(aptos_harness.GeneratedCodeError, match="key"):
        aptos_harness.check_generated(parts)


def test_check_generated_rejects_setup_referencing_attack():
    parts = PARTS | {"setup": "fun setup(_a: &signer, _v: &signer, _fw: &signer): S { intrpt_attack::run(_a, &intrpt_state::new(@0x1)) }"}
    with pytest.raises(aptos_harness.GeneratedCodeError, match="attack module"):
        aptos_harness.check_generated(parts)


def test_check_generated_accepts_plain_code():
    aptos_harness.check_generated(PARTS)


def test_check_generated_rejects_setup_minting_a_signer_at_the_attacker_address():
    parts = PARTS | {"setup": "fun setup(_a: &signer, _v: &signer, _fw: &signer): S { let s = aptos_framework::account::create_signer_for_test(@0x999999); intrpt_state::new(@0x999999) }"}
    with pytest.raises(aptos_harness.GeneratedCodeError, match="attacker's own address"):
        aptos_harness.check_generated(parts)


def test_check_generated_accepts_minting_a_signer_for_a_victim_and_a_plain_account_for_the_attacker():
    """The rejection must bind to the attacker's own literal address, not fire on any `_for_test` call anywhere
    near the digits '999999': a legitimate setup mints a second victim via `create_account_for_test` and still
    creates the attacker's own (unprivileged, plain) account so it can later hold a coin balance."""
    parts = PARTS | {"setup": "fun setup(_a: &signer, _v: &signer, _fw: &signer): S { aptos_framework::account::create_account_for_test(@0x201); aptos_framework::aptos_account::create_account(@0x999999); intrpt_state::new(@0x1) }"}
    aptos_harness.check_generated(parts)


@docker
def test_state_accepts_a_legitimate_extra_copyable_field(tmp_path):
    parts = PARTS | {
        "state": """struct S has copy, drop { vault: address, extra: std::option::Option<u64> }
public fun vault(s: &S): address { s.vault }
public fun new(vault: address): S { S { vault, extra: std::option::none() } }""",
    }
    ok, reason, trace, reached = _run("aptos_vault", tmp_path, parts)
    assert ok, reason


@docker
def test_state_rejects_a_stashed_signer_capability(tmp_path):
    """S is forced (an explicit `copy s` in the driver) to really use its declared `copy` ability: a
    SignerCapability (store-only in Aptos, never copy) cannot be smuggled through a field of S -- it fails to
    compile at all, since `has copy` on S requires every field's type to have `copy` too."""
    parts = PARTS | {
        "state": """struct S has copy, drop { vault: address, cap: aptos_framework::account::SignerCapability }
public fun vault(s: &S): address { s.vault }""",
        "setup": "fun setup(_a: &signer, _v: &signer, _fw: &signer): S { abort 0 }",  # never runs: rejected at compile
    }
    ok, reason, trace, reached = _run("aptos_vault", tmp_path, parts)
    assert not ok
    assert "copy" in reason.lower()


@docker
def test_attack_cannot_call_a_friend_only_function(tmp_path):
    """A target function declared `public(friend)` must be unreachable from a separate attack package, the same as
    a real external caller: proven against a small standalone fixture, not the vault -- it needs no real
    AptosFramework feature, only the dependency so aptos.detect() recognizes it as Aptos, not Sui."""
    src = tmp_path / "friend_target"
    (src / "sources").mkdir(parents=True)
    (src / "Move.toml").write_text(
        '[package]\nname = "friendtarget"\nversion = "0.0.1"\n\n[addresses]\ntarget_addr = "0x100"\n\n'
        '[dependencies]\nAptosFramework = { git = "https://github.com/aptos-labs/aptos-framework.git", '
        'rev = "4f0d278f806da6d7006f98f43a66f774f07e4d37", subdir = "aptos-framework" }\n'
    )
    (src / "sources" / "t.move").write_text("""
module target_addr::t {
    friend target_addr::helper;
    public(friend) fun secret(): u64 { 42 }
}
module target_addr::helper {}
""")
    tiny = {
        "state": "struct S has copy, drop { dummy: bool }\npublic fun new(): S { S { dummy: true } }",
        "setup": "fun setup(_admin: &signer, _victim: &signer, _fw: &signer): S { intrpt_state::new() }",
        "condition": "public fun condition(_s: &S): bool { true }",
        "attack": "public fun run(_a: &signer, _s: &S) { let _x = target_addr::t::secret(); }",
    }
    ok, reason, trace, reached = _run_dir(src, tmp_path, tiny)
    assert not ok
    assert any(w in reason.lower() for w in ("secret", "friend", "private"))


@docker
def test_attack_cannot_call_a_package_only_function(tmp_path):
    """Same guarantee as the friend test above, for `public(package)` (Move 2's package-visibility modifier): a
    separate attack package is not "the same package" as the target, so it must be refused just like `friend`."""
    src = tmp_path / "package_target"
    (src / "sources").mkdir(parents=True)
    (src / "Move.toml").write_text(
        '[package]\nname = "packagetarget"\nversion = "0.0.1"\n\n[addresses]\ntarget_addr = "0x100"\n\n'
        '[dependencies]\nAptosFramework = { git = "https://github.com/aptos-labs/aptos-framework.git", '
        'rev = "4f0d278f806da6d7006f98f43a66f774f07e4d37", subdir = "aptos-framework" }\n'
    )
    (src / "sources" / "t.move").write_text("""
module target_addr::t {
    public(package) fun secret(): u64 { 42 }
}
""")
    tiny = {
        "state": "struct S has copy, drop { dummy: bool }\npublic fun new(): S { S { dummy: true } }",
        "setup": "fun setup(_admin: &signer, _victim: &signer, _fw: &signer): S { intrpt_state::new() }",
        "condition": "public fun condition(_s: &S): bool { true }",
        "attack": "public fun run(_a: &signer, _s: &S) { let _x = target_addr::t::secret(); }",
    }
    ok, reason, trace, reached = _run_dir(src, tmp_path, tiny)
    assert not ok
    assert any(w in reason.lower() for w in ("secret", "package", "private"))


def _init_module_pkg(tmp_path):
    src = tmp_path / "init_target"
    (src / "sources").mkdir(parents=True)
    (src / "Move.toml").write_text(
        '[package]\nname = "inittarget"\nversion = "0.0.1"\n\n[addresses]\ntarget_addr = "0x100"\n\n'
        '[dependencies]\nAptosFramework = { git = "https://github.com/aptos-labs/aptos-framework.git", '
        'rev = "4f0d278f806da6d7006f98f43a66f774f07e4d37", subdir = "aptos-framework" }\n'
    )
    (src / "sources" / "t.move").write_text("""
module target_addr::t {
    use std::signer;
    struct Marker has key { v: u64 }
    fun init_module(s: &signer) { move_to(s, Marker { v: 7 }); }
    public fun has_marker(a: address): bool { exists<Marker>(a) }
}
""")
    return src


@docker
def test_inject_init_module_wrappers_finds_and_writes_a_callable_wrapper(tmp_path):
    """`init_module` is otherwise uncallable from a Move unit test (private, and the runtime calls it only once, at
    real deployment): the injected `#[test_only]` wrapper, called from `setup`, must make it reachable, and the
    attack must actually observe its effect through the condition."""
    src = _init_module_pkg(tmp_path)
    work = aptos.prepare_workdir(src, tmp_path / "work")
    package = aptos.project_root(work)
    names = aptos_harness.inject_init_module_wrappers(package)
    assert names == ["target_addr::t::intrpt_init_module"]
    aptos.vendor(work, package)
    parts = {
        "state": "struct S has copy, drop { dummy: bool }\npublic fun new(): S { S { dummy: true } }",
        "setup": "fun setup(admin: &signer, _victim: &signer, _fw: &signer): S { target_addr::t::intrpt_init_module(admin); intrpt_state::new() }",
        "condition": "public fun condition(_s: &S): bool { target_addr::t::has_marker(@0x100) }",
        "attack": "public fun run(_a: &signer, _s: &S) {}",
    }
    attacker_pkg = work / "intrpt_attacker"
    target_rel = str(package.relative_to(work)) or "."
    ok, reason, trace, reached = aptos_harness.run_single(work, package, attacker_pkg, target_rel, parts)
    # baseline_test must reach `condition() == true` right after setup (the marker exists once init_module ran);
    # a no-op attack then leaves it true, so `exploit_test` itself correctly fails -- `reached` alone proves setup's
    # call to the wrapper actually worked.
    assert reached
    assert not ok  # a no-op attack can never break `condition`; this test only proves reachability, not a bug


@docker
def test_inject_init_module_wrappers_is_a_no_op_without_one(tmp_path):
    src = tmp_path / "no_init"
    (src / "sources").mkdir(parents=True)
    (src / "Move.toml").write_text(
        '[package]\nname = "noinit"\nversion = "0.0.1"\n\n[addresses]\ntarget_addr = "0x100"\n\n'
        '[dependencies]\nAptosFramework = { git = "https://github.com/aptos-labs/aptos-framework.git", '
        'rev = "4f0d278f806da6d7006f98f43a66f774f07e4d37", subdir = "aptos-framework" }\n'
    )
    (src / "sources" / "t.move").write_text("module target_addr::t { public fun x(): u64 { 1 } }\n")
    work = aptos.prepare_workdir(src, tmp_path / "work")
    package = aptos.project_root(work)
    assert aptos_harness.inject_init_module_wrappers(package) == []
    assert "intrpt_init_module" not in (package / "sources" / "t.move").read_text()


@docker
def test_rewrite_private_entry_as_public_lets_attack_call_it(tmp_path):
    """The real spike for the private/friend/package `entry fun` gap: a real caller can send ANY `entry fun` as a
    transaction regardless of visibility, so making one visibly `public` in the working copy (never the user's
    original) must let a separate `attack` package reach it, proving this is a real, working fix and not just a
    tag in `file_index`."""
    src = tmp_path / "priv_entry_target"
    (src / "sources").mkdir(parents=True)
    (src / "Move.toml").write_text(
        '[package]\nname = "pt"\nversion = "0.0.1"\n\n[addresses]\ntarget_addr = "0x100"\n\n'
        '[dependencies]\nAptosFramework = { git = "https://github.com/aptos-labs/aptos-framework.git", '
        'rev = "4f0d278f806da6d7006f98f43a66f774f07e4d37", subdir = "aptos-framework" }\n'
    )
    (src / "sources" / "t.move").write_text("""
module target_addr::t {
    use std::signer;
    struct Marker has key { v: u64 }
    entry fun priv_entry(s: &signer) { move_to(s, Marker { v: 1 }); }
    public fun has_marker(a: address): bool { exists<Marker>(a) }
}
""")
    work = aptos.prepare_workdir(src, tmp_path / "work")
    package = aptos.project_root(work)
    names = aptos_harness.rewrite_private_entry_as_public(package)
    assert names == ["target_addr::t::priv_entry"]
    assert "public entry fun priv_entry" in (package / "sources" / "t.move").read_text()
    aptos.vendor(work, package)
    parts = {
        "state": "struct S has copy, drop { dummy: bool }\npublic fun new(): S { S { dummy: true } }",
        "setup": "fun setup(_admin: &signer, _victim: &signer, _fw: &signer): S { intrpt_state::new() }",
        "condition": "public fun condition(_s: &S): bool { !target_addr::t::has_marker(@0x999999) }",
        "attack": "public fun run(a: &signer, _s: &S) { target_addr::t::priv_entry(a); }",
    }
    attacker_pkg = work / "intrpt_attacker"
    target_rel = str(package.relative_to(work)) or "."
    ok, reason, trace, reached = aptos_harness.run_single(work, package, attacker_pkg, target_rel, parts)
    assert reached, reason  # the call reached the attack body and compiled -- the gap this spike closes
    assert ok, reason  # true right after setup (no marker yet), false right after the rewritten entry fun runs


@docker
def test_rewrite_private_entry_as_public_skips_a_randomness_function(tmp_path):
    """A `#[randomness]` entry function must stay private: Aptos requires it, specifically to stop a transaction
    composing it with code that could see the result before committing -- making it callable from a separate
    package here would test a shape the real protocol forbids, not a real vulnerability."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\na = "0x100"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module a::x {\n    #[randomness]\n    entry fun lucky(_s: &signer) {}\n}\n"
    )
    names = aptos_harness.rewrite_private_entry_as_public(tmp_path)
    assert names == []
    assert "public entry fun lucky" not in (tmp_path / "sources" / "x.move").read_text()


def test_rewrite_private_entry_as_public_handles_friend_package_and_sibling_packages(tmp_path):
    """No-Docker, pure text check: `public(friend)`/`public(package)` entry functions are both rewritten, a bare
    already-`public entry fun` is left alone, and a sibling package reached via `local = "../dep"` is covered too."""
    main = tmp_path / "main"
    dep = tmp_path / "dep"
    (main / "sources").mkdir(parents=True)
    (dep / "sources").mkdir(parents=True)
    (main / "Move.toml").write_text('[package]\nname = "main"\n\n[addresses]\nm = "0x100"\n\n[dependencies]\nDep = { local = "../dep" }\n')
    (dep / "Move.toml").write_text('[package]\nname = "dep"\n\n[addresses]\nd = "0x200"\n')
    (main / "sources" / "m.move").write_text(
        "module m::x {\n    public(friend) entry fun friend_entry() {}\n    public entry fun already_public() {}\n}\n"
    )
    (dep / "sources" / "d.move").write_text("module d::y {\n    public(package) entry fun pkg_entry() {}\n}\n")
    names = aptos_harness.rewrite_private_entry_as_public(main, tmp_path)
    assert set(names) == {"m::x::friend_entry", "d::y::pkg_entry"}
    assert "public entry fun friend_entry" in (main / "sources" / "m.move").read_text()
    assert "public entry fun already_public" in (main / "sources" / "m.move").read_text()
    assert (main / "sources" / "m.move").read_text().count("public entry fun already_public") == 1
    assert "public entry fun pkg_entry" in (dep / "sources" / "d.move").read_text()


def test_rewrite_private_entry_as_public_does_not_leak_a_neighbours_randomness_attribute(tmp_path):
    """`#[randomness]` must guard only the function it is directly attached to -- a PRIOR function carrying it
    (and its closing `}`) must never block rewriting the NEXT, unmarked private entry function just because it
    falls within a fixed-size lookback window."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\na = "0x100"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module a::x {\n"
        "    #[randomness]\n"
        "    entry fun lucky(_s: &signer) {}\n"
        "    entry fun ordinary(_s: &signer) {}\n"
        "}\n"
    )
    names = aptos_harness.rewrite_private_entry_as_public(tmp_path)
    assert names == ["a::x::ordinary"]
    text = (tmp_path / "sources" / "x.move").read_text()
    assert "public entry fun lucky" not in text
    assert "public entry fun ordinary" in text


@docker
def test_attack_cannot_call_the_injected_init_module_wrapper(tmp_path):
    """The wrapper is `#[test_only]`: `attack` (compiled plain, non-test) must never be able to reach it, the same
    compile-mode split that already keeps every other test-only item out of `attack`."""
    src = _init_module_pkg(tmp_path)
    work = aptos.prepare_workdir(src, tmp_path / "work")
    package = aptos.project_root(work)
    aptos_harness.inject_init_module_wrappers(package)
    aptos.vendor(work, package)
    parts = {
        "state": "struct S has copy, drop { dummy: bool }\npublic fun new(): S { S { dummy: true } }",
        "setup": "fun setup(_admin: &signer, _victim: &signer, _fw: &signer): S { intrpt_state::new() }",
        "condition": "public fun condition(_s: &S): bool { true }",
        "attack": "public fun run(a: &signer, _s: &S) { target_addr::t::intrpt_init_module(a); }",
    }
    attacker_pkg = work / "intrpt_attacker"
    target_rel = str(package.relative_to(work)) or "."
    ok, reason, trace, reached = aptos_harness.run_single(work, package, attacker_pkg, target_rel, parts)
    assert not ok and not reached
    assert any(w in reason.lower() for w in ("not found", "unbound", "no function"))


def test_admin_address_resolves_a_placeholder_alongside_an_already_resolved_address(tmp_path):
    """A common real-world shape: the deployer address is `_` (assigned at publish time), but the package also
    names a second, fixed address with no module of its own (e.g. a known oracle or framework alias it only
    references, never declares) -- the only module in the whole package is the deployer's own."""
    (tmp_path / "sources").mkdir()
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\nvault_addr = "_"\nother_addr = "0x7"\n')
    (tmp_path / "sources" / "vault.move").write_text("module vault_addr::vault { public fun f() {} }\n")
    resolved = {"other_addr": "0x7"} | aptos.placeholder_addresses(tmp_path)
    assert aptos_harness.admin_address(tmp_path, resolved) == resolved["vault_addr"]


def test_admin_address_raises_when_it_cannot_tell_which_address_is_the_deployer(tmp_path):
    (tmp_path / "sources").mkdir()
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\na_addr = "0x1"\nb_addr = "0x2"\n')
    (tmp_path / "sources" / "x.move").write_text("module unrelated_addr::x { public fun f() {} }\n")
    with pytest.raises(aptos_harness.GeneratedCodeError, match="cannot tell which"):
        aptos_harness.admin_address(tmp_path, {"a_addr": "0x1", "b_addr": "0x2"})


@docker
def test_run_single_resolves_a_placeholder_deployer_address(tmp_path):
    """The harness end to end (not just admin_address in isolation) on a package whose deployer address is `_`,
    alongside a second, fixed, unrelated address -- the common real-world shape placeholder_addresses()/
    admin_address() must cooperate on."""
    src = tmp_path / "vault_src"
    shutil.copytree(FIXTURES / "aptos_vault", src)
    toml = src / "Move.toml"
    text = toml.read_text()
    assert 'vault_addr = "0x100"' in text
    toml.write_text(text.replace('vault_addr = "0x100"', 'vault_addr = "_"\nunrelated_addr = "0x7"'))

    work = aptos.prepare_workdir(src, tmp_path / "work")
    package = aptos.project_root(work)
    aptos.vendor(work, package)
    deployer = aptos_harness.admin_address(package, {"unrelated_addr": "0x7"} | aptos.placeholder_addresses(package))
    parts = PARTS | {
        "setup": SETUP.replace("0x100::", f"{deployer}::"),
        "attack": ATTACK.replace("0x100::", f"{deployer}::"),
    }
    ok, reason, trace, reached = aptos_harness.run_single(work, package, work / "intrpt_attacker", str(package.relative_to(work)) or ".", parts)
    assert ok, reason
    assert reached


@docker
def test_run_single_reaches_across_a_local_sibling_package(tmp_path):
    """A monorepo split into sibling Move packages (`pool` locally depending on `oracle`, both with `_`-placeholder
    deployer addresses -- Aave's own shape, confirmed by hand against the real repo) needs the attack to call into
    BOTH packages, since the bug is in `oracle` (no access control on `set_price`) but only observable through
    `pool` (an emergency-withdraw gate that trusts whatever price `oracle` reports). Neither package shows the bug
    alone -- this is the attack a single-package harness run could never construct."""
    work = aptos.prepare_workdir(FIXTURES / "aptos_cross_pkg_vault", tmp_path / "work")
    package = aptos.project_root(work, "pool")
    aptos.vendor(work, package)
    resolved, pool_hex = aptos_harness.resolve_admin(package, work)
    oracle_hex = resolved["oracle_addr"]

    state = (
        "struct S has copy, drop { pool: address, oracle: address }\n"
        "public fun pool(s: &S): address { s.pool }\n"
        "public fun oracle(s: &S): address { s.oracle }\n"
        "public fun new(pool: address, oracle: address): S { S { pool, oracle } }"
    )
    setup = f"""
fun setup(admin: &signer, victim: &signer, fw: &signer): S {{
    let (burn_cap, mint_cap) = aptos_framework::aptos_coin::initialize_for_test(fw);
    aptos_framework::aptos_account::create_account(std::signer::address_of(victim));
    aptos_framework::aptos_account::create_account(@0x999999);
    let oracle_admin = aptos_framework::account::create_signer_for_test(@{oracle_hex});
    {oracle_hex}::oracle::init(&oracle_admin);
    {pool_hex}::pool::init(admin, @{oracle_hex});
    aptos_framework::aptos_coin::mint(fw, std::signer::address_of(admin), 1000);
    {pool_hex}::pool::deposit(admin, std::signer::address_of(admin), 500);
    aptos_framework::coin::destroy_burn_cap(burn_cap);
    aptos_framework::coin::destroy_mint_cap(mint_cap);
    intrpt_state::new(@{pool_hex}, @{oracle_hex})
}}
"""
    condition = f"public fun condition(s: &S): bool {{ {pool_hex}::pool::reserve_balance(pool(s)) >= 500 }}"
    attack = f"""public fun run(attacker: &signer, s: &S) {{
    {oracle_hex}::oracle::set_price(attacker, intrpt_state::oracle(s), 9999);
    {pool_hex}::pool::emergency_withdraw(attacker, intrpt_state::pool(s));
}}"""
    parts = {"state": state, "setup": setup, "condition": condition, "attack": attack}
    ok, reason, trace, reached = aptos_harness.run_single(work, package, work / "intrpt_attacker", "pool", parts)
    assert ok, reason
    assert reached


@docker
def test_run_single_rejects_the_same_attack_on_the_fixed_cross_package_pair(tmp_path):
    """The twin of the test above: `oracle::set_price` now checks the caller is its own admin, so the attacker can
    no longer move the price at all -- same attack text, condition never flips."""
    work = aptos.prepare_workdir(FIXTURES / "aptos_cross_pkg_vault_fixed", tmp_path / "work")
    package = aptos.project_root(work, "pool")
    aptos.vendor(work, package)
    resolved, pool_hex = aptos_harness.resolve_admin(package, work)
    oracle_hex = resolved["oracle_addr"]

    state = (
        "struct S has copy, drop { pool: address, oracle: address }\n"
        "public fun pool(s: &S): address { s.pool }\n"
        "public fun oracle(s: &S): address { s.oracle }\n"
        "public fun new(pool: address, oracle: address): S { S { pool, oracle } }"
    )
    setup = f"""
fun setup(admin: &signer, victim: &signer, fw: &signer): S {{
    let (burn_cap, mint_cap) = aptos_framework::aptos_coin::initialize_for_test(fw);
    aptos_framework::aptos_account::create_account(std::signer::address_of(victim));
    aptos_framework::aptos_account::create_account(@0x999999);
    let oracle_admin = aptos_framework::account::create_signer_for_test(@{oracle_hex});
    {oracle_hex}::oracle::init(&oracle_admin);
    {pool_hex}::pool::init(admin, @{oracle_hex});
    aptos_framework::aptos_coin::mint(fw, std::signer::address_of(admin), 1000);
    {pool_hex}::pool::deposit(admin, std::signer::address_of(admin), 500);
    aptos_framework::coin::destroy_burn_cap(burn_cap);
    aptos_framework::coin::destroy_mint_cap(mint_cap);
    intrpt_state::new(@{pool_hex}, @{oracle_hex})
}}
"""
    condition = f"public fun condition(s: &S): bool {{ {pool_hex}::pool::reserve_balance(pool(s)) >= 500 }}"
    attack = f"""public fun run(attacker: &signer, s: &S) {{
    {oracle_hex}::oracle::set_price(attacker, intrpt_state::oracle(s), 9999);
    {pool_hex}::pool::emergency_withdraw(attacker, intrpt_state::pool(s));
}}"""
    parts = {"state": state, "setup": setup, "condition": condition, "attack": attack}
    ok, reason, trace, reached = aptos_harness.run_single(work, package, work / "intrpt_attacker", "pool", parts)
    assert not ok
    assert reached  # the attack ran (it compiled and got to call oracle::set_price), it just aborted there


def _run_dir(src, tmp_path, parts):
    work = aptos.prepare_workdir(src, tmp_path / "work2")
    package = aptos.project_root(work)
    aptos.vendor(work, package)
    attacker_pkg = work / "intrpt_attacker"
    target_rel = str(package.relative_to(work)) or "."
    return aptos_harness.run_single(work, package, attacker_pkg, target_rel, parts)
