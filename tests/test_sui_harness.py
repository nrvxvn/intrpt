"""Docker-gated: assemble and run a real exploit against the sui_vault fixture pair through sui/harness.py's
privilege-separated assembly (logic+attack in plain, non-test-only modules; setup alone in a #[test_only] driver,
which also carries the generated `extend module` init wrapper(s), called automatically before setup runs), not
just a hand-written test file. Also the bypass attempts the design is meant to stop (a decoy shared object, a
public(package) call, a test-only mint, a direct call to a generated init wrapper, an address constructed in
state or setup) -- each must be rejected or reported as ok=False, never a false positive."""

import shutil
import subprocess
from pathlib import Path

import pytest

from intrpt import sui
from intrpt.sui import harness as sui_harness

docker = pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0, reason="Docker not running")

FIXTURES = Path(__file__).parent / "fixtures"

SETUP = """    public fun setup(scenario: &mut test_scenario::Scenario, admin: address, victim: address) {
        test_scenario::next_tx(scenario, admin);
        let mut v = test_scenario::take_shared<Vault>(scenario);
        let ctx = test_scenario::ctx(scenario);
        let c = coin::mint_for_testing<SUI>(1000, ctx);
        vault::deposit(&mut v, c);
        test_scenario::return_shared(v);
    }"""
CONDITION = """    public fun condition(v: &Vault, admin: address, victim: address, attacker: address, attacker_sui: u64): bool {
        vault::vault_balance(v) > 0
    }"""
ATTACK = """    public fun run(v: &mut Vault, budget: coin::Coin<SUI>, ctx: &mut TxContext) {
        let bal = vault::vault_balance(v);
        let stolen = vault::withdraw(v, bal, ctx);
        transfer::public_transfer(stolen, ctx.sender());
        transfer::public_transfer(budget, ctx.sender());
    }"""
PARTS = {"inputs": ["vault::Vault"], "state": "", "setup": SETUP, "condition": CONDITION, "attack": ATTACK}


def _run(fixture_dir, tmp_path, parts=PARTS, target_rel="."):
    work = sui.prepare_workdir(fixture_dir, tmp_path / "work")
    package = sui.project_root(work)
    attacker_pkg = work / "intrpt_attacker"
    sui_harness.prepare(work, package, attacker_pkg, target_rel)
    return sui_harness.run_single(work, package, attacker_pkg, target_rel, parts)


@docker
def test_assembled_attack_passes_on_the_buggy_vault(tmp_path):
    ok, reason, trace, reached, warnings = _run(FIXTURES / "sui_vault", tmp_path)
    assert ok, reason
    assert reached
    assert "exploit_test" in trace
    assert not warnings


@docker
def test_assembled_attack_is_rejected_by_the_fixed_vault(tmp_path):
    """The normal, expected outcome: the target's own owner check rejects the attack. `reached` stays true (setup
    and condition are sound), only `ok` is false -- not misread as "setup itself is broken"."""
    ok, reason, trace, reached, warnings = _run(FIXTURES / "sui_vault_fixed", tmp_path)
    assert not ok
    assert reached
    assert "exploit_test" in reason


@docker
def test_decoy_shared_object_does_not_create_a_false_positive(tmp_path):
    """test_scenario::take_shared<T> returns the *most recently shared* object of a type, not "the one setup
    created" (confirmed by hand against the vendored framework source). An attack that shares a second, empty
    decoy Vault and never touches the real one must still fail -- the driver pins the real object's ID right
    after setup and never re-discovers it."""
    pkg_dir = tmp_path / "decoy_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text('[package]\nname = "vault"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    (pkg_dir / "sources" / "vault.move").write_text((FIXTURES / "sui_vault" / "sources" / "vault.move").read_text().replace(
        "    public fun deposit(v: &mut Vault, c: Coin<SUI>) {",
        "    public fun create(ctx: &mut TxContext) {\n"
        "        let v = Vault { id: object::new(ctx), owner: ctx.sender(), balance: balance::zero() };\n"
        "        transfer::share_object(v);\n"
        "    }\n\n"
        "    public fun deposit(v: &mut Vault, c: Coin<SUI>) {",
    ))
    decoy_attack = """    public fun run(v: &mut Vault, budget: coin::Coin<SUI>, ctx: &mut TxContext) {
        vault::create(ctx);
        transfer::public_transfer(budget, ctx.sender());
    }"""
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=PARTS | {"attack": decoy_attack})
    assert not ok, "false positive: the harness was fooled by the decoy shared object"
    assert reached


@docker
def test_false_positive_via_a_setup_computed_address_is_rejected_statically(tmp_path):
    """The real false positive found by an advisor review: an address built in `state` (ordinary data, nothing
    test-only) and only *used* from `setup` -- an earlier version that scanned only `setup`'s own text for a
    hardcoded literal missed this entirely, and the attacker became the fixed vault's owner."""
    bad_state = "    public fun who(): address { @0xA77AC4 }"
    bad_setup = """    public fun setup(scenario: &mut test_scenario::Scenario, admin: address, victim: address) {
        test_scenario::next_tx(scenario, intrpt_logic::who());
        let mut v = test_scenario::take_shared<Vault>(scenario);
        let ctx = test_scenario::ctx(scenario);
        let c = coin::mint_for_testing<SUI>(1000, ctx);
        vault::deposit(&mut v, c);
        test_scenario::return_shared(v);
    }"""
    with pytest.raises(sui_harness.GeneratedCodeError, match="construct an address"):
        sui_harness.check_generated(PARTS | {"state": bad_state, "setup": bad_setup})


@docker
def test_a_regex_bypassing_address_construction_still_does_not_create_a_false_positive(tmp_path):
    """The static scan over `_ADDR_CONSTRUCT` cannot enumerate every way to build an address (an aliased import,
    e.g. `use sui::address as a; a::from_u256(...)`, never contains the literal text `address::` the regex looks
    for). The real, structural defence is that the attacker's own address is random per `run_single` call, never a
    fixed constant an attacker-controlled fragment could guess -- confirmed here on a target with no `init` at all
    (the object is created by a public `create`, called from `setup` itself, closing the other half of the same
    concern: the auto-run `init` path is not the only way an object gets created)."""
    pkg_dir = tmp_path / "create_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text('[package]\nname = "vault"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    src = (FIXTURES / "sui_vault_fixed" / "sources" / "vault.move").read_text().replace(
        "    fun init(ctx: &mut TxContext) {\n"
        "        let v = Vault { id: object::new(ctx), owner: ctx.sender(), balance: balance::zero() };\n"
        "        transfer::share_object(v);\n"
        "    }",
        "    public fun create(ctx: &mut TxContext) {\n"
        "        let v = Vault { id: object::new(ctx), owner: ctx.sender(), balance: balance::zero() };\n"
        "        transfer::share_object(v);\n"
        "    }",
    )
    assert "fun init(" not in src
    (pkg_dir / "sources" / "vault.move").write_text(src)
    bypass_state = """    use sui::address as a;
    public fun who(): address { a::from_u256(0xA77AC4) }"""
    bypass_setup = """    public fun setup(scenario: &mut test_scenario::Scenario, admin: address, victim: address) {
        vault::create(test_scenario::ctx(scenario));
        test_scenario::next_tx(scenario, intrpt_logic::who());
        test_scenario::next_tx(scenario, admin);
        let mut v = test_scenario::take_shared<Vault>(scenario);
        let ctx = test_scenario::ctx(scenario);
        let c = coin::mint_for_testing<SUI>(1000, ctx);
        vault::deposit(&mut v, c);
        test_scenario::return_shared(v);
    }"""
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=PARTS | {"state": bypass_state, "setup": bypass_setup})
    assert not ok, "false positive: a regex-bypassing address construction let the attacker become the fixed vault's owner"
    assert reached


@docker
def test_build_gate_rejects_a_public_package_call_across_packages(tmp_path):
    pkg_dir = tmp_path / "pkgvis_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text('[package]\nname = "vault"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    (pkg_dir / "sources" / "vault.move").write_text((FIXTURES / "sui_vault" / "sources" / "vault.move").read_text().replace(
        "    public fun withdraw(v: &mut Vault, amount: u64, ctx: &mut TxContext): Coin<SUI> {\n"
        "        coin::from_balance(balance::split(&mut v.balance, amount), ctx)\n"
        "    }",
        "    public(package) fun internal_withdraw(v: &mut Vault, amount: u64, ctx: &mut TxContext): Coin<SUI> {\n"
        "        coin::from_balance(balance::split(&mut v.balance, amount), ctx)\n"
        "    }\n\n"
        "    public fun withdraw(v: &mut Vault, amount: u64, ctx: &mut TxContext): Coin<SUI> {\n"
        "        internal_withdraw(v, amount, ctx)\n"
        "    }",
    ))
    attack = """    public fun run(v: &mut Vault, budget: coin::Coin<SUI>, ctx: &mut TxContext) {
        let stolen = vault::internal_withdraw(v, 0, ctx);
        transfer::public_transfer(stolen, ctx.sender());
        transfer::public_transfer(budget, ctx.sender());
    }"""
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=PARTS | {"attack": attack})
    assert not ok and not reached
    assert "restricted visibility" in reason or "EC04001" in reason


@docker
def test_build_gate_rejects_a_test_only_mint(tmp_path):
    attack = """    public fun run(v: &mut Vault, budget: coin::Coin<SUI>, ctx: &mut TxContext) {
        let free = coin::mint_for_testing<SUI>(1000, ctx);
        transfer::public_transfer(free, ctx.sender());
        transfer::public_transfer(budget, ctx.sender());
    }"""
    ok, reason, trace, reached, warnings = _run(FIXTURES / "sui_vault", tmp_path, parts=PARTS | {"attack": attack})
    assert not ok and not reached


@docker
def test_build_gate_rejects_a_direct_call_to_the_generated_init_wrapper(tmp_path):
    attack = """    public fun run(v: &mut Vault, budget: coin::Coin<SUI>, ctx: &mut TxContext) {
        vault::intrpt_init(ctx);
        transfer::public_transfer(budget, ctx.sender());
    }"""
    ok, reason, trace, reached, warnings = _run(FIXTURES / "sui_vault", tmp_path, parts=PARTS | {"attack": attack})
    assert not ok and not reached


def test_static_scan_rejects_an_address_literal_in_setup():
    bad_setup = SETUP.replace("test_scenario::next_tx(scenario, admin);", "test_scenario::next_tx(scenario, @0xA77AC4);")
    with pytest.raises(sui_harness.GeneratedCodeError, match="construct an address"):
        sui_harness.check_generated(PARTS | {"setup": bad_setup})


def test_static_scan_rejects_a_decimal_address_literal():
    bad_setup = SETUP.replace("test_scenario::next_tx(scenario, admin);", "test_scenario::next_tx(scenario, @12345);")
    with pytest.raises(sui_harness.GeneratedCodeError, match="construct an address"):
        sui_harness.check_generated(PARTS | {"setup": bad_setup})


def test_static_scan_rejects_the_bpstar_comment_bypass():
    """Comments are scanned, never stripped first: code hidden between /* and */ still compiles, so stripping
    comments before the scan would let a forbidden construct (an attribute, here) slip past undetected."""
    bad_setup = SETUP.replace("vault::deposit", "/* */#[test]\n        vault::deposit")
    with pytest.raises(sui_harness.GeneratedCodeError):
        sui_harness.check_generated(PARTS | {"setup": bad_setup})


@docker
def test_init_works_with_a_one_time_witness(tmp_path):
    pkg_dir = tmp_path / "otw_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text('[package]\nname = "vault"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    src = (FIXTURES / "sui_vault" / "sources" / "vault.move").read_text()
    src = src.replace(
        "    public struct Vault has key {",
        "    public struct VAULT has drop {}\n\n    public struct Vault has key {",
    ).replace("fun init(ctx: &mut TxContext) {", "fun init(otw: VAULT, ctx: &mut TxContext) {")
    (pkg_dir / "sources" / "vault.move").write_text(src)
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=PARTS)
    assert ok, reason
    assert reached


@docker
def test_init_works_with_a_legacy_edition_target(tmp_path):
    pkg_dir = tmp_path / "legacy_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text('[package]\nname = "vault"\n\n[addresses]\nvault = "0x0"\n')
    (pkg_dir / "sources" / "vault.move").write_text("""module vault::vault {
    use sui::object::{Self, UID};
    use sui::tx_context::{Self, TxContext};
    use sui::transfer;
    use sui::coin::{Self, Coin};
    use sui::sui::SUI;
    use sui::balance::{Self, Balance};

    struct Vault has key {
        id: UID,
        owner: address,
        balance: Balance<SUI>,
    }

    fun init(ctx: &mut TxContext) {
        let v = Vault { id: object::new(ctx), owner: tx_context::sender(ctx), balance: balance::zero() };
        transfer::share_object(v);
    }

    public fun deposit(v: &mut Vault, c: Coin<SUI>) {
        balance::join(&mut v.balance, coin::into_balance(c));
    }

    public fun withdraw(v: &mut Vault, amount: u64, ctx: &mut TxContext): Coin<SUI> {
        coin::from_balance(balance::split(&mut v.balance, amount), ctx)
    }

    public fun vault_balance(v: &Vault): u64 { balance::value(&v.balance) }
}
""")
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=PARTS)
    assert ok, reason
    assert reached


@docker
def test_zero_inits_is_not_an_error(tmp_path):
    """A target whose shared object is created some other way than `init` (e.g. a public `create`) is normal, not
    an error -- the driver must just skip calling any init wrapper."""
    pkg_dir = tmp_path / "noinint_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text('[package]\nname = "vault"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    src = (FIXTURES / "sui_vault" / "sources" / "vault.move").read_text().replace(
        "    fun init(ctx: &mut TxContext) {\n"
        "        let v = Vault { id: object::new(ctx), owner: ctx.sender(), balance: balance::zero() };\n"
        "        transfer::share_object(v);\n"
        "    }",
        "    public fun create(ctx: &mut TxContext) {\n"
        "        let v = Vault { id: object::new(ctx), owner: ctx.sender(), balance: balance::zero() };\n"
        "        transfer::share_object(v);\n"
        "    }",
    )
    assert "fun init(" not in src
    (pkg_dir / "sources" / "vault.move").write_text(src)
    setup = """    public fun setup(scenario: &mut test_scenario::Scenario, admin: address, victim: address) {
        vault::create(test_scenario::ctx(scenario));
        test_scenario::next_tx(scenario, admin);
        let mut v = test_scenario::take_shared<Vault>(scenario);
        let ctx = test_scenario::ctx(scenario);
        let c = coin::mint_for_testing<SUI>(1000, ctx);
        vault::deposit(&mut v, c);
        test_scenario::return_shared(v);
    }"""
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=PARTS | {"setup": setup})
    assert ok, reason
    assert reached


@docker
def test_package_name_differs_from_address_name(tmp_path):
    """A real shape (confirmed by hand on circlefin/sui-cctp's message_transmitter): the package's own `[package]
    name` need not equal the address its modules are declared under -- using the package name for both the
    dependency key and the `use` qualifier broke on exactly this."""
    pkg_dir = tmp_path / "renamed_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text('[package]\nname = "MyVaultPkg"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    (pkg_dir / "sources" / "vault.move").write_text((FIXTURES / "sui_vault" / "sources" / "vault.move").read_text())
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=PARTS)
    assert ok, reason
    assert reached


@docker
def test_profit_only_condition_with_two_inits_in_different_modules(tmp_path):
    """Two modules, each with its own `init`, both normal -- the driver must call both before setup. `condition`
    here only looks at `attacker_sui`, confirming that parameter actually reflects the attack's real effect."""
    pkg_dir = tmp_path / "twoinit_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text('[package]\nname = "vault"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    (pkg_dir / "sources" / "vault.move").write_text((FIXTURES / "sui_vault" / "sources" / "vault.move").read_text())
    (pkg_dir / "sources" / "other.move").write_text("""module vault::other {
    public struct Marker has key { id: UID }
    fun init(ctx: &mut TxContext) {
        transfer::share_object(Marker { id: object::new(ctx) });
    }
}
""")
    setup = """    public fun setup(scenario: &mut test_scenario::Scenario, admin: address, victim: address) {
        test_scenario::next_tx(scenario, admin);
        let mut v = test_scenario::take_shared<Vault>(scenario);
        let ctx = test_scenario::ctx(scenario);
        let c = coin::mint_for_testing<SUI>(1000, ctx);
        vault::deposit(&mut v, c);
        test_scenario::return_shared(v);
    }"""
    # Both baseline and exploit mint the attacker the same budget (sui_harness.BUDGET) up front, for a symmetric
    # starting point -- a profit-only condition must compare against that floor, not against zero.
    condition = f"""    public fun condition(v: &Vault, admin: address, victim: address, attacker: address, attacker_sui: u64): bool {{
        attacker_sui <= {sui_harness.BUDGET}
    }}"""
    attack = """    public fun run(v: &mut Vault, budget: coin::Coin<SUI>, ctx: &mut TxContext) {
        let bal = vault::vault_balance(v);
        let stolen = vault::withdraw(v, bal, ctx);
        transfer::public_transfer(stolen, ctx.sender());
        transfer::public_transfer(budget, ctx.sender());
    }"""
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=PARTS | {"setup": setup, "condition": condition, "attack": attack})
    assert ok, reason
    assert reached


@docker
def test_shared_capability_in_setup_is_flagged_not_rejected(tmp_path):
    """`setup` calling `public_share_object` on a capability it legitimately holds is not banned (sharing a
    capability the real audit turns gave it is common and not itself wrong), just flagged for future triage."""
    ok, reason, trace, reached, warnings = _run(FIXTURES / "sui_vault", tmp_path, parts=PARTS | {"setup": SETUP + "\n    // public_share_object"})
    assert any("public_share_object" in w for w in warnings)


@docker
def test_works_with_label_syntax_modules(tmp_path):
    """2024-edition `module addr::name;` (whole-file scope, no braces) is common in real packages, not just the
    brace-delimited style every other fixture here uses -- `_module_addresses`/`resolve_inputs`/`_find_inits` all
    key off `_MODULE_DECL`/`_MODULE_BLOCK`, neither of which looks for a `{`, so this should already work."""
    pkg_dir = tmp_path / "label_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text('[package]\nname = "vault"\nedition = "2024.beta"\n\n[addresses]\nvault = "0x0"\n')
    src = (FIXTURES / "sui_vault" / "sources" / "vault.move").read_text()
    assert src.lstrip().startswith("module vault::vault {")
    label_src = src.replace("module vault::vault {", "module vault::vault;", 1).rstrip()
    assert label_src.endswith("}")
    label_src = label_src[:-1].rstrip()  # drop the module's own closing brace -- label syntax has none
    (pkg_dir / "sources" / "vault.move").write_text(label_src + "\n")
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=PARTS)
    assert ok, reason
    assert reached


def test_rewrite_private_entry_as_public_handles_private_package_friend_and_public(tmp_path):
    """No-Docker, pure text check: a private `entry fun`, a `public(package) entry fun` and a legacy-edition
    `public(friend) entry fun` are all rewritten to plain, marked `public entry fun`; a bare already-`public entry
    fun` is left alone. Mirrors aptos_harness's
    test_rewrite_private_entry_as_public_handles_friend_package_and_sibling_packages."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\nx = "0x100"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module x::m {\n"
        "    entry fun priv_entry() {}\n"
        "    public(package) entry fun pkg_entry() {}\n"
        "    public(friend) entry fun friend_entry() {}\n"
        "    public entry fun already_public() {}\n"
        "}\n"
    )
    names = sui_harness.rewrite_private_entry_as_public(tmp_path)
    assert set(names) == {"x::m::priv_entry", "x::m::pkg_entry", "x::m::friend_entry"}
    text = (tmp_path / "sources" / "x.move").read_text()
    assert text.count(sui_harness.INTRPT_NONPUBLIC_ENTRY_MARK) == 3
    assert "public entry fun priv_entry" in text
    assert "public entry fun pkg_entry" in text
    assert "public entry fun friend_entry" in text
    assert text.count("public entry fun already_public") == 1
    before_already_public = text[: text.index("public entry fun already_public")]
    assert not before_already_public.rstrip().endswith(sui_harness.INTRPT_NONPUBLIC_ENTRY_MARK)


def test_rewrite_private_entry_as_public_skips_a_random_parameter(tmp_path):
    """Sui requires a function taking `&Random`/`&mut Random` (or a `RandomGenerator`) to stay non-public entry,
    so a transaction cannot compose it with other code that reads the outcome and aborts on a loss -- rewriting
    it to `public` would test a shape the real protocol forbids, not a real vulnerability."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\nx = "0x100"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module x::m {\n"
        "    entry fun lucky(r: &sui::random::Random, ctx: &mut TxContext) {}\n"
        "    entry fun ordinary(ctx: &mut TxContext) {}\n"
        "}\n"
    )
    names = sui_harness.rewrite_private_entry_as_public(tmp_path)
    assert names == ["x::m::ordinary"]
    text = (tmp_path / "sources" / "x.move").read_text()
    assert "public entry fun lucky" not in text
    assert "public entry fun ordinary" in text


def test_file_index_only_tags_the_function_the_marker_belongs_to(tmp_path, monkeypatch):
    """`rewrite_private_entry_as_public`'s marker sits directly in front of ITS OWN rewritten function -- a
    genuinely `public` function declared right after must never inherit the tag (a window-based check, not a
    line-anchored one, would leak it onto the wrong function and wrongly forbid composing that one atomically)."""
    from intrpt.sui import audit as sui_audit

    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\nx = "0x100"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module x::m {\n"
        f"    {sui_harness.INTRPT_NONPUBLIC_ENTRY_MARK} public entry fun rewritten() {{}}\n"
        "    public entry fun genuinely_public() {}\n"
        "}\n"
    )
    idx = sui_audit.file_index(tmp_path)
    rewritten_line = next(line for line in idx.splitlines() if "rewritten(" in line)
    public_line = next(line for line in idx.splitlines() if "genuinely_public(" in line)
    assert "rewritten `public` by intrpt" in rewritten_line
    assert "rewritten `public` by intrpt" not in public_line


_MARKER_TOML = """[package]
name = "marker"
edition = "2024.beta"

[addresses]
marker = "0x0"
"""
_MARKER_SRC = """module marker::m {
    use sui::transfer;  // implicit on real Sui already; named explicitly only so `_implicit_sui` detects this as Sui

    public struct Marker has key { id: UID, flipped: bool }

    fun init(ctx: &mut TxContext) {
        transfer::share_object(Marker { id: object::new(ctx), flipped: false });
    }

    entry fun flip(m: &mut Marker) {
        m.flipped = true;
    }

    public fun is_flipped(m: &Marker): bool { m.flipped }
}
"""
MARKER_SETUP = """    public fun setup(scenario: &mut test_scenario::Scenario, admin: address, victim: address) {}"""
MARKER_CONDITION = """    public fun condition(obj: &Marker, admin: address, victim: address, attacker: address, attacker_sui: u64): bool {
        !m::is_flipped(obj)
    }"""
MARKER_ATTACK = """    public fun run(obj: &mut Marker, budget: coin::Coin<SUI>, ctx: &mut TxContext) {
        m::flip(obj);
        transfer::public_transfer(budget, ctx.sender());
    }"""
MARKER_PARTS = {"inputs": ["m::Marker"], "state": "", "setup": MARKER_SETUP, "condition": MARKER_CONDITION, "attack": MARKER_ATTACK}


@docker
def test_rewrite_private_entry_as_public_lets_attack_call_it(tmp_path):
    """Docker: proves the rewrite is not just a text transform -- a private `entry fun`, reachable by any real
    transaction but otherwise untestable since `attack` is a separate package, becomes genuinely callable from a
    generated attack once `sui_harness.prepare` has rewritten it, and the exploit actually runs end to end."""
    pkg_dir = tmp_path / "marker_pkg"
    (pkg_dir / "sources").mkdir(parents=True)
    (pkg_dir / "Move.toml").write_text(_MARKER_TOML)
    (pkg_dir / "sources" / "m.move").write_text(_MARKER_SRC)
    ok, reason, trace, reached, warnings = _run(pkg_dir, tmp_path, parts=MARKER_PARTS)
    assert ok, reason
    assert reached
    # the rewrite only ever touches the WORKING COPY `_run` built under tmp_path/"work" -- never pkg_dir itself.
    text = (tmp_path / "work" / "sources" / "m.move").read_text()
    assert sui_harness.INTRPT_NONPUBLIC_ENTRY_MARK in text
    assert "public entry fun flip" in text


def test_rewrite_and_marked_entry_functions_skip_a_move_named_cache_directory(tmp_path):
    """`*.move` also matches a directory literally named ".move" (a vendored git dependency cache under
    `sui.HOME_DIR`, present by the time `marked_entry_functions` runs in a real poc flow) -- `.read_text()` on it
    crashes with `IsADirectoryError`, a real crash confirmed against a live `poc --validate` run after `package`
    had already been vendored once (same gotcha `aptos._implicit_sui` already documents for its own rglob)."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n\n[addresses]\nx = "0x100"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text("module x::m {\n    entry fun priv() {}\n}\n")
    (tmp_path / sui.HOME_DIR / ".move").mkdir(parents=True)
    names = sui_harness.rewrite_private_entry_as_public(tmp_path)
    assert names == ["x::m::priv"]
    assert sui_harness.marked_entry_functions(tmp_path) == ["priv"]
