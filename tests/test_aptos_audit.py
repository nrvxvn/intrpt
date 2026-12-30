"""No Docker, no model: file_index parsing and one fully stubbed plan -> attack -> triage pass. Plus one Docker-gated,
no-model run against the real fixture pair: only `ask` is stubbed, so `_prepare`/`aptos_harness.run_single`/
confirmation all run for real -- an offline-only test suite would never have caught the nonce-based module-name
bug a real harness run surfaced (the model's own `test` fragments never used the exact generated names)."""

import shutil
import subprocess
from pathlib import Path

import pytest

from intrpt.aptos import audit as aptos_audit, harness as aptos_harness

FIXTURES = Path(__file__).parent / "fixtures"
docker = pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0, reason="Docker not running")

_PARTS = {
    "state": """struct S has copy, drop { vault: address }
public fun vault(s: &S): address { s.vault }
public fun new(vault: address): S { S { vault } }""",
    "setup": """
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
""",
    "condition": "public fun condition(_s: &S): bool { aptos_framework::coin::balance<aptos_framework::aptos_coin::AptosCoin>(@0x999999) == 0 }",
    "attack": "public fun run(attacker: &signer, s: &S) { 0x100::vault::withdraw(attacker, intrpt_state::vault(s), 500); }",
}


def _fake_ask(prompt, schema, model=None, session=None):
    if schema is aptos_audit.PLAN_SCHEMA:
        return {"action": "plan", "note": "done", "hypotheses": [{"id": "h1", "title": "missing owner check", "idea": "anyone can withdraw from the vault"}]}
    if schema is aptos_audit.SCHEMA:
        return {"action": "test", "note": "try it", **_PARTS}
    return {"triage": "real_bug", "rationale": "attacker drains the vault", "impact": "attacker steals 500 from the victim's deposit", "intended_by_design": False, "severity": "critical"}


@docker
def test_real_run_gives_a_candidate_on_the_buggy_vault(tmp_path, monkeypatch):
    monkeypatch.setattr(aptos_audit, "ask", _fake_ask)
    results = aptos_audit.run(FIXTURES / "aptos_vault", tmp_path / "run", "stub-model", k=1)
    assert len(results) == 1
    assert results[0]["status"] == "candidate", results[0].get("note") or results[0].get("rationale")


@docker
def test_real_run_rejects_the_fixed_vault(tmp_path, monkeypatch):
    monkeypatch.setattr(aptos_audit, "ask", _fake_ask)
    results = aptos_audit.run(FIXTURES / "aptos_vault_fixed", tmp_path / "run", "stub-model", k=1)
    assert len(results) == 1
    assert results[0]["status"] == "no_hit"
    assert results[0]["tests"] >= 1


@docker
def test_cli_scan_on_the_buggy_vault_runs_poc_too_and_exits_clean(tmp_path, monkeypatch):
    """The CLI path end to end: `scan` on an Aptos target now runs `poc` too (aptos/poc.py is wired), with no model
    needed for the non-`--validate` default path, and exits 0 -- this never ran before, every earlier test called
    aptos_audit.run directly."""
    from typer.testing import CliRunner

    from intrpt import workspace
    from intrpt.cli import app

    monkeypatch.setattr(workspace, "HOME", tmp_path / "work")
    monkeypatch.setattr(aptos_audit, "ask", _fake_ask)
    r = CliRunner().invoke(app, ["scan", str(FIXTURES / "aptos_vault")])
    assert r.exit_code == 0, r.output
    assert "candidate" in r.output.lower()
    assert "reproduced" in r.output.lower()


def test_file_index_lists_public_and_entry_functions_only(tmp_path):
    root = tmp_path / "repo"
    (root / "sources").mkdir(parents=True)
    (root / "Move.toml").write_text('[package]\nname = "vault"\n\n[addresses]\nvault_addr = "0x100"\n')
    (root / "sources" / "vault.move").write_text("""
module vault_addr::vault {
    public entry fun init(admin: &signer) {}
    public entry fun withdraw(caller: &signer, vault_addr: address, amount: u64) {}
    fun internal_helper() {}
}
""")
    idx = aptos_audit.file_index(root, root)
    assert "vault_addr::vault::init(admin: &signer)" in idx
    assert "vault_addr::vault::withdraw(caller: &signer, vault_addr: address, amount: u64)" in idx
    assert "internal_helper" not in idx  # private: irrelevant to an outside attacker
    assert "Move.toml" in idx


def test_file_index_lists_functions_with_an_acquires_clause_and_no_return_type():
    """The real aptos_vault fixture: `deposit`/`withdraw` both have `acquires Vault` and no return type -- the
    regression this test guards against silently dropped both."""
    idx = aptos_audit.file_index(FIXTURES / "aptos_vault", FIXTURES / "aptos_vault")
    assert "deposit(from: &signer, vault_addr: address, amount: u64)" in idx
    assert "withdraw(caller: &signer, vault_addr: address, amount: u64)" in idx


def test_file_index_labels_a_private_entry_function_as_private(tmp_path):
    """A private `entry fun` is still reachable by any real caller as a transaction (the `entry` marker alone is
    enough on real Aptos) -- it gets the "reachable by a real transaction" note, not the stronger "NOT callable
    from a separate package" one that a non-entry friend/package function gets (genuinely unreachable by anyone
    outside the declaring package)."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module a::x { entry fun priv_entry() {} public(friend) fun priv_helper() {} }\n"
    )
    idx = aptos_audit.file_index(tmp_path, tmp_path)
    assert "[private entry]" in idx
    assert "[public entry]" not in idx
    assert "priv_entry" in idx and "(reachable by a real transaction, NOT testable by intrpt)" in idx
    assert "priv_helper" in idx and "(NOT callable from a separate package)" in idx


def test_untested_entry_functions_lists_only_the_transaction_reachable_ones(tmp_path):
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module a::x { entry fun priv_entry() {} public(friend) fun priv_helper() {} public fun ok() {} }\n"
    )
    found = aptos_audit.untested_entry_functions(tmp_path, tmp_path)
    assert len(found) == 1 and "priv_entry" in found[0]


def test_untested_entry_functions_handles_a_multiline_signature(tmp_path):
    """A signature split across lines must still produce one single-line entry with the function name on it --
    `file_index` keeps raw newlines in `args` unless they are collapsed, and a naive `splitlines()`-based scan
    would otherwise see only the signature's last line, with no function name at all."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n')
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module a::x {\n    entry fun priv_entry(\n        admin: &signer,\n        amount: u64,\n    ) {}\n}\n"
    )
    found = aptos_audit.untested_entry_functions(tmp_path, tmp_path)
    assert len(found) == 1
    assert "priv_entry" in found[0] and "\n" not in found[0]


def test_untested_entry_functions_is_not_truncated_on_a_large_index(tmp_path):
    """`file_index`'s own 40_000-char default cap is for the model's per-turn prompt, not for this one-shot scan --
    a function past that cutoff must still be found."""
    (tmp_path / "Move.toml").write_text('[package]\nname = "x"\n')
    (tmp_path / "sources").mkdir()
    padding = "// padding\n" * 5000
    (tmp_path / "sources" / "x.move").write_text(f"module a::x {{\n{padding}    entry fun priv_entry() {{}}\n}}\n")
    assert len(f"module a::x {{\n{padding}") > 40_000
    found = aptos_audit.untested_entry_functions(tmp_path, tmp_path)
    assert len(found) == 1 and "priv_entry" in found[0]


def test_file_index_hides_the_injected_init_module_wrapper(tmp_path):
    """`inject_init_module_wrappers` splices a `#[test_only] public fun intrpt_init_module(...)` right into the
    target's own file -- `_FN`'s regex never sees the `#[test_only]` attribute line above it, so without an explicit
    skip this would show up tagged `[public]`, as if the target itself shipped an unguarded public initializer any
    attacker could call."""
    (tmp_path / "Move.toml").write_text(
        '[package]\nname = "x"\n\n[addresses]\na = "0x100"\n\n'
        '[dependencies]\nAptosFramework = { git = "https://github.com/aptos-labs/aptos-framework.git", '
        'rev = "4f0d278f806da6d7006f98f43a66f774f07e4d37", subdir = "aptos-framework" }\n'
    )
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text("module a::x { fun init_module(s: &signer) {} }\n")
    names = aptos_harness.inject_init_module_wrappers(tmp_path)
    assert names == ["a::x::intrpt_init_module"]
    idx = aptos_audit.file_index(tmp_path, tmp_path)
    assert "intrpt_init_module" not in idx


def test_init_hint_tells_a_sibling_wrapper_apart_from_the_admins_own(tmp_path):
    """On real Aptos, `init_module` always runs with the signer of the module's OWN address -- for a sibling
    package at a DIFFERENT address than the deployer's own, telling the model to pass `admin` would be wrong, so
    the hint must name a different signer for it. `addr` from `find_init_modules` is whatever the source wrote
    after `module` (here, a named address) -- `_init_hint` resolves it through `resolve_admin`'s own resolved
    dict before comparing against the resolved admin hex, never a bare string match of the raw name against a
    caller-supplied hex (the bug an earlier version of this test hid by passing the name itself as the expected
    admin address)."""
    main = tmp_path / "main"
    dep = tmp_path / "dep"
    (main / "sources").mkdir(parents=True)
    (dep / "sources").mkdir(parents=True)
    (main / "Move.toml").write_text('[package]\nname = "main"\n\n[addresses]\nm = "0x100"\n\n[dependencies]\nDep = { local = "../dep" }\n')
    (dep / "Move.toml").write_text('[package]\nname = "dep"\n\n[addresses]\nd = "0x200"\n')
    (main / "sources" / "m.move").write_text("module m::m1 { fun init_module(s: &signer) {} }\n")
    (dep / "sources" / "d.move").write_text("module d::m2 { fun init_module(s: &signer) {} }\n")
    hint = aptos_audit._init_hint(main, tmp_path)
    assert "m::m1::intrpt_init_module(admin)" in hint
    assert "d::m2::intrpt_init_module(&aptos_framework::account::create_signer_for_test(@d))" in hint
    assert "NOT `admin`" in hint


def test_file_index_lists_a_file_with_no_public_function(tmp_path):
    root = tmp_path / "repo"
    (root / "sources").mkdir(parents=True)
    (root / "Move.toml").write_text('[package]\nname = "x"\n')
    (root / "sources" / "events.move").write_text("module a::events { fun helper() {} }\n")
    idx = aptos_audit.file_index(root, root)
    assert "events.move" in idx


def test_file_index_only_tags_the_function_the_marker_belongs_to(tmp_path):
    """`rewrite_private_entry_as_public`'s marker sits directly in front of ITS OWN rewritten function -- a
    genuinely `public` function declared right after must never inherit the tag just because the marker is a few
    lines above it (a window-based check, not a line-anchored one, would leak it onto the wrong function and
    wrongly forbid composing that one atomically)."""
    root = tmp_path / "repo"
    (root / "sources").mkdir(parents=True)
    (root / "Move.toml").write_text('[package]\nname = "x"\n')
    (root / "sources" / "m.move").write_text(
        "module a::m {\n"
        f"    {aptos_harness.INTRPT_NONPUBLIC_ENTRY_MARK} public entry fun rewritten() {{}}\n"
        "    public entry fun genuinely_public() {}\n"
        "}\n"
    )
    idx = aptos_audit.file_index(root, root)
    rewritten_line = next(line for line in idx.splitlines() if "rewritten(" in line)
    public_line = next(line for line in idx.splitlines() if "genuinely_public(" in line)
    assert "rewritten `public` by intrpt" in rewritten_line
    assert "rewritten `public` by intrpt" not in public_line


def test_plan_attack_triage_offline(tmp_path, monkeypatch):
    """One full pass with ask/_prepare/run_single stubbed: no Docker, no model, no network."""
    repo = tmp_path / "repo"
    repo.mkdir()

    def fake_prepare(repo, workdir, hint=""):
        workdir.mkdir(parents=True, exist_ok=True)
        pkg = workdir / "pkg"
        (pkg / "sources").mkdir(parents=True)
        (pkg / "Move.toml").write_text('[package]\nname = "vault"\n\n[addresses]\nvault_addr = "0x100"\naptos_std = "0x1"\n')
        (pkg / "sources" / "vault.move").write_text("module vault_addr::vault { public entry fun withdraw() {} }\n")
        return workdir

    plan_calls = []

    def fake_ask(prompt, schema, model=None, session=None):
        if schema is aptos_audit.PLAN_SCHEMA:
            plan_calls.append(prompt)
            return {"action": "plan", "note": "done", "hypotheses": [{"id": "h1", "title": "t", "idea": "i"}]}
        if schema is aptos_audit.SCHEMA:
            return {"action": "test", "note": "try it", "state": "struct S has copy, drop {}", "setup": "fun setup(_a: &signer, _v: &signer, _f: &signer): S { S {} }", "attack": "public fun run(_a: &signer, _s: &S) {}", "condition": "public fun condition(_s: &S): bool { true }"}
        return {"triage": "real_bug", "rationale": "attacker drains the vault", "impact": "attacker drains the vault", "intended_by_design": False, "severity": "critical"}

    run_calls = []

    def fake_run_single(workdir, package, attacker_pkg_dir, target_rel, parts):
        run_calls.append(len(run_calls) + 1)
        if len(run_calls) == 1:  # fails first, so attack() renders LAST (with the trace) for the second turn
            return False, "condition still true after the attack", "[ FAIL ] 0x999999::intrpt_driver::exploit_test", True
        return True, "", "[ PASS ] 0x999999::intrpt_driver::exploit_test", True

    monkeypatch.setattr(aptos_audit, "_prepare", fake_prepare)
    monkeypatch.setattr(aptos_audit, "ask", fake_ask)
    monkeypatch.setattr(aptos_audit.aptos_harness, "run_single", fake_run_single)
    monkeypatch.setattr(aptos_audit, "triage_files", lambda root, budget=0: "(stub)")

    results = aptos_audit.run(repo, tmp_path / "run", "stub-model", k=1)
    assert plan_calls, "plan() must have run"
    assert run_calls == [1, 2, 3], "the first failing test must be followed by a second, then confirmed"
    assert len(results) == 1
    assert results[0]["status"] == "candidate"
    assert results[0]["severity"] == "critical"


def test_run_raises_when_prepare_fails(tmp_path, monkeypatch):
    """A build failure must surface as an error the CLI reports, not a fake '0 candidates' audit result that could
    overwrite a previous good audit.json."""

    def fake_prepare(repo, workdir, hint=""):
        raise RuntimeError("package does not build: some compile error")

    monkeypatch.setattr(aptos_audit, "_prepare", fake_prepare)
    try:
        aptos_audit.run(tmp_path / "repo", tmp_path / "run", "stub-model", k=1)
        assert False, "expected RuntimeError"
    except RuntimeError as e:
        assert "some compile error" in str(e)
