"""No Docker, no model: file_index parsing (both brace and label-syntax modules), prompt rendering, and one fully
stubbed plan -> attack -> triage pass. Plus Docker-gated, no-model runs against the real fixture pair: only `ask` is
stubbed, so `_prepare`/`sui_harness.run_single`/confirmation all run for real -- an offline-only suite would never
have caught the bare-module-alias compile error a real harness run surfaced during development."""

import shutil
import subprocess
from pathlib import Path

import pytest

from intrpt.sui import audit as sui_audit, harness as sui_harness

FIXTURES = Path(__file__).parent / "fixtures"
docker = pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0, reason="Docker not running")

_PARTS = {
    "inputs": ["vault::Vault"],
    "state": "",
    "setup": """    public fun setup(scenario: &mut sui::test_scenario::Scenario, admin: address, victim: address) {
        sui::test_scenario::next_tx(scenario, admin);
        let mut v = sui::test_scenario::take_shared<Vault>(scenario);
        let ctx = sui::test_scenario::ctx(scenario);
        let c = sui::coin::mint_for_testing<sui::sui::SUI>(1000, ctx);
        vault::deposit(&mut v, c);
        sui::test_scenario::return_shared(v);
    }""",
    "condition": """    public fun condition(v: &Vault, admin: address, victim: address, attacker: address, attacker_sui: u64): bool {
        vault::vault_balance(v) > 0
    }""",
    "attack": """    public fun run(v: &mut Vault, budget: sui::coin::Coin<sui::sui::SUI>, ctx: &mut sui::tx_context::TxContext) {
        let bal = vault::vault_balance(v);
        let stolen = vault::withdraw(v, bal, ctx);
        sui::transfer::public_transfer(stolen, ctx.sender());
        sui::transfer::public_transfer(budget, ctx.sender());
    }""",
}


def _fake_ask(prompt, schema, model=None, session=None):
    if schema is sui_audit.PLAN_SCHEMA:
        return {"action": "plan", "note": "done", "hypotheses": [{"id": "h1", "title": "missing owner check", "idea": "anyone can withdraw from the vault"}]}
    if schema is sui_audit.SCHEMA:
        return {"action": "test", "note": "try it", **_PARTS}
    return {"triage": "real_bug", "rationale": "attacker drains the vault", "impact": "attacker steals the victim's deposit", "intended_by_design": False, "severity": "critical"}


@docker
def test_real_run_gives_a_candidate_on_the_buggy_vault(tmp_path, monkeypatch):
    monkeypatch.setattr(sui_audit, "ask", _fake_ask)
    results = sui_audit.run(FIXTURES / "sui_vault", tmp_path / "run", "stub-model", k=1)
    assert len(results) == 1
    assert results[0]["status"] == "candidate", results[0].get("note") or results[0].get("rationale")


@docker
def test_real_run_rejects_the_fixed_vault(tmp_path, monkeypatch):
    monkeypatch.setattr(sui_audit, "ask", _fake_ask)
    results = sui_audit.run(FIXTURES / "sui_vault_fixed", tmp_path / "run", "stub-model", k=1)
    assert len(results) == 1
    assert results[0]["status"] == "no_hit"
    assert results[0]["tests"] >= 1


@docker
def test_cli_scan_runs_audit_then_poc_for_sui_end_to_end(tmp_path, monkeypatch):
    """The CLI path end to end: `scan` runs `audit` then `poc` for a Sui target (the guard that used to stop `poc`
    for Sui, before sui/poc.py existed, is gone)."""
    from typer.testing import CliRunner

    from intrpt import workspace
    from intrpt.cli import app

    monkeypatch.setattr(workspace, "HOME", tmp_path / "work")
    monkeypatch.setattr(sui_audit, "ask", _fake_ask)
    r = CliRunner().invoke(app, ["scan", str(FIXTURES / "sui_vault")])
    assert r.exit_code == 0, r.output
    assert "candidate" in r.output.lower()
    assert (tmp_path / "work" / "sui-vault" / "poc" / "h1.move").exists()


def test_file_index_lists_public_and_entry_functions_only(tmp_path):
    root = tmp_path / "repo"
    (root / "sources").mkdir(parents=True)
    (root / "Move.toml").write_text('[package]\nname = "vault"\n\n[addresses]\nvault_addr = "0x100"\n')
    (root / "sources" / "vault.move").write_text("""
module vault_addr::vault {
    public entry fun init(admin: address) {}
    public entry fun withdraw(caller: address, amount: u64) {}
    fun internal_helper() {}
}
""")
    idx = sui_audit.file_index(root)
    assert "vault_addr::vault::init(admin: address)" in idx
    assert "vault_addr::vault::withdraw(caller: address, amount: u64)" in idx
    assert "internal_helper" not in idx  # private: irrelevant to an outside attacker
    assert "Move.toml" in idx


def test_file_index_handles_label_syntax_modules(tmp_path):
    """2024-edition `module addr::name;` (whole-file scope, no braces): an earlier version's own brace-counting
    parser landed on the first unrelated `{` it found (e.g. inside a `use` list) and saw no functions at all."""
    root = tmp_path / "repo"
    (root / "sources").mkdir(parents=True)
    (root / "Move.toml").write_text('[package]\nname = "vault"\n\n[addresses]\nvault = "0x0"\n')
    (root / "sources" / "vault.move").write_text("""module vault::vault;

use sui::coin::{Self, Coin};

public struct Vault has key { id: UID }

public fun deposit(v: &mut Vault, c: Coin<u64>) {}
fun internal_helper() {}
""")
    idx = sui_audit.file_index(root)
    assert "vault::vault::deposit(v: &mut Vault, c: Coin<u64>)" in idx
    assert "internal_helper" not in idx


def test_file_index_labels_a_private_entry_function_as_private(tmp_path):
    """A private `entry fun` is still reachable by any real caller as a transaction -- it gets the "reachable by a
    real transaction" note, not the stronger "NOT callable from a separate package" one a non-entry `public(package)`
    function gets (genuinely unreachable by anyone outside the declaring package)."""
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module a::x { entry fun priv_entry() {} public(package) fun priv_helper() {} }\n"
    )
    idx = sui_audit.file_index(tmp_path)
    assert "[private entry]" in idx
    assert "[public entry]" not in idx
    assert "priv_entry" in idx and "(reachable by a real transaction, NOT testable by intrpt)" in idx
    assert "priv_helper" in idx and "(NOT callable from a separate package)" in idx


def test_file_index_labels_a_friend_entry_function_as_untested_too(tmp_path):
    """A legacy-edition `public(friend) entry fun` is just as untestable from a separate package (`attack`) as a
    private or `public(package)` one -- `file_index`'s vis check must catch "friend" too, not just "package"."""
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text("module a::x { public(friend) entry fun friend_entry() {} }\n")
    idx = sui_audit.file_index(tmp_path)
    assert "friend_entry" in idx and "(reachable by a real transaction, NOT testable by intrpt)" in idx


def test_untested_entry_functions_lists_only_the_transaction_reachable_ones(tmp_path):
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module a::x { entry fun priv_entry() {} public(package) fun priv_helper() {} public fun ok() {} }\n"
    )
    found = sui_audit.untested_entry_functions(tmp_path)
    assert len(found) == 1 and "priv_entry" in found[0]


def test_untested_entry_functions_handles_a_multiline_signature(tmp_path):
    (tmp_path / "sources").mkdir()
    (tmp_path / "sources" / "x.move").write_text(
        "module a::x {\n    entry fun priv_entry(\n        admin: &signer,\n        amount: u64,\n    ) {}\n}\n"
    )
    found = sui_audit.untested_entry_functions(tmp_path)
    assert len(found) == 1
    assert "priv_entry" in found[0] and "\n" not in found[0]


def test_untested_entry_functions_is_not_truncated_on_a_large_index(tmp_path):
    (tmp_path / "sources").mkdir()
    padding = "// padding\n" * 5000
    (tmp_path / "sources" / "x.move").write_text(f"module a::x {{\n{padding}    entry fun priv_entry() {{}}\n}}\n")
    assert len(f"module a::x {{\n{padding}") > 40_000
    found = sui_audit.untested_entry_functions(tmp_path)
    assert len(found) == 1 and "priv_entry" in found[0]


def test_file_index_lists_a_file_with_no_public_function(tmp_path):
    root = tmp_path / "repo"
    (root / "sources").mkdir(parents=True)
    (root / "sources" / "events.move").write_text("module a::events { fun helper() {} }\n")
    idx = sui_audit.file_index(root)
    assert "events.move" in idx


def test_file_index_skips_the_vendored_sui_cache_directory_named_dot_move(tmp_path):
    """Sanity check for `file_index` itself: `.sui_home/.move` (the vendored Sui framework's own git cache) is a
    directory literally named `.move`, which `*.move` can match as readily as a real source file. The actual
    regression this guards against (`aptos._implicit_sui` missing Sui's cache dir in its own `_SKIP_DIRS`, a
    separate code path from this one) is covered in test_aptos.py."""
    root = tmp_path / "repo"
    (root / "sources").mkdir(parents=True)
    (root / "sources" / "vault.move").write_text("module vault::vault { public fun f() {} }\n")
    cache = root / ".sui_home" / ".move" / "git" / "somehash"
    cache.mkdir(parents=True)
    (cache / "Move.toml").write_text("not actually a real package, just here to prove it is skipped")
    idx = sui_audit.file_index(root)
    assert "vault::vault::f()" in idx
    assert "somehash" not in idx


def test_prompt_renders_without_a_stale_attacker_addr_placeholder():
    """`attacker_addr` was removed from the prompt (the attacker's address is random per run, never a fixed value
    the prompt could show) -- this would raise a KeyError if a stale `{attacker_addr}` were still in the template."""
    rendered = sui_audit.PROMPT.format(id="h1", description="d", hypothesis="h", index="(none)", files="(none)", last="",
                                        admin_addr=sui_harness.ADMIN_ADDR, victim_addr=sui_harness.VICTIM_ADDR, budget=sui_harness.BUDGET)
    assert str(sui_harness.BUDGET) in rendered
    assert "attacker_addr" not in rendered


def test_plan_attack_triage_offline(tmp_path, monkeypatch):
    """One full pass with ask/_prepare/run_single stubbed: no Docker, no model, no network. Also checks `hint` is
    threaded through `_prepare` and `confirm_and_triage` (dropped in an earlier version)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    hints_seen = []

    def fake_prepare(repo, workdir, hint=""):
        hints_seen.append(hint)
        workdir.mkdir(parents=True, exist_ok=True)
        pkg = workdir / "pkg"
        (pkg / "sources").mkdir(parents=True)
        (pkg / "Move.toml").write_text('[package]\nname = "vault"\n\n[addresses]\nvault = "0x0"\n')
        (pkg / "sources" / "vault.move").write_text("module vault::vault { use sui::object::UID; public fun withdraw() {} }\n")
        return workdir

    def fake_ask(prompt, schema, model=None, session=None):
        if schema is sui_audit.PLAN_SCHEMA:
            return {"action": "plan", "note": "done", "hypotheses": [{"id": "h1", "title": "t", "idea": "i"}]}
        if schema is sui_audit.SCHEMA:
            return {"action": "test", "note": "try it", "inputs": [], "state": "", "setup": "public fun setup(_s: &mut sui::test_scenario::Scenario, _a: address, _v: address) {}", "attack": "public fun run(budget: sui::coin::Coin<sui::sui::SUI>, ctx: &mut sui::tx_context::TxContext) {}", "condition": "public fun condition(_a: address, _v: address, _t: address, _s: u64): bool { true }"}
        return {"triage": "real_bug", "rationale": "attacker drains the vault", "impact": "attacker drains the vault", "intended_by_design": False, "severity": "critical"}

    run_calls = []

    def fake_run_single(workdir, package, attacker_pkg_dir, target_rel, parts):
        run_calls.append(len(run_calls) + 1)
        if len(run_calls) == 1:  # fails first, so attack() renders LAST (with the trace) for the second turn
            return False, "condition still true after the attack", "[ FAIL    ] 0x999999::intrpt_driver::exploit_test", True, []
        return True, "", "[ PASS    ] 0x999999::intrpt_driver::exploit_test", True, []

    monkeypatch.setattr(sui_audit, "_prepare", fake_prepare)
    monkeypatch.setattr(sui_audit, "ask", fake_ask)
    monkeypatch.setattr(sui_audit.sui_harness, "run_single", fake_run_single)
    monkeypatch.setattr(sui_audit, "triage_files", lambda root, budget=0: "(stub)")

    results = sui_audit.run(repo, tmp_path / "run", "stub-model", k=1, hint="pkg")
    assert run_calls == [1, 2, 3], "the first failing test must be followed by a second, then confirmed"
    assert len(results) == 1
    assert results[0]["status"] == "candidate"
    assert results[0]["severity"] == "critical"
    assert hints_seen == ["pkg", "pkg"], "hint must reach both the first prepare and confirm_and_triage's second copy"


def test_run_raises_when_prepare_fails(tmp_path, monkeypatch):
    """A build failure must surface as an error the CLI reports, not a fake '0 candidates' audit result that could
    overwrite a previous good audit.json."""

    def fake_prepare(repo, workdir, hint=""):
        raise RuntimeError("package does not build: some compile error")

    monkeypatch.setattr(sui_audit, "_prepare", fake_prepare)
    try:
        sui_audit.run(tmp_path / "repo", tmp_path / "run", "stub-model", k=1)
        assert False, "expected RuntimeError"
    except RuntimeError as e:
        assert "some compile error" in str(e)
