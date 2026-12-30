"""Offline unit tests for sui/poc.py (_prepare/run_single/git calls stubbed, no Docker/model/network), plus a few
Docker-gated tests at the bottom against the real sui_vault fixture pair -- mirrors test_aptos/poc.py's split."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from intrpt.sui import poc as sui_poc

FIXTURES = Path(__file__).parent / "fixtures"
docker = pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0, reason="Docker not running")
PARTS = {"inputs": ["vault::Vault"], "state": "", "setup": "public fun setup(_s: &mut sui::test_scenario::Scenario, _a: address, _v: address) {}", "attack": "public fun run(v: &mut Vault, budget: sui::coin::Coin<sui::sui::SUI>, ctx: &mut sui::tx_context::TxContext) {}", "condition": "public fun condition(v: &Vault, admin: address, victim: address, attacker: address, attacker_sui: u64): bool { true }"}


def _meta(repo_url=None, commit="pinned123", package_hint=""):
    return {"commit": commit, "root": ".", "repo_url": repo_url, "package_hint": package_hint}


def _cand(parts=PARTS):
    return {"id": "h1", "hypothesis": "idea", "rationale": "why", "severity": "high", "parts": parts}


def test_final_status_fixed_only_when_pinned_reproduced_and_head_actually_reruns_clean():
    assert sui_poc.final_status(True, "NOT reproduced: probably fixed upstream", None) == "fixed"
    assert sui_poc.final_status(False, "cannot check (compile error)", None) == "candidate"
    assert sui_poc.final_status(False, "reproduced", None) == "candidate"
    assert sui_poc.final_status(False, "NOT reproduced: probably fixed upstream", None) == "candidate"


def test_final_status_verified_needs_pinned_ok_and_independent_verified():
    assert sui_poc.final_status(True, "reproduced", {"status": "verified"}) == "verified"
    assert sui_poc.final_status(True, "reproduced", {"status": "failed"}) == "candidate"
    assert sui_poc.final_status(False, "cannot check (x)", {"status": "verified"}) == "candidate"
    assert sui_poc.final_status(True, "NOT reproduced: probably fixed upstream", {"status": "verified"}) == "fixed"


def test_result_text_distinguishes_a_real_fix_from_a_broken_rerun():
    assert sui_poc._result_text(False, "condition still true", True, upstream=True) == "NOT reproduced: probably fixed upstream (condition still true)"
    assert sui_poc._result_text(False, "condition still true", True, upstream=False) == "NOT reproduced (condition still true)"
    assert sui_poc._result_text(False, "compile error: E0308", False) == "cannot check (compile error: E0308)"
    assert sui_poc._result_text(None, "the code does not build: x", False) == "the code does not build: x"


def test_package_files_are_relative_to_the_whole_repo(tmp_path):
    repo = tmp_path / "repo"
    pkg = repo / "contracts" / "vault"
    (pkg / "sources").mkdir(parents=True)
    (pkg / "sources" / "vault.move").write_text("module a::vault {}\n")
    files = sui_poc.package_files(pkg, repo)
    assert files == ["contracts/vault/sources/vault.move"]


def test_run_with_no_upstream_repo_is_a_candidate_not_verified(tmp_path, monkeypatch):
    snapshot = tmp_path / "work" / "h1" / "repo"
    (snapshot / "sources").mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(sui_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(sui_poc, "_rerun", lambda root, parts, hint="": (True, "", "ok", True, []))

    chk = sui_poc.run("h1", _cand(), _meta(), tmp_path / "work" / "h1" / "poc")
    assert chk["pinned_result"] == "reproduced"
    assert chk["head_result"] == "not applicable (no upstream repository)"
    assert chk["status"] == "candidate"
    assert chk["independent"] is None
    assert json.loads((tmp_path / "work" / "h1" / "poc" / "h1.json").read_text())["status"] == "candidate"
    assert (tmp_path / "work" / "h1" / "poc" / "h1.move").exists()


def test_run_marks_fixed_when_the_same_attack_fails_to_reach_the_condition_on_head(tmp_path, monkeypatch):
    snapshot = tmp_path / "work" / "h1" / "repo"
    (snapshot / "sources").mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(sui_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(sui_poc.sources, "remote_head", lambda url: "head456")
    monkeypatch.setattr(sui_poc.sources, "clone", lambda url, dest, commit=None, ref=None: dest.mkdir(parents=True) or commit)
    monkeypatch.setattr(sui_poc.sources, "commit_date", lambda repo: "2026-01-01")
    monkeypatch.setattr(sui_poc.sui, "project_root", lambda repo, hint="": repo)
    monkeypatch.setattr(sui_poc, "package_files", lambda package, repo_root: [])
    calls = {"n": 0}

    def fake_rerun(root, parts, hint=""):
        calls["n"] += 1
        return (True, "", "ok", True, []) if calls["n"] == 1 else (False, "condition still true", "", True, [])

    monkeypatch.setattr(sui_poc, "_rerun", fake_rerun)
    chk = sui_poc.run("h1", _cand(), _meta(repo_url="https://github.com/x/y"), tmp_path / "work" / "h1" / "poc")
    assert chk["pinned_result"] == "reproduced"
    assert chk["head_result"] == "NOT reproduced: probably fixed upstream (condition still true)"
    assert chk["status"] == "fixed"


def test_run_with_validate_reaches_verified_end_to_end(tmp_path, monkeypatch):
    snapshot = tmp_path / "work" / "h1" / "repo"
    (snapshot / "sources").mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(sui_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(sui_poc, "_rerun", lambda root, parts, hint="": (True, "", "ok", True, []))
    monkeypatch.setattr(sui_poc, "independent", lambda root, cand, trace, model, log, hint="": {"status": "verified", "parts": PARTS, "trace": "indep-ok", "note": ""})

    chk = sui_poc.run("h1", _cand(), _meta(), tmp_path / "work" / "h1" / "poc", validate=True)
    assert chk["status"] == "verified"
    assert (tmp_path / "work" / "h1" / "poc" / "h1.independent.move").exists()
    assert json.loads((tmp_path / "work" / "h1" / "poc" / "h1.independent.json").read_text())["parts"] == PARTS


def test_a_failed_revalidate_clears_the_stale_proof_instead_of_resurrecting_it(tmp_path, monkeypatch):
    snapshot = tmp_path / "work" / "h1" / "repo"
    (snapshot / "sources").mkdir(parents=True)
    poc_dir = tmp_path / "work" / "h1" / "poc"
    poc_dir.mkdir(parents=True)
    (poc_dir / "h1.independent.move").write_text("stale")
    (poc_dir / "h1.independent.json").write_text("stale")
    monkeypatch.setattr(sui_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(sui_poc, "_rerun", lambda root, parts, hint="": (True, "", "ok", True, []))
    monkeypatch.setattr(sui_poc, "independent", lambda root, cand, trace, model, log, hint="": {"status": "failed", "note": "no proof"})

    chk = sui_poc.run("h1", _cand(), _meta(), poc_dir, validate=True)
    assert chk["status"] == "candidate"
    assert not (poc_dir / "h1.independent.move").exists()
    assert not (poc_dir / "h1.independent.json").exists()


def test_independent_errors_without_a_condition(tmp_path):
    out = sui_poc.independent(tmp_path, {"parts": {}}, "", "stub-model")
    assert out["status"] == "error"


def _stub_indep(monkeypatch, run_single=None):
    monkeypatch.setattr(sui_poc.workspace, "tempdir", lambda prefix, near: near / "indep_work")
    monkeypatch.setattr(sui_poc.sui_audit, "_prepare", lambda r, work, hint="": r)
    monkeypatch.setattr(sui_poc.sui, "project_root", lambda w, hint="": w)
    monkeypatch.setattr(sui_poc.sui_audit, "file_index", lambda package: "(index)")
    monkeypatch.setattr(sui_poc.sui_harness, "run_single", run_single or (lambda *a, **k: (True, "", "ok", True, [])))
    monkeypatch.setattr(sui_poc, "_rerun", lambda root, parts, hint="": (True, "", "", True, []))


def test_independent_verified_when_the_test_passes_and_reruns_clean(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)

    def fake_ask(prompt, schema, model):
        if schema is sui_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "setup": "public fun setup() {}", "attack": "", "note": "my own attack"}

    monkeypatch.setattr(sui_poc, "ask", fake_ask)
    res = sui_poc.independent(root, _cand(parts={"inputs": ["vault::Vault"], "condition": "true"}), "earlier trace", "sonnet")
    assert res["status"] == "verified"
    assert res["parts"]["condition"] == "true"
    assert res["parts"]["inputs"] == ["vault::Vault"]


def test_independent_freezes_the_original_state_the_model_cannot_overwrite_it(tmp_path, monkeypatch):
    """A model asked to write `setup`/`attack` alone cannot smuggle in a different `state`: run_single always
    gets the candidate's own fixed `state`, and the judge is shown it alongside `condition`."""
    root = tmp_path / "root"
    root.mkdir()
    seen = {}

    def fake_run_single(work, package, attacker_pkg_dir, target_rel, t):
        seen["state"] = t["state"]
        return True, "", "ok", True, []

    _stub_indep(monkeypatch, run_single=fake_run_single)
    judge_conditions = []

    def fake_ask(prompt, schema, model):
        if schema is sui_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "setup": "public fun setup() {}", "attack": "", "note": "x"}

    monkeypatch.setattr(sui_poc, "ask", fake_ask)
    monkeypatch.setattr(sui_poc, "judge", lambda hyp, setup, attack, condition, trace, model, ask: judge_conditions.append(condition) or {"demonstrates_harm": True, "note": "yes"})
    cand = _cand(parts={"inputs": ["vault::Vault"], "state": "public fun helper(): bool { true }", "condition": "condition() uses helper()"})
    res = sui_poc.independent(root, cand, "", "sonnet")
    assert res["status"] == "verified"
    assert seen["state"] == "public fun helper(): bool { true }"
    assert res["parts"]["state"] == "public fun helper(): bool { true }"
    assert judge_conditions and "helper" in judge_conditions[0] and "condition() uses helper()" in judge_conditions[0]


def test_judge_attack_gets_a_note_only_for_a_real_call_to_a_marked_function(tmp_path, monkeypatch):
    """`attack` calling a function intrpt rewrote from private/`public(package)` to `public` purely for testing
    must warn the judge it is not genuinely composable -- a real call (`m::flip(m)`), not just the name present
    somewhere in the text."""
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    monkeypatch.setattr(sui_poc.sui_harness, "marked_entry_functions", lambda package: ["flip"])
    seen = {}

    def fake_ask(prompt, schema, model):
        if schema is sui_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "setup": "public fun setup() {}", "attack": "public fun run() { m::flip(m); }", "note": "x"}

    def fake_judge(hyp, setup, attack, condition, trace, model, ask):
        seen["attack"] = attack
        return {"demonstrates_harm": True, "note": "yes"}

    monkeypatch.setattr(sui_poc, "ask", fake_ask)
    monkeypatch.setattr(sui_poc, "judge", fake_judge)
    res = sui_poc.independent(root, _cand(parts={"inputs": ["vault::Vault"], "condition": "true"}), "", "sonnet")
    assert res["status"] == "verified"
    assert "intrpt rewrote" in seen["attack"]


def test_judge_attack_note_does_not_match_a_marked_names_substring(tmp_path, monkeypatch):
    """A marked function's bare name must not match as a mere substring of a longer, unrelated identifier in
    `attack` (e.g. `bid` inside `forbid_call`) -- only a real call to it should trigger the judge note."""
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    monkeypatch.setattr(sui_poc.sui_harness, "marked_entry_functions", lambda package: ["bid"])
    seen = {}

    def fake_ask(prompt, schema, model):
        if schema is sui_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "setup": "public fun setup() {}", "attack": "public fun run() { forbid_call(); }", "note": "x"}

    def fake_judge(hyp, setup, attack, condition, trace, model, ask):
        seen["attack"] = attack
        return {"demonstrates_harm": True, "note": "yes"}

    monkeypatch.setattr(sui_poc, "ask", fake_ask)
    monkeypatch.setattr(sui_poc, "judge", fake_judge)
    res = sui_poc.independent(root, _cand(parts={"inputs": ["vault::Vault"], "condition": "true"}), "", "sonnet")
    assert res["status"] == "verified"
    assert "intrpt rewrote" not in seen["attack"]


def test_independent_fails_when_the_judge_says_no_harm_shown(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)

    def fake_ask(prompt, schema, model):
        if schema is sui_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": False, "note": "never exercises the real instruction the harm depends on"}
        return {"action": "test", "setup": "public fun setup() {}", "attack": "", "note": "x"}

    monkeypatch.setattr(sui_poc, "ask", fake_ask)
    res = sui_poc.independent(root, _cand(parts={"inputs": [], "condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"
    assert "judge rejected" in res["note"]
    assert "never exercises the real instruction" in res["note"]


def test_independent_retries_after_a_judge_rejection_and_verifies_on_the_next_test(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    judge_calls, indep_prompts = [], []

    def fake_ask(prompt, schema, model):
        if schema is sui_poc.JUDGE_SCHEMA:
            judge_calls.append(1)
            return {"demonstrates_harm": False, "note": "no harm shown"} if len(judge_calls) == 1 else {"demonstrates_harm": True, "note": "now it does"}
        indep_prompts.append(prompt)
        return {"action": "test", "setup": "public fun setup() {}", "attack": "", "note": "x"}

    monkeypatch.setattr(sui_poc, "ask", fake_ask)
    res = sui_poc.independent(root, _cand(parts={"inputs": [], "condition": "true"}), "", "sonnet")
    assert res["status"] == "verified"
    assert len(judge_calls) == 2
    assert any("judge rejected it: no harm shown" in p for p in indep_prompts)


def test_independent_gives_up_after_judge_turns_rejections_in_a_row(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    judge_calls = []

    def fake_ask(prompt, schema, model):
        if schema is sui_poc.JUDGE_SCHEMA:
            judge_calls.append(1)
            return {"demonstrates_harm": False, "note": "nope"}
        return {"action": "test", "setup": "public fun setup() {}", "attack": "", "note": "x"}

    monkeypatch.setattr(sui_poc, "ask", fake_ask)
    res = sui_poc.independent(root, _cand(parts={"inputs": [], "condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"
    assert f"rejected {sui_poc.JUDGE_TURNS} proofs in a row" in res["note"]
    assert len(judge_calls) == sui_poc.JUDGE_TURNS


def test_independent_done_after_a_rejection_reports_the_judges_note(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    calls = {"n": 0}

    def fake_ask(prompt, schema, model):
        if schema is sui_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": False, "note": "flips an unrelated balance"}
        calls["n"] += 1
        if calls["n"] == 1:
            return {"action": "test", "setup": "public fun setup() {}", "attack": "", "note": "x"}
        return {"action": "done", "note": "giving up"}

    monkeypatch.setattr(sui_poc, "ask", fake_ask)
    res = sui_poc.independent(root, _cand(parts={"inputs": [], "condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"
    assert "flips an unrelated balance" in res["note"]


def test_independent_fails_when_done_without_a_passing_test(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch, run_single=lambda *a, **k: (False, "condition still true", "ok", True, []))
    calls = {"n": 0}

    def fake_ask(prompt, schema, model):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"action": "test", "setup": "public fun setup() {}", "attack": "", "note": "try"}
        return {"action": "done", "note": "cannot break it"}

    monkeypatch.setattr(sui_poc, "ask", fake_ask)
    res = sui_poc.independent(root, _cand(parts={"inputs": [], "condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"


@docker
def test_rerun_reproduces_on_the_buggy_vault(tmp_path):
    ok, reason, trace, reached, warnings = sui_poc._rerun(FIXTURES / "sui_vault", {
        "inputs": ["vault::Vault"], "state": "",
        "setup": "public fun setup(scenario: &mut sui::test_scenario::Scenario, admin: address, victim: address) {\n    sui::test_scenario::next_tx(scenario, admin);\n    let mut v = sui::test_scenario::take_shared<Vault>(scenario);\n    let ctx = sui::test_scenario::ctx(scenario);\n    let c = sui::coin::mint_for_testing<sui::sui::SUI>(1000, ctx);\n    vault::deposit(&mut v, c);\n    sui::test_scenario::return_shared(v);\n}",
        "attack": "public fun run(v: &mut Vault, budget: sui::coin::Coin<sui::sui::SUI>, ctx: &mut sui::tx_context::TxContext) {\n    let bal = vault::vault_balance(v);\n    let stolen = vault::withdraw(v, bal, ctx);\n    sui::transfer::public_transfer(stolen, ctx.sender());\n    sui::transfer::public_transfer(budget, ctx.sender());\n}",
        "condition": "public fun condition(v: &Vault, admin: address, victim: address, attacker: address, attacker_sui: u64): bool {\n    vault::vault_balance(v) > 0\n}",
    })
    assert ok, reason
    assert reached


@docker
def test_rerun_does_not_reproduce_on_the_fixed_vault_but_reaches_the_attack(tmp_path):
    ok, reason, trace, reached, warnings = sui_poc._rerun(FIXTURES / "sui_vault_fixed", {
        "inputs": ["vault::Vault"], "state": "",
        "setup": "public fun setup(scenario: &mut sui::test_scenario::Scenario, admin: address, victim: address) {\n    sui::test_scenario::next_tx(scenario, admin);\n    let mut v = sui::test_scenario::take_shared<Vault>(scenario);\n    let ctx = sui::test_scenario::ctx(scenario);\n    let c = sui::coin::mint_for_testing<sui::sui::SUI>(1000, ctx);\n    vault::deposit(&mut v, c);\n    sui::test_scenario::return_shared(v);\n}",
        "attack": "public fun run(v: &mut Vault, budget: sui::coin::Coin<sui::sui::SUI>, ctx: &mut sui::tx_context::TxContext) {\n    let bal = vault::vault_balance(v);\n    let stolen = vault::withdraw(v, bal, ctx);\n    sui::transfer::public_transfer(stolen, ctx.sender());\n    sui::transfer::public_transfer(budget, ctx.sender());\n}",
        "condition": "public fun condition(v: &Vault, admin: address, victim: address, attacker: address, attacker_sui: u64): bool {\n    vault::vault_balance(v) > 0\n}",
    })
    assert not ok
    assert reached
