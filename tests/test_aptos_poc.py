"""Offline unit tests for aptos/poc.py (_prepare/run_single/git calls stubbed, no Docker/model/network), plus a few
Docker-gated tests at the bottom against the real aptos_vault fixture pair -- mirrors test_solana/poc.py's split."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from intrpt.aptos import poc as aptos_poc

FIXTURES = Path(__file__).parent / "fixtures"
docker = pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0, reason="Docker not running")
PARTS = {"state": "struct S has copy, drop { dummy: bool }\npublic fun new(): S { S { dummy: true } }", "setup": "fun setup(_a: &signer, _v: &signer, _f: &signer): S { intrpt_state::new() }", "attack": "public fun run(_a: &signer, _s: &S) {}", "condition": "public fun condition(_s: &S): bool { true }"}


def _meta(repo_url=None, commit="pinned123", package_hint=""):
    return {"commit": commit, "root": ".", "repo_url": repo_url, "package_hint": package_hint}


def _cand(parts=PARTS):
    return {"id": "h1", "hypothesis": "idea", "rationale": "why", "severity": "high", "parts": parts}


def test_final_status_fixed_only_when_pinned_reproduced_and_head_actually_reruns_clean():
    assert aptos_poc.final_status(True, "NOT reproduced: probably fixed upstream", None) == "fixed"
    assert aptos_poc.final_status(False, "cannot check (compile error)", None) == "candidate"
    assert aptos_poc.final_status(False, "reproduced", None) == "candidate"
    assert aptos_poc.final_status(False, "NOT reproduced: probably fixed upstream", None) == "candidate"


def test_final_status_verified_needs_pinned_ok_and_independent_verified():
    assert aptos_poc.final_status(True, "reproduced", {"status": "verified"}) == "verified"
    assert aptos_poc.final_status(True, "reproduced", {"status": "failed"}) == "candidate"
    assert aptos_poc.final_status(False, "cannot check (x)", {"status": "verified"}) == "candidate"
    assert aptos_poc.final_status(True, "NOT reproduced: probably fixed upstream", {"status": "verified"}) == "fixed"


def test_result_text_distinguishes_a_real_fix_from_a_broken_rerun():
    assert aptos_poc._result_text(False, "condition still true", True, upstream=True) == "NOT reproduced: probably fixed upstream (condition still true)"
    assert aptos_poc._result_text(False, "condition still true", True, upstream=False) == "NOT reproduced (condition still true)"
    assert aptos_poc._result_text(False, "compile error: E0308", False) == "cannot check (compile error: E0308)"
    assert aptos_poc._result_text(None, "the code does not build: x", False) == "the code does not build: x"


def test_package_files_are_relative_to_the_whole_repo(tmp_path):
    repo = tmp_path / "repo"
    pkg = repo / "contracts" / "vault"
    (pkg / "sources").mkdir(parents=True)
    (pkg / "sources" / "vault.move").write_text("module a::vault {}\n")
    files = aptos_poc.package_files(pkg, repo)
    assert files == ["contracts/vault/sources/vault.move"]


def test_run_with_no_upstream_repo_is_a_candidate_not_verified(tmp_path, monkeypatch):
    snapshot = tmp_path / "work" / "h1" / "repo"
    (snapshot / "sources").mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(aptos_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(aptos_poc, "_rerun", lambda root, parts, log, hint="": (True, "", "ok", True))
    monkeypatch.setattr(aptos_poc.aptos_harness, "resolve_admin", lambda package, workdir=None: ({"x": "0x1"}, "0x1"))

    chk = aptos_poc.run("h1", _cand(), _meta(), tmp_path / "work" / "h1" / "poc")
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
    monkeypatch.setattr(aptos_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(aptos_poc.sources, "remote_head", lambda url: "head456")
    monkeypatch.setattr(aptos_poc.sources, "clone", lambda url, dest, commit=None, ref=None: dest.mkdir(parents=True) or commit)
    monkeypatch.setattr(aptos_poc.sources, "commit_date", lambda repo: "2026-01-01")
    monkeypatch.setattr(aptos_poc.aptos, "project_root", lambda repo, hint="": repo)
    monkeypatch.setattr(aptos_poc, "package_files", lambda package, repo_root: [])
    monkeypatch.setattr(aptos_poc.aptos_harness, "resolve_admin", lambda package, workdir=None: ({"x": "0x1"}, "0x1"))
    calls = {"n": 0}

    def fake_rerun(root, parts, log, hint=""):
        calls["n"] += 1
        return (True, "", "ok", True) if calls["n"] == 1 else (False, "condition still true", "", True)

    monkeypatch.setattr(aptos_poc, "_rerun", fake_rerun)
    chk = aptos_poc.run("h1", _cand(), _meta(repo_url="https://github.com/x/y"), tmp_path / "work" / "h1" / "poc")
    assert chk["pinned_result"] == "reproduced"
    assert chk["head_result"] == "NOT reproduced: probably fixed upstream (condition still true)"
    assert chk["status"] == "fixed"


def test_run_with_validate_reaches_verified_end_to_end(tmp_path, monkeypatch):
    snapshot = tmp_path / "work" / "h1" / "repo"
    (snapshot / "sources").mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(aptos_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(aptos_poc, "_rerun", lambda root, parts, log, hint="": (True, "", "ok", True))
    monkeypatch.setattr(aptos_poc.aptos_harness, "resolve_admin", lambda package, workdir=None: ({"x": "0x1"}, "0x1"))
    monkeypatch.setattr(aptos_poc, "independent", lambda root, cand, trace, model, log, hint="": {"status": "verified", "parts": PARTS, "trace": "indep-ok", "note": "", "admin_addr": "0x1"})

    chk = aptos_poc.run("h1", _cand(), _meta(), tmp_path / "work" / "h1" / "poc", validate=True)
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
    monkeypatch.setattr(aptos_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(aptos_poc, "_rerun", lambda root, parts, log, hint="": (True, "", "ok", True))
    monkeypatch.setattr(aptos_poc.aptos_harness, "resolve_admin", lambda package, workdir=None: ({"x": "0x1"}, "0x1"))
    monkeypatch.setattr(aptos_poc, "independent", lambda root, cand, trace, model, log, hint="": {"status": "failed", "note": "no proof"})

    chk = aptos_poc.run("h1", _cand(), _meta(), poc_dir, validate=True)
    assert chk["status"] == "candidate"
    assert not (poc_dir / "h1.independent.move").exists()
    assert not (poc_dir / "h1.independent.json").exists()


def test_independent_errors_without_a_condition(tmp_path):
    out = aptos_poc.independent(tmp_path, {"parts": {}}, "", "stub-model")
    assert out["status"] == "error"


def _stub_indep(monkeypatch, run_single=None):
    monkeypatch.setattr(aptos_poc.workspace, "tempdir", lambda prefix, near: near / "indep_work")
    monkeypatch.setattr(aptos_poc.aptos_audit, "_prepare", lambda r, work, hint="": r)
    monkeypatch.setattr(aptos_poc.aptos, "project_root", lambda w, hint="": w)
    monkeypatch.setattr(aptos_poc.aptos_harness, "resolve_admin", lambda package, workdir=None: ({"x": "0x1"}, "0x1"))
    monkeypatch.setattr(aptos_poc.aptos_audit, "file_index", lambda workdir, package: "(index)")
    monkeypatch.setattr(aptos_poc.aptos_harness, "run_single", run_single or (lambda *a, **k: (True, "", "ok", True)))
    monkeypatch.setattr(aptos_poc, "_rerun", lambda root, parts, log, hint="": (True, "", "", True))


def test_independent_verified_when_the_test_passes_and_reruns_clean(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)

    def fake_ask(prompt, schema, model):
        if schema is aptos_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "state": "struct S has copy, drop {}", "setup": "fun setup() {}", "attack": "", "note": "my own attack"}

    monkeypatch.setattr(aptos_poc, "ask", fake_ask)
    res = aptos_poc.independent(root, _cand(parts={"condition": "true"}), "earlier trace", "sonnet")
    assert res["status"] == "verified"
    assert res["parts"]["condition"] == "true"


def test_independent_fails_when_the_judge_says_no_harm_shown(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)

    def fake_ask(prompt, schema, model):
        if schema is aptos_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": False, "note": "never exercises the real instruction the harm depends on"}
        return {"action": "test", "state": "struct S has copy, drop {}", "setup": "fun setup() {}", "attack": "", "note": "x"}

    monkeypatch.setattr(aptos_poc, "ask", fake_ask)
    res = aptos_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"
    assert "judge rejected" in res["note"]
    assert "never exercises the real instruction" in res["note"]


def test_independent_retries_after_a_judge_rejection_and_verifies_on_the_next_test(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    judge_calls, indep_prompts = [], []

    def fake_ask(prompt, schema, model):
        if schema is aptos_poc.JUDGE_SCHEMA:
            judge_calls.append(1)
            return {"demonstrates_harm": False, "note": "no harm shown"} if len(judge_calls) == 1 else {"demonstrates_harm": True, "note": "now it does"}
        indep_prompts.append(prompt)
        return {"action": "test", "state": "struct S has copy, drop {}", "setup": "fun setup() {}", "attack": "", "note": "x"}

    monkeypatch.setattr(aptos_poc, "ask", fake_ask)
    res = aptos_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "verified"
    assert len(judge_calls) == 2
    assert any("judge rejected it: no harm shown" in p for p in indep_prompts)


def test_independent_gives_up_after_judge_turns_rejections_in_a_row(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    judge_calls = []

    def fake_ask(prompt, schema, model):
        if schema is aptos_poc.JUDGE_SCHEMA:
            judge_calls.append(1)
            return {"demonstrates_harm": False, "note": "nope"}
        return {"action": "test", "state": "struct S has copy, drop {}", "setup": "fun setup() {}", "attack": "", "note": "x"}

    monkeypatch.setattr(aptos_poc, "ask", fake_ask)
    res = aptos_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"
    assert f"rejected {aptos_poc.JUDGE_TURNS} proofs in a row" in res["note"]
    assert len(judge_calls) == aptos_poc.JUDGE_TURNS


def test_independent_done_after_a_rejection_reports_the_judges_note(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    calls = {"n": 0}

    def fake_ask(prompt, schema, model):
        if schema is aptos_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": False, "note": "flips an unrelated balance"}
        calls["n"] += 1
        if calls["n"] == 1:
            return {"action": "test", "state": "struct S has copy, drop {}", "setup": "fun setup() {}", "attack": "", "note": "x"}
        return {"action": "done", "note": "giving up"}

    monkeypatch.setattr(aptos_poc, "ask", fake_ask)
    res = aptos_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"
    assert "flips an unrelated balance" in res["note"]


def test_independent_fails_when_done_without_a_passing_test(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch, run_single=lambda *a, **k: (False, "condition still true", "ok", True))
    calls = {"n": 0}

    def fake_ask(prompt, schema, model):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"action": "test", "state": "struct S has copy, drop {}", "setup": "fun setup() {}", "attack": "", "note": "try"}
        return {"action": "done", "note": "cannot break it"}

    monkeypatch.setattr(aptos_poc, "ask", fake_ask)
    res = aptos_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"


def test_independent_shows_the_judge_the_models_own_state(tmp_path, monkeypatch):
    """`state`/`condition` share one module -- a helper the independent model's own `state` declares and
    `condition` calls is otherwise invisible to a judge shown `condition` alone (the same gap fixed for
    sui/poc.py's judge_condition)."""
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    seen = {}

    def fake_ask(prompt, schema, model):
        if schema is aptos_poc.JUDGE_SCHEMA:
            seen["prompt"] = prompt
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "state": "struct S has copy, drop {}\npublic fun helper(_s: &S): bool { true }", "setup": "fun setup() {}", "attack": "", "note": "x"}

    monkeypatch.setattr(aptos_poc, "ask", fake_ask)
    res = aptos_poc.independent(root, _cand(parts={"condition": "helper(s)"}), "", "sonnet")
    assert res["status"] == "verified"
    assert "fun helper" in seen["prompt"] and "helper(s)" in seen["prompt"]


def test_judge_note_does_not_match_a_marked_names_substring(tmp_path, monkeypatch):
    """A marked function's bare name must not match as a mere substring of a longer, unrelated identifier in
    `attack` (e.g. `bid` inside `forbid_call`) -- only a real call to it should trigger the judge note."""
    root = tmp_path / "root"
    root.mkdir()
    _stub_indep(monkeypatch)
    monkeypatch.setattr(aptos_poc.aptos_harness, "marked_entry_functions", lambda package, workdir=None: ["bid"])
    seen = {}

    def fake_ask(prompt, schema, model):
        if schema is aptos_poc.JUDGE_SCHEMA:
            seen["prompt"] = prompt
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "state": "", "setup": "fun setup() {}", "attack": "public fun run() { forbid_call(); }", "note": "x"}

    monkeypatch.setattr(aptos_poc, "ask", fake_ask)
    res = aptos_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "verified"
    assert "intrpt rewrote" not in seen["prompt"]


@docker
def test_rerun_reproduces_on_the_buggy_vault(tmp_path):
    ok, reason, trace, reached = aptos_poc._rerun(FIXTURES / "aptos_vault", _cand()["parts"] | {
        "setup": "fun setup(admin: &signer, victim: &signer, fw: &signer): S {\n    let (b, m) = aptos_framework::aptos_coin::initialize_for_test(fw);\n    aptos_framework::aptos_account::create_account(std::signer::address_of(victim));\n    aptos_framework::aptos_account::create_account(@0x999999);\n    0x100::vault::init(admin);\n    aptos_framework::aptos_coin::mint(fw, std::signer::address_of(victim), 1000);\n    0x100::vault::deposit(victim, std::signer::address_of(admin), 1000);\n    aptos_framework::coin::destroy_burn_cap(b);\n    aptos_framework::coin::destroy_mint_cap(m);\n    intrpt_state::new(std::signer::address_of(admin))\n}",
        "attack": "public fun run(attacker: &signer, s: &S) { 0x100::vault::withdraw(attacker, intrpt_state::vault(s), 1000); }",
        "condition": "public fun condition(s: &S): bool { aptos_framework::coin::balance<aptos_framework::aptos_coin::AptosCoin>(@0x999999) == 0 }",
        "state": "struct S has copy, drop { vault: address }\npublic fun vault(s: &S): address { s.vault }\npublic fun new(vault: address): S { S { vault } }",
    }, print)
    assert ok, reason
    assert reached


@docker
def test_rerun_does_not_reproduce_on_the_fixed_vault_but_reaches_the_attack(tmp_path):
    ok, reason, trace, reached = aptos_poc._rerun(FIXTURES / "aptos_vault_fixed", {
        "setup": "fun setup(admin: &signer, victim: &signer, fw: &signer): S {\n    let (b, m) = aptos_framework::aptos_coin::initialize_for_test(fw);\n    aptos_framework::aptos_account::create_account(std::signer::address_of(victim));\n    aptos_framework::aptos_account::create_account(@0x999999);\n    0x100::vault::init(admin);\n    aptos_framework::aptos_coin::mint(fw, std::signer::address_of(victim), 1000);\n    0x100::vault::deposit(victim, std::signer::address_of(admin), 1000);\n    aptos_framework::coin::destroy_burn_cap(b);\n    aptos_framework::coin::destroy_mint_cap(m);\n    intrpt_state::new(std::signer::address_of(admin))\n}",
        "attack": "public fun run(attacker: &signer, s: &S) { 0x100::vault::withdraw(attacker, intrpt_state::vault(s), 1000); }",
        "condition": "public fun condition(s: &S): bool { aptos_framework::coin::balance<aptos_framework::aptos_coin::AptosCoin>(@0x999999) == 0 }",
        "state": "struct S has copy, drop { vault: address }\npublic fun vault(s: &S): address { s.vault }\npublic fun new(vault: address): S { S { vault } }",
    }, print)
    assert not ok
    assert reached
