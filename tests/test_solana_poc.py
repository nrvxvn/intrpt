"""Offline unit tests for solana/poc.py: `_prepare`/`run_single`/git calls are stubbed, like
test_solana/audit.py's test_plan_attack_triage_offline, so these need no Docker, no model and no network.
A few tests at the bottom are Docker-gated and build the real `solana_vault` fixture pair."""

import json
from pathlib import Path

from intrpt import harness, solana
from intrpt.solana import poc as solana_poc
from test_solana_harness import DOS_PARTS
from test_solana_harness import PARTS as VAULT_PARTS
from test_solana_harness import docker

PARTS = {"state": "pub struct S {}", "setup": "S {}", "attack": "", "condition": "true"}
FIXTURES = Path(__file__).parent / "fixtures"


def _meta(tmp_path, repo_url=None, commit="pinned123"):
    return {"commit": commit, "root": ".", "repo_url": repo_url}


def _cand(parts=PARTS):
    return {"id": "h1", "hypothesis": "idea", "rationale": "why", "severity": "high", "parts": parts}


def _ask_test_then_harm(prompt, schema, model):
    """A stub `ask` for an `independent()` call expected to verify: answers the turn-loop's `test` action, then the
    judge's question with demonstrates_harm=True."""
    if schema is solana_poc.JUDGE_SCHEMA:
        return {"demonstrates_harm": True, "note": "yes"}
    return {"action": "test", "state": "pub struct S {}", "setup": "S {}", "attack": "", "note": "x"}


def test_final_status_fixed_only_when_pinned_reproduced_and_head_actually_reruns_clean():
    assert solana_poc.final_status(True, "NOT reproduced: probably fixed upstream", None) == "fixed"
    assert solana_poc.final_status(False, "cannot check (compile error)", None) == "candidate"
    assert solana_poc.final_status(False, "reproduced", None) == "candidate"
    assert solana_poc.final_status(False, "NOT reproduced: probably fixed upstream", None) == "candidate"  # never reproduced to start with


def test_final_status_verified_needs_pinned_ok_and_independent_verified():
    assert solana_poc.final_status(True, "reproduced", {"status": "verified"}) == "verified"
    assert solana_poc.final_status(True, "reproduced", {"status": "failed"}) == "candidate"
    assert solana_poc.final_status(False, "cannot check (x)", {"status": "verified"}) == "candidate"  # never reproduced on pinned
    assert solana_poc.final_status(True, "NOT reproduced: probably fixed upstream", {"status": "verified"}) == "fixed"  # fixed wins over verified


def test_result_text_distinguishes_a_real_fix_from_a_broken_rerun():
    assert solana_poc._result_text(False, "condition still true", True, upstream=True) == "NOT reproduced: probably fixed upstream (condition still true)"
    assert solana_poc._result_text(False, "condition still true", True, upstream=False) == "NOT reproduced (condition still true)"
    assert solana_poc._result_text(False, "compile error: E0308", False) == "cannot check (compile error: E0308)"
    assert solana_poc._result_text(None, "the code does not build: x", False) == "the code does not build: x"


def test_program_files_are_relative_to_the_whole_repo_not_the_anchor_project(tmp_path):
    """A monorepo's Anchor project can sit several directories below the cloned repo root (e.g. GitHub's
    `tokens/token-fundraiser/anchor`): upstream_changes needs paths relative to the repo, for the GitHub API."""
    repo = tmp_path / "repo"
    root = repo / "tokens" / "token-fundraiser" / "anchor"
    crate = root / "programs" / "fundraiser"
    (crate / "src").mkdir(parents=True)
    (crate / "Cargo.toml").write_text("[package]\nname = \"fundraiser\"\n")
    (crate / "src" / "lib.rs").write_text('declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");')
    files = solana_poc.program_files(root, repo)
    assert files == ["tokens/token-fundraiser/anchor/programs/fundraiser/src/lib.rs"]


def test_run_with_no_upstream_repo_is_a_candidate_not_verified(tmp_path, monkeypatch):
    snapshot = tmp_path / "work" / "h1" / "repo"
    snapshot.mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(solana_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda root, work: (root, [("vault", "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS", root / "vault.so")]))
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda *a, **k: (True, "", "INTRPT_EVENT: ok", True))

    chk = solana_poc.run("h1", _cand(), _meta(tmp_path), tmp_path / "work" / "h1" / "poc")
    assert chk["pinned_result"] == "reproduced"
    assert chk["head_result"] == "not applicable (no upstream repository)"
    assert chk["status"] == "candidate"
    assert chk["independent"] is None
    assert json.loads((tmp_path / "work" / "h1" / "poc" / "h1.json").read_text())["status"] == "candidate"
    assert (tmp_path / "work" / "h1" / "poc" / "h1.rs").exists()


def test_run_marks_fixed_when_the_same_attack_fails_to_reach_the_condition_on_head(tmp_path, monkeypatch):
    snapshot = tmp_path / "work" / "h1" / "repo"
    snapshot.mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(solana_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda root, work: (root, [("vault", "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS", root / "vault.so")]))
    monkeypatch.setattr(solana_poc.sources, "remote_head", lambda url: "head456")
    monkeypatch.setattr(solana_poc.sources, "clone", lambda url, dest, commit=None, ref=None: dest.mkdir(parents=True) or commit)
    monkeypatch.setattr(solana_poc.sources, "commit_date", lambda repo: "2026-01-01")
    monkeypatch.setattr(solana_poc.solana, "project_root", lambda repo, hint="": repo)
    monkeypatch.setattr(solana_poc, "program_files", lambda root, repo_root: [])
    calls = {"n": 0}

    def fake_run_single(runner_dir, programs, parts, name, victims):
        calls["n"] += 1
        if calls["n"] == 1:  # pinned: still vulnerable
            return True, "", "INTRPT_EVENT: ok", True
        return False, "condition still true after the attack", "INTRPT_EVENT: ok", True  # HEAD: the attack no longer works

    monkeypatch.setattr(solana_poc.solana_harness, "run_single", fake_run_single)

    chk = solana_poc.run("h1", _cand(), _meta(tmp_path, repo_url="https://github.com/org/repo"), tmp_path / "work" / "h1" / "poc")
    assert chk["pinned_result"] == "reproduced"
    assert chk["head_result"].startswith("NOT reproduced")
    assert chk["status"] == "fixed"


def test_run_passes_repo_root_relative_paths_to_upstream_changes(tmp_path, monkeypatch):
    """End-to-end on `program_files` (not stubbed): a monorepo subfolder project must still produce repo-root-relative
    paths for the upstream-history lookup. Regression test for the bug the advisor caught: `program_files` was
    returning project-relative paths, which silently found nothing against the GitHub API."""
    snapshot = tmp_path / "work" / "h1" / "repo"
    snapshot.mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(solana_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda root, work: (root, [("vault", "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS", root / "vault.so")]))
    monkeypatch.setattr(solana_poc.sources, "remote_head", lambda url: "head456")

    def fake_clone(url, dest, commit=None, ref=None):
        crate = dest / "sub" / "anchor" / "programs" / "fundraiser"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text("[package]\nname = \"fundraiser\"\n")
        (crate / "src" / "lib.rs").write_text('declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");')
        (dest / "sub" / "anchor" / "Anchor.toml").write_text("[programs.localnet]\n")
        return commit

    monkeypatch.setattr(solana_poc.sources, "clone", fake_clone)
    monkeypatch.setattr(solana_poc.sources, "commit_date", lambda repo: "2026-01-01")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda *a, **k: (True, "", "INTRPT_EVENT: ok", True))
    seen = {}

    def fake_upstream_changes(repo_url, since, files, limit=5):
        seen["files"] = files
        return {}

    monkeypatch.setattr(solana_poc, "upstream_changes", fake_upstream_changes)

    meta = {**_meta(tmp_path, repo_url="https://github.com/org/repo"), "root": "sub/anchor"}
    solana_poc.run("h1", _cand(), meta, tmp_path / "work" / "h1" / "poc")
    assert seen["files"] == ["sub/anchor/programs/fundraiser/src/lib.rs"]


def test_run_does_not_call_a_rerun_that_never_reached_the_attack_fixed(tmp_path, monkeypatch):
    """A HEAD copy that merely fails to compile/build must stay a candidate, not look "fixed"."""
    snapshot = tmp_path / "work" / "h1" / "repo"
    snapshot.mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(solana_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda root, work: (root, [("vault", "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS", root / "vault.so")]))
    monkeypatch.setattr(solana_poc.sources, "remote_head", lambda url: "head456")
    monkeypatch.setattr(solana_poc.sources, "clone", lambda url, dest, commit=None, ref=None: dest.mkdir(parents=True) or commit)
    monkeypatch.setattr(solana_poc.sources, "commit_date", lambda repo: "2026-01-01")
    monkeypatch.setattr(solana_poc.solana, "project_root", lambda repo, hint="": repo)
    monkeypatch.setattr(solana_poc, "program_files", lambda root, repo_root: [])
    calls = {"n": 0}

    def fake_run_single(runner_dir, programs, parts, name, victims):
        calls["n"] += 1
        if calls["n"] == 1:
            return True, "", "INTRPT_EVENT: ok", True
        return False, "compile error: E0308", "", False  # HEAD build/compile never reached the attack

    monkeypatch.setattr(solana_poc.solana_harness, "run_single", fake_run_single)

    chk = solana_poc.run("h1", _cand(), _meta(tmp_path, repo_url="https://github.com/org/repo"), tmp_path / "work" / "h1" / "poc")
    assert chk["head_result"].startswith("cannot check")
    assert chk["status"] == "candidate"


def test_independent_verified_when_the_test_passes_and_reruns_clean(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (tmp_path / "work").mkdir()
    monkeypatch.setattr(solana_poc.workspace, "tempdir", lambda prefix, near: tmp_path / "work" / "indep")
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda r, work: (r, [("vault", "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS", r / "vault.so")]))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda runner_dir, programs, parts, name, victims: (True, "", "INTRPT_EVENT: ok", True))
    monkeypatch.setattr(solana_poc, "_rerun", lambda root, parts, name, log: (True, "", "", True))

    def fake_ask(prompt, schema, model):
        if schema is solana_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "state": "pub struct S {}", "setup": "S {}", "attack": "", "note": "my own attack"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)

    res = solana_poc.independent(root, _cand(parts={"condition": "true"}), "earlier trace", "sonnet")
    assert res["status"] == "verified"
    assert res["parts"]["condition"] == "true"


def test_independent_shows_the_judge_the_candidates_fixed_victim_step(tmp_path, monkeypatch):
    """The judge call's `attack` text is shared with EVM's harness.judge (no victim_step parameter), so victim_step
    must be appended there as real code, not dropped: this proves it actually reaches the judge prompt."""
    root = tmp_path / "root"
    monkeypatch.setattr(solana_poc.workspace, "tempdir", lambda prefix, near: tmp_path / "work" / "indep_vs")
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda r, work: (r, []))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda *a, **k: (True, "", "INTRPT_EVENT: ok", True))
    monkeypatch.setattr(solana_poc, "_rerun", lambda root, parts, name, log: (True, "", "", True))

    seen = {}

    def fake_ask(prompt, schema, model):
        if schema is solana_poc.JUDGE_SCHEMA:
            seen["prompt"] = prompt
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "state": "pub struct S {}", "setup": "S {}", "attack": "", "note": "x"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)

    cand = _cand(parts={"condition": "true", "victim_step": "let _ = vc.victim_pubkey(0);"})
    res = solana_poc.independent(root, cand, "", "sonnet")
    assert res["status"] == "verified"
    assert "fn victim_step" in seen["prompt"]
    assert "vc.victim_pubkey(0)" in seen["prompt"]


def test_independent_shows_the_judge_the_models_own_state(tmp_path, monkeypatch):
    """`condition` alone can hide a helper the independent model smuggled into its own `state` (an `impl S` block
    isn't statically forbidden): the judge must be shown `state` alongside `condition`, not `condition` alone."""
    root = tmp_path / "root"
    monkeypatch.setattr(solana_poc.workspace, "tempdir", lambda prefix, near: tmp_path / "work" / "indep_state")
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda r, work: (r, []))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda *a, **k: (True, "", "INTRPT_EVENT: ok", True))
    monkeypatch.setattr(solana_poc, "_rerun", lambda root, parts, name, log: (True, "", "", True))

    seen = {}

    def fake_ask(prompt, schema, model):
        if schema is solana_poc.JUDGE_SCHEMA:
            seen["prompt"] = prompt
            return {"demonstrates_harm": True, "note": "yes"}
        return {"action": "test", "state": "pub struct S { pub a: u64 }\nimpl S { pub fn helper(&self) -> bool { true } }", "setup": "S { a: 0 }", "attack": "", "note": "x"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)
    res = solana_poc.independent(root, _cand(parts={"condition": "s.helper()"}), "", "sonnet")
    assert res["status"] == "verified"
    assert "fn helper" in seen["prompt"] and "s.helper()" in seen["prompt"]


def test_independent_fails_when_the_judge_says_no_harm_shown(tmp_path, monkeypatch):
    """Regression: breaking `condition` is not enough if the attack does not actually show the hypothesis's harm
    (e.g. it flips a balance check through an unrelated technicality, skipping the step the harm depends on)."""
    root = tmp_path / "root"
    monkeypatch.setattr(solana_poc.workspace, "tempdir", lambda prefix, near: tmp_path / "work" / "indep3")
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda r, work: (r, []))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda *a, **k: (True, "", "INTRPT_EVENT: ok", True))
    monkeypatch.setattr(solana_poc, "_rerun", lambda root, parts, name, log: (True, "", "", True))

    def fake_ask(prompt, schema, model):
        if schema is solana_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": False, "note": "never exercises the real instruction the harm depends on"}
        return {"action": "test", "state": "pub struct S {}", "setup": "S {}", "attack": "", "note": "x"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)

    res = solana_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"
    assert "judge rejected" in res["note"]
    assert "never exercises the real instruction" in res["note"]


def test_independent_retries_after_a_judge_rejection_and_verifies_on_the_next_test(tmp_path, monkeypatch):
    """A judge rejection must go back to the model as feedback (not end independent() immediately): the model gets
    another chance, and a later test that does demonstrate the harm is still accepted."""
    root = tmp_path / "root"
    monkeypatch.setattr(solana_poc.workspace, "tempdir", lambda prefix, near: tmp_path / "work" / "indep3b")
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda r, work: (r, []))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda *a, **k: (True, "", "INTRPT_EVENT: ok", True))
    monkeypatch.setattr(solana_poc, "_rerun", lambda root, parts, name, log: (True, "", "", True))

    judge_calls, indep_prompts = [], []

    def fake_ask(prompt, schema, model):
        if schema is solana_poc.JUDGE_SCHEMA:
            judge_calls.append(1)
            return {"demonstrates_harm": False, "note": "no harm shown"} if len(judge_calls) == 1 else {"demonstrates_harm": True, "note": "now it does"}
        indep_prompts.append(prompt)
        return {"action": "test", "state": "pub struct S {}", "setup": "S {}", "attack": "", "note": "x"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)

    res = solana_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "verified"
    assert len(judge_calls) == 2
    assert any("judge rejected it: no harm shown" in p for p in indep_prompts)  # the rejection note must reach the model


def test_independent_gives_up_after_judge_turns_rejections_in_a_row(tmp_path, monkeypatch):
    root = tmp_path / "root"
    monkeypatch.setattr(solana_poc.workspace, "tempdir", lambda prefix, near: tmp_path / "work" / "indep3c")
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda r, work: (r, []))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda *a, **k: (True, "", "INTRPT_EVENT: ok", True))
    monkeypatch.setattr(solana_poc, "_rerun", lambda root, parts, name, log: (True, "", "", True))

    judge_calls = []

    def fake_ask(prompt, schema, model):
        if schema is solana_poc.JUDGE_SCHEMA:
            judge_calls.append(1)
            return {"demonstrates_harm": False, "note": "nope"}
        return {"action": "test", "state": "pub struct S {}", "setup": "S {}", "attack": "", "note": "x"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)

    res = solana_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"
    assert f"rejected {solana_poc.JUDGE_TURNS} proofs in a row" in res["note"]
    assert len(judge_calls) == solana_poc.JUDGE_TURNS  # stops the instant the cap is hit: no extra unjudged test/turn spent


def test_independent_done_after_a_rejection_reports_the_judges_note(tmp_path, monkeypatch):
    """A `done` answered right after a judge rejection must not be treated as "no test ever ran" (ran must already
    be nonzero from the rejected-but-passing test), and its failure note should carry the judge's reason, not just
    the model's own (possibly uninformative) `done` note."""
    root = tmp_path / "root"
    monkeypatch.setattr(solana_poc.workspace, "tempdir", lambda prefix, near: tmp_path / "work" / "indep3d")
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda r, work: (r, []))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda *a, **k: (True, "", "INTRPT_EVENT: ok", True))
    monkeypatch.setattr(solana_poc, "_rerun", lambda root, parts, name, log: (True, "", "", True))

    calls = {"n": 0}

    def fake_ask(prompt, schema, model):
        if schema is solana_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": False, "note": "flips an unrelated balance"}
        calls["n"] += 1
        if calls["n"] == 1:
            return {"action": "test", "state": "pub struct S {}", "setup": "S {}", "attack": "", "note": "x"}
        return {"action": "done", "note": "giving up"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)

    res = solana_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"
    assert "flips an unrelated balance" in res["note"]  # the judge's reason, not just "giving up"


def test_strip_comments_removes_line_and_block_comments_but_keeps_code():
    text = 'ix(program, "withdraw", vec![]); // front-run via precreate\n/* block\ncomment */\nlet x = 1;'
    stripped = harness.strip_comments(text)
    assert "front-run" not in stripped
    assert "block" not in stripped
    assert 'ix(program, "withdraw", vec![]);' in stripped
    assert "let x = 1;" in stripped


def test_independent_fails_when_done_without_a_passing_test(tmp_path, monkeypatch):
    root = tmp_path / "root"
    monkeypatch.setattr(solana_poc.workspace, "tempdir", lambda prefix, near: tmp_path / "work" / "indep2")
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda r, work: (r, []))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    calls = {"n": 0}

    def fake_ask(prompt, schema, model):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"action": "test", "state": "pub struct S {}", "setup": "S {}", "attack": "", "note": "try"}
        return {"action": "done", "note": "cannot break it"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda *a, **k: (False, "condition still true", "INTRPT_EVENT: ok", True))

    res = solana_poc.independent(root, _cand(parts={"condition": "true"}), "", "sonnet")
    assert res["status"] == "failed"


def test_independent_errors_without_a_condition(tmp_path):
    assert solana_poc.independent(tmp_path, _cand(parts={}), "", "sonnet")["status"] == "error"


def test_run_with_validate_reaches_verified_end_to_end(tmp_path, monkeypatch):
    """Integration of run() with validate=True, everything stubbed: checks the wiring (final_status, report, saved
    poc/<id>.independent.rs/.json), not the harness itself."""
    snapshot = tmp_path / "work" / "h1" / "repo"
    snapshot.mkdir(parents=True)
    (tmp_path / "work" / "h1" / "poc").mkdir(parents=True)
    monkeypatch.setattr(solana_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda root, work: (root, [("vault", "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS", root / "vault.so")]))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda runner_dir, programs, parts, name, victims: (True, "", "INTRPT_EVENT: ok", True))
    monkeypatch.setattr(solana_poc, "ask", _ask_test_then_harm)

    chk = solana_poc.run("h1", _cand(parts={**PARTS, "condition": "true"}), _meta(tmp_path), tmp_path / "work" / "h1" / "poc", validate=True)
    assert chk["independent"]["status"] == "verified"
    assert chk["status"] == "verified"
    assert (tmp_path / "work" / "h1" / "poc" / "h1.independent.rs").exists()
    assert (tmp_path / "work" / "h1" / "poc" / "h1.independent.json").exists()


def test_a_failed_revalidate_clears_the_stale_proof_instead_of_resurrecting_it(tmp_path, monkeypatch):
    """Regression: an earlier verified run, then a --validate that now fails, must not leave behind a sidecar that a
    later plain `poc` (no model) reruns and calls verified again."""
    snapshot = tmp_path / "work" / "h1" / "repo"
    snapshot.mkdir(parents=True)
    poc_dir = tmp_path / "work" / "h1" / "poc"
    poc_dir.mkdir(parents=True)
    monkeypatch.setattr(solana_poc.workspace, "tdir", lambda slug: tmp_path / "work" / slug)
    monkeypatch.setattr(solana_poc.solana_audit, "_prepare", lambda root, work: (root, [("vault", "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS", root / "vault.so")]))
    monkeypatch.setattr(solana_poc.solana_audit, "file_index", lambda workdir, root: "(index)")
    monkeypatch.setattr(solana_poc.solana_harness, "run_single", lambda runner_dir, programs, parts, name, victims: (True, "", "INTRPT_EVENT: ok", True))
    monkeypatch.setattr(solana_poc, "ask", _ask_test_then_harm)
    cand = _cand(parts={**PARTS, "condition": "true"})
    meta = _meta(tmp_path)

    chk = solana_poc.run("h1", cand, meta, poc_dir, validate=True)
    assert chk["status"] == "verified"
    assert (poc_dir / "h1.independent.json").exists()

    monkeypatch.setattr(solana_poc, "independent", lambda root, cand, trace, model, log=print: {"status": "failed", "note": "no longer breaks it"})
    chk = solana_poc.run("h1", cand, meta, poc_dir, validate=True)
    assert chk["status"] == "candidate"
    assert not (poc_dir / "h1.independent.json").exists()
    assert not (poc_dir / "h1.independent.rs").exists()

    chk = solana_poc.run("h1", cand, meta, poc_dir, validate=False)
    assert chk["independent"] is None
    assert chk["status"] == "candidate"


@docker
def test_rerun_reproduces_on_the_buggy_vault(tmp_path):
    root = tmp_path / "root"
    solana.prepare_workdir(FIXTURES / "solana_vault", root)
    ok, reason, _, reached = solana_poc._rerun(solana.project_root(root), VAULT_PARTS, "poc_h1", print)
    assert (ok, reached) == (True, True), reason


@docker
def test_rerun_does_not_reproduce_on_the_fixed_vault_but_reaches_the_attack(tmp_path):
    root = tmp_path / "root"
    solana.prepare_workdir(FIXTURES / "solana_vault_fixed", root)
    ok, reason, _, reached = solana_poc._rerun(solana.project_root(root), VAULT_PARTS, "poc_h1", print)
    assert (ok, reached) == (False, True), reason


@docker
def test_independent_verifies_on_the_real_buggy_vault(tmp_path, monkeypatch):
    """Positive control: the stubbed 'model' sends the real, known-working attack once; it must verify."""
    root = tmp_path / "root"
    solana.prepare_workdir(FIXTURES / "solana_vault", root)

    def fake_ask(prompt, schema, model):
        if schema is solana_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": True, "note": "yes, drains the victim's deposit"}
        return {"action": "test", **VAULT_PARTS, "note": "real attack"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)
    res = solana_poc.independent(solana.project_root(root), _cand(parts=VAULT_PARTS), "", "sonnet")
    assert res["status"] == "verified"


@docker
def test_independent_does_not_verify_on_the_real_fixed_vault(tmp_path, monkeypatch):
    """Negative control: the same real attack fails to reach `attack()`'s fixed Withdraw on the patched vault; the
    second model (stubbed: sends it once, then gives up) must not be scored as verified."""
    root = tmp_path / "root"
    solana.prepare_workdir(FIXTURES / "solana_vault_fixed", root)
    calls = {"n": 0}

    def fake_ask(prompt, schema, model):
        calls["n"] += 1
        return {"action": "test", **VAULT_PARTS, "note": "real attack"} if calls["n"] == 1 else {"action": "done", "note": "cannot break it"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)
    res = solana_poc.independent(solana.project_root(root), _cand(parts=VAULT_PARTS), "", "sonnet")
    assert res["status"] == "failed"


@docker
def test_independent_verifies_victim_step_on_the_real_buggy_fundraiser(tmp_path, monkeypatch):
    """Positive control for `victim_step` through the full `independent()` path (clean rerun + judge), not just
    `run_single` directly: the stubbed model sends the real, known-working attack once; it must verify."""
    root = tmp_path / "root"
    solana.prepare_workdir(FIXTURES / "solana_precreate_dos", root)

    def fake_ask(prompt, schema, model):
        if schema is solana_poc.JUDGE_SCHEMA:
            return {"demonstrates_harm": True, "note": "blocks the maker's own initialize"}
        return {"action": "test", **{k: v for k, v in DOS_PARTS.items() if k != "victim_step"}, "note": "real attack"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)
    res = solana_poc.independent(solana.project_root(root), _cand(parts=DOS_PARTS), "", "sonnet")
    assert res["status"] == "verified"


@docker
def test_independent_does_not_verify_victim_step_on_the_real_fixed_fundraiser(tmp_path, monkeypatch):
    """Negative control: the same real attack no longer blocks the fixed `initialize` on the patched fundraiser."""
    root = tmp_path / "root"
    solana.prepare_workdir(FIXTURES / "solana_precreate_dos_fixed", root)
    calls = {"n": 0}

    def fake_ask(prompt, schema, model):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"action": "test", **{k: v for k, v in DOS_PARTS.items() if k != "victim_step"}, "note": "real attack"}
        return {"action": "done", "note": "cannot make the maker's own initialize fail"}

    monkeypatch.setattr(solana_poc, "ask", fake_ask)
    res = solana_poc.independent(solana.project_root(root), _cand(parts=DOS_PARTS), "", "sonnet")
    assert res["status"] == "failed"
