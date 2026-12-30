import pytest

from intrpt import harness
from intrpt.evm import audit, forge
from intrpt.models import Hypothesis


def _inv(id, hyp="idea", kb=()):
    return Hypothesis(id=id, description="d", hypothesis=hyp, kb_classes=list(kb))


def test_audit_uses_the_saved_plan_and_cleans_its_copies(tmp_path, monkeypatch):
    import json

    repo, run = tmp_path / "repo", tmp_path / "run"
    (repo / "src").mkdir(parents=True)
    (repo / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    run.mkdir()
    (run / "hypotheses.json").write_text(json.dumps([_inv("a").model_dump(), _inv("b").model_dump()]))
    monkeypatch.setattr(forge, "ensure_deps", lambda w: None)
    monkeypatch.setattr(audit, "plan", lambda *a, **k: pytest.fail("a saved plan must not be replanned"))
    monkeypatch.setattr(audit, "attack", lambda work, inv, n, *a, **k: {"status": "no_hit", "turns": 1, "tests": 1, "note": inv.id})
    res = audit.run(repo, run, "m", log=lambda *_: None)
    assert [r["id"] for r in res] == ["a", "b"] and not (run / ".work").exists()
    audit.write_report(run, res)
    assert (run / "audit.md").exists() and (run / "audit.json").exists()


def test_replan_keeps_the_old_plan_and_tells_the_model_to_avoid_it(tmp_path, monkeypatch):
    import json

    repo, run = tmp_path / "repo", tmp_path / "run"
    (repo / "src").mkdir(parents=True)
    (repo / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    run.mkdir()
    (run / "hypotheses.json").write_text(json.dumps([_inv("old_one").model_dump()]))
    monkeypatch.setattr(forge, "ensure_deps", lambda w: None)
    seen = {}

    def fake_plan(workdir, repo_, model, k, log, notes="", avoid=None):
        seen["avoid"] = avoid
        return [_inv("new_one")]

    monkeypatch.setattr(audit, "plan", fake_plan)
    monkeypatch.setattr(audit, "attack", lambda work, inv, n, *a, **k: {"status": "no_hit", "turns": 1, "tests": 1, "note": inv.id})
    res = audit.run(repo, run, "m", log=lambda *_: None, replan=True)
    assert [r["id"] for r in res] == ["new_one"]
    assert [h.id for h in seen["avoid"]] == ["old_one"]
    assert json.loads((run / "hypotheses.previous.json").read_text())[0]["id"] == "old_one"
    assert json.loads((run / "hypotheses.json").read_text())[0]["id"] == "new_one"


def test_read_files_stays_inside_the_repo(tmp_path):
    work, outside = tmp_path / "work", tmp_path / "secret.sol"
    (work / "src").mkdir(parents=True)
    (work / "src" / "A.sol").write_text("contract A {}")
    (work / "bin.json").write_text("{}")
    outside.write_text("SECRET")
    (work / "src" / "link.sol").symlink_to(outside)
    text, budget, refused = audit.read_files(work, ["src/A.sol", "../secret.sol", "src/link.sol", "bin.json", "src/none.sol"], 1000)
    assert "contract A" in text and "SECRET" not in text and len(refused) == 4 and budget == 1000 - len("contract A {}")


def test_test_source_and_rules():
    t = {"imports": 'import "../../src/V.sol";', "state": "V v;", "setup": "v = new V();", "body": "vm.prank(a);\nv.f();", "condition": "v.x() == 0;"}
    src = audit.test_source_of(3, t)
    assert "contract IntrptAudit_3 is Test" in src and "assertTrue(v.x() == 0," in src and "assertFalse(v.x() == 0," in src
    audit.check_test(t)
    for bad in ({**t, "body": "vm.store(a, b, c);"}, {**t, "setup": "vm.etch(a, b);"}, {**t, "condition": ""}, {**t, "body": "try v.f() {} catch {}"}):
        with pytest.raises(forge.GeneratedCodeError):
            audit.check_test(bad)


def test_audit_one_loop_read_then_test_then_hit(tmp_path, monkeypatch):
    work = tmp_path / "work"
    (work / "src").mkdir(parents=True)
    (work / "src" / "V.sol").write_text("contract V { function f() external {} }")
    (work / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    script = iter([
        {"action": "read", "paths": ["src/V.sol"], "note": "look"},
        {"action": "test", "imports": "", "state": "", "setup": "", "body": "x();", "condition": "a == 0", "note": "t1"},
        {"action": "test", "imports": "", "state": "", "setup": "", "body": "x();", "condition": "a == 0", "note": "t2"},
    ])
    prompts = []
    monkeypatch.setattr(audit, "ask", lambda p, *a, **k: (prompts.append(p), next(script))[1])
    monkeypatch.setattr(forge, "gen_dir", lambda w: w / "test" / "intrpt")
    monkeypatch.setattr(audit, "replay_trace", lambda *a, **k: "")
    results = iter([(False, "compile error: nope"), (True, None)])
    res = audit.attack(work, _inv("x"), 1, "m", lambda *_: None, runner=lambda *a: next(results))
    assert res["status"] == "hit" and res["turns"] == 3 and "IntrptAudit_1" in res["test"]
    assert "contract V" in prompts[1] and "compile error: nope" in prompts[2]  # the file read, then the failure, reach the next turn


def test_audit_one_gives_up_on_done(tmp_path, monkeypatch):
    work = tmp_path / "w"
    (work / "src").mkdir(parents=True)
    (work / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    monkeypatch.setattr(audit, "ask", lambda *a, **k: {"action": "done", "note": "not viable"})
    monkeypatch.setattr(forge, "gen_dir", lambda w: w / "test" / "intrpt")
    # a first `done` with no test run is sent back; the second one is accepted (no endless loop)
    assert audit.attack(work, _inv("x"), 1, "m", lambda *_: None) == {"status": "no_hit", "turns": 2, "tests": 0, "note": "not viable"}


def test_done_is_accepted_after_a_test_ran(tmp_path, monkeypatch):
    work = tmp_path / "w"
    (work / "src").mkdir(parents=True)
    (work / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    script = iter([
        {"action": "test", "body": "x();", "condition": "a == 0", "note": "t"},
        {"action": "done", "note": "the test could not break it"},
    ])
    monkeypatch.setattr(audit, "ask", lambda *a, **k: next(script))
    monkeypatch.setattr(forge, "gen_dir", lambda w: w / "test" / "intrpt")
    monkeypatch.setattr(audit, "replay_trace", lambda *a, **k: "")
    res = audit.attack(work, _inv("x"), 1, "m", lambda *_: None, runner=lambda *a: (False, "condition still true after the attack"))
    assert res["status"] == "no_hit" and res["turns"] == 2 and res["tests"] == 1


def test_plan_reads_then_returns_deduplicated_hypotheses(tmp_path, monkeypatch):
    work = tmp_path / "w"
    (work / "src").mkdir(parents=True)
    (work / "src" / "V.sol").write_text("contract V {}")
    (work / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    script = iter([
        {"action": "read", "paths": ["src/V.sol"], "note": "look"},
        {"action": "plan", "note": "ok", "hypotheses": [
            {"id": "Share Inflation!", "title": "t1", "idea": "i1", "classes": ["donation", "nope"]},
            {"id": "share inflation!", "title": "dup", "idea": "same"},
            {"id": "reentrancy", "title": "t2", "idea": "i2"}]},
    ])
    monkeypatch.setattr(audit, "ask", lambda *a, **k: next(script))
    monkeypatch.setattr(audit.kb, "select", lambda *a, **k: ("kb", ["donation"]))
    monkeypatch.setattr(audit, "profile", lambda r: ["vault"])
    got = audit.plan(work, tmp_path, "m", 5, lambda *_: None)
    assert [i.id for i in got] == ["share_inflation", "reentrancy"] and got[0].kb_classes == ["donation"] and got[0].hypothesis == "i1"


def test_read_files_line_range_and_cut_notice(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    (work / "A.sol").write_text("\n".join(f"line{i}" for i in range(1, 101)))
    text, budget, refused = audit.read_files(work, ["A.sol:10-12"], 1000)
    assert 'lines="10-12"' in text and "line10\nline11\nline12" in text and "line13" not in text and not refused
    text, _, _ = audit.read_files(work, ["A.sol"], 30)
    assert "[cut: 30 of" in text


def test_body_cannot_act_as_an_account_that_setup_made_privileged():
    base = {"imports": "", "state": "address boss = address(0xB);", "setup": "pool.grantRole(ROLE, boss);", "condition": "a == 0"}
    with pytest.raises(forge.GeneratedCodeError, match="boss"):
        audit.check_test({**base, "body": "vm.prank(boss);\npool.f();"})
    audit.check_test({**base, "body": "vm.prank(attacker);\npool.f();"})  # a plain account is fine
    assert audit.pranked_actors("vm.startPrank(a); vm.prank( users.b );") == ["a", "users.b"]


def test_audit_triage_schema_requires_severity():
    assert "severity" in audit.AUDIT_TRIAGE_SCHEMA["required"] and "severity" not in audit.TRIAGE_SCHEMA["properties"]


def test_fixed_condition_overrides_the_model_and_uses_the_prefix(tmp_path, monkeypatch):
    work = tmp_path / "w"
    (work / "src").mkdir(parents=True)
    (work / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    prompts = []
    monkeypatch.setattr(audit, "ask", lambda p, *a, **k: (prompts.append(p), {"action": "test", "body": "x();", "condition": "model_condition", "note": "t"})[1])
    monkeypatch.setattr(forge, "gen_dir", lambda w: w / "test" / "intrpt")
    seen = {}
    res = audit.attack(work, _inv("x"), 1, "m", lambda *_: None, runner=lambda w, f, src, c, t: (seen.update(f=f, c=c, src=src), (True, None))[1], condition="a == 0;", prefix="IntrptPoC")
    assert res["status"] == "hit" and seen["f"] == "IntrptPoC_1.t.sol" and seen["c"] == "IntrptPoC_1"
    assert "assertTrue(a == 0," in seen["src"] and "model_condition" not in seen["src"] and "FIXED" in prompts[0]


@pytest.mark.parametrize("code", ["startHoax(owner);", "hoax(a, 1 ether);", "changePrank(admin);", "deployCodeTo(\"X.sol\", where);", "Vm v = vm; v.store(a, b, c);"])
def test_forge_std_wrappers_and_vm_aliases_are_refused_in_every_part(code):
    base = {"imports": "", "state": "", "setup": "", "body": "x();", "condition": "a == 0"}
    for part in ("body", "setup", "state"):
        with pytest.raises(forge.GeneratedCodeError):
            audit.check_test({**base, part: code})
    audit.check_test({**base, "body": "vm.deal(a, 1 ether); vm.prank(a); x();"})


def test_prompt_without_a_fixed_condition_is_unchanged():
    out = audit.PROMPT.format(gen="g", id="i", description="d", hypothesis="h", classes="c", index="ix", files="f", last="", given="")
    assert "Classes: c\n\nFile index" in out


def test_a_classifier_refusal_fails_fast_instead_of_burning_the_remaining_turns(tmp_path, monkeypatch):
    refused = {"action": "plan", "note": "My previous response was stopped by a safety classifier.", "checklist_coverage": "not assessed"}
    (tmp_path / "foundry.toml").write_text("")
    calls = []
    monkeypatch.setattr(audit, "ask", lambda *a, **k: calls.append(1) or refused)
    with pytest.raises(audit.LLMError, match="safety classifier"):
        audit.plan(tmp_path, tmp_path, "m", 3, lambda m: None)
    assert len(calls) == 1  # fails on the first refusal, not after PLAN_TURNS identical ones


def test_an_empty_plan_is_asked_for_again_and_never_accepted(tmp_path, monkeypatch):
    empty = {"action": "plan", "note": "", "checklist_coverage": "x"}
    full = {**empty, "hypotheses": [{"id": "h1", "title": "t", "idea": "i"}]}
    (tmp_path / "foundry.toml").write_text("")
    answers = iter([empty, full])
    monkeypatch.setattr(audit, "ask", lambda *a, **k: next(answers))
    assert [h.id for h in audit.plan(tmp_path, tmp_path, "m", 3, lambda m: None)] == ["h1"]
    monkeypatch.setattr(audit, "ask", lambda *a, **k: empty)
    with pytest.raises(ValueError, match="no attack hypotheses"):
        audit.plan(tmp_path, tmp_path, "m", 3, lambda m: None)
