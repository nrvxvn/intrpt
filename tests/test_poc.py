import pytest

from intrpt.evm import poc

SRC = '''import "forge-std/Test.sol";
import "../../src/V.sol";
import {X} from "../../contracts/X.sol";
contract IntrptAudit_3 is Test {
    function test_audit_3() public {}
}
'''


def test_names():
    assert poc.names(SRC) == ("IntrptAudit_3", "test_audit_3")
    with pytest.raises(ValueError):
        poc.names("contract A {}")


def test_imported_files_handles_relative_remapped_and_root_imports(tmp_path):
    for f in ("src/V.sol", "contracts/X.sol", "src/lib/H.sol", "lib/oz/A.sol"):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("")
    (tmp_path / "foundry.toml").write_text('[profile.default]\nremappings = ["@p/=contracts/"]\n')
    src = 'import "../../src/V.sol";\nimport {X} from "@p/X.sol";\nimport "src/V.sol";\nimport "forge-std/Test.sol";\nimport "lib/oz/A.sol";\nimport "@oz/none.sol";'
    assert poc.imported_files(src, tmp_path) == ["src/V.sol", "contracts/X.sol"]
    assert poc.imported_files(src, tmp_path, "pkg") == ["pkg/src/V.sol", "pkg/contracts/X.sol"]


def test_report_says_candidate_and_how_to_run():
    cand = {"id": "donation", "severity": "medium", "hypothesis": "donate then redeem", "rationale": "loses funds", "test": SRC}
    checks = {"pinned": "a" * 40, "pinned_result": "reproduced", "head": "b" * 40, "head_result": "NOT reproduced", "root": ".", "trace": "T",
              "changes": {"src/V.sol": ["2026-12-10 fix donation bug"]}, "status": "candidate", "independent": None, "flows": []}
    md = poc.report("s", cand, checks)
    assert "CANDIDATE" in md and "--match-contract IntrptAudit_3" in md and "intrpt poc s --id donation" in md and "Do not run forge inside" in md and "fix donation bug" in md and "NOT reproduced" in md
    assert "No value flow measured" in md and "Not run" in md


def test_final_status_needs_both_proofs_and_an_unfixed_head():
    ind = {"status": "verified"}
    assert poc.final_status(True, "reproduced", ind) == "verified"
    assert poc.final_status(True, "not applicable", ind) == "verified"
    assert poc.final_status(True, "reproduced", None) == "candidate"
    assert poc.final_status(True, "reproduced", {"status": "failed"}) == "candidate"
    assert poc.final_status(False, "reproduced", ind) == "candidate"
    assert poc.final_status(True, "NOT reproduced: probably fixed upstream", ind) == "fixed"


def test_report_shows_flows_and_the_independent_result():
    cand = {"id": "x", "hypothesis": "h", "rationale": "r", "test": SRC}
    checks = {"pinned": "a" * 40, "pinned_result": "reproduced", "head_result": "same", "root": ".", "changes": {}, "status": "verified",
              "flows": ["- `attacker`: +1 ETH"], "independent": {"status": "verified"}}
    md = poc.report("s", cand, checks)
    assert "- `attacker`: +1 ETH" in md and "x.independent.t.sol" in md and "VERIFIED" in md


def test_rerun_without_validate_keeps_the_verification_and_errors_keep_free_results(tmp_path, monkeypatch):
    import json

    from intrpt.evm import validate
    from intrpt import workspace
    from intrpt.llm import BudgetExceeded

    monkeypatch.setattr(workspace, "HOME", tmp_path)
    (tmp_path / "s" / "repo").mkdir(parents=True)
    meta = {"commit": "a" * 40, "root": ".", "kind": "chain"}
    cand = {"id": "x", "hypothesis": "h", "rationale": "r", "test": SRC, "parts": {}}
    out = tmp_path / "s" / "poc"
    monkeypatch.setattr(poc, "reproduces", lambda *a, **k: (True, "", "trace"))
    monkeypatch.setattr(validate, "flows", lambda *a, **k: ([], ""))
    monkeypatch.setattr(validate, "independent", lambda *a, **k: {"status": "verified", "test": "INDEP"})
    assert poc.run("s", cand, meta, out, validate=True)["status"] == "verified"
    assert (out / "x.independent.t.sol").read_text() == "INDEP"
    assert poc.run("s", cand, meta, out)["status"] == "verified"  # plain rerun: the saved proof is re-run, not forgotten
    assert json.loads((out / "x.json").read_text())["status"] == "verified"

    def boom(*a, **k):
        raise BudgetExceeded("cap")

    monkeypatch.setattr(validate, "independent", boom)
    r = poc.run("s", cand, meta, out, validate=True)
    assert r["status"] == "candidate" and r["independent"]["fatal"] and (out / "x.md").exists() and not (out / "x.independent.t.sol").exists()


def test_an_unmarked_saved_proof_from_before_the_judge_comes_back_as_candidate(tmp_path, monkeypatch):
    """A `.independent.t.sol` saved before the judge existed has no `.independent.judged` marker: a plain rerun must
    not call it verified without the model, since it may be a hollow proof like the two the judge was built for."""
    from intrpt import workspace

    monkeypatch.setattr(workspace, "HOME", tmp_path)
    (tmp_path / "s" / "repo").mkdir(parents=True)
    out = tmp_path / "s" / "poc"
    out.mkdir(parents=True)
    (out / "x.independent.t.sol").write_text("OLD PROOF")  # no x.independent.judged next to it
    meta = {"commit": "a" * 40, "root": ".", "kind": "chain"}
    cand = {"id": "x", "hypothesis": "h", "rationale": "r", "test": SRC, "parts": {}}
    monkeypatch.setattr(poc, "reproduces", lambda *a, **k: (True, "", "trace"))
    from intrpt.evm import validate
    monkeypatch.setattr(validate, "flows", lambda *a, **k: ([], ""))

    res = poc.run("s", cand, meta, out)
    assert res["status"] == "candidate"
    assert "before the judge was added" in res["independent"]["note"]
    assert (out / "x.independent.t.sol").read_text() == "OLD PROOF"  # kept, not deleted


def test_a_build_hiccup_on_the_saved_proof_rerun_does_not_delete_it(tmp_path, monkeypatch):
    """`reproduces` returns passed=None when the code does not build at all (a sandbox/network hiccup, not evidence
    the proof is bad). A plain rerun hitting that must not delete the paid proof the model wrote earlier."""
    import json

    from intrpt.evm import validate
    from intrpt import workspace

    monkeypatch.setattr(workspace, "HOME", tmp_path)
    (tmp_path / "s" / "repo").mkdir(parents=True)
    meta = {"commit": "a" * 40, "root": ".", "kind": "chain"}
    cand = {"id": "x", "hypothesis": "h", "rationale": "r", "test": SRC, "parts": {}}
    out = tmp_path / "s" / "poc"
    monkeypatch.setattr(validate, "flows", lambda *a, **k: ([], ""))
    monkeypatch.setattr(validate, "independent", lambda *a, **k: {"status": "verified", "test": "INDEP"})

    def fake_reproduces(root, source, log=print, trace=False):
        if source == "INDEP":
            return None, "the code does not build: network hiccup", ""
        return True, "", "trace"

    monkeypatch.setattr(poc, "reproduces", fake_reproduces)
    assert poc.run("s", cand, meta, out, validate=True)["status"] == "verified"
    assert (out / "x.independent.t.sol").exists()
    assert (out / "x.independent.judged").exists()

    res = poc.run("s", cand, meta, out)  # plain rerun hits the None-returning build hiccup
    assert res["independent"]["status"] != "verified"  # not silently re-verified either
    assert (out / "x.independent.t.sol").exists()  # kept: a build hiccup is not evidence the proof is bad
    assert (out / "x.independent.judged").exists()
    assert json.loads((out / "x.json").read_text())["status"] == "candidate"
