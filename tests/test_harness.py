import pytest

from intrpt.evm.forge import GeneratedCodeError, check_generated, gen_dir, prepare_workdir
from intrpt.evm.harness import _single_test, check_poc_body
from intrpt.harness import apply_impact_rule
from intrpt.models import Triage


@pytest.mark.parametrize("code", ["vm.ffi(cmd);", "vm.createSelectFork(url);", "vm.envString('K');", "vm.store(a, s, v);"])
def test_check_generated_rejects_escapes(code):
    with pytest.raises(GeneratedCodeError):
        check_generated(code)


@pytest.mark.parametrize(
    "body",
    ["vm.store(address(v), 0, 0);", "deal(address(token), alice, 1e18);", "vm.mockCall(a, b, c);"],
)
def test_check_poc_body_rejects(body):
    with pytest.raises(GeneratedCodeError):
        check_poc_body(body)


def test_check_poc_body_allows_user_actions():
    check_poc_body("vm.deal(alice, 1 ether);\nvm.prank(alice);\nvault.deposit{value: 1}();\nvm.warp(block.timestamp + 1);")


def test_gen_dir_refuses_symlinked_test_dir(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "foundry.toml").write_text('[profile.default]\ntest = "test"\n')
    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / "test").symlink_to(outside)
    work = prepare_workdir(repo, tmp_path / "work")
    with pytest.raises(GeneratedCodeError, match="outside"):
        gen_dir(work)


def test_real_bug_needs_a_concrete_impact_and_not_intended():
    base = {"triage": "real_bug", "rationale": "r", "impact": "a depositor loses 5% of funds to the next depositor", "intended_by_design": False}
    t, why = apply_impact_rule(base)
    assert t is Triage.REAL_BUG and "Impact:" in why
    assert apply_impact_rule({**base, "impact": "none"})[0] is Triage.INVARIANT_WRONG
    assert apply_impact_rule({**base, "impact": "No direct impact."})[0] is Triage.INVARIANT_WRONG
    assert apply_impact_rule({**base, "intended_by_design": True})[0] is Triage.INVARIANT_WRONG
    assert apply_impact_rule({**base, "triage": "setup_broken", "impact": "none"})[0] is Triage.SETUP_BROKEN


def test_single_test_reads_forge_json():
    ok = {"S": {"test_results": {"test_x()": {"status": "Success"}}}}
    assert _single_test(ok, "test_x") == (True, None)
    bad = {"S": {"test_results": {"setUp()": {"status": "Failure", "reason": "boom"}}}}
    assert _single_test(bad, "test_x") == (False, "setUp failed: boom")
    assert _single_test({}, "test_x")[0] is False
