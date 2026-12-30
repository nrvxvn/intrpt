import os

import pytest

from intrpt.evm import validate

PARTS = {"state": "SimpleVault vault; address attacker = address(0xA11CE); Token tok;", "body": "vm.prank(attacker);", "condition": "true"}


def test_tracked_takes_pranked_actors_and_contract_state_not_values():
    parts = {"state": "SimpleVault vault; address attacker = address(0xA11CE); uint256 start; mapping(address => uint256) m; Token public tok;",
             "body": "vm.prank(attacker); vm.startPrank(users.bob);"}
    assert validate.tracked(parts) == ["attacker", "users.bob", "vault", "tok"]
    assert validate.tracked(parts, only_actors=True) == ["attacker", "users.bob"]


def test_parse_flows_formats_signs_and_decimals():
    who = ["attacker", "vault"]
    lines = ["intrpt:eth- 0 1000000000000000000", "intrpt:tok 0x" + "ab" * 20 + " USDC 6", "intrpt:erc20+ 0 0x" + "ab" * 20 + " 2500000",
             "intrpt:mint 0x" + "ab" * 20 + " 0x" + "cd" * 20 + " 5", "noise"]
    out = validate.parse_flows(lines, who)
    assert out[0] == "- `attacker`: -1 ETH (1000000000000000000 raw units)"
    assert out[1].startswith("- `attacker`: +2.5 USDC (2500000 raw units)")
    assert out[2].startswith("- mint")


TOKEN = """// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;
contract Token {
    event Transfer(address indexed from, address indexed to, uint256 value);
    mapping(address => uint256) public balanceOf;
    function symbol() external pure returns (string memory) { return "TKN"; }
    function decimals() external pure returns (uint8) { return 6; }
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function transfer(address to, uint256 v) external { balanceOf[msg.sender] -= v; balanceOf[to] += v; emit Transfer(msg.sender, to, v); }
}
contract Bank {
    function pay() external payable {}
}
"""


@pytest.mark.skipif(not os.environ.get("INTRPT_LIVE_FORGE"), reason="needs forge and the forge-std download (INTRPT_LIVE_FORGE=1)")
def test_flows_measure_eth_erc20_and_ignore_deals(tmp_path):
    repo = tmp_path / "r"
    (repo / "src").mkdir(parents=True)
    (repo / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    (repo / "src" / "T.sol").write_text(TOKEN)
    parts = {
        "imports": 'import "../../src/T.sol";',
        "state": "Token tok; Bank bank; address attacker = address(0xA11CE);",
        "setup": "tok = new Token(); bank = new Bank();",
        "body": "vm.deal(attacker, 5 ether); vm.startPrank(attacker); bank.pay{value: 1 ether}(); tok.mint(attacker, 7); tok.transfer(address(bank), 3); vm.stopPrank();",
        "condition": "tok.balanceOf(attacker) == 0",
    }
    lines, note = validate.flows(repo, {"parts": parts})
    text = "\n".join(lines or [note])
    assert "`attacker`: -1 ETH (1000000000000000000" in text  # the 5 ETH from vm.deal are not profit; only the 1 ETH paid shows
    assert "+0.000004 TKN" in text and "mint di 7" in text, text


def test_warnings_flag_privileged_actors_and_far_time_jumps():
    p = {"body": "vm.prank(owner); x(); vm.startPrank(attacker); vm.warp(block.timestamp + 20 * 365 days); vm.roll(block.number + 50_000_000);"}
    w = validate.warnings(p)
    assert len(w) == 3 and "owner" in w[0] and "warp" in w[1] and "roll" in w[2]
    assert validate.warnings({"body": "vm.prank(alice); vm.warp(block.timestamp + 30 days); vm.roll(block.number + 10);"}) == []
    assert validate.warnings(None) == []


def test_independent_fails_when_the_judge_says_no_harm_shown(tmp_path, monkeypatch):
    """Regression (mirrors the Solana one): breaking `condition` on a clean copy is not enough if the attack does
    not actually show the hypothesis's harm."""
    from intrpt.evm import audit, forge, poc
    from intrpt import workspace

    monkeypatch.setattr(workspace, "tempdir", lambda prefix, near: tmp_path / "work")
    monkeypatch.setattr(forge, "prepare_workdir", lambda repo, workdir: workdir)
    monkeypatch.setattr(forge, "ensure_deps", lambda workdir: None)
    monkeypatch.setattr(validate, "build_resolving_deps", lambda work, log=print: None)
    monkeypatch.setattr(audit, "attack", lambda *a, **k: {"status": "hit", "test": "SRC", "parts": {"setup": "s", "body": "b"}, "note": "x"})
    monkeypatch.setattr(poc, "reproduces", lambda *a, **k: (True, "", "trace"))
    monkeypatch.setattr(validate, "judge", lambda *a, **k: {"demonstrates_harm": False, "note": "flips an unrelated balance"})

    cand = {"id": "x", "hypothesis": "h", "parts": {"condition": "true"}}
    res = validate.independent(tmp_path / "root", cand, "", "sonnet")
    assert res["status"] == "failed"
    assert f"rejected {validate.JUDGE_TURNS} proof(s) in a row" in res["note"]
    assert "flips an unrelated balance" in res["note"]


def test_independent_retries_after_a_judge_rejection_and_verifies_on_the_next_attempt(tmp_path, monkeypatch):
    """A rejection goes back to the model as feedback for a fresh attempt, up to JUDGE_TURNS in a row (mirrors
    Solana's own retry loop)."""
    from intrpt.evm import audit, forge, poc
    from intrpt import workspace

    monkeypatch.setattr(workspace, "tempdir", lambda prefix, near: tmp_path / "work")
    monkeypatch.setattr(forge, "prepare_workdir", lambda repo, workdir: workdir)
    monkeypatch.setattr(forge, "ensure_deps", lambda workdir: None)
    monkeypatch.setattr(validate, "build_resolving_deps", lambda work, log=print: None)
    monkeypatch.setattr(audit, "attack", lambda *a, **k: {"status": "hit", "test": "SRC", "parts": {"setup": "s", "body": "b"}, "note": "x"})
    monkeypatch.setattr(poc, "reproduces", lambda *a, **k: (True, "", "trace"))
    judge_calls = []

    def fake_judge(hyp, setup, body, condition, trace, model, ask):
        judge_calls.append(1)
        return {"demonstrates_harm": False, "note": "no harm shown"} if len(judge_calls) == 1 else {"demonstrates_harm": True, "note": "now it does"}

    monkeypatch.setattr(validate, "judge", fake_judge)
    cand = {"id": "x", "hypothesis": "h", "parts": {"condition": "true"}}
    res = validate.independent(tmp_path / "root", cand, "", "sonnet")
    assert res["status"] == "verified"
    assert len(judge_calls) == 2


def test_independent_shows_the_judge_the_models_own_state(tmp_path, monkeypatch):
    """`condition` alone can hide a helper the independent model smuggled into its own `state` -- the judge must
    be shown `state` alongside `condition`, not `condition` alone (the same gap fixed for solana/poc.py/
    aptos/poc.py's judge_condition)."""
    from intrpt.evm import audit, forge, poc
    from intrpt import workspace

    monkeypatch.setattr(workspace, "tempdir", lambda prefix, near: tmp_path / "work")
    monkeypatch.setattr(forge, "prepare_workdir", lambda repo, workdir: workdir)
    monkeypatch.setattr(forge, "ensure_deps", lambda workdir: None)
    monkeypatch.setattr(validate, "build_resolving_deps", lambda work, log=print: None)
    monkeypatch.setattr(audit, "attack", lambda *a, **k: {"status": "hit", "test": "SRC", "parts": {"setup": "s", "body": "b", "state": "function helper() internal pure returns (bool) { return true; }"}, "note": "x"})
    monkeypatch.setattr(poc, "reproduces", lambda *a, **k: (True, "", "trace"))
    seen = {}

    def fake_judge(hyp, setup, body, condition, trace, model, ask):
        seen["condition"] = condition
        return {"demonstrates_harm": True, "note": "yes"}

    monkeypatch.setattr(validate, "judge", fake_judge)
    cand = {"id": "x", "hypothesis": "h", "parts": {"condition": "helper()"}}
    res = validate.independent(tmp_path / "root", cand, "", "sonnet")
    assert res["status"] == "verified"
    assert "function helper" in seen["condition"] and "helper()" in seen["condition"]


def test_independent_verifies_when_the_judge_agrees(tmp_path, monkeypatch):
    from intrpt.evm import audit, forge, poc
    from intrpt import workspace

    monkeypatch.setattr(workspace, "tempdir", lambda prefix, near: tmp_path / "work")
    monkeypatch.setattr(forge, "prepare_workdir", lambda repo, workdir: workdir)
    monkeypatch.setattr(forge, "ensure_deps", lambda workdir: None)
    monkeypatch.setattr(validate, "build_resolving_deps", lambda work, log=print: None)
    monkeypatch.setattr(audit, "attack", lambda *a, **k: {"status": "hit", "test": "SRC", "parts": {"setup": "s", "body": "b"}, "note": "x"})
    monkeypatch.setattr(poc, "reproduces", lambda *a, **k: (True, "", "trace"))
    monkeypatch.setattr(validate, "judge", lambda *a, **k: {"demonstrates_harm": True, "note": "yes"})

    cand = {"id": "x", "hypothesis": "h", "parts": {"condition": "true"}}
    res = validate.independent(tmp_path / "root", cand, "", "sonnet")
    assert res["status"] == "verified"
    assert res["test"] == "SRC"
