"""Snapshot of the exact prompt text sent to the model for the EVM path, so an unrelated edit to audit.py (e.g. adding
Solana branching) cannot silently change what the existing EVM audit asks the model. No model is called: `ask` is
replaced with a stub that records the prompt and aborts the turn loop."""

from pathlib import Path

import pytest

from intrpt import harness
from intrpt.evm import audit, forge
from intrpt.models import Hypothesis

VAULT = Path(__file__).parent / "fixtures" / "vault"
SNAPSHOTS = Path(__file__).parent / "fixtures" / "prompt_snapshots"


class _Stop(Exception):
    pass


def _capture(monkeypatch):
    prompts = []

    def fake_ask(prompt, schema, model=None, session=None):
        prompts.append(prompt)
        raise _Stop

    monkeypatch.setattr(audit, "ask", fake_ask)
    return prompts


def _check(name: str, rendered: str) -> None:
    snapshot = SNAPSHOTS / name
    if not snapshot.exists():  # `uv run pytest --snapshot-update` equivalent: create it once, review with `git diff`
        snapshot.write_text(rendered)
        pytest.fail(f"no snapshot yet, wrote {snapshot}: review it with git diff and rerun")
    assert rendered == snapshot.read_text(), f"{name} changed: review the diff, then delete {snapshot} to accept it"


def test_plan_prompt_snapshot(monkeypatch):
    prompts = _capture(monkeypatch)
    with pytest.raises(_Stop):
        audit.plan(VAULT, VAULT, "stub-model", 5, print)
    _check("plan_prompt_vault.txt", prompts[0])


def test_attack_prompt_snapshot(monkeypatch, tmp_path):
    prompts = _capture(monkeypatch)
    work = forge.prepare_workdir(VAULT, tmp_path / "work")
    inv = Hypothesis(id="h1", description="Reentrancy on withdraw", hypothesis="Reenter withdraw before balance is zeroed", kb_classes=["reentrancy"])
    with pytest.raises(_Stop):
        audit.attack(work, inv, 1, "stub-model", print)
    _check("attack_prompt_vault.txt", prompts[0])


def test_attack_last_prompt_snapshot(monkeypatch, tmp_path):
    """Turn 2's prompt, which renders LAST with a failed test's result: a stub `runner` stands in for a real
    sandboxed forge run, so this needs no Docker."""
    prompts = []

    def fake_ask(prompt, schema, model=None, session=None):
        prompts.append(prompt)
        if len(prompts) == 1:
            return {"action": "test", "imports": "", "state": "", "setup": "", "body": "vm.prank(attacker);\nvault.withdraw(1);", "condition": "true", "note": "first try"}
        raise _Stop

    monkeypatch.setattr(audit, "ask", fake_ask)
    monkeypatch.setattr(audit, "replay_trace", lambda *a, **k: "(stub trace)")
    work = forge.prepare_workdir(VAULT, tmp_path / "work")
    inv = Hypothesis(id="h1", description="Reentrancy on withdraw", hypothesis="Reenter withdraw before balance is zeroed", kb_classes=["reentrancy"])
    with pytest.raises(_Stop):
        audit.attack(work, inv, 1, "stub-model", print, runner=lambda *a, **k: (False, "condition still true after the attack"))
    assert len(prompts) == 2
    _check("attack_prompt_vault_turn2.txt", prompts[1])


def test_triage_prompt_snapshot(monkeypatch, tmp_path):
    prompts = _capture(monkeypatch)
    monkeypatch.setattr(forge, "ensure_deps", lambda *a, **k: None)
    monkeypatch.setattr(audit, "replay_trace", lambda *a, **k: "(stub trace)")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    inv = Hypothesis(id="h1", description="Reentrancy on withdraw", hypothesis="Reenter withdraw before balance is zeroed", kb_classes=["reentrancy"])
    res = {"status": "hit", "test": "contract IntrptAudit_1 is Test {}", "parts": {"body": "vm.prank(attacker);\nvault.withdraw(1);"}}
    with pytest.raises(_Stop):
        audit.confirm_and_triage(VAULT, run_dir, inv, 1, res, "stub-model", print, runner=lambda *a, **k: (True, ""))
    _check("triage_prompt_vault.txt", prompts[0])
