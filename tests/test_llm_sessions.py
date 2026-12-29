import json
import subprocess
from pathlib import Path

from intrpt import llm


def _fake(monkeypatch, calls, fail_resume=False):
    monkeypatch.setattr(llm, "SESSION_MIN_CHARS", 0)
    monkeypatch.setattr(llm.shutil, "which", lambda _: "claude")
    monkeypatch.setattr(llm, "USAGE_LOG", Path("/dev/null"))

    def run(cmd, input, cwd, **kw):
        calls.append({"cmd": cmd, "prompt": input, "cwd": cwd})
        if fail_resume and "--resume" in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "No conversation found with session ID")
        out = {"subtype": "success", "structured_output": {"a": "x"}, "usage": {}, "total_cost_usd": 0.1 * len(calls)}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(out), "")

    monkeypatch.setattr(llm.subprocess, "run", run)


S = {"type": "object"}


def test_shared_is_plain_text_outside_a_session_scope():
    assert llm.shared("REPO") == "REPO"


def test_repo_sent_once_per_session_then_placeholder(monkeypatch):
    calls = []
    _fake(monkeypatch, calls)
    with llm.sessions():
        for q in ("q1", "q2"):
            llm.ask(f"Task {q}\n{llm.shared('REPO-TEXT')}", S, session="verify")
        llm.ask(f"Judge\n{llm.shared('REPO-TEXT')}", S, session="triage")  # another conversation: it needs the repo
    first, second, third = calls
    assert "REPO-TEXT" in first["prompt"] and "--session-id" in first["cmd"] and "--no-session-persistence" not in first["cmd"]
    assert "REPO-TEXT" not in second["prompt"] and "first message" in second["prompt"] and "--resume" in second["cmd"]
    assert first["cwd"] == second["cwd"] != third["cwd"]
    assert "REPO-TEXT" in third["prompt"]
    assert not Path(first["cwd"]).exists()  # cleaned up when the stage ends


def test_without_session_name_nothing_persists(monkeypatch):
    calls = []
    _fake(monkeypatch, calls)
    with llm.sessions():
        llm.ask(f"x {llm.shared('REPO-TEXT')}", S)
        llm.ask(f"y {llm.shared('REPO-TEXT')}", S)
    assert all("--no-session-persistence" in c["cmd"] and "REPO-TEXT" in c["prompt"] for c in calls)


def test_lost_session_restarts_with_full_text(monkeypatch):
    calls = []
    _fake(monkeypatch, calls, fail_resume=True)
    with llm.sessions():
        llm.ask(f"a {llm.shared('REPO-TEXT')}", S, session="s")
        llm.ask(f"b {llm.shared('REPO-TEXT')}", S, session="s")
    assert "--resume" in calls[1]["cmd"] and "--session-id" in calls[2]["cmd"] and "REPO-TEXT" in calls[2]["prompt"]


def test_small_shared_blocks_stay_one_shot(monkeypatch):
    calls = []
    _fake(monkeypatch, calls)
    monkeypatch.setattr(llm, "SESSION_MIN_CHARS", 1000)
    with llm.sessions():
        llm.ask(f"a {llm.shared('SMALL')}", S, session="verify")
        llm.ask(f"b {llm.shared('SMALL')}", S, session="verify")
    assert all("--no-session-persistence" in c["cmd"] and "SMALL" in c["prompt"] for c in calls)


def test_conversation_restarts_after_max_turns(monkeypatch):
    calls = []
    _fake(monkeypatch, calls)
    monkeypatch.setattr(llm, "SESSION_MAX_TURNS", 2)
    with llm.sessions():
        for q in "abcd":
            llm.ask(f"{q} {llm.shared('REPO-TEXT')}", S, session="verify")
    ids = [c["cmd"][c["cmd"].index("--session-id") + 1] if "--session-id" in c["cmd"] else None for c in calls]
    assert ids[0] and ids[1] is None and ids[2] and ids[3] is None and ids[0] != ids[2]  # 2 turns, then a fresh session
    assert "REPO-TEXT" in calls[2]["prompt"] and "REPO-TEXT" not in calls[1]["prompt"]


def test_spend_cap_stops_calls_and_effort_is_passed(monkeypatch):
    import pytest

    calls = []
    _fake(monkeypatch, calls)
    monkeypatch.setattr(llm, "USAGE_LOG", Path("/tmp/intrpt-test-usage.jsonl"))
    monkeypatch.setattr(llm, "spent", 0.0)
    monkeypatch.setattr(llm, "MAX_USD", 0.15)
    monkeypatch.delenv("INTRPT_EFFORT", raising=False)
    llm.ask("x", S, effort="medium")
    assert calls[0]["cmd"][calls[0]["cmd"].index("--effort") + 1] == "medium"
    llm.ask("y", S)  # the fake call costs $0.1 each: 0.1 < 0.15, still allowed
    assert "--effort" not in calls[1]["cmd"]
    with pytest.raises(llm.BudgetExceeded):
        llm.ask("z", S)
    assert len(calls) == 2


def test_timeout_is_counted_against_the_cap(monkeypatch):
    import pytest

    monkeypatch.setattr(llm.shutil, "which", lambda _: "claude")
    monkeypatch.setattr(llm, "USAGE_LOG", Path("/tmp/intrpt-test-usage2.jsonl"))
    monkeypatch.setattr(llm, "spent", 0.0)

    def run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr(llm.subprocess, "run", run)
    with pytest.raises(llm.LLMError, match="timed out"):
        llm.ask("x", {"type": "object"})
    assert llm.spent == llm.TIMEOUT_COST_USD
