import json
import subprocess

import pytest

from intrpt import backends, llm

S = {"type": "object", "required": ["a"]}


@pytest.fixture(autouse=True)
def _iso(monkeypatch, tmp_path):
    monkeypatch.setattr(llm, "USAGE_LOG", tmp_path / "usage.jsonl")
    for k in ("INTRPT_LLM", "INTRPT_EFFORT", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    llm.reset()


def test_parse_json_handles_fences_prose_and_missing_keys():
    assert backends.parse_json('```json\n{"a": 1}\n```', S) == {"a": 1}
    assert backends.parse_json('Here: {"a": 2} done', S) == {"a": 2}
    for bad in ("no json", '{"b": 1}', "[1]"):
        with pytest.raises(backends.Failure):
            backends.parse_json(bad, S)


def test_unknown_backend_is_refused(monkeypatch):
    monkeypatch.setenv("INTRPT_LLM", "bard")
    with pytest.raises(llm.LLMError, match="unknown INTRPT_LLM"):
        llm.ask("p", S)


def test_openai_request_shape_key_and_cost_unmetered(monkeypatch):
    monkeypatch.setenv("INTRPT_LLM", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    seen = {}

    def post(url, headers, body, timeout):
        seen.update(url=url, headers=headers, body=body)
        return {"choices": [{"message": {"content": '{"a": 7}'}}], "usage": {"prompt_tokens": 5, "completion_tokens": 3}}

    monkeypatch.setattr(backends, "_post", post)
    assert llm.ask("hello", S, model="my-model") == {"a": 7}
    assert seen["url"].endswith("/chat/completions") and seen["headers"]["authorization"] == "Bearer sk-test"
    assert seen["body"]["model"] == "my-model" and "JSON Schema" in seen["body"]["messages"][0]["content"]
    assert llm.spent == 0 and llm.unmetered == 1 and "1 calls" in llm.spend_text()
    assert json.loads(llm.USAGE_LOG.read_text())["backend"] == "openai"


def test_claude_alias_is_dropped_for_other_providers_and_model_is_required(monkeypatch):
    monkeypatch.setenv("INTRPT_LLM", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    with pytest.raises(llm.LLMError, match="needs --model"):
        llm.ask("p", S, model="sonnet")
    seen = {}
    monkeypatch.setattr(backends, "_post", lambda url, headers, body, timeout: seen.update(url=url, headers=headers) or {"candidates": [{"content": {"parts": [{"text": '{"a": 1}'}]}}]})
    assert llm.ask("p", S, model="gem-x") == {"a": 1}
    assert seen["url"].endswith("/models/gem-x:generateContent") and "k" not in seen["url"] and seen["headers"]["x-goog-api-key"] == "k"


def test_missing_key_and_quota_map_to_errors(monkeypatch):
    monkeypatch.setenv("INTRPT_LLM", "openai")
    with pytest.raises(llm.LLMError, match="OPENAI_API_KEY"):
        llm.ask("p", S, model="m")
    monkeypatch.setenv("OPENAI_API_KEY", "k")

    def post(*a):
        raise backends.Failure("quota exhausted: x", "quota")

    monkeypatch.setattr(backends, "_post", post)
    with pytest.raises(llm.QuotaExhausted):
        llm.ask("p", S, model="m")


def test_call_cap_applies_when_cost_is_unknown(monkeypatch):
    monkeypatch.setenv("INTRPT_LLM", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    monkeypatch.setattr(llm, "MAX_CALLS", 2)
    monkeypatch.setattr(backends, "_post", lambda *a: {"choices": [{"message": {"content": '{"a": 1}'}}]})
    llm.ask("p", S, model="m")
    llm.ask("p", S, model="m")
    with pytest.raises(llm.BudgetExceeded):
        llm.ask("p", S, model="m")
    llm.reset()
    llm.ask("p", S, model="m")  # the cap is per run


def test_codex_runs_read_only_in_an_empty_cwd_with_a_clean_env(monkeypatch, tmp_path):
    monkeypatch.setenv("INTRPT_LLM", "codex")
    monkeypatch.setenv("SECRET_TOKEN", "x")
    monkeypatch.setattr(backends.shutil, "which", lambda _: "codex")
    seen = {}

    def run(cmd, input, cwd, env, **kw):
        seen.update(cmd=cmd, input=input, cwd=cwd, env=env)
        open(cmd[cmd.index("-o") + 1], "w").write('{"a": 3}')
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(backends.subprocess, "run", run)
    assert llm.ask("p", S, model=None) == {"a": 3}
    c = seen["cmd"]
    assert c[c.index("--sandbox") + 1] == "read-only" and "--ephemeral" in c and "--ignore-user-config" in c and "-m" not in c
    assert "SECRET_TOKEN" not in seen["env"] and "intrpt-codex-" in seen["cwd"] and "JSON Schema" in seen["input"]


def test_agy_reads_the_prompt_from_a_file_not_from_the_argument(monkeypatch):
    monkeypatch.setenv("INTRPT_LLM", "agy")
    monkeypatch.setattr(backends.shutil, "which", lambda _: "agy")
    seen = {}

    def run(cmd, cwd, env, **kw):
        seen["cmd"], seen["file"] = cmd, open(f"{cwd}/prompt.txt").read()
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"status": "SUCCESS", "structured_output": {"a": 9}, "usage": {"input_tokens": 4}}), "")

    monkeypatch.setattr(backends.subprocess, "run", run)
    assert llm.ask("BIG PROMPT", S) == {"a": 9}
    assert "BIG PROMPT" in seen["file"] and "BIG PROMPT" not in " ".join(seen["cmd"]) and "--sandbox" in seen["cmd"]


def test_anthropic_backend_uses_beta_fallback_and_prices_the_call(monkeypatch):
    import types

    seen = {}

    class Msgs:
        def create(self, **kw):
            seen.clear()
            seen.update(kw)
            u = types.SimpleNamespace(input_tokens=1000, output_tokens=500)
            return types.SimpleNamespace(stop_reason="end_turn", content=[types.SimpleNamespace(type="text", text='{"a": 5}')], usage=u)

    fake = types.SimpleNamespace(Anthropic=lambda timeout: types.SimpleNamespace(beta=types.SimpleNamespace(messages=Msgs())))
    for n in ("RateLimitError", "AuthenticationError", "APIStatusError", "APIConnectionError"):
        setattr(fake, n, type(n, (Exception,), {}))
    monkeypatch.setitem(__import__("sys").modules, "anthropic", fake)
    monkeypatch.setenv("INTRPT_LLM", "anthropic")
    assert llm.ask("p", S, model="opus") == {"a": 5}
    assert seen["model"] == "claude-opus-5-5" and seen["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in seen["betas"]
    assert llm.spent == pytest.approx((1000 * 4 + 500 * 20) / 1e6) and llm.unmetered == 0
    llm.ask("p", S, model="haiku")
    assert "fallbacks" not in seen
