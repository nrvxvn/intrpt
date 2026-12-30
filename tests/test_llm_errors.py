import io
import json
import subprocess
import urllib.error
import urllib.request

import pytest

from intrpt import backends, llm


def test_claude_not_logged_in_and_other_errors():
    reply = {"is_error": True, "subtype": "success"}
    with pytest.raises(llm.NotLoggedIn):
        llm.parse_result(json.dumps(reply | {"result": "Not logged in · Please run /login"}))
    with pytest.raises(llm.LLMError, match="^claude returned an error: bad model$"):
        llm.parse_result(json.dumps(reply | {"result": "bad model"}))


def test_invalid_api_key_is_not_a_json_dump(monkeypatch):
    def reject(req, timeout):
        body = io.BytesIO(b'{"error": {"details": [{"reason": "API_KEY_INVALID"}]}}')
        raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, body)

    monkeypatch.setattr(urllib.request, "urlopen", reject)
    with pytest.raises(backends.Failure, match=r"^invalid API key \(GEMINI_API_KEY or GOOGLE_API_KEY\)$"):
        backends._post("https://generativelanguage.googleapis.com/x", {}, {}, 1)


def test_api_error_shows_the_provider_sentence_only():
    body = '{"error": {"code": 503, "message": "This model is currently\\nexperiencing high demand.", "status": "UNAVAILABLE"}}'
    assert backends._reason(body) == "This model is currently experiencing high demand."
    assert backends._reason("<html>bad gateway</html>") == "<html>bad gateway</html>"


def test_gemini_safety_block_is_one_line(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(backends, "_post", lambda *a: {"candidates": [{"content": {}, "finishReason": "SAFETY"}]})
    with pytest.raises(backends.Failure, match=r"safety filter blocked the request \(SAFETY\)"):
        backends.gemini_("p", {"type": "object"}, "m", 1, None)


def test_busy_provider_says_it_is_retrying(monkeypatch):
    def busy(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 503, "busy", {}, io.BytesIO(b'{"error": {"message": "high demand"}}'))

    seen = []
    monkeypatch.setattr(urllib.request, "urlopen", busy)
    monkeypatch.setattr(backends.time, "sleep", lambda s: None)
    monkeypatch.setattr(backends.ui, "log", seen.append)
    with pytest.raises(backends.Failure, match=r"^HTTP 503 from api\.openai\.com: high demand$"):
        backends._post("https://api.openai.com/v1/x", {}, {}, 1)
    assert len(seen) == 2 and "retry 2/2" in seen[1]


@pytest.mark.parametrize("name,stdout,stderr,expected", [
    ("codex", "", "Error: Not logged in. Run `codex login` or set CODEX_API_KEY.", r"^not logged in: run `codex login`$"),
    ("agy", '{"status": "ERROR", "error": "authentication failed or timed out"}', "", r"^not logged in: run `agy login`$"),
])
def test_agent_cli_without_login(monkeypatch, name, stdout, stderr, expected):
    monkeypatch.setattr(backends.shutil, "which", lambda _: f"/bin/{name}")
    monkeypatch.setattr(backends.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 1, stdout, stderr))
    with pytest.raises(backends.Failure, match=expected):
        backends.RUN[name]("p", {"type": "object"}, None, 1, None)


def test_deepseek_uses_its_own_key_and_url(monkeypatch):
    sent = {}

    def post(url, headers, body, timeout):
        sent.update(url=url, headers=headers, body=body)
        return {"choices": [{"message": {"content": "{}"}}]}

    monkeypatch.setenv("OPENAI_API_KEY", "openai-secret")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://elsewhere.example/v1")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "ds-key")
    monkeypatch.delenv("DEEPSEEK_BASE_URL", raising=False)
    monkeypatch.setattr(backends, "_post", post)
    backends.RUN["deepseek"]("p", {"type": "object"}, "m", 1, "high")
    assert sent["url"] == "https://api.deepseek.com/v1/chat/completions"
    assert sent["headers"] == {"authorization": "Bearer ds-key"}
    assert "reasoning_effort" not in sent["body"]
