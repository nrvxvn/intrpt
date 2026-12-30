import io
import json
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
