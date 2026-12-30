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
