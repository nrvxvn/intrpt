"""LLM backends other than `claude -p`. Each takes (prompt, schema, model, timeout) and returns (output dict, usage dict).

Two families, with different isolation (docs/USAGE.md):
- API (anthropic, openai, gemini, deepseek): a plain completion, no tools. As isolated as `claude -p --tools ""`.
- Agent CLIs (codex, agy): a coding agent with tools. The prompt carries untrusted repo text, so they run in an empty temp cwd with the
  tightest sandbox their CLI offers, but they CAN still read the disk. Opt-in only, and the CLI warns.

No backend asks for a schema mode of its own: schemas differ between providers, so the schema goes in the prompt, the reply is parsed
and its required keys checked here; callers validate the rest (pydantic), as for every other backend.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from intrpt import ui

API = ("anthropic", "openai", "gemini", "deepseek")
CLI = ("codex", "agy")
KEY_ENV = {"anthropic": ("ANTHROPIC_API_KEY",), "openai": ("OPENAI_API_KEY",), "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"), "deepseek": ("DEEPSEEK_API_KEY",)}
ALIASES = {"sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5", "haiku": "claude-haiku-5-5"}  # Claude aliases, resolved only for anthropic
PRICE = {"claude-sonnet-5-5": (2.0, 10.0), "claude-opus-5-5": (4.0, 20.0), "claude-haiku-5-5": (0.1, 0.5)}  # USD per 1M tokens (in, out); others unknown
ENV_KEEP = ("PATH", "HOME", "LANG", "TMPDIR", "CODEX_HOME", "OPENAI_API_KEY", "SHELL", "USER")  # what an agent CLI gets; nothing else leaks in


class Failure(RuntimeError):
    """kind: 'error' | 'quota'. llm.ask maps it to LLMError / QuotaExhausted."""

    def __init__(self, msg: str, kind: str = "error"):
        super().__init__(msg)
        self.kind = kind


def instructed(prompt: str, schema: dict) -> str:
    return f"{prompt}\n\nReply with ONE JSON object that matches this JSON Schema, and nothing else (no prose, no code fence):\n{json.dumps(schema)}"


def parse_json(text: str, schema: dict) -> dict:
    """The JSON object in a model reply (fenced or not), with the schema's top-level required keys present."""
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    try:
        out = json.loads(text)
    except json.JSONDecodeError:
        a, b = text.find("{"), text.rfind("}")
        try:
            out = json.loads(text[a : b + 1]) if 0 <= a < b else None
        except json.JSONDecodeError:
            out = None
    if not isinstance(out, dict):
        raise Failure(f"the reply is not a JSON object: {text[:200]!r}")
    if missing := [k for k in schema.get("required", []) if k not in out]:
        raise Failure(f"the reply lacks required keys {missing}: {text[:200]!r}")
    return out


def key(provider: str) -> str | None:
    return next((os.environ[k] for k in KEY_ENV[provider] if os.environ.get(k)), None)


def _reason(text: str) -> str:
    """The provider's own sentence out of an error body ({"error": {"message": ...}} on OpenAI and Gemini), not the raw JSON."""
    try:
        text = str(json.loads(text)["error"]["message"])
    except (ValueError, KeyError, TypeError):
        pass
    return " ".join(text.split())[:200]


def _post(url: str, headers: dict, body: dict, timeout: int) -> dict:
    """POST JSON, retrying 429/5xx twice. The key only travels in `headers`; an error message never echoes them."""
    req = urllib.request.Request(url, json.dumps(body).encode(), {"content-type": "application/json", **headers})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            if e.code == 401 or re.search(r"API_KEY_INVALID|API key not valid", text):
                name = "GEMINI_API_KEY or GOOGLE_API_KEY" if "googleapis" in url else "DEEPSEEK_API_KEY" if "deepseek" in url else "OPENAI_API_KEY"
                raise Failure(f"invalid API key ({name})") from e
            if e.code == 402 or e.code == 429 and re.search(r"quota|billing|credit|exhaust", text, re.I):  # 402: DeepSeek, out of balance
                raise Failure(f"quota exhausted: {_reason(text)}", "quota") from e
            if e.code in (429, 500, 502, 503, 529) and attempt < 2:
                ui.log(f"llm: provider busy (HTTP {e.code}), retry {attempt + 1}/2 ...")
                time.sleep(4 * (attempt + 1))
                continue
            raise Failure(f"HTTP {e.code} from {url.split('/')[2]}: {_reason(text)}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt < 2:
                time.sleep(2)
                continue
            raise Failure(f"network error calling {url.split('?')[0]}: {e}") from e
    raise Failure("unreachable")


def need_key(provider: str) -> str:
    if not (k := key(provider)):
        raise Failure(f"no API key for {provider}: set {' or '.join(KEY_ENV[provider])}")
    return k


def anthropic_(prompt: str, schema: dict, model: str | None, timeout: int, effort: str | None) -> tuple[dict, dict]:
    try:
        import anthropic
    except ImportError as e:
        raise Failure("the `anthropic` package is missing: `uv tool install --force 'intrpt[api]'` (from a clone: `uv sync --extra api`)") from e
    m = ALIASES.get(model or "sonnet", model)
    kw = {"output_config": {"effort": effort}} if effort else {}
    if m in PRICE and m != "claude-haiku-5-5":  # the refusal fallback the API offers for these models (cyber classifier: exploit-writing prompts)
        kw |= {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
    try:
        client = anthropic.Anthropic(timeout=timeout)
    except TypeError as e:
        raise Failure(f"no Anthropic credentials: set ANTHROPIC_API_KEY or run `ant auth login` ({e})") from e
    try:
        r = client.beta.messages.create(model=m, max_tokens=16000, messages=[{"role": "user", "content": instructed(prompt, schema)}], **kw)
    except anthropic.RateLimitError as e:
        raise Failure(f"rate limit or quota: {_reason(e.response.text)}", "quota") from e
    except anthropic.AuthenticationError as e:
        raise Failure("invalid Anthropic API key (ANTHROPIC_API_KEY)") from e
    except anthropic.APIStatusError as e:
        raise Failure(f"Anthropic API {e.status_code}: {_reason(e.response.text)}") from e
    except anthropic.APIConnectionError as e:
        raise Failure(f"network error calling Anthropic: {e}") from e
    if r.stop_reason == "refusal":  # safety classifier declined (exploit-writing prompts can trigger it); no fallback is configured
        raise Failure(f"Anthropic refused the request: {getattr(r.stop_details, 'category', None)}")
    text = "".join(b.text for b in r.content if b.type == "text")
    pin, pout = PRICE.get(m, (None, None))
    cost = None if pin is None else (r.usage.input_tokens * pin + r.usage.output_tokens * pout) / 1e6
    return parse_json(text, schema), {"input": r.usage.input_tokens, "output": r.usage.output_tokens, "cost_usd": cost}


def _chat(provider: str, base: str, prompt: str, schema: dict, model: str, timeout: int, extra: dict) -> tuple[dict, dict]:
    """The Chat Completions wire format, spoken by OpenAI and by DeepSeek: each with its own key and base URL."""
    body = {"model": model, "messages": [{"role": "user", "content": instructed(prompt, schema)}], "response_format": {"type": "json_object"}, **extra}
    d = _post(f"{base.rstrip('/')}/chat/completions", {"authorization": f"Bearer {need_key(provider)}"}, body, timeout)
    u = d.get("usage") or {}
    try:
        text = d["choices"][0]["message"]["content"] or ""
    except (KeyError, IndexError) as e:
        raise Failure(f"unexpected {provider} reply: {str(d)[:200]}") from e
    return parse_json(text, schema), {"input": u.get("prompt_tokens", 0), "output": u.get("completion_tokens", 0), "cost_usd": None}


def openai_(prompt: str, schema: dict, model: str | None, timeout: int, effort: str | None) -> tuple[dict, dict]:
    if not model:
        raise Failure("openai needs --model (an OpenAI model id)")
    base = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")  # any OpenAI-compatible server works
    extra = {"reasoning_effort": effort} if effort in ("low", "medium", "high") else {}  # xhigh/max are Claude levels: OpenAI would reject them
    return _chat("openai", base, prompt, schema, model, timeout, extra)


def deepseek(prompt: str, schema: dict, model: str | None, timeout: int, effort: str | None) -> tuple[dict, dict]:
    if not model:
        raise Failure("deepseek needs --model (a DeepSeek model id)")
    base = os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1")
    return _chat("deepseek", base, prompt, schema, model, timeout, {})


def gemini_(prompt: str, schema: dict, model: str | None, timeout: int, effort: str | None) -> tuple[dict, dict]:
    if not model:
        raise Failure("gemini needs --model (a Gemini model id)")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = {"contents": [{"parts": [{"text": instructed(prompt, schema)}]}], "generationConfig": {"responseMimeType": "application/json"}}
    d = _post(url, {"x-goog-api-key": need_key("gemini")}, body, timeout)
    u = d.get("usageMetadata") or {}
    try:
        text = "".join(p.get("text", "") for p in d["candidates"][0]["content"]["parts"])
    except (KeyError, IndexError) as e:
        cand = (d.get("candidates") or [{}])[0]
        why = cand.get("finishReason") or (d.get("promptFeedback") or {}).get("blockReason")
        if why in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST"):
            raise Failure(f"Gemini's safety filter blocked the request ({why}): try another model or backend (--llm)") from e
        raise Failure(f"empty Gemini reply ({why or 'no reason given'})") from e
    return parse_json(text, schema), {"input": u.get("promptTokenCount", 0), "output": u.get("candidatesTokenCount", 0), "cost_usd": None}


def _clean_env() -> dict:
    return {k: os.environ[k] for k in ENV_KEEP if k in os.environ}


def codex(prompt: str, schema: dict, model: str | None, timeout: int, effort: str | None) -> tuple[dict, dict]:
    """`codex exec`: read-only sandbox, no user config/rules, no session files, empty temp cwd, prompt on stdin, reply from -o."""
    if not (exe := shutil.which("codex")):
        raise Failure("`codex` CLI not found: install it and log in (codex login)")
    with tempfile.TemporaryDirectory(prefix="intrpt-codex-") as cwd:
        out = Path(cwd) / "reply.txt"
        cmd = [exe, "exec", "--sandbox", "read-only", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--color", "never", "-o", str(out)]
        cmd += ["-m", model] if model else []
        cmd += ["-c", f'model_reasoning_effort="{effort}"'] if effort else []
        r = subprocess.run([*cmd, "-"], input=instructed(prompt, schema), cwd=cwd, env=_clean_env(), capture_output=True, text=True, timeout=timeout)
        text = out.read_text() if out.exists() else ""
    if r.returncode != 0 or not text.strip():
        err = (r.stderr or r.stdout).strip()[-300:]
        if re.search(r"not logged in", err, re.I):
            raise Failure("not logged in: run `codex login`")
        raise Failure(f"codex exited with {r.returncode}: {err}", "quota" if re.search(r"usage limit|rate limit|quota", err, re.I) else "error")
    return parse_json(text, schema), {"input": 0, "output": 0, "cost_usd": None}


def agy(prompt: str, schema: dict, model: str | None, timeout: int, effort: str | None) -> tuple[dict, dict]:
    """Antigravity CLI: reads no stdin and truncates a long -p, so the prompt goes in a file of an empty temp cwd that the agent is told to read."""
    if not (exe := shutil.which("agy")):
        raise Failure("`agy` (Antigravity) CLI not found: install it and sign in (agy login)")
    with tempfile.TemporaryDirectory(prefix="intrpt-agy-") as cwd:
        (Path(cwd) / "prompt.txt").write_text(instructed(prompt, schema))
        cmd = [exe, "--output-format", "json", "--json-schema", json.dumps(schema), "--sandbox", "--mode", "plan"]
        cmd += ["--model", model] if model else []
        cmd += ["--effort", effort] if effort else []
        cmd += ["-p=Read the file prompt.txt in the current directory completely and do exactly what it asks. Reply with the JSON object only."]
        r = subprocess.run(cmd, cwd=cwd, env=_clean_env(), capture_output=True, text=True, timeout=timeout)
    try:
        d = json.loads(r.stdout)
    except json.JSONDecodeError as e:
        raise Failure(f"agy output is not JSON (exit {r.returncode}): {(r.stderr or r.stdout)[:300]}") from e
    if d.get("status") != "SUCCESS":
        why = " ".join(str(d.get("error") or d).split())[:200]
        if re.search(r"authentication", why, re.I):
            raise Failure("not logged in: run `agy login`")
        raise Failure(why, "quota" if re.search(r"quota|rate limit", why, re.I) else "error")
    u = d.get("usage") or {}
    out = d.get("structured_output")
    return (out if isinstance(out, dict) else parse_json(str(d.get("response", "")), schema)), {"input": u.get("input_tokens", 0), "output": u.get("output_tokens", 0), "cost_usd": None}


RUN = {"anthropic": anthropic_, "openai": openai_, "gemini": gemini_, "deepseek": deepseek, "codex": codex, "agy": agy}
