"""LLM calls. Default backend: the local Claude Code CLI (`claude -p`), the user's login, no API key. INTRPT_LLM picks another:
claude | anthropic | openai | gemini | deepseek (API keys) | codex | agy (agent CLIs). Everything else goes through `ask()` unchanged.

The prompt carries untrusted repo content, so the session gets no tools, no MCP servers, no user/project
settings (hooks, plugins, CLAUDE.md) and an empty working directory. The only output is structured JSON.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from intrpt import backends

BACKENDS = ("claude", *backends.API, *backends.CLI)


class LLMError(RuntimeError):
    pass


class QuotaExhausted(LLMError):
    """The subscription's spend/usage limit is reached: not a property of the target, so callers must stop and not record it as a result."""


class NotLoggedIn(LLMError):
    """`claude` is installed but has no login: nothing to retry, the user has to log in."""


class BudgetExceeded(LLMError):
    """The per-target spend cap (INTRPT_MAX_USD) is reached: the run stops, the plan and results so far are kept."""


calls = 0  # model invocations since the last reset(); on claude each one uses the user's subscription quota
unmetered = 0  # calls since reset() whose backend reported no cost
spent = 0.0  # USD spent since the last reset (cli resets it per target); a cap stops runaway targets
MAX_USD = float(os.environ.get("INTRPT_MAX_USD") or 10)
MAX_CALLS = int(os.environ.get("INTRPT_MAX_CALLS") or 300)  # the cap when the cost is unknown (openai, gemini, deepseek, codex, agy): they report tokens at best, no USD
TIMEOUT_COST_USD = 1.0  # a call that times out is probably still charged but reports no cost: count a flat estimate against the cap


def backend() -> str:
    b = os.environ.get("INTRPT_LLM") or "claude"
    if b not in BACKENDS:
        raise LLMError(f"unknown INTRPT_LLM={b!r}: choose one of {', '.join(BACKENDS)}")
    return b


def reset() -> None:
    """Per-target counters: the spend cap and the call cap apply to one audit/poc run."""
    global calls, spent, unmetered
    calls, spent, unmetered = 0, 0.0, 0


def parse_result(stdout: str) -> dict:
    """Extract `structured_output` from `claude -p --output-format json` output."""
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as e:
        raise LLMError(f"claude output is not JSON: {stdout[:200]!r}") from e
    if data.get("is_error") or data.get("subtype") != "success":
        text = str(data.get("result"))
        if re.search(r"spend limit|usage limit|rate limit", text, re.I):
            raise QuotaExhausted(f"claude quota exhausted: {text[:200]}")
        if data.get("is_error") and re.search(r"not logged in|please run /login", text, re.I):
            raise NotLoggedIn("claude is not logged in")
        kind = "" if data.get("subtype") == "success" else f"{data.get('subtype')}: "  # "success" + is_error reads as nonsense
        raise LLMError(f"claude returned an error: {kind}{text[:300]}")
    if not isinstance(data.get("structured_output"), dict):
        raise LLMError("claude returned no structured_output")
    return data["structured_output"]


USAGE_LOG = Path(os.environ.get("INTRPT_USAGE_LOG", Path.home() / ".cache" / "intrpt" / "llm-usage.jsonl"))


def _log_row(row: dict) -> None:
    try:
        USAGE_LOG.parent.mkdir(parents=True, exist_ok=True)
        with USAGE_LOG.open("a") as f:
            f.write(json.dumps(row) + "\n")
    except OSError:
        pass


def _log_usage(stdout: str, prompt_chars: int, model: str, prev_cost: float = 0.0) -> float:
    """One line per claude call (tokens, cost, prompt size): where the quota goes. Never breaks a call. In a session
    total_cost_usd is cumulative, so the logged cost is the increment; returns the new cumulative cost."""
    total = prev_cost
    try:
        d = json.loads(stdout)
        u = d.get("usage") or {}
        _log_row({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "model": model, "prompt_chars": prompt_chars,
            "input": u.get("input_tokens", 0), "cache_write": u.get("cache_creation_input_tokens", 0),
            "cache_read": u.get("cache_read_input_tokens", 0), "output": u.get("output_tokens", 0),
            "cost_usd": round(d.get("total_cost_usd", 0) - prev_cost, 6),
        })
        total = d.get("total_cost_usd", prev_cost)
        global spent
        spent += total - prev_cost
    except (ValueError, OSError, AttributeError):
        pass
    return total


# ---- conversations: one persistent claude session per (stage, name), so the repo is sent once, not on every call ----
# Inside `with sessions():` a call with session="name" resumes that conversation: the repo text marked with shared()
# goes in the first message only (later calls reuse it from the prompt cache at a fraction of the cost). Everything
# else is as isolated as before: no tools, no settings, an empty private cwd. Sessions are per stage and are deleted
# when the stage ends, so the triage never reads the conversation of the model that wrote the test.
_registry: ContextVar[dict | None] = ContextVar("intrpt_sessions", default=None)
# Measured on a 20 KB repo (vault control, same spec): conversations cost MORE per call ($0.089 vs $0.063) because the
# history grows and each turn re-writes its own instructions. They only pay off when the shared repo text dominates the
# prompts, so small blocks stay one-shot. The threshold is a guess: validate it with `intrpt usage` on a large target.
SESSION_MIN_CHARS = 80_000
# A conversation re-reads its whole history on every turn: one run reached ~700k tokens and 10M cache-read
# tokens in 47 calls. After this many turns the conversation restarts (the shared repo text is sent again, once).
SESSION_MAX_TURNS = 10
_MARK = "\x00SHARED:{}\x00"
_PLACEHOLDER = "[The <file> blocks of the first message of this conversation apply here unchanged.]"


def _claude_project_dir(cwd: str) -> Path:
    return Path.home() / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", os.path.realpath(cwd))


@contextmanager
def sessions():
    reg = {"texts": {}, "sessions": {}}
    if os.environ.get("INTRPT_NO_SESSIONS"):  # A/B switch: the old one-shot-per-call behaviour
        yield
        return
    token = _registry.set(reg)
    try:
        yield
    finally:
        _registry.reset(token)
        for st in reg["sessions"].values():
            for d in (_claude_project_dir(st["cwd"]), Path(st["cwd"])):
                if "intrpt-sess-" in d.name:  # never delete anything else
                    shutil.rmtree(d, ignore_errors=True)


def shared(text: str) -> str:
    """Mark a large block that several prompts of one stage repeat. Outside `sessions()` it is just the text."""
    reg = _registry.get()
    if reg is None or len(text) < SESSION_MIN_CHARS:
        return text
    h = hashlib.sha256(text.encode()).hexdigest()[:16]
    reg["texts"][h] = text
    return _MARK.format(h)


def _expand(prompt: str, reg: dict | None, st: dict | None) -> str:
    if reg is None:
        return prompt
    for h in re.findall(r"\x00SHARED:([0-9a-f]+)\x00", prompt):
        first = st is None or h not in st["sent"]
        if st is not None:
            st["sent"].add(h)
        prompt = prompt.replace(_MARK.format(h), reg["texts"][h] if first else _PLACEHOLDER)
    return prompt


def _ask_other(b: str, prompt: str, schema: dict, model: str | None, timeout: int, effort: str | None) -> dict:
    """Backends other than claude: one-shot, no conversations (the shared repo text is simply sent in full each time)."""
    global calls, spent, unmetered
    if spent >= MAX_USD:
        raise BudgetExceeded(f"spend cap reached: ${spent:.2f} >= ${MAX_USD:.2f} (INTRPT_MAX_USD)")
    if unmetered and calls >= MAX_CALLS:
        raise BudgetExceeded(f"call cap reached: {calls} >= {MAX_CALLS} (INTRPT_MAX_CALLS; this backend reports no cost)")
    if b != "anthropic" and (model in backends.ALIASES or (model or "").startswith("claude-")):
        model = None  # the Claude aliases/ids default of the CLI options mean nothing to another provider: use its own default
    text = _expand(prompt, _registry.get(), None)
    calls += 1
    t0 = time.time()
    try:
        out, usage = backends.RUN[b](text, schema, model, timeout, os.environ.get("INTRPT_EFFORT") or effort)
    except backends.Failure as e:
        raise (QuotaExhausted if e.kind == "quota" else LLMError)(f"{b}: {e}") from e
    except subprocess.TimeoutExpired as e:
        unmetered += 1  # a timeout may still be charged, but no cost is known
        raise LLMError(f"{b} timed out after {timeout}s") from e
    cost = usage.get("cost_usd")
    if cost is None:
        unmetered += 1
    else:
        spent += cost
    _log_row({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "backend": b, "model": model, "prompt_chars": len(text), "input": usage["input"], "output": usage["output"], "cost_usd": round(cost or 0, 6), "seconds": round(time.time() - t0, 1)})
    return out


def ask(prompt: str, schema: dict, model: str | None = "sonnet", timeout: int = 900, session: str | None = None, effort: str | None = None) -> dict:
    """`effort` (low|medium|high|xhigh|max) bounds the hidden thinking (measured: no effect on a synthesis call)."""
    global calls, spent
    if (b := backend()) != "claude":
        return _ask_other(b, prompt, schema, model, timeout, effort)
    if spent >= MAX_USD:
        raise BudgetExceeded(f"spend cap reached: ${spent:.2f} >= ${MAX_USD:.2f} (INTRPT_MAX_USD)")
    claude = shutil.which("claude")
    if not claude:
        raise LLMError("`claude` CLI not found: install Claude Code and log in")
    reg = _registry.get()
    st = None
    if session and reg is not None and "\x00SHARED:" in prompt:  # a conversation only when there is shared text worth keeping
        st = reg["sessions"].get(session)
        if st is not None and st.get("turns", 0) >= SESSION_MAX_TURNS:
            st.update(id=str(uuid.uuid4()), sent=set(), cost=0.0, started=False, turns=0)
        if st is None:
            st = reg["sessions"][session] = {"id": str(uuid.uuid4()), "cwd": tempfile.mkdtemp(prefix="intrpt-sess-"), "sent": set(), "cost": 0.0, "started": False}
    base = [
        claude, "-p",
        "--output-format", "json",
        "--json-schema", json.dumps(schema),
        "--tools", "",
        "--setting-sources", "",
        "--strict-mcp-config",
        "--model", model,
    ]  # fmt: skip
    if effort := (os.environ.get("INTRPT_EFFORT") or effort):
        base += ["--effort", effort]
    calls += 1
    try:
        return _call(base, prompt, st, reg, timeout, model)
    except subprocess.TimeoutExpired as e:
        spent += TIMEOUT_COST_USD
        _log_row({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "model": model, "prompt_chars": len(prompt), "timeout": True, "cost_usd": TIMEOUT_COST_USD, "estimated": True})
        raise LLMError(f"claude timed out after {timeout}s (counted ${TIMEOUT_COST_USD:.2f} against the spend cap)") from e


def _call(base: list, prompt: str, st: dict | None, reg: dict | None, timeout: int, model: str) -> dict:
    if st is None:
        text = _expand(prompt, reg, None)
        with tempfile.TemporaryDirectory() as cwd:
            r = subprocess.run([*base, "--no-session-persistence"], input=text, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        _log_usage(r.stdout, len(text), model)
    else:
        resumed = st["started"]
        text = _expand(prompt, reg, st)
        flag = ["--resume" if resumed else "--session-id", st["id"]]
        r = subprocess.run([*base, *flag], input=text, cwd=st["cwd"], capture_output=True, text=True, timeout=timeout)
        if resumed and r.returncode != 0 and "session" in (r.stderr + r.stdout).lower():  # lost session: start over with the full text
            st.update(id=str(uuid.uuid4()), sent=set(), cost=0.0, started=False)
            text = _expand(prompt, reg, st)
            r = subprocess.run([*base, "--session-id", st["id"]], input=text, cwd=st["cwd"], capture_output=True, text=True, timeout=timeout)
        st["started"] = True
        st["turns"] = st.get("turns", 0) + 1
        st["cost"] = _log_usage(r.stdout, len(text), model, st["cost"])
    if d := os.environ.get("INTRPT_DEBUG_DIR"):  # raw claude output per call: what the output tokens actually are
        Path(d).mkdir(parents=True, exist_ok=True)
        (Path(d) / f"{time.strftime('%H%M%S')}-{calls}.json").write_text(r.stdout)
    if r.returncode != 0 and not r.stdout.strip():
        raise LLMError(f"claude exited with {r.returncode} (logged in?): {r.stderr.strip()[:300]}")
    return parse_result(r.stdout)
