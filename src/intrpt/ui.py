"""Terminal output. Colors and the spinner appear on a terminal only (NO_COLOR is honoured); piped output is plain text.

Text coming from the model or from the analysed code is untrusted: it is printed through `clean` (no escape sequences) and
as plain `Text` (no rich markup).
"""

import re
from contextlib import contextmanager

from rich.console import Console
from rich.table import Table
from rich.text import Text

out = Console(highlight=False)
err = Console(stderr=True, highlight=False)
_spinner = None
_label = ""  # what the spinner says when there is no progress to show
_progress = {"n": 0, "total": 0, "id": "", "turn": 0, "turns": 0, "failed": 0}  # driven by log(), rendered into the spinner line

_HYP_RE = re.compile(r"hypothesis (\d+)/(\d+): (\S+)")
_TURN_RE = re.compile(r"^(?:\S+ )*attempt (\d+)/(\d+): ")
_RESULT_RE = re.compile(r"^result (\w+)$")
_FAILED_RE = re.compile(r"test (?:failed|rejected):.*")  # carries compiler and runtime errors
_JUDGE_RE = re.compile(r"(judge rejected \(#\d+/\d+\)): .*")


STATUS_STYLE = {
    "candidate": "yellow", "verified": "bold red", "dismissed": "dim", "no_hit": "dim", "unconfirmed": "yellow",
    "error": "magenta", "stopped": "magenta", "fixed": "green",
}  # fmt: skip
SEVERITY_STYLE = {"critical": "bold bright_red", "high": "red", "medium": "yellow", "low": "blue", "informational": "dim"}

# (pattern of a progress message, style). The engine logs plain strings; this is the only place that styles them.
_RULES = [
    (r"test passed", "green"),
    (r"test \d+ not passed", "dim"),  # an attempt that missed is normal work, not an alarm
    (r"test failed|rejected|refused", "red"),
    (r"triage: real_bug", "bold red"),
    (r"triage:", "yellow"),
    (r"^(audit: )?plan", ""),
]


def clean(text: object, limit: int = 0) -> str:
    """One printable line."""
    s = " ".join(str(text).split())
    s = "".join(c for c in s if c.isprintable())
    return s if not limit or len(s) <= limit else s[: limit - 1] + "…"


def block(text: object) -> str:
    """Like `clean`, but keeps the line breaks (error messages carry compiler and git output)."""
    return "\n".join("".join(c for c in line if c.isprintable() or c == "\t") for line in str(text).splitlines())


_WIDTH = 23  # one label column for every row, so all values start at the same place (longest label: "fork or bytecode files")


def _row(label: str, value: object, style: str = "", value_style: str = "") -> Text:
    """One line of the layout: a short label column, then the value."""
    return Text.assemble((f"  {label:<{_WIDTH}}", style or "dim"), (value, value_style))


def say(msg: str = "", style: str = "") -> None:
    out.print(Text("\n".join(f"  {line}" if line else "" for line in msg.split("\n")), style=style), soft_wrap=True)


_PHASES = ("fetch", "audit", "poc")
_scanning = False


@contextmanager
def scanning():
    """Inside `scan`, each phase header carries its position."""
    global _scanning
    _scanning = True
    try:
        yield
    finally:
        _scanning = False


def header(command: str, target: str, **facts: object) -> None:
    # One blank line, two between the phases of a `scan`: with the bold name, what tells fetch, audit and poc apart.
    out.print()
    if _scanning and command != _PHASES[0]:
        out.print()
    title = Text()
    title.append(command.upper(), style="bold")
    if _scanning:
        title.append(f" {_PHASES.index(command) + 1}/{len(_PHASES)}", style="dim")
    title.append("  " + clean(target, 80))
    out.print(title, soft_wrap=True)
    if facts:
        out.print()
    for k, v in facts.items():
        out.print(Text.assemble((f"  {k.replace('_', ' '):<{_WIDTH}}", "dim"), clean(v)), soft_wrap=True)


def step(title: str) -> None:
    out.print()
    out.print(Text(f"  {title}", style="bold"))


def ok(msg: str) -> None:
    out.print(_row("ok", clean(msg), "green"), soft_wrap=True)


def warn(msg: str) -> None:
    out.print(_row("warning", clean(msg), "yellow"), soft_wrap=True)


def info(label: str, value: object, style: str = "") -> None:
    out.print(Text.assemble((f"  {label:<{_WIDTH}}", "dim"), (clean(value), style)), soft_wrap=True)


def error(msg: str, hint: str = "") -> None:
    err.print()
    err.print(_row("error", block(msg), "bold red"), soft_wrap=True)
    if hint:
        err.print(_row("next", block(hint)), soft_wrap=True)


def log(msg: object) -> None:
    """A progress message from the engine."""
    line = clean(msg, 160)
    stripped = re.sub(r"^(audit|poc): ", "", line)
    if out.is_terminal:  # on screen, number the misses; the error text stays in piped logs and in the reports
        if _FAILED_RE.search(stripped):
            _progress["failed"] += 1
            stripped = _FAILED_RE.sub(f"test {_progress['failed']} not passed", stripped)
            line = stripped
        stripped = _JUDGE_RE.sub(r"\1", stripped)

    style = next((st for pattern, st in _RULES if re.search(pattern, line)), "dim")

    hyp = _HYP_RE.search(stripped)
    turn = _TURN_RE.search(stripped)
    if hyp:
        _progress["n"], _progress["total"], _progress["id"] = int(hyp.group(1)), int(hyp.group(2)), hyp.group(3)
        _progress["turn"] = _progress["turns"] = _progress["failed"] = 0
    elif turn:
        _progress["turn"], _progress["turns"] = int(turn.group(1)), int(turn.group(2))

    # A live terminal shows one row per hypothesis, the spinner carries what is happening now. Piped output (e.g.
    # `tee logs/controls/...`) keeps every line, since that file is the only record once the run ends.
    live = bool(_spinner) and out.is_terminal
    result = _RESULT_RE.search(stripped)
    if result:
        status = result.group(1)
        row = (f"  {_progress['n']:02}/{_progress['total']:02}  ", "dim"), f"{_progress['id']:<44} "
        out.print(Text.assemble(*row, (status.replace("_", " "), STATUS_STYLE.get(status, ""))), soft_wrap=True)
    elif not (live and (turn or _progress["total"] or stripped.startswith(("plan ", "checklist ")))):
        if hyp:
            out.print()
            out.print(Text.assemble((f"  {int(hyp.group(1)):02}/{int(hyp.group(2)):02}  ", "dim"), (hyp.group(3), "bold")), soft_wrap=True)
        else:
            indent = 9 if _progress["total"] else 2  # nested only under a hypothesis heading
            out.print(Text(" " * indent + stripped, style=style), soft_wrap=True)

    if _spinner:
        if _progress["total"]:
            tail = f"{_progress['n']:02}/{_progress['total']:02}  {_progress['id']}"
            if _progress["turns"]:
                tail += f"  attack attempt {_progress['turn']}/{_progress['turns']}"
            _spinner.update(Text(tail, style="dim"))
        elif stripped.startswith(("plan ", "checklist ")):  # hidden on screen; any other line was just printed, do not echo it
            _spinner.update(Text(clean(stripped, 70), style="dim"))
        else:  # drop an earlier hidden message, or it lingers under the newer line
            _spinner.update(Text(_label, style="dim"))


@contextmanager
def working(label: str):
    """Spinner around a long operation."""
    global _spinner, _label
    if _spinner:  # nested: the outer spinner stays
        yield
        return
    _progress.update(n=0, total=0, id="", turn=0, turns=0, failed=0)
    _label = label
    with out.status(Text(label, style="dim"), spinner="dots") as s:
        _spinner = s
        try:
            yield
        finally:
            _spinner = None


def table(*columns: str) -> Table:
    t = Table(box=None, header_style="dim", padding=(0, 0, 0, 2))
    for c in columns:
        t.add_column(c, overflow="fold")
    return t


def cell(value: object, style: str = "", limit: int = 0) -> Text:
    return Text(clean(value, limit), style=style)


def saved(paths: list) -> None:
    out.print()
    for p in paths:
        out.print(_row("saved", str(p)), soft_wrap=True)


def next_step(*cmds: str) -> None:
    out.print()
    for i, cmd in enumerate(cmds):
        out.print(_row("" if i else "next", cmd, value_style="bold"), soft_wrap=True)


def summary(title: str, lines: list[Text]) -> None:
    out.print()
    out.print(Text(f"  {title}", style="bold"))
    for line in lines:
        out.print(Text.assemble("  ", line), soft_wrap=True)
