"""Terminal output. Colors and the spinner appear on a terminal only (NO_COLOR is honoured); piped output is plain text.

Text coming from the model or from the analysed code is untrusted: it is printed through `clean` (no escape sequences) and
as plain `Text` (no rich markup).
"""

import re
import time
from contextlib import contextmanager

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

out = Console(highlight=False)
err = Console(stderr=True, highlight=False)
_spinner = None
_progress = {"n": 0, "total": 0, "id": "", "turn": 0, "turns": 0}  # driven by log(), rendered into the spinner line

_HYP_RE = re.compile(r"hypothesis (\d+)/(\d+): (\S+)")
_TURN_RE = re.compile(r"^(?:\S+ )?attempt (\d+)/(\d+): ")


def _bar(n: int, total: int, width: int = 16) -> Text:
    filled = round(width * n / total) if total else 0
    return Text.assemble(("█" * filled, "cyan"), ("░" * (width - filled), "bright_black"))

STATUS_STYLE = {
    "candidate": "yellow", "verified": "bold red", "dismissed": "bright_black", "no_hit": "bright_black", "unconfirmed": "yellow",
    "error": "magenta", "stopped": "magenta", "fixed": "green",
}  # fmt: skip
SEVERITY_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan", "informational": "bright_black"}

# (pattern of a progress message, symbol, style). The engine logs plain strings; this is the only place that styles them.
_RULES = [
    (r"^audit: hypothesis ", "▶", "bold cyan"),
    (r"^audit: plan", "◇", "blue"),
    (r"test passed", "✔", "bold green"),
    (r"test failed|rejected|refused", "✖", "red"),
    (r"triage: real_bug", "●", "bold red"),
    (r"triage:", "○", "yellow"),
    (r" turn \d+/\d+: test", "  ⚙", "magenta"),
    (r" turn \d+/\d+: ", "  ·", "bright_black"),
    (r"^(deps|sandbox|build):", "  ↓", "bright_black"),
]


def clean(text: object, limit: int = 0) -> str:
    """One printable line."""
    s = " ".join(str(text).split())
    s = "".join(c for c in s if c.isprintable())
    return s if not limit or len(s) <= limit else s[: limit - 1] + "…"


def block(text: object) -> str:
    """Like `clean`, but keeps the line breaks (error messages carry compiler and git output)."""
    return "\n".join("".join(c for c in line if c.isprintable() or c == "\t") for line in str(text).splitlines())


def say(msg: str = "", style: str = "") -> None:
    out.print(Text(msg, style=style), soft_wrap=True)


def header(command: str, target: str, **facts: object) -> None:
    out.print()
    out.print(Text.assemble(("▌ ", "bold cyan"), ("intrpt ", "bold cyan"), (command, "bold"), "  ", (clean(target, 80), "bold white")))
    for k, v in facts.items():
        out.print(Text.assemble((f"  {k.replace('_', ' '):<12}", "bright_black"), clean(v)), soft_wrap=True)


def step(title: str) -> None:
    out.print()
    out.print(Text(f" ▸ {title}", style="bold blue"))


def ok(msg: str) -> None:
    out.print(Text.assemble(("  ✔ ", "bold green"), clean(msg)), soft_wrap=True)


def warn(msg: str) -> None:
    out.print(Text.assemble(("  ▲ ", "bold yellow"), (clean(msg), "yellow")), soft_wrap=True)


def info(label: str, value: object, style: str = "") -> None:
    out.print(Text.assemble(("  " + f"{label:<20}", "bright_black"), (clean(value), style)), soft_wrap=True)


def error(msg: str, hint: str = "") -> None:
    err.print(Text.assemble(("error: ", "bold red"), block(msg)), soft_wrap=True)
    if hint:
        err.print(Text.assemble(("\nNext step: ", "bold"), (block(hint), "cyan")), soft_wrap=True)


def log(msg: object) -> None:
    """A progress message from the engine."""
    line = clean(msg, 160)
    stripped = re.sub(r"^audit: ", "", line)
    symbol, style = next(((s, st) for pattern, s, st in _RULES if re.search(pattern, line)), ("  ·", "bright_black"))

    hyp = _HYP_RE.search(stripped)
    turn = _TURN_RE.search(stripped)
    if hyp:
        _progress["n"], _progress["total"], _progress["id"] = int(hyp.group(1)), int(hyp.group(2)), hyp.group(3)
        _progress["turn"] = _progress["turns"] = 0
    elif turn:
        _progress["turn"], _progress["turns"] = int(turn.group(1)), int(turn.group(2))

    # Turn-by-turn detail only clutters a live terminal, where the spinner's own progress bar already shows it;
    # piped output (e.g. `tee logs/controls/...`) keeps every line, since that file is the only record once the
    # run ends and the spinner leaves no trace in it.
    if hyp and out.is_terminal:
        out.print()
        out.rule(style="bright_black")
    if not (turn and _spinner and out.is_terminal):
        out.print(Text.assemble((f"{symbol} ", style), (stripped, style)), soft_wrap=True)

    if _spinner:
        if _progress["total"]:
            tail = f" {_progress['n']}/{_progress['total']} {_progress['id']}"
            if _progress["turns"]:
                tail += f"  attempt {_progress['turn']}/{_progress['turns']}"
            bar = Text.assemble("[", _bar(_progress["n"], _progress["total"]), "]", (tail, "bright_black"))
            _spinner.update(bar)
        else:
            _spinner.update(Text(clean(stripped, 70), style="bright_black"))


@contextmanager
def working(label: str):
    """Spinner with the elapsed time around a long operation."""
    global _spinner
    start = time.monotonic()
    if _spinner:  # nested: the outer spinner stays
        yield
        return
    _progress.update(n=0, total=0, id="", turn=0, turns=0)
    with out.status(Text(label, style="bright_black"), spinner="dots") as s:
        _spinner = s
        try:
            yield
        finally:
            _spinner = None
    seconds = int(time.monotonic() - start)
    out.print(Text(f"  ⏱ {seconds // 60}m {seconds % 60:02d}s", style="bright_black"))


def table(*columns: str) -> Table:
    t = Table(header_style="bold", border_style="bright_black", pad_edge=False)
    for c in columns:
        t.add_column(c, overflow="fold")
    return t


def cell(value: object, style: str = "", limit: int = 0) -> Text:
    return Text(clean(value, limit), style=style)


def saved(paths: list) -> None:
    out.print()
    out.print(Text("  Saved files:", style="bold"))
    for p in paths:
        out.print(Text(f"  {p}", style="cyan"), soft_wrap=True)


def next_step(*cmds: str) -> None:
    out.print()
    out.print(Text.assemble(("  Next step: ", "bold"), ("\n             ".join(cmds), "cyan")), soft_wrap=True)


def summary(title: str, lines: list[Text], style: str) -> None:
    out.print()
    out.print(Panel(Text("\n").join(lines), title=Text(title, style="bold"), border_style=style, expand=False))
