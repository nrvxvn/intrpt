"""intrpt: from a smart contract reference to candidate vulnerabilities with a proof of concept.

    intrpt fetch <reference>  ->  intrpt audit <name>  ->  intrpt poc <name>        (intrpt scan <reference> runs all three)

Every command shows each step, says what it saved and where, and what to run next.
"""

import json
import os
import shutil
import subprocess
import urllib.error
from pathlib import Path

import typer

from intrpt import ui
from intrpt import workspace as ws

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Security scanner for smart contracts: a model proposes attacks, real tests in a Docker sandbox prove them.\n\nFlow: fetch → audit → poc (or scan). Guide: docs/USAGE.md",
)
Model = typer.Option("sonnet", help="Model: Claude alias (sonnet/opus/haiku) or provider model id. Required with openai/gemini/deepseek; empty = CLI default with codex/agy.")
Reference = typer.Argument(..., help="Local directory or .sol/.vy file, GitHub URL, <chain>:<address> or block explorer URL.")
Commit = typer.Option("", help="GitHub only: commit to pin (default: HEAD).")
Note = typer.Option(None, help="Text file with scope or known issues, given to the model as data.", exists=True, dir_okay=False)
Hypotheses = typer.Option(0, "--hypotheses", help="How many attack hypotheses to try (0 = INTRPT_MAX_HYPOTHESES, default 12).")
Turns = typer.Option(0, "--attempts", "--turns", help="Attack attempts per hypothesis before giving up (0 = INTRPT_ATTACK_ATTEMPTS, default 8).")


@app.callback()
def main(ctx: typer.Context, llm_backend: str = typer.Option(None, "--llm", envvar="INTRPT_LLM", help="LLM backend: claude (default, Claude Code login), anthropic|openai|gemini|deepseek (API key), codex, agy. See docs/USAGE.md.")):
    from intrpt import llm

    if llm_backend:
        os.environ["INTRPT_LLM"] = llm_backend
    try:
        b = llm.backend()
    except llm.LLMError as e:
        fail(str(e))
    if b in llm.backends.CLI and ctx.invoked_subcommand in ("audit", "poc", "scan"):
        ui.warn(f"{b} is an agent with tools, not a tool-less completion: it runs in an empty folder under its own CLI sandbox but can read your disk. Use it only on code you accept to expose.")


def fail(msg: str, hint: str = "") -> None:
    ui.error(msg, hint)
    raise typer.Exit(1)


LOGIN_HINT = "run `claude`, then /login (or choose another backend with --llm)"


def _require(git: bool = False, model: bool = False) -> None:
    """Stop before doing anything if a tool this command cannot work without is missing."""
    from intrpt import llm, sandbox

    missing = []
    try:
        if not sandbox.disabled():  # host mode (INTRPT_NO_SANDBOX=1) does not need Docker
            sandbox.require_docker()
    except (sandbox.SandboxError, subprocess.SubprocessError) as e:
        missing.append(str(e))
    if git and not shutil.which("git"):
        missing.append("git not found: install it")
    if model and (b := llm.backend()) in ("claude", *llm.backends.CLI) and not shutil.which(b):
        missing.append(f"`{b}` CLI not found: install it and log in (or choose another backend with --llm)")
    if missing:
        fail("\n".join(missing), "install or start what is missing, then run the command again")


def load(slug: str) -> dict:
    try:
        meta = ws.load_meta(slug)
    except ValueError as e:
        fail(str(e))
    if not meta or not (ws.tdir(slug) / "repo").is_dir():
        fail(f"{slug} has not been fetched yet", "intrpt fetch <reference>   (intrpt status lists what you have)")
    return meta


def repo_root(slug: str, meta: dict) -> Path:
    return ws.tdir(slug) / "repo" / meta.get("root", ".")


def _fetch(reference: str, commit: str, note: Path | None) -> tuple[str, bool]:
    """Returns (target name, whether the free checks passed)."""
    from intrpt import sources

    ui.header("fetch", reference)
    _require(git=True)
    try:
        slug = sources.parse(reference)["slug"]
    except (ValueError, RuntimeError, OSError) as e:
        fail(str(e))
    try:
        with ws.lock(slug):
            try:
                return _fetch_locked(reference, commit, note)
            finally:  # a failed first fetch must leave nothing behind (a failed re-fetch keeps what was there)
                if not (ws.tdir(slug) / "target.json").exists():
                    shutil.rmtree(ws.tdir(slug), ignore_errors=True)
    except ws.TargetBusy as e:
        fail(str(e))


def _fetch_locked(reference: str, commit: str, note: Path | None) -> tuple[str, bool]:
    from intrpt import aptos, solana, sources, sui
    from intrpt.evm import preflight

    ui.step("Get the code")
    try:
        with ui.working("downloading ..."):
            meta = sources.fetch(reference, commit, note.read_text(errors="replace") if note else "", log=ui.log)
    except urllib.error.URLError as e:
        fail(f"download failed: {e}")
    except (ValueError, RuntimeError, OSError) as e:
        fail(str(e))
    slug = meta["slug"]
    ui.info("target", slug, "bold")
    ui.info("pinned", meta["commit"][:12])
    if meta["root"] != ".":  # "." = the repository root itself: nothing to tell
        ui.info("project folder", meta["root"])
    if meta.get("generated_config"):
        ui.info("foundry.toml", "generated by intrpt (the project had none)")
    if meta.get("ecosystem") in ("solana", "aptos", "sui"):
        ui.warn(f"{meta['ecosystem'].capitalize()} support is early: value flows are not measured (EVM/Foundry only).")
    if meta.get("ecosystem") == "aptos":
        ui.warn("Aptos/Move support is earlier still: tried so far only on a small, synthetic vault, not a real package.")
    if meta.get("ecosystem") == "sui":
        ui.warn("Sui/Move support is earliest of all: fetch/audit/poc all wired, tried so far only on a small, synthetic vault, not a real package.")
    ui.step("Compile check in the Docker sandbox (no LLM cost)")
    checker = {"solana": solana.preflight, "aptos": aptos.preflight, "sui": sui.preflight}.get(meta.get("ecosystem"), preflight.run)
    kwargs = {"hint": meta["package_hint"]} if meta.get("ecosystem") in ("aptos", "sui") and meta.get("package_hint") else {}
    try:
        with ui.working("building ..."):
            pf = checker(repo_root(slug, meta), log=ui.log, **kwargs)
    except (ValueError, RuntimeError, OSError) as e:
        pf = {"ok": False, "problems": [str(e)], "info": {}}
    meta["preflight"] = pf
    path = ws.save_meta(slug, meta)
    for k, v in pf["info"].items():
        ui.info(k.replace("_", " "), ", ".join(map(str, v)) if isinstance(v, list) else v)
    for p in pf["problems"]:
        ui.warn(p)
    if pf["ok"]:
        ui.ok("the code compiles")
    ui.saved([ws.tdir(slug) / "repo", path])
    return slug, pf["ok"]


@app.command()
def fetch(reference: str = Reference, commit: str = Commit, note: Path = Note):
    """Download or copy the code with its dependencies and check that it compiles (no LLM cost)."""
    slug, ok = _fetch(reference, commit, note)
    if not ok:
        fail("the checks found problems: the audit may fail", f"intrpt audit {slug}   (try it anyway)")
    ui.next_step(f"intrpt audit {slug}")


def _audit(slug: str, model: str, hypotheses: int, replan: bool, turns: int = 0) -> int:
    """Returns the number of candidates."""
    if turns:
        os.environ["INTRPT_ATTACK_ATTEMPTS"] = str(turns)
    from intrpt import llm
    from intrpt.evm import audit
    from intrpt.solana import audit as solana_audit
    from intrpt.aptos import audit as aptos_audit
    from intrpt.sui import audit as sui_audit

    meta = load(slug)
    _require(model=True)
    try:
        with ws.lock(slug):
            return _audit_locked(slug, meta, model, hypotheses, replan)
    except ws.TargetBusy as e:
        fail(str(e))


def _audit_locked(slug: str, meta: dict, model: str, hypotheses: int, replan: bool) -> int:
    from intrpt import llm
    from intrpt.evm import audit
    from intrpt.solana import audit as solana_audit
    from intrpt.aptos import audit as aptos_audit
    from intrpt.sui import audit as sui_audit

    a = {"solana": solana_audit, "aptos": aptos_audit, "sui": sui_audit}.get(meta.get("ecosystem"), audit)
    run_dir = ws.tdir(slug) / "audit"
    run_dir.mkdir(parents=True, exist_ok=True)
    llm.reset()
    plan, stamp = run_dir / "hypotheses.json", run_dir / "commit"
    # Two subfolders of the same monorepo (different `root`) can share one commit hash; the stamp must name
    # both, or a plan from one gets silently reused for the other.
    current_stamp = f"{meta['commit']}:{meta.get('root', '')}"
    old_stamp = stamp.read_text() if stamp.exists() else None
    # A stamp written before this check named the root too (bare commit hash, no ":"): treat it as matching
    # when the commit itself still does, or every pre-existing target would silently replan once for free on
    # its very next `audit`, with no code change behind it.
    stale = old_stamp is not None and old_stamp != current_stamp and old_stamp != meta["commit"]
    if plan.exists() and stale and not replan:
        plan.replace(plan.with_suffix(".previous.json"))
        ui.warn(f"the code changed since the last plan: planning again (old plan kept in {plan.with_suffix('.previous.json')})")
    stamp.write_text(current_stamp)
    ui.header("audit", slug, backend=llm.backend(), model=model or "CLI default")
    ui.step("Plan and test attack hypotheses (minutes to an hour)")
    try:
        with ui.working("reading the code and planning ..."):
            hint_kwargs = {"hint": meta["package_hint"]} if meta.get("ecosystem") in ("aptos", "sui") and meta.get("package_hint") else {}
            results = a.run(repo_root(slug, meta), run_dir, model, hypotheses or None, log=ui.log, replan=replan, notes=meta.get("notes", ""), **hint_kwargs)
    except llm.QuotaExhausted as e:
        fail(f"LLM quota exhausted, retry later ({e})", f"intrpt audit {slug}   (resumes from the saved plan)")
    except llm.NotLoggedIn as e:
        fail(str(e), LOGIN_HINT)
    except (llm.LLMError, ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
        fail(str(e))
    a.write_report(run_dir, results)
    ws.add_spend(slug, "audit", llm.spent)

    ui.step("Results")
    table = ui.table("Result", "Severity", "Hypothesis", "Why")
    for r in results:
        sev = r.get("severity") or ""
        table.add_row(ui.cell(r["status"], ui.STATUS_STYLE.get(r["status"], "")), ui.cell(sev, ui.SEVERITY_STYLE.get(sev, "")), ui.cell(r["id"]), ui.cell(r.get("rationale") or r.get("note") or "", "dim", 110))
    if results:
        ui.out.print(table)
    cands = sum(r["status"] == "candidate" for r in results)
    ui.summary(
        "Audit finished",
        [ui.cell(f"{cands} candidates out of {len(results)} hypotheses", "bold red" if cands else "bold green"), ui.cell("A candidate is NOT a verified finding.", "dim")]
    )
    ui.saved([run_dir / "hypotheses.json", run_dir / "audit.md", run_dir / "audit.json"])
    return cands


@app.command()
def audit(
    name: str = typer.Argument(..., help="Target fetched with `intrpt fetch`."),
    model: str = Model,
    hypotheses: int = Hypotheses,
    replan: bool = typer.Option(False, "--replan", help="Plan again instead of reusing audit/hypotheses.json."),
    turns: int = Turns,
):
    """The model plans attack hypotheses; intrpt writes and runs Foundry (or, for Solana/Anchor and Aptos/Sui Move, native) tests in the sandbox and judges the results."""
    cands = _audit(name, model, hypotheses, replan, turns)
    if cands:
        ui.next_step(f"intrpt poc {name}   (rerun the candidates on a clean copy and write the PoC)")
    else:
        ui.next_step(f"edit {ws.tdir(name) / 'audit' / 'hypotheses.json'} and rerun: intrpt audit {name}", f"or: intrpt audit {name} --replan   (discards these hypotheses, plans new ones steered away from them)")


def _print_checks(chk: dict) -> None:
    ui.info("pinned code", chk["pinned_result"], "green" if chk["pinned_result"] == "reproduced" else "red")
    ui.info("upstream HEAD", chk["head_result"])
    if chk["changes"] is None:
        ui.info("upstream history", "not checked", "dim")
    for f, cs in (chk["changes"] or {}).items():
        ui.warn(f"changed upstream: {f}: {cs[0]}" + (f" (+{len(cs) - 1})" if len(cs) > 1 else ""))
    for w in chk.get("warnings") or []:
        ui.warn(w)
    flows = chk["flows"]
    ui.info("value flows", "not measured" if flows is None else (f"{len(flows)} entries (see report)" if flows else "none: judge the impact by hand"))
    ind = chk["independent"]
    if ind is None:
        ui.info("independent check", "not supported for Solana/Anchor yet" if not chk.get("validate_supported", True) else "not run (--validate)")
    else:
        ui.info("independent check", "passed" if ind["status"] == "verified" else f"NOT passed ({ind['status']}): {ui.clean(ind.get('note', ''), 100)}")
    labels = {"verified": "VERIFIED", "fixed": "FIXED UPSTREAM", "candidate": "candidate"}
    ui.info("status", labels[chk["status"]], ui.STATUS_STYLE[chk["status"]])


def _poc(slug: str, only: str, validate: bool, model: str) -> None:
    load(slug)  # before the lock, which creates the target folder
    _require(model=validate)
    try:
        with ws.lock(slug):
            _poc_locked(slug, only, validate, model)
    except ws.TargetBusy as e:
        fail(str(e))


def _poc_locked(slug: str, only: str, validate: bool, model: str) -> None:
    from intrpt import llm
    from intrpt.evm import poc as p

    meta = load(slug)
    solana_target = meta.get("ecosystem") == "solana"
    aptos_target = meta.get("ecosystem") == "aptos"
    sui_target = meta.get("ecosystem") == "sui"
    if solana_target:
        from intrpt.solana import poc as p
    elif aptos_target:
        from intrpt.aptos import poc as p
    elif sui_target:
        from intrpt.sui import poc as p
    report = ws.tdir(slug) / "audit" / "audit.json"
    if not report.exists():
        fail("this target has not been audited", f"intrpt audit {slug}")
    cands = [c for c in p.candidates(report) if not only or c["id"] == only]
    if not cands:
        fail("no candidate" + (f" with id {only}" if only else ""), f"read {report.with_name('audit.md')} or run intrpt audit {slug} --replan")
    files = []
    llm.reset()
    facts = {"candidates": len(cands), "validation": "separate model session" if validate else "off (--validate)"}
    ui.header("poc", slug, **facts)
    with llm.sessions():
        for c in cands:
            ui.step(f"Candidate {c['id']}")
            try:
                with ui.working("checking ..."):
                    chk = p.run(slug, c, meta, ws.tdir(slug) / "poc", log=lambda m: ui.log(m) if str(m).startswith(("poc:", "audit:", "deps:", "sandbox:")) else None, validate=validate, model=model)
            except llm.QuotaExhausted as e:
                fail(f"LLM quota exhausted, retry later ({e})", f"intrpt poc {slug} --validate")
            except llm.NotLoggedIn as e:
                fail(str(e), LOGIN_HINT)
            except (llm.LLMError, ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
                ui.warn(f"error: {e}")
                continue
            _print_checks(chk)
            base = ws.tdir(slug) / "poc" / c["id"]
            ind = chk["independent"]
            ext = ".rs" if solana_target else ".move" if (aptos_target or sui_target) else ".t.sol"
            indep_ext = f".independent{ext}"
            has_indep = ind and (ind.get("parts") if solana_target or aptos_target or sui_target else ind.get("test"))
            files += [base.with_suffix(ext), base.with_suffix(".md")] + ([base.with_suffix(indep_ext)] if has_indep else [])
            if ind and ind.get("fatal"):
                ui.warn(f"stopping here: {ind['note']}. The remaining candidates were not checked.")
                break
    ui.saved(files)
    if validate:
        ws.add_spend(slug, "poc", llm.spent)
    ui.say("\nVERIFIED = original proof + independent proof + not seen fixed upstream: not a certainty. Read the code and check scope and known issues. intrpt sends nothing anywhere.", "dim")
    ui.next_step("read the .md files in poc/", *([] if validate else [f"intrpt poc {slug} --validate   (look for a second proof, uses quota)"]))


@app.command()
def poc(
    name: str = typer.Argument(..., help="Audited target."),
    id: str = typer.Option("", help="Only this candidate (default: all)."),
    validate: bool = typer.Option(False, "--validate", help="Independent check: a separate model session writes its own test around the same condition (uses quota)."),
    model: str = Model,
):
    """Check the candidates: rerun on clean copies (and upstream HEAD), measure value flows, write the PoC."""
    _poc(name, id, validate, model)


@app.command()
def scan(
    reference: str = Reference,
    commit: str = Commit,
    note: Path = Note,
    model: str = Model,
    hypotheses: int = Hypotheses,
    validate: bool = typer.Option(False, "--validate", help="Also run the independent check on the candidates."),
    turns: int = Turns,
):
    """fetch + audit + poc in one go."""
    _require(git=True, model=True)  # before the fetch: no point downloading what cannot be audited
    with ui.scanning():
        slug, ok = _fetch(reference, commit, note)
        if not ok:
            fail("the checks found problems: stopping before spending quota", f"intrpt audit {slug}   (try it anyway)")
        cands = _audit(slug, model, hypotheses, False, turns)
        if cands:
            _poc(slug, "", validate, model)
        else:
            ui.next_step(f"read {ws.tdir(slug) / 'audit' / 'audit.md'}", f"try other hypotheses: intrpt audit {slug} --replan   (discards these hypotheses, plans new ones steered away from them)")


@app.command()
def rm(
    name: str = typer.Argument(None, help="Target to delete. Omit with --all."),
    yes: bool = typer.Option(False, "--yes", help="Skip the confirmation."),
    all_: bool = typer.Option(False, "--all", help="Delete every target in work/, not just one."),
):
    """Delete a target: everything under work/<name> and any of its containers still around after a crash.
    With --all, every target in work/ and every intrpt container, except those of a target with a job running."""
    from intrpt import sandbox

    if all_:
        slugs = ws.all_dirs()
        if not yes and not typer.confirm(f"Delete all {len(slugs)} targets in {ws.HOME} and stop every intrpt container?"):
            raise typer.Exit(1)
        deleted, busy = 0, set()
        for s in slugs:
            try:
                with ws.lock(s):
                    sandbox.cleanup(s)
                    shutil.rmtree(ws.tdir(s), ignore_errors=True)
                    deleted += 1
            except ws.TargetBusy as e:
                busy.add(s)
                ui.warn(f"skipped: {e}")
        stopped = sandbox.cleanup_all(busy)
        ui.ok(f"deleted {deleted} targets from {ws.HOME}" + (f", removed {stopped} leftover containers" if stopped else ""))
        ui.next_step("intrpt scan <reference>   (new target)")
        return
    if not name:
        fail("give a target name, or --all", "intrpt rm <name>   or   intrpt rm --all")
    d = ws.tdir(name)
    if not d.is_dir():
        fail(f"no target named {name}", "intrpt status   (lists what you have)")
    if not yes and not typer.confirm(f"Delete {d}?"):
        raise typer.Exit(1)
    sandbox.cleanup(name)
    shutil.rmtree(d)
    ui.ok(f"deleted {d}")
    ui.next_step("intrpt scan <reference>   (new target)")


@app.command()
def status():
    """The targets in `work/` with their state and next command. Reads local files only."""
    slugs = ws.local_slugs()
    if not slugs:
        fail("no target in work/", "intrpt scan <reference>")
    table = ui.table("Target", "State", "Next step")
    for s in slugs:
        state = ws.local_status(s) or "new"
        table.add_row(ui.cell(s, "bold"), ui.cell(state, "red" if "verified" in state else ""), ui.cell(ws.next_action(s), "dim"))
    ui.out.print(table)
    ui.say(f"{len(slugs)} target{'s' if len(slugs) != 1 else ''} in {ws.HOME}.", "dim")
    ui.next_step("run the command in the last column", "intrpt scan <reference>   (new target)")


@app.command()
def usage(hours: float = typer.Option(24, help="Hours back to include.")):
    """Where the LLM quota goes: calls, tokens and cost in the last hours (cost is measured by claude and anthropic only)."""
    import time

    from intrpt import llm

    if not llm.USAGE_LOG.exists():
        ui.say("no call recorded")
        return
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - hours * 3600))
    rows = [r for r in map(json.loads, llm.USAGE_LOG.read_text().splitlines()) if r["ts"] >= since]
    table = ui.table("Backend", "Calls", "Input", "Cache write", "Cache read", "Output", "Cost")
    for b in sorted({r.get("backend", "claude") for r in rows}):
        mine = [r for r in rows if r.get("backend", "claude") == b]
        tok = [f"{sum(r.get(k, 0) for r in mine):,}" for k in ("input", "cache_write", "cache_read", "output")]
        table.add_row(*map(ui.cell, [b, len(mine), *tok, f"~${sum(r.get('cost_usd', 0) for r in mine):.2f}"]))
    ui.out.print(table)
    ui.say(f"log: {llm.USAGE_LOG}", "dim")


@app.command()
def purge(yes: bool = typer.Option(False, "--yes", help="Skip the confirmation.")):
    """Remove every intrpt sandbox Docker image and the compiler-download volume -- the shared sandbox
    environment itself, rebuilt/redownloaded on next use. Does not touch work/ (use `rm`/`rm --all` for that)."""
    from intrpt import sandbox

    if not yes and not typer.confirm("Remove all intrpt sandbox images and the compiler-download volume?"):
        raise typer.Exit(1)
    removed = sandbox.purge()
    if not removed:
        ui.say("nothing to remove")
        return
    for item in removed:
        ui.ok(f"removed {item}")
