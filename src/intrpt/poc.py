"""`intrpt poc`: take the candidates of an audit and give a human what is needed to judge them.

For each candidate: rerun the test on a fresh copy of the pinned code, rerun it on upstream HEAD (a bug fixed after the pin is
not a bug), list the upstream commits that touched the files it imports (a behaviour changed on purpose is not a bug either),
and write the standalone test and a report draft. Nothing here is sent anywhere.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import quote

from intrpt import forge, sources, workspace
from intrpt.files import imported_files
from intrpt.harness import build_resolving_deps, replay_trace, run_single
from intrpt.llm import BudgetExceeded, LLMError, QuotaExhausted

_CONTRACT = re.compile(r"contract\s+(Intrpt(?:Audit|PoC)_\d+)\s+is\s+Test")
_TEST = re.compile(r"function\s+(test_audit_\d+)\s*\(")


def candidates(audit_json: Path) -> list[dict]:
    return [r for r in json.loads(audit_json.read_text()) if r.get("status") == "candidate"]


def names(source: str) -> tuple[str, str]:
    c, t = _CONTRACT.search(source), _TEST.search(source)
    if not (c and t):
        raise ValueError("no IntrptAudit_N contract / test_audit_N function in the test")
    return c[1], t[1]


def reproduces(root: Path, source: str, log=print, trace: bool = False) -> tuple[bool | None, str, str]:
    """Run the test on a fresh hardened copy of `root`. (passed, reason, trace); passed is None when the code does not build."""
    contract, test = names(source)
    tmp = workspace.tempdir("intrpt-poc-", near=root)
    try:
        work = forge.prepare_workdir(root, tmp / "work")
        forge.ensure_deps(work)
        if error := build_resolving_deps(work, log):
            return None, f"the code does not build: {error.strip().splitlines()[0][:150]}", ""
        ok, reason = run_single(work, f"{contract}.t.sol", source, contract, test)
        return ok, "" if ok else (reason or "")[:200], (replay_trace(work, contract, test, 12_000) if ok and trace else "")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _gh(path: str, jq: str) -> str:
    try:
        r = subprocess.run(["gh", "api", path, "--jq", jq], capture_output=True, text=True, timeout=60)
    except (subprocess.SubprocessError, OSError):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def upstream_changes(repo_url: str, since: str, files: list[str], limit: int = 5) -> dict[str, list[str]]:
    """Commits after `since` (ISO date) per file, from the GitHub API: `date message`."""
    m = re.match(r"https://github\.com/([\w.-]+/[\w.-]+)", repo_url)
    if not m:
        return {}
    out = {}
    for f in files:
        rows = _gh(f"repos/{m[1]}/commits?path={quote(f)}&since={quote(since)}&per_page={limit}", '.[] | .commit.author.date[0:10] + " " + (.commit.message | split("\\n")[0])')
        if rows:
            out[f] = rows.splitlines()
    return out


STATUS_TEXT = {
    "verified": "VERIFIED (two proofs; not seen fixed on HEAD). Not yet a finding to report: read the code",
    "fixed": "FIXED UPSTREAM: does not reproduce on HEAD",
    "candidate": "CANDIDATE, not verified",
}


def final_status(ok: bool | None, head_result: str, independent: dict | None) -> str:
    """verified = first test reproduces on a clean copy + the independent test passes + not fixed on upstream HEAD
    (triage real_bug is already part of being a candidate)."""
    if head_result.startswith("NOT reproduced"):
        return "fixed"
    return "verified" if ok and independent and independent.get("status") == "verified" else "candidate"


def report(slug: str, cand: dict, checks: dict) -> str:
    """The draft a human reads before deciding anything."""
    contract, test = names(cand["test"])
    ind = checks.get("independent")
    lines = [
        f"# {cand['id']}  (estimated severity: {cand.get('severity', '?')})",
        "",
        f"**{STATUS_TEXT[checks['status']]}.** Check scope and known issues before reporting.",
        "",
        *([f"**[WARNING] {w}**" for w in checks.get("warnings") or []] + [""] if checks.get("warnings") else []),
        "## Attack idea",
        cand.get("hypothesis", ""),
        "",
        "## Why the triage calls it a bug",
        cand.get("rationale", ""),
        "",
        "## Checks run by intrpt",
        f"- on the pinned code ({checks['pinned'][:10]}): {checks['pinned_result']}",
        f"- on upstream HEAD{' (' + checks['head'][:10] + ')' if checks.get('head') else ''}: {checks['head_result']}",
    ]
    if checks["changes"] is None:
        lines += ["- upstream history of the test's files: NOT checked (no project file in the imports, or no GitHub repository)"]
    elif checks["changes"]:
        lines += ["- files of the test changed upstream after that commit (check the behaviour was not changed on purpose):"]
        lines += [f"    - `{f}`: {c}" for f, cs in checks["changes"].items() for c in cs]
    else:
        lines += ["- no upstream change to the test's files after that commit (or GitHub unreachable)"]
    lines += ["", "## Value flows (measured by intrpt during the attack)"]
    if checks.get("flows") is None:
        lines += [f"Measurement unavailable: {checks.get('flows_note', '')}"]
    elif checks["flows"]:
        lines += [*checks["flows"], "", "Raw token units and native ETH, no prices. Only the test's accounts are measured; rebasing or fee-on-transfer tokens may be missed."]
    else:
        lines += ["No value flow measured: judge the impact (locked funds, broken accounting) by hand."]
    lines += ["", "## Independent validation"]
    if ind is None:
        lines += [f"Not run. `intrpt poc {slug} --id {cand['id']} --validate` makes a second model write its own test around the same condition."]
    elif ind["status"] == "verified":
        lines += [f"Passed: a test written without the original code (but with its trace) breaks the same condition (`poc/{cand['id']}.independent.t.sol`). The attack may be similar: the trace suggests it."]
    else:
        lines += [f"NOT passed ({ind['status']}): {ind.get('note', '')}", "The candidate stays a candidate: not proven false, but the second proof is missing."]
    lines += [
        "",
        "## How to reproduce",
        f"- in the sandbox: `intrpt poc {slug} --id {cand['id']}` (clean copy, no network)",
        f"- by hand: the test is `poc/{cand['id']}.t.sol`, contract `{contract}`, function `{test}`. Copy it to `<project>/test/intrpt/` and run `forge test --match-contract {contract} --match-test {test} -vvvv`.",
        "  **Do not run forge inside the `repo/` snapshot**: the code is untrusted and cheatcodes can read files or use the network. Use a container, or a copy with `ffi = false`, no `fs_permissions` and no network.",
        "",
        "The test passes when the attack works: the condition is true after `setUp` and false after the attack.",
        "",
        "## Attack trace",
        "```",
        checks.get("trace") or "(not available)",
        "```",
    ]
    return "\n".join(lines) + "\n"


def _check_head(meta: dict, snapshot: Path, root: Path, source: str, head: str, checks: dict, log) -> None:
    """Rerun on upstream HEAD and list the later commits on the files the test imports."""
    tmp = workspace.tempdir("intrpt-head-", near=snapshot)
    try:
        sources.clone(meta["repo_url"], tmp / "repo", commit=head)
        hroot, _ = sources.project_root(tmp / "repo", meta.get("root", "."))
        hok, hwhy, _ = reproduces(hroot, source, log)
        checks["head_result"] = "reproduced" if hok else ("NOT reproduced: probably fixed upstream" if hok is False else f"cannot check ({hwhy})")
    except (RuntimeError, ValueError, OSError) as e:
        checks["head_result"] = f"cannot check ({str(e)[:100]})"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    files = imported_files(source, root, meta.get("root") or ".")
    checks["changes"] = upstream_changes(meta["repo_url"], sources.commit_date(snapshot), files) if files else None  # None = nothing to look at


def run(slug: str, cand: dict, meta: dict, poc_dir: Path, log=print, validate: bool = False, model: str = "sonnet") -> dict:
    """Check one candidate and write poc/<id>.t.sol, poc/<id>.md and poc/<id>.json. Returns the checks (with `status`)."""
    from intrpt import validate as v

    snapshot = workspace.tdir(slug) / "repo"
    root = snapshot / (meta.get("root") or ".")
    source = cand["test"]
    log("poc: rerunning on the pinned code ...")
    ok, why, trace = reproduces(root, source, log, trace=True)
    checks = {"pinned": meta["commit"], "root": meta.get("root", "."), "pinned_result": "reproduced" if ok else f"NOT reproduced ({why})", "changes": None, "trace": trace, "independent": None}
    log("poc: measuring value flows ...")
    checks["warnings"] = v.warnings(cand.get("parts"))
    checks["flows"], checks["flows_note"] = v.flows(root, cand, log=log) if ok else (None, "the test does not reproduce")
    upstream = meta.get("repo_url")
    head = sources.remote_head(upstream) if upstream else None
    checks["head"] = head
    log("poc: checking upstream HEAD ...")
    if not upstream:
        checks["head_result"] = "not applicable (no upstream repository)"
    elif not head:
        checks["head_result"] = "not checked (upstream HEAD unreachable)"
    elif head == meta["commit"]:
        checks["head_result"] = "same as the pinned commit"
    else:
        _check_head(meta, snapshot, root, source, head, checks, log)
    indep_file = poc_dir / f"{cand['id']}.independent.t.sol"
    judged_marker = poc_dir / f"{cand['id']}.independent.judged"  # exists only for a proof the judge actually saw (added after some proofs were already saved)
    if validate and ok and not checks["head_result"].startswith("NOT reproduced"):  # no quota on a bug already fixed upstream
        log("poc: independent validation (second model) ...")
        try:
            checks["independent"] = v.independent(root, cand, trace, model, log)
        except LLMError as e:  # keep the free results already collected; the CLI stops on a quota/budget error
            checks["independent"] = {"status": "error", "note": f"{type(e).__name__}: {str(e)[:150]}", "fatal": isinstance(e, (BudgetExceeded, QuotaExhausted))}
        if checks["independent"]["status"] != "verified":
            indep_file.unlink(missing_ok=True)  # a stale proof of an older run must not outlive a failed one
            judged_marker.unlink(missing_ok=True)
    elif not validate and indep_file.exists():  # a rerun without --validate keeps an earlier proof if it still passes (free)
        if not judged_marker.exists():
            checks["independent"] = {"status": "candidate", "note": "a saved independent proof exists from before the judge was added; rerun `poc --validate` for a judged verdict"}
        else:
            log("poc: rerunning the saved independent test ...")
            old = indep_file.read_text()
            passed, why2, _ = reproduces(root, old, log)
            checks["independent"] = {"status": "verified", "test": old, "note": "rerun without a model"} if passed else {"status": "failed", "note": f"the saved proof no longer passes: {why2}"}
            if passed is False:  # not None: a build/infra hiccup is not evidence the proof is bad, so don't delete a paid proof over it
                indep_file.unlink(missing_ok=True)
                judged_marker.unlink(missing_ok=True)
    checks["status"] = final_status(ok, checks["head_result"], checks["independent"])
    poc_dir.mkdir(parents=True, exist_ok=True)
    (poc_dir / f"{cand['id']}.t.sol").write_text(source)
    ind = checks["independent"]
    if ind and ind.get("test"):
        indep_file.write_text(ind["test"])
        if ind.get("status") == "verified":
            judged_marker.write_text("")
    (poc_dir / f"{cand['id']}.md").write_text(report(slug, cand, checks))
    (poc_dir / f"{cand['id']}.json").write_text(json.dumps({"id": cand["id"], "status": checks["status"], "independent": (ind or {}).get("status")}, indent=2) + "\n")
    checks["reproduced"] = bool(ok)
    return checks
