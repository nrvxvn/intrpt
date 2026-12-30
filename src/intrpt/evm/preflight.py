"""Checks that cost no LLM quota, run by `fetch`: size of the context, whether the repo builds, and the patterns that make a
target hard (forks, ffi, bytecode files)."""

import re
import shutil
from pathlib import Path

from intrpt import workspace
from intrpt.evm import forge
from intrpt.evm.harness import build_resolving_deps
from intrpt.files import MAX_CONTEXT_CHARS, collect_files, render_files

_RISKY = re.compile(r"\bvm\.(createSelectFork|createFork|ffi)\b|\bvm\.getCode\(\s*\"[^\"]*(\.json|/bin/)")


def risky_files(repo: Path) -> list[str]:
    """Existing tests/scripts that fork a chain, call ffi or load bytecode from files: the setup there cannot be reused offline."""
    found = []
    for d in ("test", "script"):
        for p in sorted((repo / d).rglob("*.sol")) if (repo / d).is_dir() else []:
            if _RISKY.search(forge.strip_comments(p.read_text(errors="replace"))):
                found.append(p.relative_to(repo).as_posix())
    return found


def audit_files(repo: Path) -> list[str]:
    """Audit reports shipped in the repo (pdf/md with "audit" in the path, outside lib/ and node_modules/): the only audit signal
    for programs that do not list their audits."""
    return sorted(
        p.relative_to(repo).as_posix() for p in repo.rglob("*")
        if p.is_file() and p.suffix.lower() in {".pdf", ".md"} and re.search(r"audit", p.relative_to(repo).as_posix(), re.I)
        and not {"lib", "node_modules", ".git"} & set(p.relative_to(repo).parts)
    )


def run(repo: Path, log=print) -> dict:
    """Checks that cost no LLM quota. Returns {ok, problems, info}: `problems` stop the audit, `info` is only shown."""
    problems, info = [], {}
    try:
        info["context_chars"] = len(render_files(repo, collect_files(repo)))
    except ValueError:
        info["context_chars"] = f">{MAX_CONTEXT_CHARS} (large repo: the triage reads only the README, the files the test imports and their imports)"
    if audits := audit_files(repo):
        info["audit_files_in_repo"] = audits[:5] + ([f"... {len(audits)} in total"] if len(audits) > 5 else [])
    risky = risky_files(repo)
    if risky:
        info["fork_or_bytecode_files"] = risky[:5] + ([f"... {len(risky)} in total"] if len(risky) > 5 else [])
    tmp = workspace.tempdir("intrpt-preflight-", near=repo)
    try:
        work = forge.prepare_workdir(repo, tmp / "work")
        log("build: installing dependencies")
        forge.ensure_deps(work)
        log("build: forge build")
        error = build_resolving_deps(work, log)
        if error:
            problems.append("forge build fails on the repo itself: " + " ".join([line.strip() for line in error.splitlines() if line.strip()][:3])[:300])  # line 1 alone is just a heading
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"ok": not problems, "problems": problems, "info": info}
