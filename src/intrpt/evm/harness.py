"""Running one generated Foundry test on a repo copy, and the rules every model-written test must follow.
Ecosystem-agnostic triage/judge logic lives in the shared `intrpt.harness` instead."""

import re
import subprocess
from pathlib import Path

from intrpt import deps
from intrpt.evm import forge

POC_CHEATCODES = {"prank", "startPrank", "stopPrank", "deal", "warp", "roll", "label", "sign", "addr"}


def build_resolving_deps(workdir: Path, log=print) -> str | None:
    """Build; on `Unable to resolve imports` fetch the missing upstream files (allowlist, network phase) and rebuild.
    Returns the build error, or None."""
    for _ in range(3):
        error = forge.build(workdir)
        if error is None or "Unable to resolve imports" not in error:
            return error
        try:
            added = deps.resolve_missing(workdir, error, log=log)
        except (deps.DepsError, subprocess.SubprocessError, OSError) as e:
            log(f"deps: {e}")
            return error + f"\n\nintrpt could not fetch the missing dependency: {e}. Use only what exists under lib/ or write a minimal mock."
        if not added:
            return error
        log(f"deps: copied {len(added)} missing files from upstream")
    return error


def _single_test(results: dict, test: str) -> tuple[bool, str | None]:
    for suite in results.values():
        for name, t in suite["test_results"].items():
            if name.split("(")[0] == test:
                return t["status"] == "Success", t.get("reason")
            if name.startswith("setUp") and t["status"] == "Failure":
                return False, f"setUp failed: {t.get('reason')}"
    return False, "test not found in forge output"


def run_single(workdir: Path, filename: str, source: str, contract: str, test: str) -> tuple[bool, str | None]:
    """Write `source` into the generated dir, build, run that one test. (passed, reason)."""
    path = forge.write_generated(workdir, filename, source)
    error = forge.build(workdir)
    if error:
        path.unlink()  # a broken file would break every later build
        return False, f"compile error:\n{error}"
    return _single_test(forge.test_json(workdir, "--match-contract", f"^{contract}$", "--match-test", rf"^{test}\(\)"), test)


def replay_trace(workdir: Path, contract: str, test: str, max_chars: int = 20_000) -> str:
    """Decoded call trace of the test body (setUp skipped): concrete callers, amounts and return values."""
    gen = forge.gen_dir(workdir).relative_to(workdir.resolve())
    out = forge.run_forge(
        workdir, "test", "--match-path", f"{gen}/*", "--match-contract", f"^{contract}$", "--match-test", rf"^{test}\(\)",
        "-vvvv", "--color", "never",
    ).stdout
    i = out.find(f"::{test}()")
    if i < 0:
        return ""
    trace = out[out.rfind("\n", 0, i) + 1 :]
    trace = "\n".join(line for line in trace.splitlines() if "VM::label" not in line)
    return trace[:max_chars] + ("\n... (truncated)" if len(trace) > max_chars else "")


# forge-std helpers that do what a forbidden or unchecked cheatcode does: hoax/startHoax deal ETH and prank (an unmeasured deal and
# an actor the privileged-account check cannot see), changePrank re-pranks, deployCodeTo etches code. `Vm v = vm;` would dodge
# every `vm.X` check.
WRAPPERS = re.compile(r"(?<![.\w])(hoax|startHoax|changePrank|deployCodeTo)\s*\(|\bVm\s+\w+")


def check_no_wrappers(code: str) -> None:
    hit = WRAPPERS.search(forge.strip_comments(code))
    if hit:
        raise forge.GeneratedCodeError(f"`{hit.group(0).strip('( ')}` is not allowed: use vm.deal and vm.prank/vm.startPrank directly")


def check_poc_body(code: str) -> None:
    """The attack must use only the cheatcodes a real user could emulate, and no ERC20 `deal`."""
    bad = {m for m in re.findall(r"\bvm\.(\w+)", code) if m not in POC_CHEATCODES}
    if re.search(r"(?<![.\w])deal\s*\(", code):
        bad.add("deal() (forge-std ERC20 deal)")
    if bad:
        raise forge.GeneratedCodeError(f"cheatcodes not allowed in PoC: {', '.join(sorted(bad))}")
