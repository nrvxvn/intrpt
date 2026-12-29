"""Run one generated attack against built Solana programs (`intrpt audit`'s Rust equivalent of harness.run_single).

The model writes `state`/`setup`/`condition`/`attack` (plain functions; no `use`/`extern`/`static`, no attribute but
`#[derive]`, no bare `std`/`core`, no printing, no forged pubkeys: see check_generated_parts). intrpt owns
everything else:

- `intrpt_harness` (src/intrpt/solana_runtime): `SetupChain` can act as the admin and the victims (setup's own
  legitimate participants); `Chain`, which `condition` and `attack` get, can only act as the attacker (or a key
  minted during the attack) — never exposes a signing key beyond `Key.pubkey()`, never lets `attack` impersonate a
  victim or the admin, and panics on a `send*` signed by a key minted during setup, so a privileged key can't be
  smuggled out through the model's own `S` struct.
- the `#[test]` function itself (main.rs): checks the condition before and after the attack, in that fixed order,
  and prints a nonce IT chose only if both checks and the whole function ran to the end (no `return`/`exit` in the
  model's code can fake a pass: a 0 exit code alone proves nothing, since std::process::exit(0) also gives one).
  It also prints `INTRPT_ATTACK_REACHED` right before calling the model's `attack`, and the harness crate prints
  one `INTRPT_EVENT: ...` line per on-chain send as it happens (so a later panic does not hide it, unlike an
  accumulate-then-print trace): both let intrpt tell a real failure from one that never got that far.

Compiling (writable target dir) and running the test binary (read-only, non-root, no network) are two separate
sandboxed containers, so a malicious test cannot corrupt the build cache that a later confirmation run would trust.
"""

import json
import re
import secrets
import shutil
import subprocess
import textwrap
from pathlib import Path

from intrpt import solana

RUNTIME_CRATE = Path(__file__).with_name("solana_runtime")
RUNNER_LOCKFILE = Path(__file__).with_name("solana_runner_Cargo.lock")
_BASE58 = r"[1-9A-HJ-NP-Za-km-z]{32,44}"

# The model writes plain functions, never statements that could read/flip state across them, escape the LiteSVM
# sandbox, or forge evidence: no `use`/`extern`/`static` (intrpt provides `use intrpt_harness::prelude::*;`), no
# attribute other than #[derive], no bare `std`/`core` (the prelude already re-exports everything legitimate code
# needs — this also makes a separate Cell/Mutex/Atomic/OnceLock/RwLock list redundant, since none of those are
# reachable without a `use` or a `std::`/`core::` path, both already banned), no printing (only intrpt's own
# INTRPT_EVENT/INTRPT_ATTACK_REACHED lines are trustworthy trace), and no `new_unique` (a non-cryptographic,
# predictable pubkey generator solana-address exposes for tests, not a real key). `solana.FORBIDDEN` is still run
# too, in case this scan is edited independently later. Matched against the raw text, comments included on purpose:
# a bypass hidden in a comment the model could `include!` back is still a bypass.
_PARTS_FORBIDDEN = re.compile(
    r"\b(std|core|unsafe|extern|static|include|include_str|include_bytes|new_unique|print|println|eprint|eprintln|dbg)\b"
    r"|#(?:\s|/\*.*?\*/)*\[(?!\s*derive\s*\()"
)
# intrpt itself already wraps each part in `pub fn setup/condition/attack(...) { <part> }` (generated_source above). A
# model that repeats one of those signatures inside its own part text nests a nonexistent second function instead of
# the intended body: the outer wrapper's tail expression becomes an item declaration (type `()`), which never matches
# its declared return type and fails with a rustc E0308 that always points at the *wrapper's* line, not the model's
# text, confusing the model's own retries (see docs/ROADMAP.md, stale_contributor_reuse). Caught here, before compiling.
_REDECLARED_WRAPPER = re.compile(r"\bfn\s+(setup|condition|attack|victim_step)\s*\(")


def check_generated_parts(parts: dict) -> None:
    """`parts`: state/setup/condition/attack(/victim_step), model-written. Raises on the first forbidden pattern
    found."""
    joined = "\n".join(parts.get(k) or "" for k in ("state", "setup", "condition", "attack", "victim_step"))
    solana.check_generated(joined)
    if hits := sorted({m.group(0).strip() for m in _PARTS_FORBIDDEN.finditer(joined)}):
        raise solana.GeneratedCodeError(f"forbidden pattern in generated code: {', '.join(hits)}")
    if hits := sorted({m[1] for m in _REDECLARED_WRAPPER.finditer(joined)}):
        raise solana.GeneratedCodeError(
            f"the part(s) for {', '.join(hits)} re-declare their own `fn {hits[0]}(...)` signature: intrpt already "
            "wraps your text in that function, write only its body"
        )


def generated_source(parts: dict) -> str:
    ind = lambda s: textwrap.indent((s or "").strip("\n"), "    ")  # noqa: E731
    has_victim = bool(parts.get("victim_step"))
    victim_fn = f"""
pub fn victim_step(vc: &mut VictimChain, s: &S) {{
{ind(parts.get("victim_step"))}
}}
""" if has_victim else ""
    return f"""use intrpt_harness::prelude::*;
use intrpt_harness::{{Chain, SetupChain{", VictimChain" if has_victim else ""}}};

{(parts.get("state") or "").strip()}

pub fn setup(sc: &mut SetupChain) -> S {{
{ind(parts.get("setup"))}
}}

pub fn condition(c: &Chain, s: &S) -> bool {{
{ind(parts.get("condition"))}
}}

pub fn attack(c: &mut Chain, s: &S) {{
{ind(parts.get("attack"))}
}}
{victim_fn}"""


def _main_source(victims: int, nonce: str, has_victim: bool) -> str:
    # `victim_step` (optional) REPLACES both bare `condition` checks (right after `setup`, right after `attack`),
    # not just the post-attack one: some bugs only show up once a legitimate user's later action fails, and neither
    # `setup` alone nor `attack` alone needs to leave `condition` in any particular state on its own (e.g. the
    # fundraiser's vault not existing yet right after setup). The only oracle that governs pass/fail is `condition`
    # applied around `victim_step`, run twice in two separate process invocations of the SAME compiled binary: once
    # right after `attack` (this run), checking the action now fails, and once on a fresh `setup` with no attack at
    # all (INTRPT_VICTIM_BASELINE=1, see run_single), checking the same action succeeds on its own. The post-attack
    # run happens first and prints its final clock so the baseline run can warp to the same point in time before
    # `victim_step` there too (via INTRPT_VICTIM_CLOCK_TS/_SLOT) — otherwise a baseline with no attack would always
    # run on the setup's own clock, and a bug that only shows up after a warp (a deadline, a vesting schedule) would
    # make the baseline fail for the wrong reason.
    non_victim_body = """
    assert!(generated::condition(&chain, &s), "intrpt: condition already false before the attack");
    println!("INTRPT_ATTACK_REACHED");
    generated::attack(&mut chain, &s);
    assert!(!generated::condition(&chain, &s), "intrpt: condition still true after the attack");
"""
    victim_body = """
    if std::env::var("INTRPT_VICTIM_BASELINE").is_err() {
        println!("INTRPT_ATTACK_REACHED");
        generated::attack(&mut chain, &s);
        println!("INTRPT_EVENT: [clock] ts={} slot={}", chain.clock_timestamp(), chain.clock_slot());
        let mut vc = chain.into_victim_chain();
        generated::victim_step(&mut vc, &s);
        chain = vc.into_chain();
        assert!(!generated::condition(&chain, &s), "intrpt: the victim's action still succeeded after the attack -- harm not shown");
    } else {
        if let (Ok(ts), Ok(slot)) = (std::env::var("INTRPT_VICTIM_CLOCK_TS"), std::env::var("INTRPT_VICTIM_CLOCK_SLOT")) {
            chain.warp_to_timestamp(ts.parse().expect("intrpt: bad INTRPT_VICTIM_CLOCK_TS"));
            chain.warp_to_slot(slot.parse().expect("intrpt: bad INTRPT_VICTIM_CLOCK_SLOT"));
        }
        let mut vc = chain.into_victim_chain();
        generated::victim_step(&mut vc, &s);
        chain = vc.into_chain();
        assert!(generated::condition(&chain, &s), "intrpt: the victim's own legitimate action failed even without the attack -- cannot check");
    }
"""
    return f"""mod generated;

use intrpt_harness::SetupChain;

#[test]
fn audit() {{
    let programs: Vec<(String, intrpt_harness::prelude::Address, String)> = std::env::var("INTRPT_PROGRAMS")
        .unwrap()
        .lines()
        .map(|l| {{
            let mut f = l.splitn(3, '\\t');
            (f.next().unwrap().to_string(), f.next().unwrap().parse().unwrap(), f.next().unwrap().to_string())
        }})
        .collect();
    let refs: Vec<(&str, intrpt_harness::prelude::Address, &str)> = programs.iter().map(|(n, a, p)| (n.as_str(), *a, p.as_str())).collect();
    let mut sc = SetupChain::new(&refs, {victims});
    let s = generated::setup(&mut sc);
    let mut chain = sc.into_chain();
{victim_body if has_victim else non_victim_body}
    println!("{nonce}");
}}
"""


def prepare_runner(run_dir: Path) -> Path:
    """One runner workspace per audit run, reused across hypotheses and turns: vendoring (network) happens once.
    The harness crate lives *inside* the runner dir (not a sibling): only `runner/` is ever mounted into a
    container, so a path dependency outside it would simply not be visible there. Readiness is gated on
    `.cargo/config.toml`, the last file `vendor()` writes: gating on `Cargo.lock` (written first, by
    `cargo generate-lockfile`) would treat a runner a previous vendor() call crashed on as already ready."""
    runner = run_dir / "runner"
    if (runner / ".cargo" / "config.toml").exists():
        return runner
    (runner / "src").mkdir(parents=True, exist_ok=True)
    (runner / "src" / "lib.rs").touch()
    (runner / "Cargo.toml").write_text('[package]\nname = "runner"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nintrpt_harness = { path = "./_harness" }\n\n[workspace]\n')
    shutil.copyfile(RUNNER_LOCKFILE, runner / "Cargo.lock")  # pins every transitive dep version run to run
    shutil.copytree(RUNTIME_CRATE, runner / "_harness", dirs_exist_ok=True)
    solana.vendor(runner)
    return runner


class _BuildFailed(Exception):
    """Carries the (passed, reason, trace, reached) tuple `run_single` should return on a build-time failure."""

    def __init__(self, result: tuple[bool, str, str, bool]):
        self.result = result


def _build(run_dir: Path, programs: list[tuple[str, str, Path]], parts: dict, name: str, victims: int, has_victim: bool):
    """Compiles `name`'s generated test (not run yet). Returns (runner, exe_in_ro, env_for, nonce); raises
    `_BuildFailed` with the tuple `run_single` should return as-is if anything before execution goes wrong."""
    if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
        raise ValueError(f"not a valid test name: {name!r}")
    prog_names = set()
    for pname, pid, _ in programs:
        if not re.fullmatch(r"[a-z][a-z0-9_]*", pname) or pname in prog_names:
            raise ValueError(f"not a valid, unique program name: {pname!r}")
        if not re.fullmatch(_BASE58, pid):
            raise ValueError(f"not a program id: {pid!r}")
        prog_names.add(pname)
    check_generated_parts(parts)
    runner = prepare_runner(run_dir)
    test_dir = runner / "tests" / name
    test_dir.mkdir(parents=True, exist_ok=True)
    so_paths = {}
    for pname, _, so in programs:
        dest = runner / f"{name}_{pname}.so"
        shutil.copyfile(so, dest)  # inside the already-mounted tree: no second host mount needed
        so_paths[pname] = dest
    nonce = secrets.token_hex(16)
    (test_dir / "generated.rs").write_text(generated_source(parts))
    (test_dir / "main.rs").write_text(_main_source(victims, nonce, has_victim))

    def env_for(root_prefix: str) -> dict[str, str]:
        lines = [f"{pname}\t{pid}\t{root_prefix}{str(so_paths[pname].resolve()).removeprefix(str(runner.resolve()))}" for pname, pid, _ in programs]
        return {"INTRPT_PROGRAMS": "\n".join(lines)}

    env = {**solana.ENV, **env_for("")}
    # Compile only (target/ stays writable to cargo); the binary that actually runs the model's code never sees a
    # writable target dir, so it cannot poison the build cache a later confirmation run would trust.
    try:
        build = solana.run_cargo(runner, ["cargo", "test", "--offline", "--release", "--test", name, "--no-run", "--message-format=json"], False, 600, env=env)
    except subprocess.TimeoutExpired:
        raise _BuildFailed((False, "intrpt: compiling the generated test did not finish within the time limit", "", False)) from None
    if build.returncode != 0:
        raise _BuildFailed((False, _compile_error(build.stdout + build.stderr), "", False))
    exe = _executable(build.stdout, name)
    if not exe:
        raise _BuildFailed((False, "intrpt: could not find the compiled test binary", "", False))
    root = str(runner.resolve())
    exe_in_ro = "/w" + str(Path(exe).resolve()).removeprefix(root)
    return runner, exe_in_ro, env_for, nonce


def _execute(runner: Path, exe_in_ro: str, env_for, nonce: str, extra_env: dict | None = None) -> tuple[bool, str, str, bool]:
    try:
        r = solana.run_cargo(runner, [exe_in_ro, "--nocapture"], False, 120, env={**env_for("/w"), **(extra_env or {})}, workdir_ro=True)
    except subprocess.TimeoutExpired:
        return False, "intrpt: the attack did not finish within the time limit (an infinite loop?)", "", False
    out = r.stdout + r.stderr
    trace = "\n".join(line for line in out.splitlines() if line.startswith("INTRPT_EVENT: "))
    reached = "INTRPT_ATTACK_REACHED" in out
    if r.returncode == 0 and nonce in out:
        return True, "", trace, reached
    return False, _panic_message(out), trace, reached


# Anchored to the start of an INTRPT_EVENT line (intrpt's own trace format), not found anywhere in the line: the
# audited program's own (untrusted) logs sit inside the same line (`logs=[...]`) and could otherwise coincidentally
# or adversarially contain matching text.
_CLOCK_RE = re.compile(r"^INTRPT_EVENT: \[clock\] ts=(-?\d+) slot=(\d+)$", re.M)
_VICTIM_SEND_RE = re.compile(r"^INTRPT_EVENT: \[victim\] .*? -> ok=(true|false)", re.M)


def _victim_sends(trace: str) -> list[bool]:
    return [m.group(1) == "true" for m in _VICTIM_SEND_RE.finditer(trace)]


def run_single(run_dir: Path, programs: list[tuple[str, str, Path]], parts: dict, name: str, victims: int = 1) -> tuple[bool, str, str, bool]:
    """Builds `name`.rs from `parts` (state/setup/condition/attack, optionally `victim_step`) against the already-
    built programs, inside `run_dir`'s runner workspace. `programs`: (crate name, program id, path to the built
    .so), one per program in the workspace. Returns (passed, reason, trace, reached_attack): `reason` is a compile
    error, a panic message, or "" on a pass; `trace` is every on-chain send intrpt itself observed, regardless of
    pass/fail; `reached_attack` says whether the model's `attack` actually started (false means `setup` or the first
    condition check failed).

    With `victim_step`, the compiled test binary is run twice: once right after `attack` (checking the victim's
    action now fails) and once on a fresh `setup` with no attack at all, `INTRPT_VICTIM_BASELINE=1` (checking the
    same action succeeds on its own) — in that order, so the post-attack run's final clock (it prints one
    `[clock]` trace line right after `attack`) can be replayed onto the baseline before `victim_step` runs there
    too, or a clock-dependent bug would make the baseline fail for the wrong reason. Each run also requires
    `victim_step` to have actually sent at least one instruction (and, in the baseline, that it succeeded): a no-op
    `victim_step` must not be able to pass just because `condition` already held regardless of anything it did.
    A baseline failure means the candidate is unprovable this way (the victim action doesn't even work without the
    attack), not that the attack failed, and is reported as such rather than conflated with "did not reproduce"."""
    has_victim = bool(parts.get("victim_step"))
    try:
        runner, exe_in_ro, env_for, nonce = _build(run_dir, programs, parts, name, victims, has_victim)
    except _BuildFailed as e:
        return e.result
    if not has_victim:
        return _execute(runner, exe_in_ro, env_for, nonce)
    post = _execute(runner, exe_in_ro, env_for, nonce)
    m = _CLOCK_RE.search(post[2])
    if not m:
        # No [clock] line: attack() (or setup) itself never got far enough to reach it, so there is nothing to
        # replay onto a baseline and nothing a baseline could confirm either. Report the post run's own failure
        # as-is, exactly like the non-victim case would.
        return post
    clock_env = {"INTRPT_VICTIM_CLOCK_TS": m.group(1), "INTRPT_VICTIM_CLOCK_SLOT": m.group(2)}
    baseline = _execute(runner, exe_in_ro, env_for, nonce, extra_env={"INTRPT_VICTIM_BASELINE": "1", **clock_env})
    # `[setup]` sends are identical in both runs (same setup(), no attack in between): kept once, in the post-attack
    # section, instead of twice. Callers truncate this combined trace (INDEP_LAST, the judge prompt) from the
    # start, so a repeated, possibly long setup would otherwise push the decisive post-attack lines out of view.
    baseline_without_setup = "\n".join(line for line in baseline[2].splitlines() if not line.startswith("INTRPT_EVENT: [setup]"))
    trace = f"[baseline, no attack]\n{baseline_without_setup}\n[after the attack]\n{post[2]}"
    # `reached` is only true once BOTH runs gave a real signal (baseline succeeded with a genuine victim action, and
    # the post-attack run's victim_step actually attempted something): any other outcome is "unprovable this way",
    # not a real rejected attempt, so callers (the turn loop's `ran` counter, final_status's upstream check) must
    # not count it as one.
    if not baseline[0]:
        return False, f"victim_step baseline (no attack) failed, so this is unprovable, not a failed attack: {baseline[1]}", trace, False
    baseline_sends = _victim_sends(baseline[2])
    if not baseline_sends:
        return False, "victim_step sent no instruction during the baseline (no attack) run, so a no-op can't be told from a working legitimate action", trace, False
    if not all(baseline_sends):
        return False, "victim_step's own action failed during the baseline (no attack) run -- cannot check", trace, False
    if not _victim_sends(post[2]):
        return False, "victim_step sent no instruction during the post-attack run, so a no-op can't be told from a blocked legitimate action", trace, False
    if not post[0]:
        return False, post[1], trace, True
    return True, "", trace, True


def _panic_message(out: str) -> str:
    lines = out.splitlines()
    start = next((i for i, line in enumerate(lines) if "panicked at" in line), None)
    if start is None:
        return out.strip()[-3000:]
    end = next((i for i in range(start, len(lines)) if "note: run with" in lines[i]), len(lines))
    return "\n".join(lines[start:end]).strip()[-3000:]


def _executable(message_json: str, name: str) -> str | None:
    for line in message_json.splitlines():
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") == "compiler-artifact" and msg.get("executable") and msg.get("target", {}).get("name") == name:
            return msg["executable"]
    return None


def _compile_error(raw: str) -> str:
    lines = [json.loads(line)["message"]["rendered"] for line in raw.splitlines() if '"reason":"compiler-message"' in line and '"level":"error"' in line]
    return ("compile error: " + "\n".join(lines))[-3000:] if lines else raw.strip()[-3000:]
