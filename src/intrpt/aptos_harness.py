"""Assemble and run one generated Move test against a built Aptos package: the model's `state`/`setup`/`condition`/
`attack` fragments (plain text, concatenated into intrpt-controlled module boundaries), via `aptos.py`. Everything
generated lives in a new, sibling package that depends on the target's own, under
fixed module names (`intrpt_state`/`intrpt_attack`/`intrpt_driver`): the three generated files are fully overwritten
on every call, so nothing about a previous attempt needs to be named or referenced by the next one, and the model
can be told the exact names in the prompt instead of having to guess a nonce it was never shown.

Privilege separation (see docs/ROADMAP.md for the full history): `setup` alone lives in a `#[test_only]` driver
module (so it can use test-only helpers like `account::create_account_for_test`, `aptos_coin::mint`, the same way
the real `audit` turns' `read`/`test` loop gives `setup` an admin's and a victim's signer). `state` (the struct `S`
and its accessors) and `condition` live together in a PLAIN, non-test-only module: `condition` must only be able to
read public state, the same way a real attacker observing the chain could, never forge a signer or mutate anything
privileged -- putting it in the test-only driver instead would let a malicious `condition` return true, then false,
on its own, with a no-op `attack`. `attack` lives in that same plain module as `state`/`condition`, a plain,
non-test-only module: it can never reference a test-only item (the compiler rejects it outright, confirmed by
hand), so it can never forge any signer but the one the (intrpt-written) #[test(...)] driver passes it, and it can
never obtain a `SignerCapability` by any other route either -- `S` is forced to actually use its `copy` ability (an
explicit `let _ = copy s;` in the driver, not just a `has copy, drop` the model could leave off one of), so a
capability type (which Aptos declares `store`-only, never `copy`) cannot be smuggled through a field of `S`.
`check_generated` closes the one gap compile-mode splitting alone does not: a model could still smuggle its own
`#[test(victim = @addr)]` function into an otherwise-innocent fragment (silently stripped by a plain compile, not
rejected, so it would never show up in `attack`'s own standalone build) -- no fragment may contain a bare `#`
(Move's own attribute syntax never has a space inside it, but reject the character outright rather than trust
that), or declare its own `module`, `script`, `friend`, or a `key`-able struct, in EITHER `state` OR `condition`
(they share one module, so a `key` struct declared from `condition`'s own text would be just as effective a
smuggling route). `setup`/`condition` may also never reference `intrpt_attack` by name, so neither can quietly run
the attack itself and fake the flip. `setup` also may not combine a test-only signer/account minter with a literal
reference to the attacker's own address: `setup` legitimately has test-only powers (so it can act as the admin and
mint a victim for free), but using that same power to make the ATTACKER privileged before `attack` even runs would
let a no-op `attack` still pass. This is a heuristic (it cannot bind the call's actual argument at parse time), not
a full proof -- a determined model could still route privilege to the attacker a less direct way; triage is told
to treat any such privilege as `setup_broken`, not a real finding.

The oracle is two separate `#[test(...)]` functions, not a parsed abort code (an earlier version tried that; a
target's own, unrelated abort code can collide with ours, and a target correctly rejecting the attack -- the normal,
expected outcome -- was misread as "setup itself is broken"): `baseline_test` runs `setup`, then checks `condition`
twice with no attack at all (catches a `condition` that flips on its own, with side effects, independent of any
attack); `exploit_test` runs `setup`, checks `condition` is true, runs `attack`, checks `condition` is now false.
`reached` means baseline_test's own exact `[ PASS ] <addr>::intrpt_driver::baseline_test` line is present
(setup/condition are sound, whether or not the attack itself succeeded). `ok` means exploit_test's own exact PASS
line is also present (the attack flipped `condition` without erroring) -- a target correctly rejecting the attack
(its own abort, unrelated to ours) shows up as `reached=True, ok=False`, not as an unprovable attempt."""

import re
import shutil
from pathlib import Path

from intrpt import aptos

ATTACKER_ADDR = "0x999999"  # a literal hex constant, never named -- distinct from any address a real target plausibly uses
_FORBIDDEN = re.compile(r"#|\bmodule\b|\bscript\b|\bfriend\b")
_FORBIDDEN_KEY = re.compile(r"\bkey\b")
# Bound to the literal argument (`@0x0*999999`, any number of leading zeros), not just the function name and the
# digits appearing anywhere in `setup` -- otherwise the ordinary, legitimate `create_account(@0x999999)` (a plain,
# non-test-only call `setup` needs so the attacker's account exists at all) would collide with an unrelated
# `create_account_for_test(@<victim>)` call elsewhere in the same fragment and reject a perfectly valid test.
_SIGNER_MINTER = re.compile(r"create_(signer|account)_for_test\s*\(\s*@0x0*999999\b")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEX_ADDR = re.compile(r"^0x[0-9a-fA-F]+$")


class GeneratedCodeError(ValueError):
    pass


def check_generated(parts: dict) -> None:
    for key in ("state", "setup", "condition", "attack"):
        if m := _FORBIDDEN.search(parts[key]):
            raise GeneratedCodeError(f"forbidden construct in generated {key}: {m.group(0)!r}")
    for key in ("state", "condition"):  # one shared module: a `key` struct smuggled from either text is just as live
        if _FORBIDDEN_KEY.search(parts[key]):
            raise GeneratedCodeError(f"{key} may not declare a `key`-able struct")
    for key in ("setup", "condition"):
        if "intrpt_attack" in parts[key]:
            raise GeneratedCodeError(f"{key} may not reference the attack module")
    # `setup` has test-only powers (minting a signer for free, for any address) specifically so it can act as the
    # admin/victim, never so it can make the ATTACKER privileged before `attack` even runs: a `setup` that mints a
    # signer or a free account at the attacker's own address could install it as the admin/owner itself, turning
    # the "attack" into a no-op that still passes. A heuristic, not a proof (it does not bind the call's actual
    # argument), but cheap and catches the direct case.
    if _SIGNER_MINTER.search(parts["setup"]):
        raise GeneratedCodeError("setup may not mint a test-only signer or account at the attacker's own address")


def _check_name(name: str, what: str) -> str:
    if not _NAME.match(name):
        raise GeneratedCodeError(f"unsafe {what} from an untrusted manifest: {name!r}")
    return name


def _check_hex(value: str, what: str) -> str:
    if not _HEX_ADDR.match(value):
        raise GeneratedCodeError(f"unsafe {what} from an untrusted manifest: {value!r}")
    return value


def _attack_package_toml(target_name: str, target_rel: str, addrs: dict[str, str]) -> str:
    table = "\n".join(f"{_check_name(n, 'address name')} = \"{_check_hex(a, 'address')}\"" for n, a in addrs.items())
    return f"""[package]
name = "intrpt_attack"
version = "0.0.1"

[addresses]
{table}

[dependencies]
{_check_name(target_name, 'package name')} = {{ local = "../{target_rel}" }}
"""


def _state_module(state: str, condition: str) -> str:
    # Plain (non-test-only): `condition` can only read public state here, the same way a real attacker could,
    # never forge a signer or mutate privileged state to fake a result.
    return f"""module {ATTACKER_ADDR}::intrpt_state {{
{state}

{condition}
}}
"""


def _attack_module(attack: str) -> str:
    return f"""module {ATTACKER_ADDR}::intrpt_attack {{
    use {ATTACKER_ADDR}::intrpt_state;
    use {ATTACKER_ADDR}::intrpt_state::S;

{attack}
}}
"""


def _driver_module(target_addr_hex: str, setup: str) -> str:
    return f"""#[test_only]
module {ATTACKER_ADDR}::intrpt_driver {{
    use {ATTACKER_ADDR}::intrpt_state;
    use {ATTACKER_ADDR}::intrpt_state::S;
    use {ATTACKER_ADDR}::intrpt_attack;

{setup}

    #[test(admin = @{target_addr_hex}, victim = @0x200, fw = @aptos_framework)]
    fun baseline_test(admin: &signer, victim: &signer, fw: &signer) {{
        let s = setup(admin, victim, fw);
        let _unused = copy s;  // forces S to actually use its `copy` ability, not just declare it
        assert!(intrpt_state::condition(&s), 900);
        assert!(intrpt_state::condition(&s), 901);
    }}

    #[test(admin = @{target_addr_hex}, victim = @0x200, attacker = @{ATTACKER_ADDR}, fw = @aptos_framework)]
    fun exploit_test(admin: &signer, victim: &signer, attacker: &signer, fw: &signer) {{
        let s = setup(admin, victim, fw);
        assert!(intrpt_state::condition(&s), 101);
        intrpt_attack::run(attacker, &s);
        assert!(!intrpt_state::condition(&s), 102);
    }}
}}
"""


def _pass_line(test: str) -> re.Pattern:
    return re.compile(rf"\[\s*PASS\s*\]\s*\S*::intrpt_driver::{test}\b")


_MODULE_HEADER = re.compile(r"(?m)^[ \t]*module\s+(\w+)::([A-Za-z_][A-Za-z0-9_]*)\s*\{")
# Anchored to line start (`(?m)^[ \t]*`), like `_MODULE_HEADER`, so a commented-out `// fun init_module(` is never
# mistaken for a real one (a real wrapper calling a function that doesn't exist would fail the whole target's build,
# not just this one hypothesis). `acquires ...` captured so the generated wrapper can repeat it -- Move requires an
# acquiring function's callers to declare the same resources, so a real `init_module acquires Foo` needs it too.
_INIT_MODULE = re.compile(r"(?m)^[ \t]*fun\s+init_module\s*\(\s*(\w+)\s*:\s*&signer\s*\)\s*(?:acquires\s+([\w, ]+))?\s*\{")
_INIT_WRAPPER_NAME = "intrpt_init_module"


def find_init_modules(target_package: Path, workdir: Path | None = None) -> list[tuple[Path, str, str, str]]:
    """(file, module_addr, module_name, acquires_clause) for every module -- under `target_package`'s own sources
    AND, transitively, every local sibling package `workdir` bounds it to (the same monorepo-split shape
    `aptos.local_dep_packages` already covers for `file_index`, a bug in a sibling's own `init_module` is just as
    real) -- that declares `fun init_module(s: &signer)` with EXACTLY one `&signer` parameter (a different shape,
    e.g. `init_module(s: &signer, x: u64)`, is not auto-callable by this wrapper and is silently skipped, not
    mis-wrapped). Pure detection, no write, safe to call on every turn for a prompt hint (unlike
    `inject_init_module_wrappers`, which is NOT idempotent: calling it twice on an already-wrapped file would
    inject a second, duplicate wrapper with the same name). `workdir` defaults to `target_package` itself (no
    siblings), the strictest bound, when the caller has no wider copy to allow."""
    roots = aptos.local_dep_packages(target_package, workdir or target_package)
    found: list[tuple[Path, str, str, str]] = []
    for root in roots:
        src = root / "sources"
        for p in sorted((src if src.is_dir() else root).rglob("*.move")):
            text = p.read_text(errors="replace")
            headers = list(_MODULE_HEADER.finditer(text))
            for i, h in enumerate(headers):
                end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
                m = _INIT_MODULE.search(text[h.end() : end])
                if m:
                    found.append((p, h[1], h[2], m[2] or ""))
    return found


def inject_init_module_wrappers(target_package: Path, workdir: Path | None = None) -> list[str]:
    """For every module under `target_package`'s own sources that declares `fun init_module(...)`, inject a
    `#[test_only] public fun intrpt_init_module(s: &signer) {{ init_module(s) }}` wrapper right after that
    module's own opening brace, in the WORKING COPY only (never the user's original -- the sandbox copy is not
    "the user's original code", the same reasoning the privilege split elsewhere in this file already relies on).
    `init_module` is otherwise unreachable here: Aptos unit tests cannot call a private function directly, and a
    real transaction never calls it either (the runtime calls it once, automatically, at publish time) -- so
    without this, any bug reachable only through the module's own init logic was invisible to the harness.
    Confirmed by hand that Move accepts a function declared before the module's own `use` statements (order is not
    enforced), so no brace-matching or comment-stripping is needed to find a safer insertion point. The wrapper is
    `#[test_only]`, so `attack` (compiled plain, non-test) can never reference it -- the same compile-mode split
    that already keeps every other test-only item out of `attack`, confirmed by hand with a separate attacker
    package: calling the wrapper from a plain build fails with "no function named ... found", the unbound-item
    error, not a privilege one, since a plain build excludes test-only items from the dependency's own public
    interface entirely. Not auto-called: some `init_module`s need prior framework state `setup` itself establishes,
    so the model's own `setup` decides whether and when to call it. Returns the fully-qualified wrapper name for
    every module where one was injected (e.g. `0x1::vault::intrpt_init_module`), for the prompt to tell the model
    about -- `[]` when the target declares no `init_module` at all, the common case, which changes nothing."""
    names: list[str] = []
    by_file: dict[Path, list[tuple[str, str, str]]] = {}
    for p, addr, mod, acquires in find_init_modules(target_package, workdir):
        by_file.setdefault(p, []).append((addr, mod, acquires))
    for p, mods in by_file.items():
        text = p.read_text(errors="replace")
        headers = {h[2]: h.end() for h in _MODULE_HEADER.finditer(text) if h[2] in {m for _, m, _ in mods}}
        inserts = [(headers[mod], addr, mod, acquires) for addr, mod, acquires in mods if mod in headers]
        new_text = text
        for offset, addr, mod, acquires in sorted(inserts, key=lambda x: x[0], reverse=True):
            clause = f" acquires {acquires}" if acquires else ""
            new_text = (new_text[:offset] +
                        f"\n    #[test_only]\n    public fun {_INIT_WRAPPER_NAME}(s: &signer){clause} {{ init_module(s) }}\n" +
                        new_text[offset:])
            names.append(f"{addr}::{mod}::{_INIT_WRAPPER_NAME}")
        if inserts:
            p.write_text(new_text)
    return names


# A private/`public(friend)`/`public(package)` `entry fun` is still callable by any real caller as a transaction on
# real Aptos (the `entry` marker alone is enough, regardless of visibility) -- `attack` cannot reach it, since it is
# a separate package, never a deployed transaction sender. Anchored to line start like `_INIT_MODULE`, for the same
# comment-safety reason. The already-`public` case (bare `public entry fun`, no parens) is excluded by construction:
# the optional group only matches a PARENTHESIZED modifier, so a bare `public ` before `entry` fails the match at
# that position (the engine does not skip over "public " some other way to find "entry fun" anyway).
_PRIV_ENTRY = re.compile(r"(?m)^[ \t]*(?:public\s*\(\s*(?:friend|package)\s*\)\s+)?entry\s+fun\s+(\w+)")
_RANDOMNESS = re.compile(r"#\[\s*randomness")
_ATTR_LINE = re.compile(r"^\s*#\[[^\]]*\]\s*$")
_BLANK_LINE = re.compile(r"^\s*$")


def _attribute_block_before(text: str, pos: int) -> str:
    """Every `#[...]` attribute line directly above `text[pos]`, allowing only blank lines in between -- a line
    scan, not a fixed-size window, so a PRIOR function's own attribute (or its closing `}`) can never be mistaken
    for one attached to THIS function."""
    lines = text[:pos].splitlines()
    attrs = []
    for line in reversed(lines):
        if _ATTR_LINE.match(line):
            attrs.append(line)
        elif _BLANK_LINE.match(line):
            continue
        else:
            break
    return "\n".join(reversed(attrs))
# Left in front of every function this call makes `public`, so later code (and a human reading the source) can
# always tell it apart from a function that genuinely was `public` from the start -- on real Aptos, the rewritten
# ones are still callable ONLY as their own separate transaction (an attacker can chain any number of genuinely
# `public` calls atomically in one script/module; these cannot be composed with anything else that way).
INTRPT_NONPUBLIC_ENTRY_MARK = "/* intrpt: non-public entry on chain, callable only as its own transaction */"


def rewrite_private_entry_as_public(package: Path, workdir: Path | None = None) -> list[str]:
    """For every non-`public` `entry fun` under `package`'s own sources AND, transitively, every local sibling
    (same roots as `find_init_modules`), rewrites its visibility to plain `public` in the WORKING COPY only,
    with `INTRPT_NONPUBLIC_ENTRY_MARK` spliced in front so its real, narrower nature is never lost -- closing the
    gap where real attack surface (anyone can send an `entry fun` as a transaction, visibility or not) was silently
    untestable just because `attack` is a separate package, not because the function is actually safe. Skips a
    function whose preceding ~200 characters contain a `#[randomness]` attribute (ponytail: a window, not a real
    attribute parser -- good enough since this attribute is always declared directly above the function it guards):
    Aptos requires a `#[randomness]` entry function to stay *private*, specifically to stop a transaction composing
    it with code that could see the result before committing, so making one callable from a separate package here
    would test a shape the real protocol deliberately forbids, not a real vulnerability."""
    roots = aptos.local_dep_packages(package, workdir or package)
    names: list[str] = []
    for root in roots:
        src = root / "sources"
        for p in sorted((src if src.is_dir() else root).rglob("*.move")):
            text = p.read_text(errors="replace")
            headers = list(_MODULE_HEADER.finditer(text))
            if not headers:
                continue
            edits: list[tuple[int, int, str]] = []
            for i, h in enumerate(headers):
                end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
                for m in _PRIV_ENTRY.finditer(text[h.end() : end]):
                    start = h.end() + m.start()
                    if _RANDOMNESS.search(_attribute_block_before(text, start)):
                        continue
                    edits.append((start, h.end() + m.end(1), f"{h[1]}::{h[2]}::{m[1]}"))
            if not edits:
                continue
            new_text = text
            for start, end_name, qualified in sorted(edits, key=lambda x: x[0], reverse=True):
                # `start..end_name` spans the whole matched prefix (any leading whitespace, the old visibility
                # modifier if any, `entry fun `, the function name) -- replaced whole with a normalized, marked
                # `/* ... */ public entry fun <name>`, in reverse offset order so earlier edits in the same file
                # stay valid (same pattern `inject_init_module_wrappers` uses).
                fname = qualified.rsplit("::", 1)[1]
                new_text = new_text[:start] + f"{INTRPT_NONPUBLIC_ENTRY_MARK} public entry fun {fname}" + new_text[end_name:]
            p.write_text(new_text)
            names.extend(q for _, _, q in edits)
    return names


_MARKED_ENTRY = re.compile(re.escape(INTRPT_NONPUBLIC_ENTRY_MARK) + r"\s*public\s+entry\s+fun\s+(\w+)")


def marked_entry_functions(package: Path, workdir: Path | None = None) -> list[str]:
    """Bare names of every function `rewrite_private_entry_as_public` has already marked in the WORKING COPY --
    pure read, safe any time after `_prepare` ran it once; used to tell whether `attack` calls one of these (not
    genuinely `public` on the real chain, callable only as its own separate transaction), so the independent
    judge can be told the same thing `aptos_audit`'s own prompts already say."""
    roots = aptos.local_dep_packages(package, workdir or package)
    names: list[str] = []
    for root in roots:
        src = root / "sources"
        for p in sorted((src if src.is_dir() else root).rglob("*.move")):
            names.extend(_MARKED_ENTRY.findall(p.read_text(errors="replace")))
    return names


def admin_address(target_package: Path, resolved: dict[str, str]) -> str:
    """The deployer's own address: whichever of `resolved`'s names is used in a `module <name>::...` declaration
    under the package's own `sources/` (never a vendored dependency or a build artifact). Deterministic: sorted,
    first match wins, instead of iterating a set (which `set`'s own hash randomization would make order-unstable
    across processes on a package with more than one named address)."""
    src = target_package / "sources"
    paths = sorted((src if src.is_dir() else target_package).rglob("*.move"))
    text = "\n".join(p.read_text(errors="replace") for p in paths if p.is_file())
    for name in sorted(set(re.findall(r"^\s*module\s+([A-Za-z_][A-Za-z0-9_]*)::", text, re.M))):
        if name in resolved:
            return resolved[name]
    if len(resolved) > 1:
        raise GeneratedCodeError(f"cannot tell which of {sorted(resolved)} is the deployer: no module in {target_package}/sources is declared under any of them")
    return next(iter(resolved.values()))


def generated_source(parts: dict, target_addr_hex: str) -> str:
    """The three generated files' text, concatenated for a human to read or a poc/*.move file to hold -- not
    recompiled from this (run_single writes the same three modules as separate files), just a readable record."""
    return "\n".join([_state_module(parts["state"], parts["condition"]), _attack_module(parts["attack"]), _driver_module(target_addr_hex, parts["setup"])])


def resolve_admin(target_package: Path, workdir: Path | None = None) -> tuple[dict[str, str], str]:
    """(resolved, target_addr_hex): every named address of `target_package` (fixed ones from its own Move.toml,
    `_`-placeholders -- its own and, transitively, every local sibling's -- assigned the same way vendor()/build()
    already do) and, among them, the deployer's own. `workdir`: the whole project copy, so a sibling package
    reached through a `local = "../x"` dependency is resolved too; defaults to `target_package` itself when the
    caller has no wider copy to pass (a single-package target, no siblings to walk)."""
    addrs, _ = aptos._addresses_and_deps(target_package / "Move.toml")
    resolved = {n: v for n, v in addrs.items() if isinstance(v, str) and v != "_"}
    resolved |= aptos.placeholder_addresses(target_package, workdir)
    if not resolved:
        raise GeneratedCodeError(f"no named address in {target_package}")
    return resolved, admin_address(target_package, resolved)


def run_single(workdir: Path, target_package: Path, attacker_pkg_dir: Path, target_rel: str, parts: dict):
    """`workdir`: the whole snapshot, already vendored (see aptos.vendor). `target_package`: the target's Move
    package directory inside `workdir`, never written to. `attacker_pkg_dir`: where to write the new, sibling
    package holding everything generated (state/driver/attack) -- cleared and rewritten whole on every call.
    `target_rel`: `attacker_pkg_dir`'s local dependency path back to `target_package`, as Move.toml needs it.
    `parts`: state/setup/condition/attack, each plain Move text (no module/script/friend/attribute, no `key` struct
    in state or condition, no reference to the attack module from setup/condition). Returns (ok, reason, trace,
    reached) -- see the module docstring for what each means."""
    check_generated(parts)
    target_name = aptos.package_name(target_package)
    resolved, target_addr_hex = resolve_admin(target_package, workdir)

    shutil.rmtree(attacker_pkg_dir, ignore_errors=True)  # never let a stale file from a previous attempt survive
    (attacker_pkg_dir / "sources").mkdir(parents=True)
    (attacker_pkg_dir / "Move.toml").write_text(_attack_package_toml(target_name, target_rel, resolved))
    (attacker_pkg_dir / "sources" / "state.move").write_text(_state_module(parts["state"], parts["condition"]))
    (attacker_pkg_dir / "sources" / "attack.move").write_text(_attack_module(parts["attack"]))
    (attacker_pkg_dir / "sources" / "driver.move").write_text(_driver_module(target_addr_hex, parts["setup"]))

    # A plain (non-test-only) compile excludes the whole `#[test_only]` driver module automatically, same as any
    # other test-only item -- no separate copy needed to prove `attack`/`state` alone compile without it.
    error = aptos.build(workdir, attacker_pkg_dir)
    if error is not None:
        if "intrpt_state" in error and ("not found" in error or "unbound" in error):
            raise GeneratedCodeError(f"attack/state failed their own (non-test-only) compile: {error[:2000]}")
        return False, f"attack does not compile on its own: {error[-2000:]}", "", False

    r = aptos.test(workdir, attacker_pkg_dir, filter="intrpt_driver")
    out = r.stdout + r.stderr
    reached = bool(_pass_line("baseline_test").search(out))
    ok = r.returncode == 0 and reached and bool(_pass_line("exploit_test").search(out))
    reason = "" if ok else (out.strip()[-2000:] or "aptos move test produced no output")
    return ok, reason, out, reached
