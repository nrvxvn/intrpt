"""Assemble and run one generated Sui Move test against a built package: the model's `state`/`setup`/`condition`/
`attack` fragments, via `sui/__init__.py`. Mirrors `aptos/harness.py`'s shape and privilege split, but Sui's object model
forces three real differences from Aptos, each confirmed by hand first:

1. **No sibling-with-copied-state design.** Aptos's `S` is a copyable snapshot of global storage a resource-based
   chain needs; Sui's state already lives in the objects the model is handed references to, so there is no `S` --
   `state` is plain helper text (often empty), and `condition`/`attack` both take the declared input objects
   directly (`&Type`/`&mut Type`, auto-frozen where only a read is needed), never an opaque copy. The model
   declares an `inputs` list (each a bare `module::Type`, possibly with a concrete generic argument like
   `pool::Pool<SUI>`, or the literal `"Clock"`), the harness resolves each against the target's own address and
   validates it -- one of the target's own `key` structs (generics unsupported beyond a literal type argument), or
   the allowlisted `Clock` singleton -- instead of the model writing any `test_scenario` code itself: `setup` is
   the one exception (see privilege separation below); `condition`/`attack` never call `take_shared`, `next_tx`,
   or mint anything -- the generated driver resolves every object and passes it in directly.
2. **Object IDs must be pinned, never re-discovered.** `test_scenario::take_shared<T>` is implemented as
   `take_shared_by_id(scenario, most_recent_id_shared::<T>())` (confirmed by hand against the vendored framework
   source) -- it returns the *most recently shared* object of a type, not "the one setup created". An attack that
   shares a second object of a declared type would make every later access of that type -- `condition` included
   -- silently read the decoy (confirmed as a real false positive by hand before this was fixed: a decoy created
   entirely inside `state`, shared from inside `setup` under a model-computed address, made the harness report
   `ok=True` on the *fixed* vault). The driver takes each declared object's ID exactly once, right after `setup`
   returns, and uses `take_shared_by_id` with that pinned ID for every access after. If `setup` leaves more than
   one shared object of a declared type, the driver raises instead of guessing which one is real.
3. **`init` is never auto-run under `sui move test`.** Unlike Aptos, where the real `audit` turns already give
   `setup` a signer, a Sui target's shared objects usually only exist after its own (often private) `init` runs,
   which test_scenario does not do on its own -- and a package can declare more than one `init` (one per module),
   or none at all (if every input is created some other way, e.g. a public `create`). The driver generates one
   one-line `#[test_only] extend module <addr>::<mod> { fun intrpt_init(...) { init(...) } }` per `init` found
   (confirmed by hand: this is supported, gated by the *generated attacker package's own* edition, `2024.alpha`,
   not the target's; a bare `extend module` with neither `#[test_only]` nor `#[mode(...)]` is rejected by the
   compiler outright, in any build mode) and calls all of them, as admin, before `setup` runs -- the same order a
   real publish would run them in. A one-time-witness `init(otw: OTW, ctx)` is detected from the target's own
   source and packed with `OTW {}` from inside the extend block (legal: textually part of the same module).

Privilege separation otherwise mirrors Aptos: `setup` alone is `#[test_only]` (the generated driver module, which
also carries the generated `extend module` wrappers) -- it legitimately keeps test-only powers (minting coins,
sharing objects, acting as admin or victim) the same way the real `audit` turns already give it an admin/victim
signer on Aptos, because it is harness-trusted, never model-privileged beyond that. `state`/`condition`/`attack`
live in a plain, non-`#[test_only]` module one level up, so neither can ever reference a test-only item (the
compiler rejects it outright, same as Aptos) -- confirmed by hand that a plain build rejects a `public(package)`
call across packages, `coin::mint_for_testing`, and a direct call to a generated `intrpt_init` wrapper, all with a
nonzero exit. `check_generated` closes the gaps compile-mode splitting alone does not: no fragment may contain a
bare `#` (an attribute), or declare its own `module`, `extend`, `friend`, or a `key`-able struct, scanned on the
*raw* text, comments included -- stripping comments first was tried and dropped: it opens a hole, code sitting
between `/*` and `*/` vanishes from the scan but still compiles, since Move's own lexer treats a block comment as
whitespace only where the scan is also blind. `setup`/`state`/`condition` may also never reference `intrpt_attack`
by name (so `setup` cannot quietly run the attack itself and fake the flip), and may not construct an address of
their own -- a bare `@` (covers both hex and decimal literals, and a named address like `@sui`), `address::`
(covers every constructor, `from_bytes`/`from_u256`/...), a cast `as address`, or the identifiers
`peel_address`/`to_address` -- the admin/victim/attacker addresses they need come in as the driver's own
parameters. This closes a real false positive confirmed by hand: without it, `state` can compute the attacker's
own address as plain data (an ordinary function, nothing test-only about it) and hand it to `setup`, which then
calls `next_tx` to that address before `intrpt_init`, becoming the vault's `owner` -- the fixed vault's whole
check is bypassed, and the static scan over `setup` text alone (an earlier version only checked `setup`) never
saw the literal at all, since it lived in `state`. A structural, *runtime* check closes what no static scan can:
right after `setup` returns and before the attacker's SUI budget is minted, the driver asserts the attacker owns
no object of any declared *object* input (v1's attack can't take owned objects, so this does not yet need to
cover every `key` type) and holds no `Coin<SUI>` at all.

A `setup` that calls `public_share_object` itself (sharing a capability the real `audit` turns gave it, e.g. an
`AdminCap`, to make it reachable) is not banned -- a legitimately admin-held capability being shared is common and
not itself wrong -- but is flagged in `run_single`'s `warnings` for the future `sui/audit.py` triage to weigh
(`setup_broken`, not a real finding, if it is what equips the attacker).

The oracle is the same two `#[test]` functions as Aptos, by their own exact PASS line (Sui's own, `[ PASS    ]
<addr>::intrpt_driver::<name>`, confirmed four spaces wide by hand): `baseline_test` runs init+setup, pins every
declared object's ID, checks `condition` twice (an `EEmptyInventory`-avoiding `next_tx` between any two
`take_shared_by_id` calls on one object, confirmed needed by hand -- the model's fragments never see this), both
after minting the same SUI budget `exploit_test` would (so `attacker_sui`, part of `condition`'s own signature,
starts from the same baseline either way); `exploit_test` runs init+setup, pins, checks `condition` once, runs
`attack`, checks `condition` is now false, with `attacker_sui` now reflecting the attack's actual effect (summed
from both `Coin<SUI>` objects and `settled_balance`, since Sui's own test harness can report either depending on
how a victim or the attack itself transferred funds). `reached` means baseline_test's PASS line is present; `ok`
means exploit_test's PASS line is also present."""

import re
import secrets
import shutil
from pathlib import Path

from intrpt import sui

ADMIN_ADDR = "0xAD317"
VICTIM_ADDR = "0x71C71C"
BUDGET = 1_000_000_000


def _random_addr() -> str:
    """A fresh attacker address every `run_single` call, never a fixed constant: a hardcoded guess of a FIXED
    attacker address was the exact shape of a confirmed false positive (an address computed in `state`, see the
    module docstring) -- randomizing it closes that structurally, not by chasing every way to construct an address
    with a wider regex (impossible to enumerate completely: `peel_address`/`to_address` already needed two names,
    and `object::id_to_address`/an aliased `address::from_...` import both still slip past a name-based ban)."""
    return "0x" + secrets.token_hex(32)

_FORBIDDEN = re.compile(r"#|\bmodule\b|\bextend\b|\bfriend\b")
_FORBIDDEN_KEY = re.compile(r"\bkey\b")
# Any way to construct an address: a literal (hex `@0x1`, decimal `@123`, or a named one `@sui`), a constructor
# function, a cast, or the two helper names that peel one out of a `TxContext`/`Receiving` value -- all banned
# from state/setup/condition, not just setup (a false positive confirmed by hand: computing the literal in
# `state` and only using it from `setup` slipped past an earlier version that only scanned `setup`'s own text).
_ADDR_CONSTRUCT = re.compile(r"@|\baddress::|\bas\s+address\b|\bpeel_address\b|\bto_address\b")
_SHARES_SOMETHING = re.compile(r"\bpublic_share_object\b")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INIT = re.compile(r"\bfun\s+init\s*\(([^)]*)\)")
_MODULE_DECL = re.compile(r"\bmodule\s+([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)\b")
_MODULE_BLOCK = re.compile(r"\bmodule\s+[A-Za-z_][A-Za-z0-9_]*::[A-Za-z_][A-Za-z0-9_]*\b(.*?)(?=\bmodule\s+[A-Za-z_][A-Za-z0-9_]*::|\Z)", re.S)
_INPUT_DECL = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)(<[A-Za-z0-9_:,\s]*>)?$")

# A private/`public(package)`/legacy `public(friend)` `entry fun` is still callable by any real caller, directly as
# its own PTB command (possibly alongside other commands in the SAME transaction -- a real attacker is not limited
# to one command per transaction), on real Sui (the `entry` marker alone is enough, regardless of visibility) --
# `attack` cannot reach it as written, since it is a separate package, never a declared friend, and visibility
# alone already blocks any other module's code from calling it with a normal nested Move call (confirmed against
# move-book.com/move-advanced/entry-functions: "outside of its own module (or package), the function can be
# invoked only as a command in a transaction"). Line-anchored (`(?m)^[ \t]*`), the same comment-safety reason as
# Aptos's `_PRIV_ENTRY`: a commented-out declaration can never be mistaken for a real one.
_PRIV_ENTRY = re.compile(r"(?m)^[ \t]*(?:public\s*\(\s*(?:package|friend)\s*\)\s+)?entry\s+fun\s+(\w+)\s*(?:<[^>]*>)?\s*\(([^)]*)\)")
# Sui requires a function taking `&Random`/`&mut Random` (or a `RandomGenerator`) to stay non-public entry,
# specifically so a transaction cannot compose it with other code that reads the outcome and aborts on a loss
# (confirmed against docs.sui.io/guides/developer/advanced/randomness-onchain and the Move Book's entry-functions
# page): skip any such function, the same way Aptos's `#[randomness]` is skipped.
_RANDOM_PARAM = re.compile(r"\bRandom(?:Generator)?\b")
# Left in front of every function this call makes `public`, so later code (and a human reading the source) can
# always tell it apart from a function that genuinely was `public` from the start. The real, narrower limit a
# marked function still has on the real chain (confirmed against move-book.com/move-advanced/entry-functions,
# quoted verbatim): a real attacker calls it as its own PTB command, same as any other `entry fun` -- POSSIBLY
# alongside other commands in the same transaction, that part is NOT restricted (a PTB can chain several commands
# and pass a result from one into a later one). `attack`'s own generated Move function stands in for the whole
# sequence of PTB commands the model has in mind (the harness has no other way to express a PTB), so calling the
# marked function directly from `attack`, and using what it returns in later statements of the same `attack`, is
# the faithful simulation, not a shortcut. The one thing still off-limits: the call can never be entangled with an
# outstanding hot potato (a value with neither `store` nor `drop`, e.g. an unrepaid flash loan, left over from an
# earlier step) specifically as an argument TO this non-public entry function -- PTBs can pass a hot potato
# between commands in general, this limit is only for a non-`public` `entry` function's own arguments.
INTRPT_NONPUBLIC_ENTRY_MARK = "/* intrpt: non-public entry on chain -- a real PTB command, not a function another module's code can wrap, never with an outstanding hot potato as its own argument */"


def rewrite_private_entry_as_public(package: Path) -> list[str]:
    """For every non-`public` `entry fun` directly under `package` (same scope `sui_audit.file_index` already
    covers; no `local = "../x"` sibling traversal here, unlike Aptos -- Sui's own file_index doesn't walk those
    either), rewrites its visibility to plain `public` in the WORKING COPY only, with `INTRPT_NONPUBLIC_ENTRY_MARK`
    spliced in front so its real, narrower nature is never lost -- closing the gap where real attack surface
    (anyone can send an `entry fun` as a transaction, visibility or not) was silently untestable just because
    `attack` is a separate package, not because the function is actually safe. Mirrors
    `aptos_harness.rewrite_private_entry_as_public`."""
    names: list[str] = []
    for p in sorted(package.rglob("*.move")):
        # `*.move` also matches a directory literally named ".move" (a vendored git dependency cache, e.g. under
        # `sui.HOME_DIR`), not just source files -- confirmed as a real crash (`IsADirectoryError` from
        # `.read_text()`) once `package` had already been vendored once (same gotcha `aptos._implicit_sui` already
        # documents). `sui._SKIP_DIRS` already excludes `sui.HOME_DIR`/`build`/`intrpt_attacker` by name; the
        # `is_file()` check also catches any OTHER non-source `.move`-named directory, named or not.
        if not p.is_file() or not sui._SKIP_DIRS.isdisjoint(p.relative_to(package).parts):
            continue
        text = p.read_text(errors="replace")
        headers = list(_MODULE_DECL.finditer(text))
        if not headers:
            continue
        edits: list[tuple[int, int, str]] = []
        for i, h in enumerate(headers):
            body_start = h.end()
            body_end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
            for m in _PRIV_ENTRY.finditer(text[body_start:body_end]):
                if _RANDOM_PARAM.search(m[2]):
                    continue
                start = body_start + m.start()
                edits.append((start, body_start + m.end(1), f"{h[1]}::{h[2]}::{m[1]}"))
        if not edits:
            continue
        new_text = text
        for start, end_name, qualified in sorted(edits, key=lambda x: x[0], reverse=True):
            # `start..end_name` spans the whole matched prefix (leading whitespace, the old visibility modifier
            # if any, `entry fun `, the function name) -- replaced whole with a marked, normalized `public entry
            # fun <name>`, in reverse offset order so earlier edits in the same file stay valid.
            fname = qualified.rsplit("::", 1)[1]
            new_text = new_text[:start] + f"{INTRPT_NONPUBLIC_ENTRY_MARK} public entry fun {fname}" + new_text[end_name:]
        p.write_text(new_text)
        names.extend(q for _, _, q in edits)
    return names


_MARKED_ENTRY = re.compile(re.escape(INTRPT_NONPUBLIC_ENTRY_MARK) + r"\s*public\s+entry\s+fun\s+(\w+)")


def marked_entry_functions(package: Path) -> list[str]:
    """Bare names of every function `rewrite_private_entry_as_public` has already marked in the WORKING COPY --
    pure read, safe any time after `prepare()` ran it once; used to tell whether `attack` calls one of these (not
    genuinely `public` on the real chain, callable only as its own separate transaction), so the independent judge
    can be told the same thing `sui_audit`'s own prompts already say. Mirrors `aptos_harness.marked_entry_functions`."""
    names: list[str] = []
    for p in sorted(package.rglob("*.move")):
        # Same `.move`-named-directory gotcha as `rewrite_private_entry_as_public`: this is called AFTER
        # `package` has already been vendored once, so `sui.HOME_DIR`'s own git cache is reliably present by now.
        if not p.is_file() or not sui._SKIP_DIRS.isdisjoint(p.relative_to(package).parts):
            continue
        names.extend(_MARKED_ENTRY.findall(p.read_text(errors="replace")))
    return names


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
    for key in ("state", "setup", "condition"):
        if _ADDR_CONSTRUCT.search(parts[key]):
            raise GeneratedCodeError(f"{key} may not construct an address of its own (a literal, a constructor, or a cast) -- admin/victim/attacker come in as the driver's own parameters")


def _check_name(name: str, what: str) -> str:
    if not _NAME.match(name):
        raise GeneratedCodeError(f"unsafe {what} from an untrusted manifest: {name!r}")
    return name


def _module_addresses(target_package: Path) -> dict[str, str]:
    """{module_name: address_name} for every `module <addr>::<name>` declared under the target's own sources --
    the address a module is declared under, not the package's own `[package] name` (which can differ, e.g.
    `MessageTransmitter`'s package name vs. its `message_transmitter` address/module -- confirmed by hand a real
    package does this; using the package name for both broke on exactly this shape)."""
    src = target_package / "sources"
    paths = sorted((src if src.is_dir() else target_package).rglob("*.move"))
    out: dict[str, str] = {}
    for p in paths:
        text = p.read_text(errors="replace")
        for m in _MODULE_DECL.finditer(text):
            out.setdefault(m[2], m[1])
    return out


def resolve_inputs(target_package: Path, declared: list[str]) -> list[dict]:
    """Each of `declared`: a bare `module::Type`, optionally with a concrete generic argument (`pool::Pool<SUI>`
    -- generics are not otherwise supported, just a literal type argument string, lightly validated), or the
    literal `"Clock"`. Every object type is checked against the target's own `public struct ... has key`
    declarations under `sources/` -- never an arbitrary name, and never a type from a dependency (which could
    smuggle in an unrelated, attacker-controlled object type)."""
    addrs = _module_addresses(target_package)
    src = target_package / "sources"
    paths = sorted((src if src.is_dir() else target_package).rglob("*.move"))
    blocks: dict[str, str] = {}
    for p in paths:
        text = p.read_text(errors="replace")
        for m in _MODULE_DECL.finditer(text):
            module = m[2]
            block = _MODULE_BLOCK.search(text[m.start() :])
            if block:
                blocks[module] = blocks.get(module, "") + block[1]

    resolved = []
    for i, item in enumerate(declared):
        item = item.strip()
        if item == "Clock":
            resolved.append({"label": f"o{i}", "kind": "clock"})
            continue
        m = _INPUT_DECL.match(item)
        if not m:
            raise GeneratedCodeError(f"input must be module::Type[<Generic>] or 'Clock', got {item!r}")
        module, type_name, generic = m[1], m[2], m[3] or ""
        if module not in addrs:
            raise GeneratedCodeError(f"no module {module!r} declared in {target_package}'s own sources")
        struct_pattern = re.compile(rf"\b(?:public\s+)?struct\s+{re.escape(type_name)}\b[^{{]*\bhas\b[^{{]*\bkey\b")
        if not struct_pattern.search(blocks.get(module, "")):
            raise GeneratedCodeError(f"{item!r} is not a `key`-able struct declared in {target_package}'s own sources")
        resolved.append({"label": f"o{i}", "kind": "object", "addr_name": addrs[module], "module": module, "type": type_name, "generic": generic})
    return resolved


def _find_inits(target_package: Path) -> list[tuple[str, str, str | None]]:
    """(addr_name, module, otw_type_or_None) for every `fun init(...)` under the target's own sources -- zero or
    more than one are both normal (a package can create its shared objects some other way, or declare `init` in
    more than one module), neither is an error. An OTW parameter is whichever leading parameter isn't `&mut
    TxContext`/`&TxContext`/`TxContext` -- packed `OTW {}` from inside the generated extend block (legal:
    textually part of the same module, confirmed by hand)."""
    addrs = _module_addresses(target_package)
    src = target_package / "sources"
    paths = sorted((src if src.is_dir() else target_package).rglob("*.move"))
    found = []
    for p in paths:
        text = p.read_text(errors="replace")
        for mm in _MODULE_DECL.finditer(text):
            module = mm[2]
            block = _MODULE_BLOCK.search(text[mm.start() :])
            if not block:
                continue
            if im := _INIT.search(block[1]):
                params = [pp.strip() for pp in im[1].split(",") if pp.strip()]
                otw = None
                if params and not re.search(r"TxContext\b", params[0]):
                    otw = params[0].split(":")[-1].strip().lstrip("&").removeprefix("mut ").strip()
                found.append((addrs[module], module, otw))
    return found


def _attack_package_toml(target_name: str, target_rel: str) -> str:
    return f"""[package]
name = "intrpt_attacker"
edition = "2024.alpha"

[addresses]
intrpt_attacker = "0x0"

[dependencies]
{_check_name(target_name, 'package name')} = {{ local = "../{target_rel}" }}
"""


_COMMON_IMPORTS = """    use sui::coin::{Self, Coin};
    use sui::sui::SUI;
    use sui::tx_context::TxContext;
    use sui::clock::Clock;
    use sui::transfer;"""

# Bare aliases _COMMON_IMPORTS already takes (`Self` on `coin`, and `transfer` itself): a target module sharing one
# of these names cannot also be imported bare without a collision -- rare, but real, so it is skipped rather than
# generating code that fails to compile; the model must fully qualify that one module's calls as a fallback.
_RESERVED_ALIASES = {"coin", "transfer"}


def _imports(target_modules: dict[str, str], inputs: list[dict]) -> str:
    """Every module the target itself declares is `use`d bare (so the model can call ANY of the target's own
    functions unqualified, not just a declared input's module -- a helper/constants module the attack needs that
    is not itself a `key`-able object source), plus each declared input's own TYPE bare. Importing only a declared
    input's module, as an earlier version did, meant the model had to fully qualify every other target module's
    calls through the SAME already-`use`d bare alias once any ONE of its modules was imported -- which the compiler
    reads as a member access on that alias, not a fresh address::module path (`EC03003`, confirmed by hand during
    `sui/audit.py`'s own first paid run)."""
    lines = [f"    use {addr}::{mod};" for mod, addr in sorted(target_modules.items()) if mod not in _RESERVED_ALIASES]
    seen = set()
    for inp in inputs:
        if inp["kind"] != "object":
            continue
        key = (inp["addr_name"], inp["module"], inp["type"])
        if key in seen:
            continue
        seen.add(key)
        lines.append(f"    use {inp['addr_name']}::{inp['module']}::{inp['type']};")
    return "\n".join(lines)


def _param(inp: dict, mut: bool) -> str:
    ty = "Clock" if inp["kind"] == "clock" else f"{inp['type']}{inp['generic']}"
    return f"{inp['label']}: &{'mut ' if mut else ''}{ty}"


def _logic_module(target_modules: dict[str, str], inputs: list[dict], state: str, condition: str) -> str:
    return f"""module intrpt_attacker::intrpt_logic {{
{_imports(target_modules, inputs)}
{_COMMON_IMPORTS}

{state}

{condition}
}}
"""


def _attack_module(target_modules: dict[str, str], inputs: list[dict], attack: str) -> str:
    return f"""module intrpt_attacker::intrpt_attack {{
{_imports(target_modules, inputs)}
    use intrpt_attacker::intrpt_logic;
{_COMMON_IMPORTS}

{attack}
}}
"""


def _driver_module(target_modules: dict[str, str], inits: list[tuple[str, str, str | None]], inputs: list[dict], setup: str, attacker_addr: str) -> str:
    extends = []
    init_calls = []
    for addr_name, module, otw in inits:
        otw_arg = f"{otw} {{}}, " if otw else ""
        extends.append(f"""#[test_only]
extend module {addr_name}::{module} {{
    public fun intrpt_init(ctx: &mut sui::tx_context::TxContext) {{
        init({otw_arg}ctx);
    }}
}}""")
        # Fully qualified `addr::module::fn` breaks once the module is also `use`d under its own bare name (the
        # compiler reads `vault::vault::intrpt_init` as "member `vault` of already-imported module `vault`", not
        # "address `vault`, module `vault`" -- confirmed by hand). `_imports` already bare-imports every target
        # module (including this one), so the call below only ever needs the bare alias.
        init_calls.append(f"        {module}::intrpt_init(test_scenario::ctx(&mut scenario));")
    extends_text = "\n\n".join(extends)
    init_calls_text = "\n".join(init_calls)

    object_inputs = [i for i in inputs if i["kind"] == "object"]
    clock_inputs = [i for i in inputs if i["kind"] == "clock"]
    all_inputs = object_inputs + clock_inputs  # pin/take/return order -- must match ids_tuple's own order

    def _ty(inp):
        return "Clock" if inp["kind"] == "clock" else f"{inp['type']}{inp['generic']}"

    def ids_tuple(exprs: list[str]) -> str:
        """Move has no named tuples: 0 inputs returns unit, 1 returns the bare value, 2+ a parenthesized tuple."""
        if not exprs:
            return "()"
        if len(exprs) == 1:
            return exprs[0]
        return f"({', '.join(exprs)})"

    def id_vars() -> str:
        return ids_tuple([f"{inp['label']}_id" for inp in all_inputs])

    def pin_block():
        lines = []
        for inp in all_inputs:
            ty = _ty(inp)
            lines.append(f"""        let id_opt_{inp['label']} = test_scenario::most_recent_id_shared<{ty}>();
        assert!(id_opt_{inp['label']}.is_some(), 991);
        let {inp['label']}_id = id_opt_{inp['label']}.destroy_some();""")
            if inp["kind"] == "object":  # ambiguity + equip checks make no sense for the shared Clock singleton
                lines.append(f"""        let taken_{inp['label']} = test_scenario::take_shared_by_id<{ty}>(scenario, {inp['label']}_id);
        assert!(test_scenario::most_recent_id_shared<{ty}>().is_none(), 990);
        test_scenario::return_shared(taken_{inp['label']});
        assert!(test_scenario::ids_for_address<{ty}>(@{attacker_addr}).is_empty(), 992);""")
        lines.append(f"        assert!(test_scenario::ids_for_address<coin::Coin<SUI>>(@{attacker_addr}).is_empty(), 993);")
        lines.append(f"        {id_vars()}")
        return "\n".join(lines)

    def take_all():
        lines = []
        for inp in object_inputs:
            ty = _ty(inp)
            lines.append(f"        let mut {inp['label']} = test_scenario::take_shared_by_id<{ty}>(&scenario, {inp['label']}_id);")
        for inp in clock_inputs:
            lines.append(f"        let {inp['label']} = test_scenario::take_shared_by_id<Clock>(&scenario, {inp['label']}_id);")
        return "\n".join(lines)

    def return_all():
        return "\n".join(f"        test_scenario::return_shared({inp['label']});" for inp in all_inputs)

    def condition_call(attacker_sui_expr: str) -> str:
        call_args = ", ".join(f"&mut {inp['label']}" if inp["kind"] == "object" else f"&{inp['label']}" for inp in inputs)
        sep = ", " if inputs else ""
        return f"intrpt_logic::condition({call_args}{sep}@{ADMIN_ADDR}, @{VICTIM_ADDR}, @{attacker_addr}, {attacker_sui_expr})"

    return_type = "()" if not all_inputs else ("sui::object::ID" if len(all_inputs) == 1 else f"({', '.join('sui::object::ID' for _ in all_inputs)})")
    let_ids = f"let {id_vars()} = pin_and_check(&mut scenario);" if all_inputs else "pin_and_check(&mut scenario);"

    return f"""{extends_text}

#[test_only]
module intrpt_attacker::intrpt_driver {{
    use sui::test_scenario;
    use sui::coin;
    use sui::sui::SUI;
    use sui::clock::Clock;
{_imports(target_modules, inputs)}
    use intrpt_attacker::intrpt_logic;
    use intrpt_attacker::intrpt_attack;

{setup}

    /// Right after init+setup: pins every declared object's ID (`test_scenario` exposes no "list every shared
    /// object of type T", only "the most recent one" -- so the ambiguity check takes that one out of the global
    /// inventory and checks the inventory is then empty of the type; more than one left over is ambiguous --
    /// which is real? -- and is rejected rather than guessed) and checks the attacker is not already equipped
    /// (does not already own a declared object type, or hold any Coin<SUI>) before its budget is even minted.
    fun pin_and_check(scenario: &mut test_scenario::Scenario): {return_type} {{
{pin_block()}
    }}

    /// `settled_balance` plus a `Coin<T>` sweep: a victim or the attack itself may move funds either as a
    /// transferred `Coin` object or through the newer balance-withdrawal API `settled_balance` tracks, so both
    /// are summed, never just one (confirmed by hand: an earlier version used only the `Coin` sweep and silently
    /// missed funds moved the other way).
    fun attacker_sui(scenario: &test_scenario::Scenario): u64 {{
        let mut total = test_scenario::settled_balance<SUI>(@{attacker_addr});
        let ids = test_scenario::ids_for_address<coin::Coin<SUI>>(@{attacker_addr});
        let mut i = 0;
        while (i < ids.length()) {{
            let c = test_scenario::take_from_address_by_id<coin::Coin<SUI>>(scenario, @{attacker_addr}, ids[i]);
            total = total + coin::value(&c);
            test_scenario::return_to_address(@{attacker_addr}, c);
            i = i + 1;
        }};
        total
    }}

    fun run_once(exploit: bool) {{
        let mut scenario = test_scenario::begin(@{ADMIN_ADDR});
        test_scenario::create_system_objects(&mut scenario);
        test_scenario::next_tx(&mut scenario, @{ADMIN_ADDR});
{init_calls_text}
        setup(&mut scenario, @{ADMIN_ADDR}, @{VICTIM_ADDR});
        test_scenario::next_tx(&mut scenario, @{ADMIN_ADDR});
        {let_ids}

        test_scenario::next_tx(&mut scenario, @{attacker_addr});
{take_all()}
        assert!({condition_call("0")}, 101);
{return_all()}

        test_scenario::next_tx(&mut scenario, @{attacker_addr});
        let ctx0 = test_scenario::ctx(&mut scenario);
        let budget = coin::mint_for_testing<SUI>({BUDGET}, ctx0);
        if (exploit) {{
{take_all()}
            let ctx = test_scenario::ctx(&mut scenario);
            intrpt_attack::run({', '.join(inp['label'] if inp['kind'] == 'clock' else f"&mut {inp['label']}" for inp in inputs)}{', ' if inputs else ''}budget, ctx);
{return_all()}
        }} else {{
            transfer::public_transfer(budget, @{attacker_addr});
        }};

        test_scenario::next_tx(&mut scenario, @{attacker_addr});
        let profit = attacker_sui(&scenario);
{take_all()}
        assert!({condition_call("profit")} == !exploit, 102);
{return_all()}
        test_scenario::end(scenario);
    }}

    #[test]
    fun baseline_test() {{ run_once(false); }}

    #[test]
    fun exploit_test() {{ run_once(true); }}
}}
"""


def _pass_line(test: str) -> re.Pattern:
    return re.compile(rf"\[\s*PASS\s*\]\s*\S*::intrpt_driver::{test}\b")


def generated_source(parts: dict) -> str:
    """Readable record of the four fragments (`inputs`/state/setup/attack/condition), for a human or a poc/*.move
    file to hold -- not a recompilable single file: the real build (`run_single`) resolves `inputs` against the
    target's own module addresses and pins live object IDs, and writes the three generated modules (logic/attack/
    driver) as separate files in the sibling `intrpt_attacker` package. This is the model's own source text only,
    shared by sui/audit.py's triage report (`confirm_and_triage`'s `test` field) and sui/poc.py's poc/*.move."""
    return f"// inputs: {parts.get('inputs', [])}\n\n" + "\n\n".join(f"// {k}\n{parts[k]}" for k in ("state", "setup", "attack", "condition") if parts.get(k))


def prepare(workdir: Path, target_package: Path, attacker_pkg_dir: Path, target_rel: str) -> None:
    """Vendor once, against a stub attacker package holding placeholder (but real, compiling) sources -- never
    on the target alone (misses the implicit framework's own pinned commit, confirmed by hand). Call this once
    before any `run_single`; `run_single` itself never vendors again, only rewrites `sources/`, so `Move.lock`
    stays put and a branch `rev` never silently moves mid-audit."""
    sui.fix_reserved_addresses(target_package)  # a real package can name its own address 0x1/0x2 (reserved); see sui.py
    rewrite_private_entry_as_public(target_package)
    pkg_name = sui.package_name(target_package)
    shutil.rmtree(attacker_pkg_dir, ignore_errors=True)
    (attacker_pkg_dir / "sources").mkdir(parents=True)
    (attacker_pkg_dir / "Move.toml").write_text(_attack_package_toml(pkg_name, target_rel))
    (attacker_pkg_dir / "sources" / "logic.move").write_text("module intrpt_attacker::intrpt_logic {}\n")
    sui.vendor(workdir, attacker_pkg_dir)


def run_single(workdir: Path, target_package: Path, attacker_pkg_dir: Path, target_rel: str, parts: dict):
    """`parts`: {{inputs: ["module::Type", ..., optionally "Clock"], state, setup, condition, attack}} -- each of
    state/setup/condition/attack is plain Move text (whole function definitions, the model's own names).
    `condition`'s own signature is `condition(<inputs by ref>, admin: address, victim: address, attacker: address,
    attacker_sui: u64): bool`; `attack`'s is `run(<inputs by ref>, budget: Coin<SUI>, ctx: &mut TxContext)`.
    Returns (ok, reason, trace, reached, warnings) -- `warnings` a list of strings for a `setup` that shared an
    object itself (future triage should weigh this as possibly `setup_broken`, not a real finding)."""
    check_generated(parts)
    target_modules = _module_addresses(target_package)
    inputs = resolve_inputs(target_package, parts.get("inputs", []))
    inits = _find_inits(target_package)
    attacker_addr = _random_addr()

    shutil.rmtree(attacker_pkg_dir / "sources", ignore_errors=True)
    (attacker_pkg_dir / "sources").mkdir(parents=True)
    (attacker_pkg_dir / "sources" / "logic.move").write_text(_logic_module(target_modules, inputs, parts["state"], parts["condition"]))
    (attacker_pkg_dir / "sources" / "attack.move").write_text(_attack_module(target_modules, inputs, parts["attack"]))
    (attacker_pkg_dir / "sources" / "driver.move").write_text(_driver_module(target_modules, inits, inputs, parts["setup"], attacker_addr))

    warnings = []
    if _SHARES_SOMETHING.search(parts["setup"]):
        warnings.append("setup shares an object itself (public_share_object) -- if this equips the attacker, triage should weigh it as setup_broken, not a real finding.")

    # A plain (non-test-only) compile excludes the whole #[test_only] driver module (and every extend block)
    # automatically, same as Aptos -- no separate copy needed to prove attack/logic alone compile without them.
    error = sui.build(workdir, attacker_pkg_dir)
    if error is not None:
        if "intrpt_logic" in error and ("Unbound" in error or "unbound" in error):
            raise GeneratedCodeError(f"attack/logic failed their own (non-test-only) compile: {error[:2000]}")
        return False, f"attack does not compile on its own: {error[-2000:]}", "", False, warnings

    r = sui.test(workdir, attacker_pkg_dir)
    out = sui.clean_output(r.stdout + r.stderr)
    reached = bool(_pass_line("baseline_test").search(out))
    ok = r.returncode == 0 and reached and bool(_pass_line("exploit_test").search(out))
    reason = "" if ok else (out.strip()[-2000:] or "sui move test produced no output")
    return ok, reason, out, reached, warnings
