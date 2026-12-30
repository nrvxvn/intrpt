# Using intrpt

intrpt takes a smart contract, lets a model (Claude by default) look for attacks, proves them with sandboxed tests (Foundry for EVM, a Rust/LiteSVM harness for Solana/Anchor, a Move harness for Aptos and Sui) and hands you **candidates** with a PoC (full, with independent validation, on all four ecosystems (value-flow measurement is EVM/Foundry only); see [Solana/Anchor](#solanaanchor), [Aptos Move](#aptos-move) and [Sui Move](#sui-move) below for what differs there). A candidate is not a finding: you judge it. Every command says which files it wrote and what to run next.

Examples use `uv run intrpt`; after `uv tool install --editable .` plain `intrpt` works from any folder. Data lives in `<intrpt repo>/work/` from a clone, `~/.intrpt/work/` when installed from PyPI (`INTRPT_HOME` overrides both).

## `fetch <reference>`: get the code (no LLM cost)

| Reference | Example |
|---|---|
| Local project folder | `./my-protocol` |
| Single contract (plus its relative imports) | `./Vault.sol`, `./pool.vy` |
| GitHub repository, branch, folder or file | `https://github.com/org/repo/tree/main/packages/core` |
| Deployed contract | `ethereum:0x…`, `base:0x…`, `42161:0x…` |
| Block explorer URL | `https://arbiscan.io/address/0x…` |

Named chains: ethereum, optimism, bsc, gnosis, polygon, sonic, zksync, mantle, base, arbitrum, celo, avalanche, linea, berachain, blast, scroll, sepolia. Any other chain: use its numeric id.

| Option | What it does |
|---|---|
| `--commit <sha>` | GitHub only: pin a commit (default HEAD). |
| `--note <file>` | Scope, rules or known issues. Given to the model as data: known issues are not reported again. |

The code is copied to `work/<name>/repo/`; your original is never modified, and `.env*` files are not copied. Without a `foundry.toml`, a minimal one is written into the copy. intrpt then checks that it compiles.

- Deployed contracts come from **Sourcify** only. A contract verified only on a block explorer is refused: fetch its GitHub repository instead.
- Behind a proxy, the implementation sources are analysed.
- Contracts older than Solidity 0.8 and Vyper contracts are tested by deploying their bytecode (`deployCode`). Releases without an ARM build run under x86_64 emulation (a second image is built on first need).

## `audit <name>`: look for attacks

```sh
uv run intrpt audit <name>
uv run intrpt audit <name> --hypotheses 6   # fewer hypotheses, cheaper
uv run intrpt audit <name> --replan         # throw the plan away and make a new one
uv run intrpt audit <name> --model opus
uv run intrpt audit <name> --attempts 12       # more "attack attempts" per hypothesis before giving up
```

1. The model reads README and contracts and writes attack hypotheses to `audit/hypotheses.json`.
2. For each one it writes a test (a Foundry test for EVM; see [Solana/Anchor](#solanaanchor), [Aptos Move](#aptos-move) and [Sui Move](#sui-move) below for the other ecosystems); intrpt runs it in the sandbox.
3. A passing test is rerun on a second clean copy and triaged (impact rule and severity).

You can edit `hypotheses.json` and rerun: the saved plan is reused. Results per hypothesis: `candidate`, `dismissed` (passed but judged not a bug), `no_hit`, `unconfirmed`, `error`, `stopped`.

## Solana/Anchor

```sh
uv run intrpt fetch https://github.com/org/repo/tree/main/programs/my-program
uv run intrpt audit <name>
```

Same commands, same `work/<name>/` layout, same `hypotheses.json` you can edit and rerun. What differs:

- Detection: an `Anchor.toml` anywhere, or a `Cargo.toml` naming `anchor-lang`/`solana-program` as a dependency. No `foundry.toml` needed or generated (that step is EVM only).
- Tests are Rust, run through a privilege-separated LiteSVM harness instead of Foundry: the generated `attack` can only ever sign as the attacker, never as a victim or the admin, enforced by Rust's type system rather than left to the model.
- SPL token mints, associated token accounts and balances are supported (legacy SPL Token only, not Token-2022).
- Some bugs only cause harm once a legitimate user tries to act *after* the attack and fails (a blocked refund, a
  griefed `initialize`): the model may write an optional `victim_step`, run once with no attack (the legitimate
  action must succeed on its own) and once right after it (the same action must now fail): the same `condition`,
  checked at a different point, not a second oracle. It can only ever sign as one of setup's own victims, same
  privilege separation as `attack`/the admin.
- `poc` reruns a candidate on a clean copy, checks upstream HEAD, and (with `--validate`) runs an independent check: a separate model session writes its own `setup`/`attack` around the candidate's own `condition`, never seeing the original ones, only the hypothesis and the earlier trace; a judge model then confirms the attack demonstrates the real harm, and a rejection goes back to the model with the judge's note for another try (up to a few times) before giving up. No value-flow measurement (EVM/Foundry only).
- A GitHub URL's subfolder is respected in a monorepo with several unrelated programs (fetch the one you mean, not the repo root).
- Anchor 0.26–0.31, 1.0.0–1.0.3, 1.1.2 and 1.2.x are known to work against the sandbox's pinned Rust toolchain (possibly needing a small source fix of the project's own, e.g. `CpiContext::new`'s first argument changed from `AccountInfo` to `Pubkey` in 1.0, a migration, not a sandbox limit); Anchor 0.24–0.25 fail as a real sandbox limit (the `getrandom` crate they pull in does not support the sbf target); only 1.1.1 does not build, because of how that release was published (it needs the project's own `Cargo.lock`); see "Common problems" below.

## Aptos Move

Same commands, same `work/<name>/` layout. What differs:

- Detection: a `Move.toml` whose dependencies resolve to the Aptos framework, not Sui's.
- Tests are Move: the model writes `state`/`setup`/`condition`/`attack`, assembled into a sibling package depending on the target's own; `setup` alone is `#[test_only]` (test-only powers, an admin/victim signer), `state`/`condition`/`attack` are plain and cannot reference anything test-only, enforced by the compiler.
- `poc --validate`'s independent model writes its own `state`/`setup`/`attack` around the candidate's fixed `condition`.
- No value-flow measurement, no `victim_step`, ever, on this ecosystem.
- Monorepos split into several Move packages are supported: a package's `local = "..."` dependency on a sibling (common in real protocols, e.g. Aave's `AavePool` locally depending on `AaveAcl`/`AaveConfig`/...) is followed transitively, so both a placeholder (`_`) deployer address declared in a sibling's own `Move.toml` and a bug that only shows up across two packages (the attack surface in one, the missing guard in another) are resolved and visible to the model, not just the one package you point `fetch` at. Bounded to the fetched project copy: a dependency path escaping it is not followed. Validated against a real monorepo (`aave/aptos-aave-v3`) for compile/address resolution, and end to end (audit + `poc --validate`) on a dedicated two-package fixture.

## Sui Move

Same commands, same `work/<name>/` layout. What differs from Aptos:

- Detection: a `Move.toml` whose dependencies resolve to the Sui framework (implicit or explicit), not Aptos's.
- No copied-state struct: the model declares an `inputs` list (the target's own shared objects, by `module::Type`, plus the literal `"Clock"`); intrpt resolves and pins each one's real object ID right after `setup` runs, and hands it to `condition`/`attack` by reference. `state` is plain helper text, often empty.
- `poc --validate`'s independent model writes its own `setup`/`attack` only: `inputs` and `state` stay fixed together with `condition` (letting the model redeclare either would narrow/widen the attack surface or desync a helper `condition` calls).
- No value-flow measurement, no `victim_step`, ever, on this ecosystem.
- Tried so far only on a small, synthetic vault fixture, not yet on a real package.
- A `local = "..."` dependency can point outside the fetched repository's own tree; if it is a git submodule (`clone()` already runs `git submodule update --init --recursive`, confirmed working end to end on `circlefin/sui-cctp`'s three packages that depend on its `stablecoin-sui` submodule), it is simply there and builds clean. Only a dependency on a genuinely separate repository that is *not* a submodule (never vendored by `fetch` at all) fails fast with a clear message naming the missing package, instead of a confusing low-level build error.

## `poc <name>`: check the candidates

```sh
uv run intrpt poc <name>                 # free checks, all candidates
uv run intrpt poc <name> --id some_id
uv run intrpt poc <name> --validate      # plus independent validation (about $0.3-1 per candidate)
uv run intrpt poc <name> --validate --model opus
```

Free checks: rerun on a clean copy; rerun on upstream HEAD and list later commits on the files involved (GitHub targets); warnings for privileged-role pranks and huge time jumps; value flows (who gains or loses native coin and ERC20, raw units, informational only; rebasing and fee-on-transfer tokens may be missed).

With `--validate` a separate model session (the same `--model`, default `sonnet`) sees the hypothesis, the broken condition and the trace of the first test, **not** its code, and writes its own attack. If it passes on a clean copy, a judge model (shared by all four ecosystems) must then confirm the attack actually demonstrates the hypothesis's harm and not just an unrelated way to flip the condition; only then does the status become **verified**. Verified is not certain. A saved `.independent.t.sol` from before the judge existed has no matching marker file and comes back as `candidate` with a note to rerun `--validate`, instead of being silently called verified again.

Files in `poc/`: `<id>.t.sol`, `<id>.independent.t.sol` (+ `<id>.independent.judged` once the judge has seen it), `<id>.md` (report draft), `<id>.json` (status).

## `scan <reference>`

`fetch`, then `audit`, then `poc`. Stops before spending quota if the code does not compile. Accepts `--commit`, `--note`, `--model`, `--hypotheses`, `--attempts`, `--validate`.

## `status`, `usage`, `rm` and `purge`

`status`: one line per target in `work/` with state and next command. `usage --hours 24`: LLM calls, tokens and cost. `rm <name>`: delete a target (everything under `work/<name>`, plus any of its containers still around after a crash). `rm --all`: delete every target folder in `work/` the same way and remove every intrpt container, also those with no target (e.g. left by a killed test run; a test run still going loses its containers), including those left without `target.json` by an interrupted `fetch` (which `status` does not list); a target with a `fetch`, `audit` or `poc` running is skipped. `purge`: remove every intrpt sandbox Docker image and the compiler-download volume. That is the shared environment itself (rebuilt/redownloaded on next use), not any target's data; does not touch `work/`. `--yes` skips the confirmation.

## Choosing the LLM backend

`--llm <name>` (before the command) or `INTRPT_LLM`.

| Value | Uses | Credentials | Isolation | Cost cap |
|---|---|---|---|---|
| `claude` (default) | `claude -p` | Claude Code login | no tools, MCP, hooks or CLAUDE.md | USD |
| `anthropic` | Anthropic API (`intrpt[api]`; from a clone `uv sync --extra api`) | `ANTHROPIC_API_KEY` or `ant auth login` | completion only | USD |
| `openai` | Chat Completions (`OPENAI_BASE_URL` for compatible servers) | `OPENAI_API_KEY` | completion only | calls |
| `gemini` | `generateContent` | `GEMINI_API_KEY` / `GOOGLE_API_KEY` | completion only | calls |
| `deepseek` | Chat Completions (`DEEPSEEK_BASE_URL` to override) | `DEEPSEEK_API_KEY` | completion only | calls |
| `codex` | `codex exec` | Codex login | **agent with tools**, read-only sandbox, empty folder | calls |
| `agy` | `agy -p` | Antigravity login | **agent with tools**, `--sandbox --mode plan`, empty folder | calls |

`deepseek` has not yet been run against the real service with a valid key: treat it as experimental.

Gemini's safety filter can block audit requests (they ask for attack code), even legitimate ones; if it does, use another model or backend.

**Cost cap:** `USD` means intrpt knows what a call costs and stops at `INTRPT_MAX_USD`: `claude` reports it, and for `anthropic` it is computed from a price table that covers only `claude-sonnet-5-5`, `claude-opus-5-5` and `claude-haiku-5-5`. `calls` means no cost is known and the run stops at `INTRPT_MAX_CALLS` (default 300); the same applies to `anthropic` with any other model id.

`openai`, `gemini` and `deepseek` require `--model <id>`. Keys are read from the environment only and never saved or logged. The repository text is untrusted (prompt injection): `codex` and `agy` can read your disk, so use them only on code you accept to expose. Detection quality was measured only with Claude.

## Sandbox

Build and dependency installation run in a container **with** network (no target code executes there). Tests run in a container **without** network. Both: read-only root, no capabilities, non-root user, memory/CPU/process limits, only the working copy mounted. The image (`src/intrpt/evm/Dockerfile`) is built on first use; downloaded compilers are kept in the `intrpt-svm` Docker volume.

`INTRPT_NO_SANDBOX=1` runs `forge` on the host with no isolation: only for code you wrote. It needs Foundry 1.10.1 installed.

Solana/Anchor uses its own image (`src/intrpt/solana/Dockerfile`) with the same split: `cargo vendor` has network, `cargo build-sbf` and every generated test run without it. A generated test additionally runs in two separate containers, one with a writable `target/` to compile, one fully read-only to execute.

Aptos and Sui each use their own image (`src/intrpt/aptos/Dockerfile`, `src/intrpt/sui/Dockerfile`), the respective CLI as a release binary pinned by version/tag and sha256 per architecture: vendoring dependencies has network, the compile and test commands run without it.

## Files

```
work/<name>/
  target.json          reference, kind, pinned commit, project root, notes
  spend.json           LLM spend in USD
  repo/                snapshot of the code
  audit/               hypotheses.json, audit.md, audit.json
  poc/                 <id>.t.sol, <id>.independent.t.sol, <id>.md, <id>.json
```

Temporary copies are made in `work/.tmp/` and removed afterwards. Delete the folder to remove a target. To rerun a PoC use `intrpt poc <name> --id <id>`: **do not run `forge test` by hand inside `repo/`**.

## Judging a candidate

1. Is the cause in the code, and is the impact real at realistic amounts?
2. Is the behaviour documented or a known issue?
3. Are attacker and victims unprivileged, and does `setUp` deploy the protocol the way it really is?

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `INTRPT_LLM` | `claude` | LLM backend. |
| `INTRPT_MAX_USD` | `10` | Spend cap per audit or poc (`claude`, `anthropic`). |
| `INTRPT_MAX_CALLS` | `300` | Call cap where cost is unknown. |
| `INTRPT_EFFORT` | backend default | `low` to `max`. |
| `INTRPT_MAX_HYPOTHESES` | `12` | Hypotheses per audit when `--hypotheses` is 0. |
| `INTRPT_ATTACK_ATTEMPTS` | `8` | Model answers per hypothesis. |
| `INTRPT_HOME` | `work/` (clone), `~/.intrpt/work/` (PyPI) | Data folder. Must be a folder Docker can mount. |
| `INTRPT_USAGE_LOG` | `~/.cache/intrpt/llm-usage.jsonl` | Usage log. |
| `--turns`, `INTRPT_AUDIT_TURNS`, `INTRPT_MAX_IDEAS` | | Old names (up to 1.0.0) of `--attempts`, `INTRPT_ATTACK_ATTEMPTS`, `INTRPT_MAX_HYPOTHESES`: still accepted. |
| `INTRPT_NO_SESSIONS` | unset (conversations on) | Set to `1` for one `claude` call at a time, no conversations. |
| `INTRPT_NO_SANDBOX` | unset (sandbox on) | Set to `1` to run on the host, unprotected. |
| `INTRPT_DEBUG_DIR` | | Save raw `claude` output. |

## Common problems

| Message | What to do |
|---|---|
| `the Docker daemon is not running` | Start Docker / OrbStack / Colima. |
| `is not verified on Sourcify` | Fetch the GitHub repository or the local sources. |
| `forge build fails` | Missing dependency; add it to the project and fetch again. |
| `quota exhausted` | Retry later or switch backend: `audit` resumes from the saved plan. |
| `call cap reached` | Raise `INTRPT_MAX_CALLS` or lower `--hypotheses`. |
| `fork_or_bytecode_files` | The project's tests fork a chain: attacks must deploy from scratch. |
| `<program>: build fails` (Solana/Anchor) | A real compile error in the project, an Anchor-version API change the project itself hasn't migrated (e.g. `CpiContext::new` wanting `AccountInfo` not `Pubkey`, pre-1.0), the single release 1.1.1 without its own `Cargo.lock`,, or Anchor 0.25 and earlier resolving a `getrandom` too old for the sandbox's Rust toolchain (not fixable by retrying; see the Solana/Anchor section for the versions confirmed to work): read the message, it names the actual cause. |
