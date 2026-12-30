# intrpt

![intrpt: smart contract security scanner](https://raw.githubusercontent.com/nrvxvn/intrpt/main/docs/banner.png)

[![Release](https://img.shields.io/github/v/release/nrvxvn/intrpt)](https://github.com/nrvxvn/intrpt/releases)
[![PyPI](https://img.shields.io/pypi/v/intrpt)](https://pypi.org/project/intrpt/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/nrvxvn/intrpt/blob/main/LICENSE)

> **intrpt**, pronounced *"interrupt"*: it interrupts your contract before an attacker does.

A CLI security scanner for smart contracts, across four ecosystems: **EVM** (Solidity/Vyper, Foundry), **Solana/Anchor** (Rust), **Aptos Move** and **Sui Move**.

Point it at a contract (local code, a GitHub URL, a deployed address) and a model proposes attacks, intrpt writes and runs each one as a real, sandboxed test, and you get **candidate** vulnerabilities with a proof of concept to review. Never a bare LLM opinion: always a test that actually ran, in an isolated container, and either broke an invariant or didn't.

https://github.com/user-attachments/assets/07e46e25-9a02-447b-b5ea-4945bd3cc99d

```
intrpt fetch <reference>  →  intrpt audit <name>  →  intrpt poc <name>
intrpt scan <reference>      runs all three
```

## Table of contents

- [Why a test, not just an opinion](#why-a-test-not-just-an-opinion)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Commands and flags](#commands-and-flags)
- [What is supported](#what-is-supported)
- [Choosing the LLM backend](#choosing-the-llm-backend)
- [Security model](#security-model)
- [Project layout](#project-layout)
- [Environment variables](#environment-variables)
- [Limits](#limits)
- [Troubleshooting](#troubleshooting)

## Why a test, not just an opinion

Asking a model "is this contract vulnerable?" gets you guesses with no way to tell a real bug from a hallucinated one. intrpt instead makes the model commit to a falsifiable claim ("this specific sequence of calls breaks this specific invariant") and then **runs it**: a passing test is evidence that the sequence does what was claimed (a candidate, still to be judged), a failing one is a discarded hypothesis, not a finding to argue about.

Every ecosystem gets its own sandboxed harness (Foundry for EVM, a privilege-separated Rust/LiteSVM harness for Solana/Anchor, a Move harness for Aptos and Sui), so "the attack worked" always means a real compiler and a real runtime agreed, not that the model said so.

## How it works

`intrpt scan <reference>` runs the full pipeline. Each stage writes files you can read and re-run independently.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"background": "#000000", "primaryColor": "#000000", "primaryTextColor": "#ffffff", "primaryBorderColor": "#ffffff", "lineColor": "#ffffff", "secondaryColor": "#000000", "tertiaryColor": "#000000", "clusterBkg": "#000000", "clusterBorder": "#ffffff", "fontFamily": "ui-sans-serif, system-ui", "edgeLabelBackground": "#000000"}, "flowchart": {"curve": "linear", "htmlLabels": true}}}%%
flowchart LR
    F["fetch<br/><small>get the code</small>"] -->|compiles| A["audit<br/><small>model plans<br/>attacks</small>"]
    F -->|fails| X(["stop<br/><small>no LLM cost</small>"])
    A --> T{"breaks twice,<br/>real harm?"}
    T -->|no| N(["discarded"])
    A -.->|"rerun with --replan<br/>for new hypotheses"| A
    T -->|yes| C(["candidate"])
    C --> P["poc<br/><small>recheck on a<br/>clean copy</small>"]
    P --> Q{"--validate?"}
    Q -->|no| R(["report<br/>(still candidate)"])
    Q -->|yes| I{"2nd model<br/>+ judge agree?"}
    I -->|no| R
    I -->|yes| V(["VERIFIED<br/>(report + 2nd proof)"])

    classDef flat fill:#000000,stroke:#ffffff,stroke-width:1.5px,color:#ffffff,rx:0,ry:0
    classDef outcome fill:#000000,stroke:#ff2fe0,stroke-width:2px,color:#ffffff,rx:0,ry:0
    class F,A,T,P,Q,I flat
    class X,N,C,R,V outcome
```

A **candidate** is not certainty, and **verified** isn't either: it means two independent attempts and a judge model agreed, nothing more. Read the code yourself before acting on a result. Full step-by-step diagram: [`docs/FLOW.md`](https://github.com/nrvxvn/intrpt/blob/main/docs/FLOW.md).

## Quick start

You need [`uv`](https://docs.astral.sh/uv/) (it brings Python 3.12), `git`, Docker (or OrbStack/Colima) **running**, and the `claude` CLI logged in (or an API backend, see `--llm`).

```sh
git clone https://github.com/nrvxvn/intrpt && cd intrpt
uv sync                                   # for --llm anthropic: uv sync --extra api
uv run intrpt scan path/to/your/project   # or a single .sol / .vy file
```

The first run builds the sandbox image (a few minutes). After `uv tool install --editable .`, plain `intrpt` works from any folder.

Without a clone: `uv tool install intrpt` (or `pip install intrpt`; for `--llm anthropic`, `"intrpt[api]"`), then plain `intrpt scan ...`.

Other references:

```sh
uv run intrpt scan https://github.com/org/repo
uv run intrpt scan https://github.com/org/repo/tree/main/packages/core   # subfolder, e.g. one Anchor program in a monorepo
uv run intrpt scan ethereum:0x...                                        # or base:, arbitrum:, a numeric chain id
uv run intrpt scan https://basescan.org/address/0x...
```

## Commands and flags

Data lives in `<repo>/work/<name>/` from a clone, `~/.intrpt/work/<name>/` when installed from PyPI: `fetch` picks `<name>` from the reference, every other command takes it as an argument.

### `fetch <reference>`: get the code (no LLM cost)

| Reference | Example |
|---|---|
| Local project folder | `./my-protocol` |
| Single contract (plus its relative imports) | `./Vault.sol`, `./pool.vy` |
| GitHub repository, branch, folder or file | `https://github.com/org/repo/tree/main/packages/core` |
| Deployed contract | `ethereum:0x…`, `base:0x…`, `42161:0x…` |
| Block explorer URL | `https://arbiscan.io/address/0x…` |

| Flag | Meaning |
|---|---|
| `--commit <sha>` | GitHub only: pin a commit (default HEAD). |
| `--note <file>` | Scope, rules or known issues, given to the model as data: known issues aren't reported again. |

Named chains: `ethereum`, `optimism`, `bsc`, `gnosis`, `polygon`, `sonic`, `zksync`, `mantle`, `base`, `arbitrum`, `celo`, `avalanche`, `linea`, `berachain`, `blast`, `scroll`, `sepolia`. Any other EVM chain: use its numeric id. Deployed contracts come only from [Sourcify](https://sourcify.dev); a contract verified only on a block explorer is refused, so fetch its GitHub repo instead. Proxies are followed to their implementation.

### `audit <name>`: plan and run attacks

```sh
uv run intrpt audit <name>
uv run intrpt audit <name> --hypotheses 6   # fewer hypotheses, cheaper
uv run intrpt audit <name> --replan         # discard the saved plan, make a new one steered away from it
uv run intrpt audit <name> --model opus
uv run intrpt audit <name> --attempts 12       # let each hypothesis try longer before giving up
```

| Flag | Meaning |
|---|---|
| `--hypotheses <n>` | How many attack hypotheses to try (`0` = `INTRPT_MAX_HYPOTHESES`, default 12). |
| `--replan` | Plan again instead of reusing `audit/hypotheses.json`; the new plan is told which root causes were already tried. |
| `--model <name>` | Claude alias (`sonnet`/`opus`/`haiku`) or a provider model id. Required with `openai`/`gemini`/`deepseek`. |
| `--attempts <n>` | Attack attempts per hypothesis before giving up (`0` = `INTRPT_ATTACK_ATTEMPTS`, default 8). Each attempt is one read-the-code or write/fix-the-test step. |

Edit `hypotheses.json` by hand and rerun to reuse your edits. Per-hypothesis results: `candidate`, `dismissed` (passed but judged not a bug), `no_hit`, `unconfirmed`, `error`, `stopped`.

### `poc <name>`: check the candidates

```sh
uv run intrpt poc <name>                 # free checks, all candidates
uv run intrpt poc <name> --id some_id
uv run intrpt poc <name> --validate      # + independent validation, ~$0.3–1 per candidate
```

| Flag | Meaning |
|---|---|
| `--id <id>` | Only this candidate (default: all). |
| `--validate` | Independent check: a separate model session (same `--model`, default `sonnet`) writes its own test around the same condition, then a judge model confirms the harm. |

Free checks: rerun on a clean copy; rerun on upstream HEAD and list later commits touching the files involved (GitHub targets); warnings for privileged-role pranks and huge time jumps; value flows (who gains/loses native coin and ERC20, raw units, informational only, EVM only).

### `scan <reference>`: the whole pipeline

```sh
uv run intrpt scan <reference> --commit <sha> --note <file> --model opus --hypotheses 8 --attempts 10 --validate
```

`fetch`, then `audit`, then `poc`. Stops before spending any quota if the code doesn't compile. Accepts every flag above.

### Everything else

| Command | What it does |
|---|---|
| `status` | One line per target in `work/`: state, next command. |
| `usage --hours <n>` | LLM calls, tokens and cost over the window (default 24h). |
| `rm <name>` | Delete a target: everything under `work/<name>`, plus any of its containers still around after a crash. |
| `rm --all` | Delete every target in `work/` and remove every intrpt container (targets with a run in progress are skipped). |
| `purge` | Remove every intrpt sandbox Docker image and the compiler-download volume: the shared environment, not any target's data. Rebuilt/redownloaded on next use. |

Both `rm` and `purge` take `--yes` to skip the confirmation prompt.

## What is supported

- **Languages:** Solidity and Vyper (0.3, 0.4), full flow (fetch → audit → poc).
- **Projects:** Foundry; Hardhat/Truffle and loose files get a generated `foundry.toml`; npm dependencies are installed without running install scripts.
- **Deployed contracts:** any EVM chain whose contract is verified on [Sourcify](https://sourcify.dev); proxies are followed to their implementation.
- **Solana/Anchor:** full flow (fetch → audit → poc), a privilege-separated Rust/LiteSVM harness. SPL token mints, associated token accounts and balances are supported (legacy SPL Token only, not Token-2022). `audit` was live-verified on the bundled fixtures (native SOL and SPL token), not yet on a real third-party program. `fetch`/`file_index` were checked against two real public Anchor repos: a multi-file, multi-instruction one (Anchor 1.2.1) fetched, built and parsed correctly; an older one (Anchor 0.24.2) failed to build against the sandbox's pinned Rust toolchain.
- **Aptos Move:** full flow (fetch → audit → poc); cross-package monorepos (a package depending on a sibling via `local = "..."`) are resolved, validated against a real monorepo (`aave/aptos-aave-v3`) for compile/address resolution, and end to end (audit + `poc --validate`) on a dedicated two-package fixture. `audit` otherwise live-verified only on the bundled fixtures.
- **Sui Move:** full flow (fetch → audit → poc), tried so far only on a small, synthetic vault fixture.

## Choosing the LLM backend

`--llm <name>` (before the command) or `INTRPT_LLM`.

| Value | Uses | Credentials | Isolation | Cost cap |
|---|---|---|---|---|
| `claude` (default) | `claude -p` | [Claude Code](https://claude.com/claude-code) login | no tools, MCP, hooks or CLAUDE.md | USD |
| `anthropic` | Anthropic API (`intrpt[api]`; from a clone `uv sync --extra api`) | `ANTHROPIC_API_KEY` or `ant auth login` | completion only | USD |
| `openai` | Chat Completions (`OPENAI_BASE_URL` for compatible servers) | `OPENAI_API_KEY` | completion only | calls |
| `gemini` | `generateContent` | `GEMINI_API_KEY` / `GOOGLE_API_KEY` | completion only | calls |
| `deepseek` | Chat Completions (`DEEPSEEK_BASE_URL` to override) | `DEEPSEEK_API_KEY` | completion only | calls |
| `codex` | `codex exec` | Codex login | **agent with tools**, read-only sandbox, empty folder | calls |
| `agy` | `agy -p` | Antigravity login | **agent with tools**, `--sandbox --mode plan`, empty folder | calls |

`deepseek` has not yet been run against the real service with a valid key: treat it as experimental.

Gemini's safety filter can block audit requests (they ask for attack code), even legitimate ones; if it does, use another model or backend.

**Cost cap:** `USD` means intrpt knows what a call costs and stops at `INTRPT_MAX_USD`: `claude` reports it, and for `anthropic` it is computed from a price table that covers only `claude-sonnet-5-5`, `claude-opus-5-5` and `claude-haiku-5-5`. `calls` means no cost is known and the run stops at `INTRPT_MAX_CALLS` (default 300); the same applies to `anthropic` with any other model id.

`openai`, `gemini` and `deepseek` require `--model <id>`. Keys are read from the environment only, never saved or logged. The repository text is untrusted (prompt injection): `codex` and `agy` can read your disk, so use them only on code you accept to expose. Detection quality was measured only with Claude.

## Security model

The analysed code is **untrusted**. It is compiled and executed only inside throwaway Docker containers:

- Read-only root filesystem, no capabilities, non-root user, memory/CPU/process limits.
- Only one temporary copy of the code is mounted. Never your original, never the host filesystem.
- **Two network phases**: build/install (`forge build`, `cargo vendor`, `npm install --ignore-scripts`, the pinned compiler installs) has network; every actual test run has **none**.
- intrpt and your LLM credentials stay on the host: never mounted, never passed into the container.
- The model that reads the code has no tools, except `codex`/`agy`, which are full coding agents: opt-in, and warned about on every run.
- A cloned or copied repo can ship a malicious symlink pointing outside itself; it's stripped right after the snapshot lands on disk, before anything else reads the tree.
- Generated test files are scanned for smuggled attributes, scripts, or privilege-escalation attempts before they're ever compiled or run.

## Project layout

```
src/intrpt/        the CLI and all ecosystem logic (knowledge/ inside it: the hand-curated checklist of vulnerability
                   classes, rendered into the EVM prompt)
tests/             pytest suite + the fixtures (planted-bug/fixed pairs) used as negative controls
work/              gitignored; everything fetch/audit/poc write, one folder per target
docs/              USAGE.md, the full command reference
```

```
work/<name>/
  target.json      reference, kind, pinned commit, project root, notes
  spend.json       LLM spend in USD
  repo/            snapshot of the code
  audit/           hypotheses.json, audit.md, audit.json
  poc/             <id>.t.sol, <id>.independent.t.sol, <id>.md, <id>.json
```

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
| `INTRPT_NO_SESSIONS` | unset (conversations on) | Set to `1` for one `claude` call at a time, no conversations. |
| `INTRPT_NO_SANDBOX` | unset (sandbox on) | Set to `1` to run on the host, unprotected: only for code you wrote. |
| `INTRPT_DEBUG_DIR` | | Save raw `claude` output. |

## Limits

- **Verified is not certain.** Read the code: the behaviour may be intended or already known.
- No mainnet fork: the tests deploy the contracts from scratch, so bugs that depend on live state or external liquidity are hard to find.
- **Cost:** with Claude about $3–5 of quota per average repository, capped by `INTRPT_MAX_USD` (default 10) for each `audit` and each `poc` run separately: `scan --validate` can spend up to twice that.
- Detection quality was measured only with Claude.

## Troubleshooting

| Message | What to do |
|---|---|
| `the Docker daemon is not running` | Start Docker / OrbStack / Colima. |
| `is not verified on Sourcify` | Fetch the GitHub repository or the local sources. |
| `forge build fails` | Missing dependency; add it to the project and fetch again. |
| `quota exhausted` | Retry later or switch backend: `audit` resumes from the saved plan. |
| `call cap reached` | Raise `INTRPT_MAX_CALLS` or lower `--hypotheses`. |
| `<program>: build fails` (Solana/Anchor) | A real compile error, an Anchor-version API change the project hasn't migrated, or an Anchor release too old for the sandbox's Rust toolchain. The message names the actual cause. |

Full command reference: `docs/USAGE.md`.

## License

[MIT](https://github.com/nrvxvn/intrpt/blob/main/LICENSE)
