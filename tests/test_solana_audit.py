"""No Docker, no model: file_index parsing, program_id/crate_name, and one fully stubbed plan -> attack -> triage pass."""

import re
from pathlib import Path

import pytest

from intrpt import solana
from intrpt.solana import audit as solana_audit, poc as solana_poc
from intrpt.models import Hypothesis

FIXTURES = Path(__file__).parent / "fixtures"


def test_prompt_tells_the_model_about_the_second_victim():
    """VICTIMS = 2 is not exposed to the model as data -- the prompt text itself must say so, or the model has no
    reason to ever plan a two-victim scenario or risk index 1. Asserts the exact phrase, not a bare "2" (trivially
    present in unrelated text), so a future edit that drops the mention fails loudly."""
    mark = f"exactly {solana_audit.VICTIMS} funded victims"
    assert mark in solana_audit.PROMPT
    assert mark in solana_poc.INDEP_PROMPT


def test_crate_name_and_program_id_on_the_vault_fixture():
    crate = FIXTURES / "solana_vault" / "programs" / "vault"
    assert solana.crate_name(crate) == "vault"
    assert solana.program_id(crate) == "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS"


def test_program_id_rejects_zero_or_conflicting_declare_id(tmp_path):
    crate = tmp_path / "crate"
    (crate / "src").mkdir(parents=True)
    (crate / "Cargo.toml").write_text('[package]\nname = "x"\n')
    with pytest.raises(solana.GeneratedCodeError):
        solana.program_id(crate)
    (crate / "src" / "a.rs").write_text('declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");')
    (crate / "src" / "b.rs").write_text('declare_id!("11111111111111111111111111111111");')
    with pytest.raises(solana.GeneratedCodeError):
        solana.program_id(crate)


def test_file_index_on_a_single_crate_repo(tmp_path):
    """Cargo.toml at the repo root (no programs/<name>/ layout): every file under src/, however deep, must map to
    the same crate so instructions and their Accounts struct (defined in a different file) are still matched."""
    root = tmp_path / "repo"
    (root / "src" / "instructions").mkdir(parents=True)
    (root / "Cargo.toml").write_text('[package]\nname = "vault"\n')
    (root / "src" / "lib.rs").write_text("""
pub mod instructions;
use instructions::*;
declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod vault {
    use super::*;
    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        Ok(())
    }
}
""")
    (root / "src" / "instructions" / "mod.rs").write_text("""
#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
}
""")
    idx = solana_audit.file_index(root, root)
    assert "initialize() accounts<Initialize>: authority:Signer<'info>" in idx


def test_file_index_covers_a_multi_file_layout(tmp_path):
    """A file with no instruction and no declare_id (a shared context file) must still be listed, not silently
    dropped; an Accounts struct defined in a different file than its instruction must still be found."""
    root = tmp_path / "repo"
    (root / "programs" / "vault" / "src").mkdir(parents=True)
    (root / "programs" / "vault" / "src" / "lib.rs").write_text("""
use anchor_lang::prelude::*;
pub mod context;
use context::*;
declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod vault {
    use super::*;
    pub fn initialize(ctx: Context<Initialize>, amount: u64) -> Result<()> {
        Ok(())
    }
}
""")
    (root / "programs" / "vault" / "src" / "context.rs").write_text("""
use anchor_lang::prelude::*;

#[derive(Accounts)]
#[instruction(amount: u64)]
pub struct Initialize<'info> {
    #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: Account<'info, u8>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}
""")
    idx = solana_audit.file_index(root, root)
    assert "context.rs" in idx  # listed even though it declares no instruction and no declare_id
    assert "initialize(amount: u64) accounts<Initialize>: vault:Account<'info, u8>, authority:Signer<'info>, system_program:Program<'info, System>" in idx


def test_file_index_handles_generic_functions_and_multiple_lifetimes(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "lib.rs").write_text("""
#[program]
pub mod amm {
    use super::*;
    pub fn swap<'info>(_ctx: Context<'_, '_, '_, 'info, Swap<'info>>, amount: u64) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Swap<'info> {
    #[account(mut)]
    pub pool: Account<'info, u8>,
}
""")
    idx = solana_audit.file_index(root, root)
    assert "swap(amount: u64) accounts<Swap>: pool:Account<'info, u8>" in idx


def test_plan_attack_triage_offline(tmp_path, monkeypatch):
    """One full pass with ask/_prepare/run_single stubbed: would have caught the str.format KeyError regression
    for free, since it exercises every template with real Hypothesis/parts data and no network or Docker."""
    repo = tmp_path / "repo"
    repo.mkdir()

    def fake_prepare(repo, workdir):
        root = workdir / "root"
        root.mkdir(parents=True, exist_ok=True)
        (root / "lib.rs").write_text('declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");')
        return root, [("vault", "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS", root / "vault.so")]

    plan_calls = []

    def fake_ask(prompt, schema, model=None, session=None):
        if schema is solana_audit.PLAN_SCHEMA:
            plan_calls.append(prompt)
            return {"action": "plan", "note": "done", "hypotheses": [{"id": "h1", "title": "t", "idea": "i"}]}
        if schema is solana_audit.SCHEMA:
            return {"action": "test", "note": "try it", "state": "pub struct S {}", "setup": "S {}", "attack": "", "condition": "true"}
        return {"triage": "real_bug", "rationale": "attacker drains the vault", "impact": "attacker drains the vault", "intended_by_design": False, "severity": "critical"}

    run_calls = []

    def fake_run_single(runner_dir, programs, parts, name, victims=1):
        run_calls.append(name)
        if len(run_calls) == 1:  # fails first, so attack() renders LAST (with the trace) for the second turn
            return False, "condition still true after the attack", "INTRPT_EVENT: [attack] attacker -> ok=false", True
        return True, "", "INTRPT_EVENT: [attack] attacker -> ok=true", True

    monkeypatch.setattr(solana_audit, "_prepare", fake_prepare)
    monkeypatch.setattr(solana_audit, "ask", fake_ask)
    monkeypatch.setattr(solana_audit.solana_harness, "run_single", fake_run_single)
    monkeypatch.setattr(solana_audit, "triage_files", lambda root, budget=0, parts=None: "(stub)")

    results = solana_audit.run(repo, tmp_path / "run", "stub-model", k=1)
    assert plan_calls, "plan() must have run"
    assert run_calls == ["h1_1", "h1_2", "confirm_1"], "the first failing test must be followed by a second, then confirmed"
    assert len(results) == 1
    assert results[0]["status"] == "candidate"
    assert results[0]["severity"] == "critical"


def test_run_raises_when_prepare_fails(tmp_path, monkeypatch):
    """A build failure must surface as an error the CLI reports, not a fake '0 candidates' audit result that could
    overwrite a previous good audit.json."""

    def fake_prepare(repo, workdir):
        raise RuntimeError("build of vault failed: some compile error")

    monkeypatch.setattr(solana_audit, "_prepare", fake_prepare)
    with pytest.raises(RuntimeError, match="some compile error"):
        solana_audit.run(tmp_path / "repo", tmp_path / "run", "stub-model", k=1)


def _vault_with_wrapper_and_filler(root: Path) -> None:
    """lib.rs is a thin wrapper (the real logic lives in instructions/withdraw.rs); state.rs holds the account type
    Withdraw's own field references. Three filler files sort first alphabetically and are large enough that nothing
    fits whole, forcing triage_files into its over-budget fallback."""
    src = root / "programs" / "vault" / "src"
    (src / "instructions").mkdir(parents=True)
    (src / "lib.rs").write_text("""
use anchor_lang::prelude::*;
pub mod instructions;
pub mod state;
use instructions::*;
declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
        instructions::withdraw::handler(ctx)
    }
}
""")
    (src / "instructions" / "withdraw.rs").write_text("""
use anchor_lang::prelude::*;
use crate::state::Vault;

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

pub fn handler(ctx: Context<Withdraw>) -> Result<()> {
    Ok(())
}
""")
    (src / "state.rs").write_text("""
use anchor_lang::prelude::*;

#[account]
pub struct Vault {
    pub authority: Pubkey,
    pub amount: u64,
}
""")
    for name in ["aaa_filler.rs", "bbb_filler.rs", "ccc_filler.rs"]:
        (src / name).write_text("// filler\n" + "x" * 600 + "\n")


def _shown(root: Path, out: str) -> set[str]:
    return set(re.findall(r'<file path="([^"]+)">', out))


def test_triage_files_prioritizes_the_candidates_own_instruction_when_over_budget(tmp_path):
    root = tmp_path / "repo"
    _vault_with_wrapper_and_filler(root)
    parts = {"setup": 'ix(program, "withdraw", vec![], vec![])', "attack": ""}
    out = solana_audit.triage_files(root, budget=700, parts=parts)  # small enough that the priority files alone leave no room for a filler
    shown = _shown(root, out)
    assert "too large to show whole" in out
    assert "programs/vault/src/instructions/withdraw.rs" in shown  # has the Accounts struct the thin wrapper's Context names
    assert "programs/vault/src/state.rs" in shown  # Vault, the type Withdraw's own `vault` field references
    assert "programs/vault/src/aaa_filler.rs" not in shown  # sorts first but isn't relevant: priority files win the budget
    assert "Omitted:" in out and "aaa_filler.rs" in out  # still named, not silently dropped


def test_triage_files_falls_back_to_the_old_order_without_a_recognizable_ix_call(tmp_path):
    root = tmp_path / "repo"
    _vault_with_wrapper_and_filler(root)
    rs = sorted(p for p in root.rglob("*.rs"))
    assert solana_audit._priority_source_files(root, rs, None) == []  # no candidate instructions named: nothing to prioritize
    out = solana_audit.triage_files(root, budget=700, parts=None)
    shown = _shown(root, out)
    assert "too large to show whole" in out
    assert "programs/vault/src/lib.rs" in shown  # still picked: it declares the program id


def test_triage_files_finds_a_handler_defined_in_a_different_file_than_the_accounts_struct(tmp_path):
    """The Accounts struct can sit in its own file (accounts.rs) while the handler lives elsewhere
    (instructions/withdraw.rs): both must be found, since a thin wrapper's Context type is the only link between them."""
    root = tmp_path / "repo"
    src = root / "programs" / "vault" / "src"
    (src / "instructions").mkdir(parents=True)
    (src / "lib.rs").write_text("""
use anchor_lang::prelude::*;
pub mod instructions;
pub mod accounts;
declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
        instructions::withdraw::handler(ctx)
    }
}
use accounts::Withdraw;
""")
    (src / "accounts.rs").write_text("""
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
}
""")
    (src / "instructions" / "withdraw.rs").write_text("""
use anchor_lang::prelude::*;
use crate::accounts::Withdraw;

pub fn handler(ctx: Context<Withdraw>) -> Result<()> {
    Ok(())
}
""")
    for name in ["aaa_filler.rs", "bbb_filler.rs", "ccc_filler.rs"]:
        (src / name).write_text("// filler\n" + "x" * 600 + "\n")

    out = solana_audit.triage_files(root, budget=1200, parts={"setup": 'ix(program, "withdraw", vec![], vec![])', "attack": ""})
    shown = _shown(root, out)
    assert "programs/vault/src/accounts.rs" in shown
    assert "programs/vault/src/instructions/withdraw.rs" in shown


def test_priority_source_files_does_not_leak_a_same_named_state_type_across_crates(tmp_path):
    """Two unrelated crates both happen to name their state struct `State`. Only `vault`'s own instruction is named
    in the candidate's `setup`: `escrow`'s same-named `State` file must not be pulled in just because the type name
    matches textually — it must be scoped to the crate whose instruction actually matched."""
    root = tmp_path / "repo"
    vault_src = root / "programs" / "vault" / "src"
    vault_src.mkdir(parents=True)
    (root / "programs" / "vault" / "Cargo.toml").write_text('[package]\nname = "vault"\n')
    (vault_src / "lib.rs").write_text("""
use anchor_lang::prelude::*;
declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod vault {
    use super::*;
    pub fn unique_withdraw(ctx: Context<Unique>) -> Result<()> { Ok(()) }
}

#[derive(Accounts)]
pub struct Unique<'info> {
    #[account(mut)]
    pub state: Account<'info, State>,
}
""")
    (vault_src / "state.rs").write_text("#[account]\npub struct State { pub vault_marker: u64 }\n")

    escrow_src = root / "programs" / "escrow" / "src"
    escrow_src.mkdir(parents=True)
    (root / "programs" / "escrow" / "Cargo.toml").write_text('[package]\nname = "escrow"\n')
    (escrow_src / "lib.rs").write_text("""
use anchor_lang::prelude::*;
declare_id!("11111111111111111111111111111111111111111112");

#[program]
pub mod escrow {
    use super::*;
    pub fn settle(ctx: Context<Settle>) -> Result<()> { Ok(()) }
}

#[derive(Accounts)]
pub struct Settle<'info> {
    #[account(mut)]
    pub state: Account<'info, State>,
}
""")
    (escrow_src / "state.rs").write_text("#[account]\npub struct State { pub escrow_marker: u64 }\n")

    rs = sorted(p for p in root.rglob("*.rs"))
    priority = solana_audit._priority_source_files(root, rs, {"setup": 'ix(program, "unique_withdraw", vec![], vec![])', "attack": ""})
    assert vault_src / "state.rs" in priority
    assert escrow_src / "state.rs" not in priority


def test_triage_files_skips_a_single_oversized_priority_file_without_breaking_the_rest(tmp_path):
    """A priority file between 1x and 2x budget must not crash or silently empty the output: it's shown if it fits
    under the budget*2 total ceiling, alongside the other priority files."""
    root = tmp_path / "repo"
    _vault_with_wrapper_and_filler(root)
    withdraw = root / "programs" / "vault" / "src" / "instructions" / "withdraw.rs"
    withdraw.write_text(withdraw.read_text() + "x" * 500)  # 848 chars with overhead: between 1x (700) and 2x (1400) the budget below
    out = solana_audit.triage_files(root, budget=700, parts={"setup": 'ix(program, "withdraw", vec![], vec![])', "attack": ""})
    shown = _shown(root, out)
    assert "too large to show whole" in out  # must not raise
    assert "programs/vault/src/instructions/withdraw.rs" in shown  # the oversized-but-under-2x priority file is still shown
    assert "programs/vault/src/lib.rs" in shown
    assert "programs/vault/src/state.rs" in shown
