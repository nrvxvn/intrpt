use anchor_lang::prelude::*;
use anchor_spl::token::{self, Mint, Token, TokenAccount, Transfer};

declare_id!("TknVau1tFg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg4");

#[program]
pub mod token_vault {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        ctx.accounts.vault.mint = ctx.accounts.mint.key();
        ctx.accounts.vault.token_account = ctx.accounts.vault_token_account.key();
        Ok(())
    }

    pub fn open_position(_ctx: Context<OpenPosition>) -> Result<()> {
        Ok(())
    }

    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        let accounts = Transfer {
            from: ctx.accounts.user_token_account.to_account_info(),
            to: ctx.accounts.vault_token_account.to_account_info(),
            authority: ctx.accounts.depositor.to_account_info(),
        };
        token::transfer(CpiContext::new(ctx.accounts.token_program.key(), accounts), amount)?;
        ctx.accounts.position.amount += amount;
        Ok(())
    }

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        require!(amount <= ctx.accounts.position.amount, VaultError::InsufficientFunds);
        ctx.accounts.position.amount -= amount;
        let mint_key = ctx.accounts.vault.mint;
        let seeds: &[&[u8]] = &[b"vault", mint_key.as_ref(), &[ctx.bumps.vault]];
        let accounts = Transfer {
            from: ctx.accounts.vault_token_account.to_account_info(),
            to: ctx.accounts.user_token_account.to_account_info(),
            authority: ctx.accounts.vault.to_account_info(),
        };
        token::transfer(CpiContext::new_with_signer(ctx.accounts.token_program.key(), accounts, &[seeds]), amount)
    }
}

#[account]
pub struct Vault {
    pub mint: Pubkey,
    pub token_account: Pubkey,
}

/// Tracks one depositor's own claim on the vault: seeded by `(vault, owner)`, so a withdrawer can only ever reach
/// the position derived from their own pubkey.
#[account]
pub struct Position {
    pub amount: u64,
}

#[error_code]
pub enum VaultError {
    #[msg("not enough funds in this position")]
    InsufficientFunds,
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(init, payer = admin, space = 8 + 32 + 32, seeds = [b"vault", mint.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    pub mint: Account<'info, Mint>,
    #[account(init, payer = admin, seeds = [b"vault_token", mint.key().as_ref()], bump, token::mint = mint, token::authority = vault)]
    pub vault_token_account: Account<'info, TokenAccount>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct OpenPosition<'info> {
    #[account(init, payer = owner, space = 8 + 8, seeds = [b"position", vault.key().as_ref(), owner.key().as_ref()], bump)]
    pub position: Account<'info, Position>,
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub owner: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    pub vault: Account<'info, Vault>,
    #[account(mut, seeds = [b"position", vault.key().as_ref(), depositor.key().as_ref()], bump)]
    pub position: Account<'info, Position>,
    #[account(mut, address = vault.token_account)]
    pub vault_token_account: Account<'info, TokenAccount>,
    #[account(mut)]
    pub user_token_account: Account<'info, TokenAccount>,
    pub depositor: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(seeds = [b"vault", vault.mint.as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    #[account(mut, seeds = [b"position", vault.key().as_ref(), withdrawer.key().as_ref()], bump)]
    pub position: Account<'info, Position>,
    #[account(mut, address = vault.token_account)]
    pub vault_token_account: Account<'info, TokenAccount>,
    #[account(mut)]
    pub user_token_account: Account<'info, TokenAccount>,
    pub withdrawer: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
