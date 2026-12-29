use anchor_lang::prelude::*;
use anchor_spl::{
    associated_token::AssociatedToken,
    token::{Mint, Token, TokenAccount},
};

declare_id!("End7v75LGbRA9xEkuJkiZNxUQYui7Wm1KMsHGMD3DbES");

#[program]
pub mod fundraiser {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        ctx.accounts.fundraiser.maker = ctx.accounts.maker.key();
        Ok(())
    }
}

#[account]
pub struct Fundraiser {
    pub maker: Pubkey,
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(mut)]
    pub maker: Signer<'info>,
    pub mint: Account<'info, Mint>,
    #[account(init, payer = maker, space = 8 + 32, seeds = [b"fundraiser", maker.key().as_ref()], bump)]
    pub fundraiser: Account<'info, Fundraiser>,
    #[account(init_if_needed, payer = maker, associated_token::mint = mint, associated_token::authority = fundraiser)]
    pub vault: Account<'info, TokenAccount>,
    pub system_program: Program<'info, System>,
    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
}
