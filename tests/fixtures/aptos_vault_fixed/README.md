# vault (Aptos Move)

A single shared vault, initialized once at `vault_addr`, holding `AptosCoin`. Anyone may `deposit` into it. Only
the vault's owner (the account that called `init`) may `withdraw` from it.
