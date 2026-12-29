# token_vault (Anchor, SPL token)

`initialize` sets up a vault for one SPL mint, with its own token account (a PDA the vault itself controls).
`open_position` lets a user open their own position in a vault. `deposit` moves tokens from the caller's own token
account into the vault's and credits their position. `withdraw` lets a user take out, to their own token account,
only what their own position holds.
