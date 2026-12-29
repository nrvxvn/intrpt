# vault (Anchor)

Each user can `initialize` their own vault (a PDA seeded by `[b"vault", <their pubkey>]`) and deposit SOL into it.
Anyone may deposit into any vault. Only that vault's authority may withdraw from it.
