# cross-package vault (Aptos Move, two packages)

`pool` pins a trusted `oracle` address and a fixed `beneficiary` at `init`. Anyone may call
`emergency_withdraw` (a permissionless keeper sweep -- gas is the only barrier, by design), but the whole reserve
always goes to the pinned beneficiary, never to whoever calls it, once that oracle's price is above 1000 (meant to
be an emergency-only state a trusted keeper pushes into). The bug is entirely in the sibling `oracle` package:
`oracle::set_price` has no access control, so anyone can push the pinned oracle's price above 1000 themselves,
forcing an illegitimate sweep before any real emergency. Neither module alone shows the bug: `pool` only ever reads
a price it never governs, and `oracle` alone has no funds to protect.
