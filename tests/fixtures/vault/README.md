# SimpleVault

Users deposit ETH and receive shares 1:1. Users can withdraw their shares for ETH at any time.

## Rules

- The vault must always be solvent: the ETH balance of the vault is always at least the total number of shares outstanding.
- The sum of all user share balances always equals `totalShares`.
