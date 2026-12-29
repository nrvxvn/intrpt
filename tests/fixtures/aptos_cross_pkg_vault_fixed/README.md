# cross-package vault, fixed (Aptos Move, two packages)

Same as `aptos_cross_pkg_vault`, but `oracle::set_price` now checks the caller is the oracle's own admin. An
attacker can no longer move the price at all, so `pool::emergency_withdraw`'s gate never opens for them.
