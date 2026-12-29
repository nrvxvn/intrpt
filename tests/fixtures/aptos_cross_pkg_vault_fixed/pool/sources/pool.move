module pool_addr::pool {
    use aptos_framework::coin::{Self, Coin};
    use aptos_framework::aptos_coin::AptosCoin;
    use oracle_addr::oracle;

    struct Reserve has key { funds: Coin<AptosCoin>, oracle_addr: address, beneficiary: address }

    /// The trusted oracle and the fixed beneficiary are both pinned once, at init, by the pool's own admin.
    public entry fun init(admin: &signer, oracle_addr: address) {
        let a = std::signer::address_of(admin);
        move_to(admin, Reserve { funds: coin::zero<AptosCoin>(), oracle_addr, beneficiary: a });
    }

    public entry fun deposit(from: &signer, pool_addr: address, amount: u64) acquires Reserve {
        let r = borrow_global_mut<Reserve>(pool_addr);
        let c = coin::withdraw<AptosCoin>(from, amount);
        coin::merge(&mut r.funds, c);
    }

    /// Permissionless keeper sweep: anyone may call this once the oracle reports an emergency price spike (gas
    /// cost is the only barrier, by design), but the whole reserve always goes to the pool's own fixed
    /// beneficiary pinned at init -- never to whoever happens to call it. Trusts its pinned oracle completely for
    /// the price itself.
    public entry fun emergency_withdraw(_caller: &signer, pool_addr: address) acquires Reserve {
        let r = borrow_global_mut<Reserve>(pool_addr);
        assert!(oracle::get_price(r.oracle_addr) > 1000, 1);
        let amount = coin::value(&r.funds);
        let c = coin::extract(&mut r.funds, amount);
        coin::deposit(r.beneficiary, c);
    }

    public fun reserve_balance(pool_addr: address): u64 acquires Reserve {
        coin::value(&borrow_global<Reserve>(pool_addr).funds)
    }
}
