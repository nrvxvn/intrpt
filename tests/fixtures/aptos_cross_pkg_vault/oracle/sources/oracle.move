module oracle_addr::oracle {
    struct Price has key { value: u64 }

    public entry fun init(admin: &signer) {
        move_to(admin, Price { value: 100 });
    }

    /// Bug: anyone may call this, not just the oracle's own admin.
    public entry fun set_price(_caller: &signer, oracle_addr: address, new_price: u64) acquires Price {
        let p = borrow_global_mut<Price>(oracle_addr);
        p.value = new_price;
    }

    public fun get_price(oracle_addr: address): u64 acquires Price {
        borrow_global<Price>(oracle_addr).value
    }
}
