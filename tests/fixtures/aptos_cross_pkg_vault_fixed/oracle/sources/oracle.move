module oracle_addr::oracle {
    use std::signer;

    struct Price has key { value: u64, admin: address }

    public entry fun init(admin: &signer) {
        move_to(admin, Price { value: 100, admin: signer::address_of(admin) });
    }

    /// Fixed: only the oracle's own admin may move the price.
    public entry fun set_price(caller: &signer, oracle_addr: address, new_price: u64) acquires Price {
        let p = borrow_global_mut<Price>(oracle_addr);
        assert!(signer::address_of(caller) == p.admin, 1);
        p.value = new_price;
    }

    public fun get_price(oracle_addr: address): u64 acquires Price {
        borrow_global<Price>(oracle_addr).value
    }
}
