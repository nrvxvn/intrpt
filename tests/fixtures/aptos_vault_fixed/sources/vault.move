module vault_addr::vault {
    use std::signer;
    use aptos_framework::coin::{Self, Coin};
    use aptos_framework::aptos_coin::AptosCoin;

    struct Vault has key {
        balance: Coin<AptosCoin>,
        owner: address,
    }

    public entry fun init(admin: &signer) {
        move_to(admin, Vault { balance: coin::zero<AptosCoin>(), owner: signer::address_of(admin) });
    }

    public entry fun deposit(from: &signer, vault_addr: address, amount: u64) acquires Vault {
        let v = borrow_global_mut<Vault>(vault_addr);
        let c = coin::withdraw<AptosCoin>(from, amount);
        coin::merge(&mut v.balance, c);
    }

    public entry fun withdraw(caller: &signer, vault_addr: address, amount: u64) acquires Vault {
        let v = borrow_global_mut<Vault>(vault_addr);
        assert!(v.owner == signer::address_of(caller), 1);
        let c = coin::extract(&mut v.balance, amount);
        coin::deposit(signer::address_of(caller), c);
    }
}
