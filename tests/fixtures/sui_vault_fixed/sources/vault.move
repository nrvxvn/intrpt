module vault::vault {
    use sui::coin::{Self, Coin};
    use sui::sui::SUI;
    use sui::balance::{Self, Balance};

    public struct Vault has key {
        id: UID,
        owner: address,
        balance: Balance<SUI>,
    }

    fun init(ctx: &mut TxContext) {
        let v = Vault { id: object::new(ctx), owner: ctx.sender(), balance: balance::zero() };
        transfer::share_object(v);
    }

    public fun deposit(v: &mut Vault, c: Coin<SUI>) {
        balance::join(&mut v.balance, coin::into_balance(c));
    }

    public fun withdraw(v: &mut Vault, amount: u64, ctx: &mut TxContext): Coin<SUI> {
        assert!(ctx.sender() == v.owner, 1);
        coin::from_balance(balance::split(&mut v.balance, amount), ctx)
    }

    public fun vault_balance(v: &Vault): u64 { balance::value(&v.balance) }
}
