//! Owned by intrpt, never by a generated test. `SetupChain` can act as the admin and create test accounts;
//! `Chain`, which the generated `condition`/`attack` get, never holds a signing key the model's code can reach
//! directly: every `Keypair` lives inside a `Key` (private field, only `.pubkey()` is public) tagged with where it
//! was minted, and every `send*` call rejects a `Setup`-origin key or the admin, closing the "smuggle a privileged
//! key out of setup through the `S` struct" hole. `SetupChain::new` may run only once per process (`CREATED`): the
//! model's `attack` otherwise could silently build a fresh, uncontrolled chain under a condition check that keeps
//! reading the old one, or vice versa. `Chain` never exposes a way to act as a victim either: a victim is someone
//! setup can make a legitimate participant (depositor, prior authority), never someone the attack impersonates, so
//! there is no `send_as_victim` here, and no `send_as_attacker` on `SetupChain` (the attacker does not exist yet
//! during setup; only `attack` acts as them).
//!
//! Every send is printed as `INTRPT_EVENT: ...` as it happens (no accumulation, no catch_unwind: captured by
//! `--nocapture` even when a later assertion panics), and `INTRPT_ATTACK_REACHED` is printed by `main.rs`
//! immediately before calling the model's `attack`, so intrpt can always tell a real failure from one that never
//! got that far.

use litesvm::LiteSVM;
use litesvm_token::{get_spl_account, CreateAssociatedTokenAccount, CreateMint, MintTo};
use solana_address::Address;
use solana_clock::Clock;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

pub mod prelude {
    pub use crate::{ata, Key, ix};
    pub use litesvm_token::TOKEN_ID as TOKEN_PROGRAM;
    pub use spl_associated_token_account_interface::program::ID as ASSOCIATED_TOKEN_PROGRAM;
    pub use sha2::{Digest, Sha256};
    pub use solana_address::Address;
    pub use solana_instruction::{AccountMeta, Instruction};
    pub use solana_system_interface::program::ID as SYSTEM_PROGRAM;
}

use prelude::*;

/// An Anchor instruction: the global discriminator (first 8 bytes of sha256("global:<name>")) plus borsh-encoded
/// args the caller already built.
pub fn ix(program: Address, name: &str, args: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    let mut data = Sha256::digest(format!("global:{name}"))[..8].to_vec();
    data.extend(args);
    Instruction { program_id: program, accounts, data }
}

#[derive(Clone, Copy, PartialEq)]
enum Origin {
    /// Minted while `setup` ran: may hold a role (program authority, admin) the real attacker never has.
    Setup,
    /// The fixed attacker account, or a key minted during the attack: ordinary, permissionless signers.
    Permissionless,
}

/// A signing key the model's code can hold but never read: it can only ask for `.pubkey()` or pass `&Key` to a
/// `send*` call, never reach the `Keypair` inside.
pub struct Key {
    kp: Keypair,
    origin: Origin,
}

impl Key {
    fn new(origin: Origin) -> Self {
        Key { kp: Keypair::new(), origin }
    }

    pub fn pubkey(&self) -> Address {
        self.kp.pubkey()
    }
}

pub struct TxResult {
    pub ok: bool,
    pub logs: Vec<String>,
    pub error: String,
}

fn send(svm: &mut LiteSVM, ixs: &[Instruction], signers: &[&Keypair], phase: &str, role: &str) -> TxResult {
    // An ed25519 signature is deterministic for a given message and key, so two sends with identical
    // instructions/signers/blockhash (including an airdrop, which is itself a transaction) would sign identically
    // and collide as AlreadyProcessed. A fresh blockhash before every send makes the message, and so the
    // signature, unique regardless of what the transaction contains.
    svm.expire_blockhash();
    let payer = signers.first().expect("send: at least one signer").pubkey();
    let msg = Message::new(ixs, Some(&payer));
    let tx = Transaction::new(signers, msg, svm.latest_blockhash());
    let r = match svm.send_transaction(tx) {
        Ok(meta) => TxResult { ok: true, logs: meta.logs, error: String::new() },
        Err(e) => TxResult { ok: false, logs: e.meta.logs, error: format!("{:?}", e.err) },
    };
    println!("INTRPT_EVENT: [{phase}] {role} -> ok={} error={:?} logs={:?}", r.ok, r.error, r.logs);
    r
}

const START_LAMPORTS: u64 = 10_000_000_000;
static CREATED: AtomicBool = AtomicBool::new(false);

/// Setup only: the model's `setup` function gets this. It may act as the admin, load the programs under test, and
/// read who the victims are (created here, carried unchanged into `Chain`). The attacker does not exist yet.
pub struct SetupChain {
    svm: LiteSVM,
    programs: HashMap<String, Address>,
    admin: Key,
    victims: Vec<Key>,
    attacker_grants: Vec<(Address, u64)>,
}

impl SetupChain {
    /// `programs`: (crate name, program id, path to the built .so) for every program in the workspace. `victims`:
    /// how many victim accounts to create. Panics if called more than once in this process: a second chain under
    /// the same test would let the attack swap it in and fake a pass or a fail against a `condition` that never
    /// actually saw it.
    pub fn new(programs: &[(&str, Address, &str)], victims: usize) -> Self {
        if CREATED.swap(true, Ordering::SeqCst) {
            panic!("intrpt: SetupChain::new called more than once");
        }
        let mut svm = LiteSVM::new();
        let mut names = HashMap::new();
        for (name, id, path) in programs {
            svm.add_program_from_file(*id, path).expect("intrpt: failed to load program .so");
            names.insert(name.to_string(), *id);
        }
        let admin = Key::new(Origin::Setup);
        let victims: Vec<Key> = (0..victims).map(|_| Key::new(Origin::Setup)).collect();
        for k in std::iter::once(&admin).chain(victims.iter()) {
            svm.airdrop(&k.pubkey(), START_LAMPORTS).unwrap();
        }
        SetupChain { svm, programs: names, admin, victims, attacker_grants: Vec::new() }
    }

    pub fn program(&self, name: &str) -> Address {
        *self.programs.get(name).unwrap_or_else(|| panic!("intrpt: no program named {name:?}"))
    }

    pub fn admin_pubkey(&self) -> Address {
        self.admin.pubkey()
    }

    pub fn victim_pubkey(&self, i: usize) -> Address {
        self.victims[i].pubkey()
    }

    pub fn victim_count(&self) -> usize {
        self.victims.len()
    }

    pub fn account_data(&self, who: &Address) -> Vec<u8> {
        self.svm.get_account(who).map(|a| a.data).unwrap_or_default()
    }

    pub fn send(&mut self, ixs: &[Instruction], signers: &[&Key]) -> TxResult {
        send(&mut self.svm, ixs, &signers.iter().map(|k| &k.kp).collect::<Vec<_>>(), "setup", "(custom)")
    }

    // The methods below each borrow one field of `self` for the signer and a different field (`self.svm`) mutably:
    // allowed because they are disjoint fields of the same struct, accessed in the same function body. Returning a
    // `&Key` instead, for the caller to combine with a `&mut self` call, would not borrow-check.

    /// Signed by the admin plus `others` (a struct field never gives out the admin `Key` itself, so a generated
    /// test can only ever sign as admin through this one call).
    pub fn send_as_admin(&mut self, ixs: &[Instruction], others: &[&Key]) -> TxResult {
        let mut signers = vec![&self.admin.kp];
        signers.extend(others.iter().map(|k| &k.kp));
        send(&mut self.svm, ixs, &signers, "setup", "admin")
    }

    pub fn send_as_victim(&mut self, i: usize, ixs: &[Instruction], others: &[&Key]) -> TxResult {
        let mut signers = vec![&self.victims[i].kp];
        signers.extend(others.iter().map(|k| &k.kp));
        send(&mut self.svm, ixs, &signers, "setup", &format!("victim[{i}]"))
    }

    pub fn airdrop(&mut self, who: &Address, lamports: u64) {
        // An ed25519 signature is deterministic for a given message and key: an airdrop to the same address for the
        // same amount on the same blockhash is a byte-identical transaction to a previous one (e.g. the one
        // `SetupChain::new` already made), so LiteSVM's dedup pool rejects it as AlreadyProcessed. A fresh blockhash
        // makes the message, and so the signature, unique.
        self.svm.expire_blockhash();
        self.svm.airdrop(who, lamports).unwrap();
    }

    pub fn get_balance(&self, who: &Address) -> u64 {
        self.svm.get_balance(who).unwrap_or(0)
    }

    pub fn warp_to_timestamp(&mut self, unix_timestamp: i64) {
        warp_to_timestamp(&mut self.svm, unix_timestamp);
    }

    /// A fresh key, independent of the program under test. Tagged `Setup`, like everything minted here: `attack`
    /// cannot sign with it, so it cannot become a side channel for a privilege created during setup.
    pub fn new_key(&mut self) -> Key {
        Key::new(Origin::Setup)
    }

    /// A new SPL token mint, decimals `decimals`, with the admin as both payer and mint authority.
    pub fn create_mint(&mut self, decimals: u8) -> Address {
        self.svm.expire_blockhash();
        CreateMint::new(&mut self.svm, &self.admin.kp).decimals(decimals).send().expect("intrpt: create_mint failed")
    }

    /// The associated token account for `owner` on `mint`, paid for by the admin (or returned unchanged if it
    /// already exists). Anyone may do this on real Solana (it is how a wallet gets its first token account), so it
    /// is just as available in `attack`.
    pub fn create_ata(&mut self, mint: &Address, owner: &Address) -> Address {
        create_ata_idempotent(&mut self.svm, &self.admin.kp, mint, owner)
    }

    /// Mints `amount` of `mint` into `to`. The admin must be that mint's authority (true for a mint `create_mint`
    /// made; not necessarily for one the model derived some other way).
    pub fn mint_to(&mut self, mint: &Address, to: &Address, amount: u64) {
        self.svm.expire_blockhash();
        MintTo::new(&mut self.svm, &self.admin.kp, mint, to, amount).send().expect("intrpt: mint_to failed");
    }

    pub fn token_balance(&self, account: &Address) -> u64 {
        token_balance(&self.svm, account)
    }

    /// Gives the attacker `amount` of `mint` as their own starting capital (not something stolen from anyone): the
    /// attacker does not exist yet during setup, so the actual token account and transfer happen in `into_chain`.
    /// `condition` must measure loss to the protocol or a victim, never just whether the attacker ends up holding
    /// tokens they started with.
    pub fn fund_attacker(&mut self, mint: &Address, amount: u64) {
        self.attacker_grants.push((*mint, amount));
    }

    /// Ends setup: the admin key does not cross into `Chain`, only its pubkey (to block it as a signer there).
    /// Victim keys do not cross over either: a victim is someone setup made a legitimate participant, never an
    /// identity the attack signs with. The attacker is created and funded only now, so `setup` can never act as
    /// them either.
    pub fn into_chain(mut self) -> Chain {
        let attacker = Key::new(Origin::Permissionless);
        self.svm.airdrop(&attacker.pubkey(), START_LAMPORTS).unwrap();
        for (mint, amount) in &self.attacker_grants {
            let ata = create_ata_idempotent(&mut self.svm, &attacker.kp, mint, &attacker.pubkey());
            self.svm.expire_blockhash();
            MintTo::new(&mut self.svm, &self.admin.kp, mint, &ata, *amount).send().expect("intrpt: fund_attacker: mint_to failed");
        }
        Chain { svm: self.svm, programs: self.programs, admin_pubkey: self.admin.pubkey(), attacker, victims: self.victims }
    }
}

/// The SPL token balance of an account (0 if it isn't a token account at all, e.g. not yet created).
fn token_balance(svm: &LiteSVM, account: &Address) -> u64 {
    get_spl_account::<spl_token_interface::state::Account>(svm, account).map(|a| a.amount).unwrap_or(0)
}

/// The associated token account address for `owner` on `mint`: a pure derivation, not a lookup, so it works whether
/// or not that account has been created yet (e.g. to pass as an instruction's account before creating it).
pub fn ata(mint: &Address, owner: &Address) -> Address {
    spl_associated_token_account_interface::address::get_associated_token_address(owner, mint)
}

/// Creates the ATA if it doesn't exist yet, or just returns its address if it does: the real `create_ata` on real
/// Solana (an idempotent "create" instruction) behaves the same way, and two setup/attack steps that happen to want
/// the same (mint, owner) ATA (e.g. `fund_attacker` called twice for the same mint) should not have to know about
/// each other to avoid a spurious failure.
fn create_ata_idempotent(svm: &mut LiteSVM, payer: &Keypair, mint: &Address, owner: &Address) -> Address {
    let addr = ata(mint, owner);
    if svm.get_account(&addr).is_some() {
        return addr;
    }
    svm.expire_blockhash();
    CreateAssociatedTokenAccount::new(svm, payer, mint).owner(owner).send().expect("intrpt: create_ata failed")
}

fn warp_to_timestamp(svm: &mut LiteSVM, unix_timestamp: i64) {
    let mut clock: Clock = svm.get_sysvar();
    clock.unix_timestamp = unix_timestamp;
    svm.set_sysvar(&clock); // warp_to_slot only advances `slot`, never `unix_timestamp`: set both explicitly if both matter
}

/// The attack and the condition get this. No admin key, no victim key, no way to load a program, airdrop, or forge
/// an account: only sending instructions and reading state, as the attacker (or a key minted during the attack),
/// the way a real permissionless user would.
pub struct Chain {
    svm: LiteSVM,
    programs: HashMap<String, Address>,
    admin_pubkey: Address,
    attacker: Key,
    victims: Vec<Key>,
}

impl Chain {
    pub fn program(&self, name: &str) -> Address {
        *self.programs.get(name).unwrap_or_else(|| panic!("intrpt: no program named {name:?}"))
    }

    pub fn attacker_pubkey(&self) -> Address {
        self.attacker.pubkey()
    }

    /// A fresh, permissionless key: safe to sign with here, since nothing minted during the attack can hold a role
    /// the program granted during setup. `&mut self`, not `&self`, so `condition` (which only gets `&Chain`) can
    /// never mint one and sign with it on the side.
    pub fn new_key(&mut self) -> Key {
        Key::new(Origin::Permissionless)
    }

    fn guard(&self, signers: &[&Key]) {
        if signers.iter().any(|k| k.origin == Origin::Setup) {
            panic!("intrpt: the attack body signed with a key minted during setup");
        }
        if signers.iter().any(|k| k.pubkey() == self.admin_pubkey) {
            panic!("intrpt: the attack body signed as the admin account");
        }
    }

    // Each method below guards, then calls `send(&mut self.svm, ...)` directly against the struct's own fields,
    // never through another `&mut self` method: that is the only shape the borrow checker accepts when a signer
    // reference is borrowed from a field of the same `self` the call also needs mutably.

    pub fn send(&mut self, ixs: &[Instruction], signers: &[&Key]) -> TxResult {
        self.guard(signers);
        send(&mut self.svm, ixs, &signers.iter().map(|k| &k.kp).collect::<Vec<_>>(), "attack", "(custom)")
    }

    pub fn send_as_attacker(&mut self, ixs: &[Instruction], others: &[&Key]) -> TxResult {
        self.guard(others);
        let mut signers = vec![&self.attacker.kp];
        signers.extend(others.iter().map(|k| &k.kp));
        send(&mut self.svm, ixs, &signers, "attack", "attacker")
    }

    pub fn account_data(&self, who: &Address) -> Vec<u8> {
        self.svm.get_account(who).map(|a| a.data).unwrap_or_default()
    }

    pub fn get_balance(&self, who: &Address) -> u64 {
        self.svm.get_balance(who).unwrap_or(0)
    }

    pub fn warp_to_slot(&mut self, slot: u64) {
        self.svm.warp_to_slot(slot);
    }

    pub fn warp_to_timestamp(&mut self, unix_timestamp: i64) {
        warp_to_timestamp(&mut self.svm, unix_timestamp);
    }

    /// The current clock, read by `main.rs` itself (not model code) to replay the post-attack run's final clock onto
    /// the no-attack baseline before `victim_step` runs there too: without this, a bug that only shows up after a
    /// clock warp (a deadline, a vesting schedule) would make the baseline look broken for the wrong reason.
    pub fn clock_timestamp(&self) -> i64 {
        let clock: Clock = self.svm.get_sysvar();
        clock.unix_timestamp
    }

    pub fn clock_slot(&self) -> u64 {
        let clock: Clock = self.svm.get_sysvar();
        clock.slot
    }

    /// `send`/`send_as_attacker` already expire the blockhash before every call, so two identical transactions in a
    /// row never collide on their own; this is for forcing a fresh blockhash between two unrelated reads of chain
    /// state, or any other case where the model wants one explicitly.
    pub fn expire_blockhash(&mut self) {
        self.svm.expire_blockhash();
    }

    /// The associated token account for `owner` on `mint`, paid for by the attacker: permissionless on real Solana
    /// too (anyone can fund the first token account of any owner), so this needs no guard.
    pub fn create_ata(&mut self, mint: &Address, owner: &Address) -> Address {
        create_ata_idempotent(&mut self.svm, &self.attacker.kp, mint, owner)
    }

    pub fn token_balance(&self, account: &Address) -> u64 {
        token_balance(&self.svm, account)
    }

    /// A new SPL mint the attacker controls (payer and mint authority): real Solana lets anyone create one, so this
    /// is not a privileged action. Substituting a fake, attacker-controlled mint for the real one is a real bug
    /// class, not something to rule out.
    pub fn create_mint(&mut self, decimals: u8) -> Address {
        self.svm.expire_blockhash();
        CreateMint::new(&mut self.svm, &self.attacker.kp).decimals(decimals).send().expect("intrpt: create_mint failed")
    }

    /// Mints `amount` of `mint` into `to`. Only works if the attacker is `mint`'s authority (true for one `create_mint`
    /// made): the token program itself rejects any other case, which panics this call. Only ever call this on a mint
    /// the attack made itself with `create_mint`.
    pub fn mint_to(&mut self, mint: &Address, to: &Address, amount: u64) {
        self.svm.expire_blockhash();
        MintTo::new(&mut self.svm, &self.attacker.kp, mint, to, amount).send().expect("intrpt: mint_to failed");
    }

    /// Consumes `self` into a `VictimChain`: only intrpt's own generated `main.rs` ever calls this, after `attack()`
    /// has already run. `attack`/`condition` only ever *borrow* a `Chain` (`&Chain`/`&mut Chain`), never own one, so
    /// neither can call a method that takes `self` by value — the type system, not a convention, keeps the model's
    /// `attack` from ever reaching a victim's key, exactly like `SetupChain::into_chain` already does for `attack`
    /// never reaching the admin's.
    pub fn into_victim_chain(self) -> VictimChain {
        VictimChain { svm: self.svm, programs: self.programs, admin_pubkey: self.admin_pubkey, attacker: self.attacker, victims: self.victims }
    }
}

/// Only intrpt's own `main.rs` ever holds one, built from `Chain::into_victim_chain` after `attack()` already ran.
/// The optional model-written `victim_step` gets `&mut VictimChain`: it can sign only as one of setup's own victims
/// (never the admin, never the attacker, never a key minted during setup), and has no `warp_to_*`: if `attack`
/// warped the clock, `victim_step` runs on whatever clock `attack` left behind — the same clock main.rs uses for
/// both the no-attack baseline and the post-attack run, so a legitimate action failing only because time never
/// moved is never mistaken for harm.
pub struct VictimChain {
    svm: LiteSVM,
    programs: HashMap<String, Address>,
    admin_pubkey: Address,
    attacker: Key,
    victims: Vec<Key>,
}

impl VictimChain {
    pub fn program(&self, name: &str) -> Address {
        *self.programs.get(name).unwrap_or_else(|| panic!("intrpt: no program named {name:?}"))
    }

    pub fn victim_pubkey(&self, i: usize) -> Address {
        self.victims[i].pubkey()
    }

    pub fn get_balance(&self, who: &Address) -> u64 {
        self.svm.get_balance(who).unwrap_or(0)
    }

    pub fn token_balance(&self, account: &Address) -> u64 {
        token_balance(&self.svm, account)
    }

    pub fn account_data(&self, who: &Address) -> Vec<u8> {
        self.svm.get_account(who).map(|a| a.data).unwrap_or_default()
    }

    /// A fresh, permissionless key (e.g. a fee payer alongside the victim): never a privileged one, since nothing
    /// minted here was part of setup.
    pub fn new_key(&mut self) -> Key {
        Key::new(Origin::Permissionless)
    }

    fn guard_others(&self, signers: &[&Key]) {
        if signers.iter().any(|k| k.origin == Origin::Setup) {
            panic!("intrpt: victim_step signed with another setup-origin key (the admin or a different victim) as a co-signer");
        }
    }

    pub fn send_as_victim(&mut self, i: usize, ixs: &[Instruction], others: &[&Key]) -> TxResult {
        self.guard_others(others);
        let mut signers = vec![&self.victims[i].kp];
        signers.extend(others.iter().map(|k| &k.kp));
        send(&mut self.svm, ixs, &signers, "victim", &format!("victim[{i}]"))
    }

    /// Converts back into a plain `Chain`, so `condition(c: &Chain, s: &S)` can be reused unchanged to check the
    /// state `victim_step` left behind (the same oracle, applied to a different point in time, not a second one).
    pub fn into_chain(self) -> Chain {
        Chain { svm: self.svm, programs: self.programs, admin_pubkey: self.admin_pubkey, attacker: self.attacker, victims: self.victims }
    }
}
