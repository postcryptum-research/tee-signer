//! REQ-r20 §3.2, the `voucher` class: the owner signs for one script, one amount bound, one height bound, once.
//! Every refusal has its vector here next to the accepting case, with the bounds at the bound and one past it.
#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small fixture amounts — reason on this line

mod common;

use bitcoin::absolute::LockTime;
use bitcoin::psbt::raw::ProprietaryKey;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use common::*;
use signer_core::classify::{classify, OutputClass, PSBT_OUT_RETURN_OF, PSBT_OUT_VOUCHER, PSBT_PREFIX};
use signer_core::judge::{judge, Verdict};
use signer_core::mandate::*;
use signer_core::state::State;
use signer_core::voucher::{self, Used, Voucher};

const H: u32 = 250_100;
const FEE: u64 = 2_000;
const COIN: u64 = 3_000_000;

fn v2(w: &Wallet, cold: &Wallet, cap: u64, voucher_pk: Option<[u8; 65]>) -> Mandate {
    let mut m = base_mandate(w, cold);
    m.version = MANDATE_VERSION_2;
    m.destinations.unlisted = ClassCaps { max_per_tx: 0, max_per_window: 0 };
    m.destinations.payouts =
        Some(Payouts { ret: ClassCaps { max_per_tx: 0, max_per_window: 0 }, voucher_max_per_window: cap, voucher_pk });
    m.limits.max_fee_per_window = Some(500_000);
    assert_eq!(m.validate(), Ok(()));
    m
}

fn payee() -> ScriptBuf {
    foreign_spk(31)
}

/// A voucher for `payee()`, up to 400,000, until H + 10, signed by `key`.
fn signed(key: &P256Key, nonce: u8) -> Voucher {
    sign(
        key,
        Voucher {
            enclave_id: ENCLAVE_ID,
            script: payee().to_bytes(),
            max_amount: 400_000,
            not_after: H + 10,
            nonce: [nonce; voucher::NONCE_LEN],
            sig: [0; 64],
        },
    )
}

fn sign(key: &P256Key, mut v: Voucher) -> Voucher {
    v.sig = key.sign_digest(&v.digest());
    v
}

/// (script, amount, voucher bytes, own index of a change output)
struct O {
    spk: ScriptBuf,
    amount: u64,
    voucher: Option<Vec<u8>>,
    own: Option<u32>,
}

fn pay(amount: u64, v: &Voucher) -> O {
    O { spk: payee(), amount, voucher: Some(v.encode()), own: None }
}

fn change(w: &Wallet, amount: u64) -> O {
    O { spk: w.spk(1, 2), amount, voucher: None, own: Some(2) }
}

/// One own coin of `COIN` at receive index `salt`, spent to `outs`.
fn spend(w: &Wallet, salt: u32, outs: &[O]) -> Psbt {
    let prev = funding_tx(&[(w.spk(0, salt), COIN)], salt);
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: prev.compute_txid(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outs
            .iter()
            .map(|o| TxOut { value: Amount::from_sat(o.amount), script_pubkey: o.spk.clone() })
            .collect(),
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].non_witness_utxo = Some(prev);
    psbt.inputs[0].bip32_derivation.insert(w.pubkey(0, salt), w.origin(0, salt));
    for (i, o) in outs.iter().enumerate() {
        if let Some(idx) = o.own {
            psbt.outputs[i].bip32_derivation.insert(w.pubkey(1, idx), w.origin(1, idx));
        }
        if let Some(v) = &o.voucher {
            psbt.outputs[i].proprietary.insert(
                ProprietaryKey { prefix: PSBT_PREFIX.to_vec(), subtype: PSBT_OUT_VOUCHER, key: vec![] },
                v.clone(),
            );
        }
    }
    psbt
}

fn verdict(s: &State, w: &Wallet, psbt: &Psbt) -> Result<State, Vec<&'static str>> {
    let c = match classify(&secp(), &psbt.serialize(), &w.account, &s.mandate, s.own_index_bound) {
        Ok(c) => c,
        Err(r) => return Err(r.0.iter().map(|x| x.code()).collect()),
    };
    match judge(s, &c, None) {
        Verdict::Accept { state, .. } => Ok(state),
        Verdict::Refuse { refusal, .. } => Err(refusal.0.iter().map(|x| x.code()).collect()),
    }
}

fn one(w: &Wallet, salt: u32, amount: u64, v: &Voucher) -> Psbt {
    spend(w, salt, &[pay(amount, v), change(w, COIN - amount - FEE)])
}

fn setup() -> (Wallet, Wallet, Keys, State) {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let s = init_state(v2(&w, &cold, 1_000_000, None), &k, H);
    (w, cold, k, s)
}

#[test]
fn the_owners_voucher_pays_its_script_once() {
    let (w, _, k, s) = setup();
    let v = signed(&k.owner, 1);
    let psbt = one(&w, 5, 400_000, &v);
    let c = classify(&secp(), &psbt.serialize(), &w.account, &s.mandate, s.own_index_bound).unwrap();
    assert!(matches!(&c.outputs[0], OutputClass::Voucher { amount: 400_000, .. }));
    let Verdict::Accept { state, summary } = judge(&s, &c, None) else { panic!("refused") };
    assert_eq!((summary.voucher, summary.ret, summary.unlisted), (400_000, 0, 0));
    assert_eq!(state.window.voucher_sum(), Some(400_000));
    assert_eq!(state.vouchers_used, vec![Used { nonce: [1; 16], not_after: H + 10 }]);
    // the sealed state carries the list
    assert_eq!(State::decode(&state.encode()).unwrap().vouchers_used, state.vouchers_used);
    // the same voucher on another coin: paid already
    assert_eq!(verdict(&state, &w, &one(&w, 6, 100_000, &v)).err(), Some(vec!["VOUCHER_USED"]));
    // and without the voucher the address is an unknown destination
    let bare = spend(&w, 7, &[O { spk: payee(), amount: 100_000, voucher: None, own: None }, change(&w, 2_898_000)]);
    assert_eq!(verdict(&state, &w, &bare).err(), Some(vec!["DEST_UNKNOWN"]));
}

#[test]
fn another_script_or_a_larger_amount_refused() {
    let (w, _, k, s) = setup();
    let v = signed(&k.owner, 1);
    assert_eq!(verdict(&s, &w, &one(&w, 5, 400_001, &v)).err(), Some(vec!["VOUCHER_AMOUNT"]));
    let elsewhere = O { spk: foreign_spk(32), amount: 100_000, voucher: Some(v.encode()), own: None };
    let psbt = spend(&w, 5, &[elsewhere, change(&w, COIN - 100_000 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["VOUCHER_SCRIPT"]));
}

#[test]
fn a_signature_of_another_key_another_enclave_or_another_message_refused() {
    let (w, cold, k, s) = setup();
    // not the owner's key
    assert_eq!(verdict(&s, &w, &one(&w, 5, 100_000, &signed(&k.recovery, 1))).err(), Some(vec!["VOUCHER_SIG"]));
    // a field changed after signing
    let mut v = signed(&k.owner, 1);
    v.max_amount = 900_000;
    assert_eq!(verdict(&s, &w, &one(&w, 5, 500_000, &v)).err(), Some(vec!["VOUCHER_SIG"]));
    // for another enclave, signed by the owner
    let mut v = signed(&k.owner, 1);
    v.enclave_id = [0xdd; 32];
    let v = sign(&k.owner, v);
    assert_eq!(verdict(&s, &w, &one(&w, 5, 100_000, &v)).err(), Some(vec!["VOUCHER_ENCLAVE"]));
    // the owner's signature over the same bytes under another domain (an arm, a mandate…) is not a voucher's
    let mut v = signed(&k.owner, 1);
    v.sig = k.owner.sign_digest(&signer_core::domain_digest("tee-signer/policy/v1", &v.payload()));
    assert_eq!(verdict(&s, &w, &one(&w, 5, 100_000, &v)).err(), Some(vec!["VOUCHER_SIG"]));
    // the mandate names a voucher key: that key signs, and the owner key no longer does
    let s2 = init_state(v2(&w, &cold, 1_000_000, Some(k.witness.pk)), &k, H);
    assert!(verdict(&s2, &w, &one(&w, 5, 100_000, &signed(&k.witness, 1))).is_ok());
    assert_eq!(verdict(&s2, &w, &one(&w, 5, 100_000, &signed(&k.owner, 1))).err(), Some(vec!["VOUCHER_SIG"]));
}

#[test]
fn the_height_is_the_enclaves_own_chain() {
    let (w, _, k, mut s) = setup();
    let v = signed(&k.owner, 1); // until H + 10
    set_best(&mut s, H + 10);
    assert!(verdict(&s, &w, &one(&w, 5, 100_000, &v)).is_ok());
    set_best(&mut s, H + 11);
    assert_eq!(verdict(&s, &w, &one(&w, 5, 100_000, &v)).err(), Some(vec!["VOUCHER_EXPIRED"]));
}

#[test]
fn the_window_cap_and_the_class_switched_off() {
    let (w, cold, k, s) = setup(); // 1,000,000 per window
    let s = verdict(&s, &w, &one(&w, 5, 400_000, &signed(&k.owner, 1))).unwrap();
    let s = verdict(&s, &w, &one(&w, 6, 400_000, &signed(&k.owner, 2))).unwrap();
    assert_eq!(verdict(&s, &w, &one(&w, 7, 200_001, &signed(&k.owner, 3))).err(), Some(vec!["CAP_VOUCHER_WINDOW"]));
    let s = verdict(&s, &w, &one(&w, 7, 200_000, &signed(&k.owner, 3))).expect("at the cap");
    assert_eq!(s.window.voucher_sum(), Some(1_000_000));
    // a payment without a voucher is not judged against the voucher counter
    let listed =
        spend(&w, 8, &[O { spk: cold.spk(0, 3), amount: 100_000, voucher: None, own: None }, change(&w, 2_898_000)]);
    assert!(verdict(&s, &w, &listed).is_ok());
    // the class off: a zero cap refuses a voucher by its presence, a zero-value payment included
    let off = init_state(v2(&w, &cold, 0, None), &k, H);
    assert_eq!(verdict(&off, &w, &one(&w, 5, 100_000, &signed(&k.owner, 1))).err(), Some(vec!["CAP_VOUCHER_WINDOW"]));
    assert_eq!(verdict(&off, &w, &one(&w, 5, 0, &signed(&k.owner, 1))).err(), Some(vec!["CAP_VOUCHER_WINDOW"]));
}

/// Issue #118: the voucher counter is a sliding window too. Usage leaves it as the heights pass (both sides of the
/// expiry edge: W = 144, buckets of 12), and a longer window carries it over.
#[test]
fn voucher_usage_leaves_the_window_with_the_heights_and_is_carried_into_a_longer_window() {
    let (w, _cold, k, mut s) = setup(); // 1,000,000 per window
    let o = s.window.origin;
    let h = o + 5 * 12 + 3;
    set_best(&mut s, h);
    s.roll_window();
    let head = s.window.head_slot();
    s.window.voucher[head] = 1_000_000;
    // a voucher good at the height it is shown at: until ten blocks later
    let at_height = |at: u32, nonce: u8| {
        sign(
            &k.owner,
            Voucher { not_after: at + 10, nonce: [nonce; voucher::NONCE_LEN], sig: [0; 64], ..signed(&k.owner, nonce) },
        )
    };
    for (nonce, at, what) in [
        (1u8, h, "the same block"),
        (2, h + 144 - 1, "W − 1 later"),
        (3, o + 18 * 12 - 1, "the last block of bucket 5 + N"),
    ] {
        let mut at_h = s.clone();
        set_best(&mut at_h, at);
        let v = at_height(at, nonce);
        assert_eq!(
            verdict(&at_h, &w, &one(&w, 5, 100_000, &v)).err(),
            Some(vec!["CAP_VOUCHER_WINDOW"]),
            "{what} ({at})"
        );
    }
    let mut later = s.clone();
    set_best(&mut later, o + 18 * 12);
    let after = verdict(&later, &w, &one(&w, 5, 100_000, &at_height(o + 18 * 12, 9)))
        .expect("the first block of bucket 5 + N + 1: the usage has left the ring");
    assert_eq!(after.window.voucher_sum(), Some(100_000));
    // a longer window: nothing dropped, and the cap still refuses
    let mut longer = s.clone();
    longer.mandate.limits.window_blocks = 288;
    longer.roll_window();
    assert_eq!((longer.window.bucket, longer.window.voucher_sum()), (24, Some(1_000_000)));
    assert_eq!(verdict(&longer, &w, &one(&w, 5, 100_000, &at_height(h, 8))).err(), Some(vec!["CAP_VOUCHER_WINDOW"]));
}

#[test]
fn four_vouchers_in_one_transaction_are_the_bound_and_one_voucher_pays_one_output() {
    let (w, cold, k, _) = setup();
    let s = init_state(v2(&w, &cold, 2_000_000, None), &k, H);
    let outs = |n: u8| -> Vec<O> {
        let mut o: Vec<O> = (0..n).map(|i| pay(100_000, &signed(&k.owner, i + 1))).collect();
        o.push(change(&w, COIN - u64::from(n) * 100_000 - FEE));
        o
    };
    let after = verdict(&s, &w, &spend(&w, 5, &outs(4))).expect("four vouchers");
    assert_eq!(after.vouchers_used.len(), 4);
    assert_eq!(verdict(&s, &w, &spend(&w, 5, &outs(5))).err(), Some(vec!["VOUCHER_TOO_MANY"]));
    // one voucher on two outputs of one transaction pays once
    let v = signed(&k.owner, 9);
    let twice = spend(&w, 5, &[pay(100_000, &v), pay(100_000, &v), change(&w, COIN - 200_000 - FEE)]);
    assert_eq!(verdict(&s, &w, &twice).err(), Some(vec!["VOUCHER_USED"]));
}

/// The sealed list of used vouchers is bounded where it grows (the sixty-fifth-entry lesson): a full list is a
/// state that seals and opens; the payment that would add one more is refused, charges nothing, and the list heals
/// as heights pass.
#[test]
fn the_used_list_at_its_bound_and_one_past_it() {
    let (w, _, k, mut s) = setup();
    for i in 0..(voucher::MAX_USED - 1) {
        let mut nonce = [0xf0; 16];
        nonce[..2].copy_from_slice(&u16::try_from(i).unwrap().to_le_bytes());
        s.vouchers_used.push(Used { nonce, not_after: H + 10 });
    }
    // the last place is taken, and the state with a full list encodes and decodes
    let full = verdict(&s, &w, &one(&w, 5, 100_000, &signed(&k.owner, 1))).expect("the last place");
    assert_eq!(full.vouchers_used.len(), voucher::MAX_USED);
    assert_eq!(State::decode(&full.encode()).unwrap(), full);
    assert_eq!(full.encode().len() - s.encode().len(), 20, "an entry is 20 bytes");
    assert!(full.encode().len() < signer_core::proto::limits::MAX_SEALED / 8, "far inside the blob bound");
    // one more is refused by name and nothing is charged
    assert_eq!(verdict(&full, &w, &one(&w, 6, 100_000, &signed(&k.owner, 2))).err(), Some(vec!["VOUCHER_LIST_FULL"]));
    // a list one entry longer does not decode
    let mut over = full.clone();
    over.vouchers_used.push(Used { nonce: [0; 16], not_after: H + 10 });
    assert!(State::decode(&over.encode()).is_err());
    // an entry stays while its height can still be reached, and leaves when the chain has passed it
    let later = |h: u32| sign(&k.owner, Voucher { not_after: h + 100, ..signed(&k.owner, 2) });
    let mut at = full.clone();
    set_best(&mut at, H + 10);
    assert_eq!(verdict(&at, &w, &one(&w, 6, 100_000, &later(H + 10))).err(), Some(vec!["VOUCHER_LIST_FULL"]));
    set_best(&mut at, H + 11);
    let healed = verdict(&at, &w, &one(&w, 6, 100_000, &later(H + 11))).expect("healed");
    assert_eq!(healed.vouchers_used.len(), 1);
    assert_eq!(healed.voucher_floor, H + 11);
}

/// A voucher may not reach further ahead than `MAX_AHEAD` blocks: one signed "without expiry" would hold its place
/// in the list for good.
#[test]
fn a_voucher_reaches_two_weeks_ahead_and_no_further() {
    let (w, _, k, s) = setup();
    let until = |h: u32| sign(&k.owner, Voucher { not_after: h, ..signed(&k.owner, 1) });
    assert!(verdict(&s, &w, &one(&w, 5, 100_000, &until(H + voucher::MAX_AHEAD))).is_ok());
    assert_eq!(
        verdict(&s, &w, &one(&w, 5, 100_000, &until(H + voucher::MAX_AHEAD + 1))).err(),
        Some(vec!["VOUCHER_TOO_FAR"])
    );
    assert_eq!(verdict(&s, &w, &one(&w, 5, 100_000, &until(u32::MAX))).err(), Some(vec!["VOUCHER_TOO_FAR"]));
}

/// A height the chain has passed does not come back for a voucher. The chain view can go down (the owner's re-pin
/// of a frozen chain to a lower checkpoint applies at once); a voucher that paid and left the list would then be in
/// time again. The sealed floor refuses it.
#[test]
fn a_voucher_dropped_from_the_list_does_not_pay_again_when_the_chain_view_goes_back() {
    let (w, _, k, s) = setup();
    let v = signed(&k.owner, 1); // until H + 10
    let paid = verdict(&s, &w, &one(&w, 5, 100_000, &v)).unwrap();
    // the chain passes the voucher's height and another payment is judged: the entry leaves the list
    let mut ahead = paid.clone();
    set_best(&mut ahead, H + 50);
    let other = sign(&k.owner, Voucher { not_after: H + 60, ..signed(&k.owner, 2) });
    let after = verdict(&ahead, &w, &one(&w, 6, 100_000, &other)).unwrap();
    assert_eq!(after.vouchers_used, vec![Used { nonce: [2; 16], not_after: H + 60 }]);
    assert_eq!(after.voucher_floor, H + 11, "one above the height that left the list, not the chain view's");
    // the chain view goes back below the first voucher's height
    let mut back = after.clone();
    set_best(&mut back, H + 5);
    assert_eq!(verdict(&back, &w, &one(&w, 7, 100_000, &v)).err(), Some(vec!["VOUCHER_EXPIRED"]));
    // and the floor survives the seal
    assert_eq!(State::decode(&after.encode()).unwrap().voucher_floor, H + 11);
    // a voucher that never paid and is still in time above the floor is not caught by it
    let unused = sign(&k.owner, Voucher { not_after: H + 12, ..signed(&k.owner, 3) });
    assert!(verdict(&back, &w, &one(&w, 7, 100_000, &unused)).is_ok());
}

/// The same when the payment that drops the entry carries no voucher: every accepted payment that shortens the
/// list saves the floor with it. A version that saved the floor only with a voucher payment would let the dropped
/// voucher pay a second time here.
#[test]
fn an_ordinary_payment_that_drops_a_used_voucher_saves_the_floor() {
    let (w, cold, k, s) = setup();
    let v = signed(&k.owner, 1); // until H + 10
    let paid = verdict(&s, &w, &one(&w, 5, 100_000, &v)).unwrap();
    let mut ahead = paid.clone();
    set_best(&mut ahead, H + 50);
    let listed = spend(
        &w,
        6,
        &[O { spk: cold.spk(0, 3), amount: 100_000, voucher: None, own: None }, change(&w, COIN - 100_000 - FEE)],
    );
    let after = verdict(&ahead, &w, &listed).expect("a listed payment");
    assert!(after.vouchers_used.is_empty());
    assert_eq!(after.voucher_floor, H + 11);
    let mut back = after.clone();
    set_best(&mut back, H + 5);
    assert_eq!(verdict(&back, &w, &one(&w, 7, 100_000, &v)).err(), Some(vec!["VOUCHER_EXPIRED"]));
}

#[test]
fn a_voucher_that_does_not_decode_or_a_second_field_refused() {
    let (w, _, k, s) = setup();
    let v = signed(&k.owner, 1);
    let with = |bytes: Vec<u8>| {
        spend(&w, 5, &[O { spk: payee(), amount: 100_000, voucher: Some(bytes), own: None }, change(&w, 2_898_000)])
    };
    let mut long = v.encode();
    long.push(0);
    assert_eq!(verdict(&s, &w, &with(long)).err(), Some(vec!["VOUCHER_PARSE"]));
    let mut short = v.encode();
    short.pop();
    assert_eq!(verdict(&s, &w, &with(short)).err(), Some(vec!["VOUCHER_PARSE"]));
    assert_eq!(verdict(&s, &w, &with(vec![0; voucher::MAX_VOUCHER_BYTES + 1])).err(), Some(vec!["VOUCHER_PARSE"]));
    let empty_script = sign(&k.owner, Voucher { script: vec![], ..v.clone() });
    assert_eq!(verdict(&s, &w, &with(empty_script.encode())).err(), Some(vec!["VOUCHER_PARSE"]));
    let long_script = Voucher { script: vec![0x51; voucher::MAX_SCRIPT + 1], ..v.clone() };
    assert_eq!(verdict(&s, &w, &with(long_script.encode())).err(), Some(vec!["VOUCHER_PARSE"]));
    // an output with a voucher and a return mark: two fields, refused
    let mut psbt = one(&w, 5, 100_000, &v);
    psbt.outputs[0].proprietary.insert(
        ProprietaryKey { prefix: PSBT_PREFIX.to_vec(), subtype: PSBT_OUT_RETURN_OF, key: vec![] },
        0u32.to_le_bytes().to_vec(),
    );
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["UNKNOWN_FIELD"]));
    // key data on the voucher field
    let mut psbt = one(&w, 5, 100_000, &v);
    let value = psbt.outputs[0].proprietary.pop_first().unwrap().1;
    psbt.outputs[0]
        .proprietary
        .insert(ProprietaryKey { prefix: PSBT_PREFIX.to_vec(), subtype: PSBT_OUT_VOUCHER, key: vec![1] }, value);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["UNKNOWN_FIELD"]));
}

#[test]
fn own_and_listed_come_first_and_a_version_1_mandate_knows_no_voucher() {
    let (w, cold, k, s) = setup();
    // a voucher on a listed destination: the output is that destination's, and the voucher is not used up
    let v = sign(&k.owner, Voucher { script: cold.spk(0, 3).to_bytes(), ..signed(&k.owner, 1) });
    let listed = O { spk: cold.spk(0, 3), amount: 100_000, voucher: Some(v.encode()), own: None };
    let after = verdict(&s, &w, &spend(&w, 5, &[listed, change(&w, 2_898_000)])).expect("listed");
    assert!(after.vouchers_used.is_empty());
    assert_eq!(after.window.voucher_sum(), Some(0));
    // the same on the wallet's own output: it is change, the voucher is not looked at
    let v = sign(&k.owner, Voucher { script: w.spk(1, 2).to_bytes(), ..signed(&k.owner, 3) });
    let mut own = change(&w, COIN - FEE);
    own.voucher = Some(v.encode());
    let after = verdict(&s, &w, &spend(&w, 6, &[own])).expect("own");
    assert!(after.vouchers_used.is_empty());
    assert_eq!(after.window.voucher_sum(), Some(0));
    // version 1: every proprietary field is refused, as before
    let s1 = init_state(base_mandate(&w, &cold), &k, H);
    assert_eq!(verdict(&s1, &w, &one(&w, 5, 100_000, &signed(&k.owner, 1))).err(), Some(vec!["UNKNOWN_FIELD"]));
}
