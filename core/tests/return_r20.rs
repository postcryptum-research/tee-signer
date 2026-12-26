//! REQ-r20 §10, the `return` class: a received coin may go back to the one script that paid it, and to nothing
//! else. Every refusal named in the request has its vector here, next to the accepting ones.
#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small fixture amounts — reason on this line

mod common;

use bitcoin::absolute::LockTime;
use bitcoin::psbt::raw::ProprietaryKey;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use common::*;
use signer_core::classify::{classify, OutputClass, PSBT_IN_FUNDING_TX, PSBT_OUT_RETURN_OF, PSBT_PREFIX};
use signer_core::judge::{judge, Verdict};
use signer_core::mandate::*;
use signer_core::state::State;

const H: u32 = 250_100;
const FEE: u64 = 2_000;

fn v2(w: &Wallet, cold: &Wallet, ret: ClassCaps) -> Mandate {
    let mut m = base_mandate(w, cold);
    m.version = MANDATE_VERSION_2;
    m.destinations.unlisted = ClassCaps { max_per_tx: 0, max_per_window: 0 };
    m.destinations.payouts = Some(Payouts { ret, voucher_max_per_window: 2_000_000, voucher_pk: None });
    m.limits.max_fee_per_window = Some(500_000);
    assert_eq!(m.validate(), Ok(()));
    m
}

fn caps() -> ClassCaps {
    ClassCaps { max_per_tx: 1_000_000, max_per_window: 1_500_000 }
}

/// The payer's script, and another payer's.
fn payer() -> ScriptBuf {
    foreign_spk(11)
}
fn other_payer() -> ScriptBuf {
    foreign_spk(12)
}

/// The transaction `T` that paid the wallet: one input per funder `(script, value)`, each spending output 0 of its
/// own funding transaction `G_j`; outputs as given. Returns `T` and the `G_j` in input order.
fn paying_tx(funders: &[(ScriptBuf, u64)], outputs: &[(ScriptBuf, u64)], salt: u32) -> (Transaction, Vec<Transaction>) {
    let gs: Vec<Transaction> = funders
        .iter()
        .enumerate()
        .map(|(j, (s, v))| {
            let j = u32::try_from(j).unwrap();
            funding_tx(&[(s.clone(), *v)], salt.checked_mul(100).and_then(|x| x.checked_add(j)).unwrap())
        })
        .collect();
    let t = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: gs
            .iter()
            .map(|g| TxIn {
                previous_output: OutPoint { txid: g.compute_txid(), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs.iter().map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() }).collect(),
    };
    (t, gs)
}

/// An output of the refunding transaction.
struct O {
    spk: ScriptBuf,
    amount: u64,
    /// own-output hint
    own: Option<(u32, u32)>,
    /// "returns the coin of input k"
    return_of: Option<u32>,
}

fn out(spk: ScriptBuf, amount: u64) -> O {
    O { spk, amount, own: None, return_of: None }
}
fn ret(spk: ScriptBuf, amount: u64, input: u32) -> O {
    O { spk, amount, own: None, return_of: Some(input) }
}
fn change(w: &Wallet, amount: u64) -> O {
    O { spk: w.spk(1, 0), amount, own: Some((1, 0)), return_of: None }
}

fn funding_key(j: u8) -> ProprietaryKey {
    ProprietaryKey { prefix: PSBT_PREFIX.to_vec(), subtype: PSBT_IN_FUNDING_TX, key: vec![j] }
}

/// A coin of the wallet: output `vout` of `t`, paid to the own key (0, `index`), with the funding transactions the
/// host offers for it (`None` = the coin is not offered as returnable).
struct Coin<'a> {
    t: &'a Transaction,
    vout: u32,
    index: u32,
    branch: u32,
    gs: Option<&'a [Transaction]>,
}

fn refund(w: &Wallet, coins: &[Coin], outs: &[O]) -> Psbt {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: coins
            .iter()
            .map(|c| TxIn {
                previous_output: OutPoint { txid: c.t.compute_txid(), vout: c.vout },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: outs
            .iter()
            .map(|o| TxOut { value: Amount::from_sat(o.amount), script_pubkey: o.spk.clone() })
            .collect(),
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    for (i, c) in coins.iter().enumerate() {
        psbt.inputs[i].non_witness_utxo = Some(c.t.clone());
        psbt.inputs[i].bip32_derivation.insert(w.pubkey(c.branch, c.index), w.origin(c.branch, c.index));
        if let Some(gs) = c.gs {
            for (j, g) in gs.iter().enumerate() {
                psbt.inputs[i]
                    .proprietary
                    .insert(funding_key(u8::try_from(j).unwrap()), bitcoin::consensus::serialize(g));
            }
        }
    }
    for (i, o) in outs.iter().enumerate() {
        if let Some((b, idx)) = o.own {
            psbt.outputs[i].bip32_derivation.insert(w.pubkey(b, idx), w.origin(b, idx));
        }
        if let Some(k) = o.return_of {
            psbt.outputs[i].proprietary.insert(
                ProprietaryKey { prefix: PSBT_PREFIX.to_vec(), subtype: PSBT_OUT_RETURN_OF, key: vec![] },
                k.to_le_bytes().to_vec(),
            );
        }
    }
    psbt
}

fn classes(s: &State, w: &Wallet, psbt: &Psbt) -> Result<Vec<OutputClass>, Vec<&'static str>> {
    classify(&secp(), &psbt.serialize(), &w.account, &s.mandate, s.own_index_bound)
        .map(|c| c.outputs)
        .map_err(|r| r.0.iter().map(|x| x.code()).collect())
}

/// Classify and judge; on acceptance the state after the charge.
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

/// The plain case: the payer paid 800,000 from one script with two inputs; the coin goes back in full less the fee.
fn plain(w: &Wallet) -> (Transaction, Vec<Transaction>) {
    paying_tx(&[(payer(), 500_000), (payer(), 400_000)], &[(w.spk(0, 5), 800_000), (payer(), 99_000)], 1)
}

#[test]
fn a_coin_goes_back_to_the_one_script_that_paid_it() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    let (t, gs) = plain(&w);
    let psbt =
        refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }], &[ret(payer(), 800_000 - FEE, 0)]);
    assert_eq!(classes(&s, &w, &psbt), Ok(vec![OutputClass::Return { input: 0, amount: 800_000 - FEE }]));
    let after = verdict(&s, &w, &psbt).expect("the return is accepted");
    assert_eq!(after.window.ret_sum(), Some(800_000 - FEE), "the return is charged to its own counter");
    assert_eq!(after.window.unlisted_sum(), Some(0), "and to no other class");
    assert_eq!(after.window.outflow_sum(), Some(800_000), "and to the window's outflow like every payment");
    // a partial return with change is the same class
    let psbt = refund(
        &w,
        &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }],
        &[ret(payer(), 300_000, 0), change(&w, 500_000 - FEE)],
    );
    assert!(verdict(&s, &w, &psbt).is_ok());
}

/// RESP-r20 condition 1: the payer's script is read from the funding transactions whatever its type — the rule
/// compares scripts and never interprets them. Taproot, the two segwit v0 forms, the two legacy forms and a script
/// no standard describes: each is returned to, and none is confused with another.
#[test]
fn a_payer_of_any_script_type_is_returned_to() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    let h20 = [0x11u8; 20];
    let h32 = [0x22u8; 32];
    let payers: Vec<(&str, ScriptBuf)> = vec![
        ("p2tr", ScriptBuf::from_bytes([&[0x51u8, 0x20][..], &h32[..]].concat())),
        ("p2wsh", ScriptBuf::from_bytes([&[0x00u8, 0x20][..], &h32[..]].concat())),
        ("p2wpkh", ScriptBuf::from_bytes([&[0x00u8, 0x14][..], &h20[..]].concat())),
        ("p2sh", ScriptBuf::from_bytes([&[0xa9u8, 0x14][..], &h20[..], &[0x87u8][..]].concat())),
        ("p2pkh", ScriptBuf::from_bytes([&[0x76u8, 0xa9, 0x14][..], &h20[..], &[0x88u8, 0xac][..]].concat())),
        ("a future witness version", ScriptBuf::from_bytes([&[0x52u8, 0x20][..], &h32[..]].concat())),
    ];
    for (salt, (name, payer)) in payers.iter().enumerate() {
        let salt = 40 + u32::try_from(salt).unwrap();
        let (t, gs) = paying_tx(&[(payer.clone(), 500_000), (payer.clone(), 400_000)], &[(w.spk(0, 5), 800_000)], salt);
        let coin = [Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }];
        let psbt = refund(&w, &coin, &[ret(payer.clone(), 800_000 - FEE, 0)]);
        assert_eq!(
            classes(&s, &w, &psbt),
            Ok(vec![OutputClass::Return { input: 0, amount: 800_000 - FEE }]),
            "{name}: the coin goes back to its payer"
        );
        assert!(verdict(&s, &w, &psbt).is_ok(), "{name}");
        // and to no other script, of the same type or another
        for (other_name, other) in payers.iter().filter(|(n, _)| n != name) {
            let psbt = refund(&w, &coin, &[ret(other.clone(), 800_000 - FEE, 0)]);
            assert_eq!(classes(&s, &w, &psbt), Err(vec!["RETURN_SCRIPT"]), "{name} paid, {other_name} asked");
        }
    }
}

#[test]
fn the_same_address_without_the_mark_or_the_funders_is_an_unknown_destination() {
    // nothing is implicit: the host names the coin, the enclave checks it; an unmarked output is not searched for
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    let (t, gs) = plain(&w);
    let psbt =
        refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }], &[out(payer(), 800_000 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["DEST_UNKNOWN"]));
    // marked, but the coin was not offered with its funders
    let psbt = refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: None }], &[ret(payer(), 800_000 - FEE, 0)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_SCRIPT"]));
}

#[test]
fn two_payers_refused() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    let (t, gs) = paying_tx(&[(payer(), 500_000), (other_payer(), 400_000)], &[(w.spk(0, 5), 800_000)], 2);
    for to in [payer(), other_payer()] {
        let psbt = refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }], &[ret(to, 700_000, 0)]);
        assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_SEVERAL_PAYERS"]));
    }
}

#[test]
fn a_payjoin_coin_is_not_returnable_it_would_have_over_refunded_500_000() {
    // REQ-r20 §10: the payer pays 1,000,000 from his script, the merchant adds an own input of 500,000, and the own
    // output of T carries 1,500,000. Returning that coin to the payer would hand him 500,000 of the merchant's.
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, ClassCaps { max_per_tx: 2_000_000, max_per_window: 5_000_000 }), &keys(), H);
    let (t, gs) = paying_tx(&[(payer(), 1_000_000), (w.spk(0, 9), 500_000)], &[(w.spk(0, 5), 1_500_000)], 3);
    let psbt =
        refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }], &[ret(payer(), 1_500_000 - FEE, 0)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_SEVERAL_PAYERS"]));
    // nor the honest 1,000,000: the class does no arithmetic on contributions, such a refund needs a voucher
    let psbt = refund(
        &w,
        &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }],
        &[ret(payer(), 1_000_000, 0), change(&w, 500_000 - FEE)],
    );
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_SEVERAL_PAYERS"]));
}

#[test]
fn a_missing_or_foreign_funding_transaction_refused() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    let (t, gs) = plain(&w);
    // one of two missing
    let psbt =
        refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs[..1]) }], &[ret(payer(), 700_000, 0)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_GRANDPARENT"]));
    // the second replaced by a transaction that pays the same script but is not the one T spends
    let forged = funding_tx(&[(payer(), 400_000)], 999);
    let lie = [gs[0].clone(), forged];
    let psbt = refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&lie) }], &[ret(payer(), 700_000, 0)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_GRANDPARENT"]));
    // the two swapped: each is real, neither is at its input
    let swapped = [gs[1].clone(), gs[0].clone()];
    let psbt =
        refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&swapped) }], &[ret(payer(), 700_000, 0)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_GRANDPARENT"]));
    // an index skipped (0, 2), bytes that are not a transaction, a key of two bytes
    let mut psbt =
        refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }], &[ret(payer(), 700_000, 0)]);
    let second = psbt.inputs[0].proprietary.remove(&funding_key(1)).unwrap();
    psbt.inputs[0].proprietary.insert(funding_key(2), second.clone());
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_GRANDPARENT"]));
    psbt.inputs[0].proprietary.remove(&funding_key(2));
    psbt.inputs[0].proprietary.insert(funding_key(1), vec![0xff; 40]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_GRANDPARENT"]));
    psbt.inputs[0].proprietary.remove(&funding_key(1));
    let mut long = funding_key(1);
    long.key.push(0);
    psbt.inputs[0].proprietary.insert(long, second);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_GRANDPARENT"]));
}

#[test]
fn a_paying_transaction_over_the_input_bound_or_with_no_funder_refused() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    // eight inputs: the bound itself, accepted
    let eight: Vec<(ScriptBuf, u64)> = (0..8).map(|_| (payer(), 100_000)).collect();
    let (t, gs) = paying_tx(&eight, &[(w.spk(0, 5), 790_000)], 4);
    let psbt = refund(
        &w,
        &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }],
        &[ret(payer(), 700_000, 0), change(&w, 90_000 - FEE)],
    );
    assert_eq!(verdict(&s, &w, &psbt).err(), None, "eight inputs is within the bound");
    // nine
    let nine: Vec<(ScriptBuf, u64)> = (0..9).map(|_| (payer(), 100_000)).collect();
    let (t, gs) = paying_tx(&nine, &[(w.spk(0, 5), 890_000)], 5);
    let psbt = refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }], &[ret(payer(), 700_000, 0)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_FUNDING"]));
    // a coinbase-like T: it spends nothing, so nobody paid it
    let t = funding_tx(&[(w.spk(0, 5), 800_000)], 77);
    let g = funding_tx(&[(payer(), 800_000)], 78);
    let psbt = refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&[g]) }], &[ret(payer(), 700_000, 0)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_FUNDING"]));
}

/// The bound on what is decoded (RESP-r20 condition 3) is on the ATTACHED funding transactions too, not only on
/// the paying transaction's inputs: one input and nine attachments is refused by their count, before any of the nine
/// is decoded. (Without the count the refusal was another one, `RETURN_GRANDPARENT`, and no test noticed — the
/// co-author's review of pull request #99.)
#[test]
fn nine_funding_transactions_refused_whatever_the_paying_transaction_has() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    let (t, gs) = paying_tx(&[(payer(), 900_000)], &[(w.spk(0, 5), 800_000)], 6);
    let nine = vec![gs[0].clone(); 9];
    let psbt =
        refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&nine) }], &[ret(payer(), 700_000, 0)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_FUNDING"]));
}

#[test]
fn four_coins_offered_as_returnable_are_the_bound_and_five_are_refused() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, ClassCaps { max_per_tx: 1_000_000, max_per_window: 5_000_000 }), &keys(), H);
    let paid: Vec<(Transaction, Vec<Transaction>)> =
        (0..5u32).map(|i| paying_tx(&[(payer(), 110_000)], &[(w.spk(0, 20 + i), 100_000)], 30 + i)).collect();
    let coins = |n: usize| -> Vec<Coin> {
        paid.iter()
            .take(n)
            .enumerate()
            .map(|(i, (t, gs))| Coin { t, vout: 0, index: 20 + u32::try_from(i).unwrap(), branch: 0, gs: Some(gs) })
            .collect()
    };
    let outs = |n: u32| -> Vec<O> {
        let mut o: Vec<O> = (0..n).map(|k| ret(payer(), 90_000, k)).collect();
        o.push(change(&w, u64::from(n) * 10_000 - FEE));
        o
    };
    assert_eq!(verdict(&s, &w, &refund(&w, &coins(4), &outs(4))).err(), None, "four is the bound");
    assert_eq!(verdict(&s, &w, &refund(&w, &coins(5), &outs(5))).err(), Some(vec!["RETURN_TOO_MANY"]));
    // refused before anything is decoded: five coins whose funding transactions are garbage give the same reason
    let mut p = refund(&w, &coins(5), &outs(5));
    for i in p.inputs.iter_mut() {
        for v in i.proprietary.values_mut() {
            *v = vec![0xff; 8];
        }
    }
    assert_eq!(verdict(&s, &w, &p).err(), Some(vec!["RETURN_TOO_MANY"]));
}

#[test]
fn above_the_coin_twice_on_one_coin_or_to_another_script_refused() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    let (t, gs) = plain(&w);
    // a second own coin (not returnable) pays for the excess: the return is one satoshi above the coin it names
    let extra = funding_tx(&[(w.spk(0, 6), 300_000)], 50);
    let coins = [
        Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) },
        Coin { t: &extra, vout: 0, index: 6, branch: 0, gs: None },
    ];
    let psbt = refund(&w, &coins, &[ret(payer(), 800_001, 0), change(&w, 299_999 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_ABOVE_COIN"]));
    // exactly the coin: accepted
    let psbt = refund(&w, &coins, &[ret(payer(), 800_000, 0), change(&w, 300_000 - FEE)]);
    assert!(verdict(&s, &w, &psbt).is_ok());
    // two returns on one coin, each within it
    let psbt = refund(&w, &coins, &[ret(payer(), 400_000, 0), ret(payer(), 400_000, 0), change(&w, 300_000 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_TWICE"]));
    // the mark on an output that pays someone else
    let psbt = refund(&w, &coins, &[ret(other_payer(), 400_000, 0), change(&w, 700_000 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_SCRIPT"]));
    // the mark names the coin that was not offered, and an input that does not exist
    let psbt = refund(&w, &coins, &[ret(payer(), 200_000, 1), change(&w, 900_000 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_SCRIPT"]));
    let psbt = refund(&w, &coins, &[ret(payer(), 200_000, 2), change(&w, 900_000 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_SCRIPT"]));
}

#[test]
fn two_coins_of_one_payment_each_returned_in_full_in_separate_transactions() {
    // the co-author's accepting vector: T has two own outputs and no own input; all of its value came from the
    // payer, so both coins are his and both go back, one transaction each
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    let (t, gs) = paying_tx(&[(payer(), 1_000_000)], &[(w.spk(0, 5), 600_000), (w.spk(0, 6), 390_000)], 6);
    let first =
        refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }], &[ret(payer(), 600_000 - FEE, 0)]);
    let s = verdict(&s, &w, &first).expect("the first coin goes back");
    let second =
        refund(&w, &[Coin { t: &t, vout: 1, index: 6, branch: 0, gs: Some(&gs) }], &[ret(payer(), 390_000 - FEE, 0)]);
    let s = verdict(&s, &w, &second).expect("the second coin goes back");
    assert_eq!(s.window.ret_sum(), Some(990_000 - 2 * FEE));
    // and in one transaction: each coin backs its own return
    let s0 = init_state(v2(&w, &cold, caps()), &keys(), H);
    let both = refund(
        &w,
        &[
            Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) },
            Coin { t: &t, vout: 1, index: 6, branch: 0, gs: Some(&gs) },
        ],
        &[ret(payer(), 600_000 - FEE, 0), ret(payer(), 390_000, 1)],
    );
    assert!(verdict(&s0, &w, &both).is_ok());
}

#[test]
fn the_caps_of_the_class_and_the_class_switched_off() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    // per transaction: 1,000,000 is the cap, a coin of 1,200,000 does not go back in one piece
    let (t, gs) = paying_tx(&[(payer(), 1_300_000)], &[(w.spk(0, 5), 1_200_000)], 7);
    let coin = [Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }];
    let psbt = refund(&w, &coin, &[ret(payer(), 1_000_001, 0), change(&w, 199_999 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["CAP_RETURN_TX"]));
    let psbt = refund(&w, &coin, &[ret(payer(), 1_000_000, 0), change(&w, 200_000 - FEE)]);
    let s = verdict(&s, &w, &psbt).expect("at the cap");
    // per window: 1,500,000; 1,000,000 is used, 500,001 more is over, 500,000 is at the cap
    let (t2, gs2) = paying_tx(&[(payer(), 700_000)], &[(w.spk(0, 6), 600_000)], 8);
    let coin2 = [Coin { t: &t2, vout: 0, index: 6, branch: 0, gs: Some(&gs2) }];
    let psbt = refund(&w, &coin2, &[ret(payer(), 500_001, 0), change(&w, 99_999 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["CAP_RETURN_WINDOW"]));
    let psbt = refund(&w, &coin2, &[ret(payer(), 500_000, 0), change(&w, 100_000 - FEE)]);
    assert!(verdict(&s, &w, &psbt).is_ok());
    // a payment that returns nothing is not judged against the return counter, however full it is
    let listed = refund(&w, &coin2, &[out(cold.spk(0, 3), 100_000), change(&w, 500_000 - FEE)]);
    let mut full = s.clone();
    let h = full.window.head_slot();
    full.window.ret[h] = 9_000_000;
    assert!(verdict(&full, &w, &listed).is_ok());
    // the class off (zero caps): a return is refused by its presence, a zero-value one included
    let off = init_state(v2(&w, &cold, ClassCaps { max_per_tx: 0, max_per_window: 0 }), &keys(), H);
    let psbt = refund(&w, &coin2, &[ret(payer(), 100_000, 0), change(&w, 500_000 - FEE)]);
    assert_eq!(verdict(&off, &w, &psbt).err(), Some(vec!["CAP_RETURN_TX", "CAP_RETURN_WINDOW"]));
    let psbt = refund(&w, &coin2, &[ret(payer(), 0, 0), change(&w, 600_000 - FEE)]);
    assert_eq!(verdict(&off, &w, &psbt).err(), Some(vec!["CAP_RETURN_TX", "CAP_RETURN_WINDOW"]));
    // either cap at zero is the class off: a zero window cap alone refuses the zero-value return as well, on an
    // empty counter (the co-author's review of 7a89539: the window cap was compared by amount only)
    let off = init_state(v2(&w, &cold, ClassCaps { max_per_tx: 1_000_000, max_per_window: 0 }), &keys(), H);
    assert_eq!(verdict(&off, &w, &psbt).err(), Some(vec!["CAP_RETURN_WINDOW"]));
    let off = init_state(v2(&w, &cold, ClassCaps { max_per_tx: 0, max_per_window: 1_500_000 }), &keys(), H);
    assert_eq!(verdict(&off, &w, &psbt).err(), Some(vec!["CAP_RETURN_TX"]));
}

/// Issue #118: the return counter is a sliding window like every other capped sum. Usage leaves it as the heights
/// pass (both sides of the expiry edge, as `window_r15.rs` walks it for the older counters: W = 144, buckets of 12),
/// and a longer window — a tightening, in force at once — carries the usage over instead of handing out a fresh
/// allowance.
#[test]
fn return_usage_leaves_the_window_with_the_heights_and_is_carried_into_a_longer_window() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let mut s = init_state(v2(&w, &cold, caps()), &keys(), H); // 1,500,000 per window
    let o = s.window.origin;
    let h = o + 5 * 12 + 3;
    set_best(&mut s, h);
    s.roll_window();
    let head = s.window.head_slot();
    s.window.ret[head] = 1_500_000;
    let (t, gs) = paying_tx(&[(payer(), 700_000)], &[(w.spk(0, 6), 600_000)], 8);
    let coin = [Coin { t: &t, vout: 0, index: 6, branch: 0, gs: Some(&gs) }];
    let psbt = refund(&w, &coin, &[ret(payer(), 100_000, 0), change(&w, 500_000 - FEE)]);
    for (at, what) in
        [(h, "the same block"), (h + 144 - 1, "W − 1 later"), (o + 18 * 12 - 1, "the last block of bucket 5 + N")]
    {
        let mut at_h = s.clone();
        set_best(&mut at_h, at);
        assert_eq!(verdict(&at_h, &w, &psbt).err(), Some(vec!["CAP_RETURN_WINDOW"]), "{what} ({at}): must refuse");
    }
    let mut later = s.clone();
    set_best(&mut later, o + 18 * 12);
    let after = verdict(&later, &w, &psbt).expect("the first block of bucket 5 + N + 1: the usage has left the ring");
    assert_eq!(after.window.ret_sum(), Some(100_000));
    // a longer window: every past charge in one bucket, nothing dropped, and the cap still refuses
    let mut longer = s.clone();
    longer.mandate.limits.window_blocks = 288;
    longer.roll_window();
    assert_eq!((longer.window.bucket, longer.window.ret_sum()), (24, Some(1_500_000)));
    assert_eq!(verdict(&longer, &w, &psbt).err(), Some(vec!["CAP_RETURN_WINDOW"]));
}

/// Issue #118: under a version 2 mandate the fee cap of the window and the caps of a trusted entry bind as under
/// version 1 (the judge has no version branch there; this is the same code reached with the other version).
#[test]
fn the_fee_window_and_the_trusted_caps_bind_under_version_2() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let mut m = v2(&w, &cold, caps());
    m.limits.max_fee_per_window = Some(10_000);
    m.destinations.trusted[0].max_per_tx = 300_000;
    m.destinations.trusted[0].max_per_window = 400_000;
    assert_eq!(m.validate(), Ok(()));
    let s = init_state(m, &keys(), H);
    let (t, gs) = paying_tx(&[(payer(), 700_000)], &[(w.spk(0, 6), 600_000)], 8);
    let coin = [Coin { t: &t, vout: 0, index: 6, branch: 0, gs: Some(&gs) }];
    // a trusted entry's caps
    let listed = |amount: u64| refund(&w, &coin, &[out(cold.spk(0, 3), amount), change(&w, 600_000 - amount - FEE)]);
    assert_eq!(verdict(&s, &w, &listed(300_001)).err(), Some(vec!["CAP_TRUSTED_TX"]));
    assert!(verdict(&s, &w, &listed(300_000)).is_ok());
    let mut used = s.clone();
    let ring = used.window.ring_len();
    let head = used.window.head_slot();
    let mut r = vec![0; ring];
    r[head] = 200_000;
    used.window.trusted = vec![("cold".into(), r)];
    assert_eq!(verdict(&used, &w, &listed(200_001)).err(), Some(vec!["CAP_TRUSTED_WINDOW"]));
    assert!(verdict(&used, &w, &listed(200_000)).is_ok());
    // the fee cap of the window, on a return
    let mut fees = s.clone();
    fees.window.fees[head] = 10_000 - FEE + 1;
    let refund_100k = refund(&w, &coin, &[ret(payer(), 100_000, 0), change(&w, 500_000 - FEE)]);
    assert_eq!(verdict(&fees, &w, &refund_100k).err(), Some(vec!["FEE_WINDOW"]));
    fees.window.fees[head] = 10_000 - FEE;
    assert!(verdict(&fees, &w, &refund_100k).is_ok());
}

/// Issue #118, the last sentence of the threat model's version 2 paragraph in one place: with `return` off and no
/// voucher, no transaction that pays a script outside the wallet and the mandate's list is signed — plain, marked
/// as a return, to the payer itself, or for a zero amount.
#[test]
fn with_return_off_and_no_voucher_nothing_leaves_to_a_script_the_owner_did_not_list() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, ClassCaps { max_per_tx: 0, max_per_window: 0 }), &keys(), H);
    let (t, gs) = paying_tx(&[(payer(), 700_000)], &[(w.spk(0, 6), 600_000)], 8);
    let coin = [Coin { t: &t, vout: 0, index: 6, branch: 0, gs: Some(&gs) }];
    let plain = [Coin { t: &t, vout: 0, index: 6, branch: 0, gs: None }];
    for (what, psbt, why) in [
        (
            "an unknown script, unmarked",
            refund(&w, &plain, &[out(other_payer(), 100_000), change(&w, 500_000 - FEE)]),
            vec!["DEST_UNKNOWN"],
        ),
        (
            "the payer's script, unmarked",
            refund(&w, &plain, &[out(payer(), 100_000), change(&w, 500_000 - FEE)]),
            vec!["DEST_UNKNOWN"],
        ),
        (
            "the payer's script, as a return",
            refund(&w, &coin, &[ret(payer(), 100_000, 0), change(&w, 500_000 - FEE)]),
            vec!["CAP_RETURN_TX", "CAP_RETURN_WINDOW"],
        ),
        (
            "a return of nothing",
            refund(&w, &coin, &[ret(payer(), 0, 0), change(&w, 600_000 - FEE)]),
            vec!["CAP_RETURN_TX", "CAP_RETURN_WINDOW"],
        ),
        (
            "another script, as a return",
            refund(&w, &coin, &[ret(other_payer(), 100_000, 0), change(&w, 500_000 - FEE)]),
            vec!["RETURN_SCRIPT"],
        ),
    ] {
        assert_eq!(verdict(&s, &w, &psbt).err(), Some(why), "{what}");
    }
    // what the same mandate still signs: the wallet's own keys and the listed destination
    assert!(verdict(&s, &w, &refund(&w, &plain, &[out(cold.spk(0, 3), 100_000), change(&w, 500_000 - FEE)])).is_ok());
    assert!(verdict(&s, &w, &refund(&w, &plain, &[change(&w, 600_000 - FEE)])).is_ok());
}

/// The addendum of 2026-12-22: a return pays whoever holds the payer's key, and that can be root (the merchant's old
/// hot wallet, whose seed is on the server, moving money in). The change branch is where the owner's own money goes:
/// a coin on it does not go back, whoever paid it. The same coin on the receive branch is the accepting case.
#[test]
fn a_coin_on_the_change_branch_is_not_returnable() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    let (t, gs) = paying_tx(&[(payer(), 700_000)], &[(w.spk(1, 5), 600_000), (w.spk(0, 5), 90_000)], 21);
    let on_change = [Coin { t: &t, vout: 0, index: 5, branch: 1, gs: Some(&gs) }];
    let psbt = refund(&w, &on_change, &[ret(payer(), 500_000, 0), change(&w, 100_000 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["RETURN_CHANGE_COIN"]));
    // not marked: the coin is spent as any own coin, the funders attached to it change nothing
    let psbt = refund(&w, &on_change, &[out(cold.spk(0, 3), 500_000), change(&w, 100_000 - FEE)]);
    assert!(verdict(&s, &w, &psbt).is_ok());
    // and to the payer's address without the mark it is an unknown destination, as for any coin
    let psbt = refund(&w, &on_change, &[out(payer(), 500_000), change(&w, 100_000 - FEE)]);
    assert_eq!(verdict(&s, &w, &psbt).err(), Some(vec!["DEST_UNKNOWN"]));
    // the receive-branch output of the same payment goes back
    let on_receive = [Coin { t: &t, vout: 1, index: 5, branch: 0, gs: Some(&gs) }];
    let psbt = refund(&w, &on_receive, &[ret(payer(), 90_000 - FEE, 0)]);
    assert!(verdict(&s, &w, &psbt).is_ok());
}

#[test]
fn own_and_listed_come_before_return() {
    // REQ-r20 §8, the precedence: an output that is the wallet's own, or a listed destination, is that — whatever
    // it is marked as — and is charged to that class
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold, caps()), &keys(), H);
    // the "payer" is the owner's listed cold wallet: the coin came from it and goes back to it
    let cold_spk = cold.spk(0, 3);
    let (t, gs) = paying_tx(&[(cold_spk.clone(), 900_000)], &[(w.spk(0, 5), 800_000)], 9);
    let psbt = refund(
        &w,
        &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }],
        &[ret(cold_spk.clone(), 800_000 - FEE, 0)],
    );
    let c = classes(&s, &w, &psbt).unwrap();
    assert!(matches!(c[0], OutputClass::Trusted { .. }), "listed wins over return: {c:?}");
    let after = verdict(&s, &w, &psbt).unwrap();
    assert_eq!(after.window.ret_sum(), Some(0));
    // an own output with a verified hint and the mark: own
    let mut o = change(&w, 800_000 - FEE);
    o.return_of = Some(0);
    let psbt = refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }], &[o]);
    let c = classes(&s, &w, &psbt).unwrap();
    assert!(matches!(c[0], OutputClass::Own { .. }), "own wins over return: {c:?}");
}

#[test]
fn version_1_keeps_refusing_every_proprietary_field_and_version_2_every_other_one() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let (t, gs) = plain(&w);
    let psbt = refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }], &[ret(payer(), 100_000, 0)]);
    // version 1: the fields are unknown fields, as before this request (and not an unlisted payment)
    let s1 = init_state(base_mandate(&w, &cold), &keys(), H);
    assert_eq!(verdict(&s1, &w, &psbt).err(), Some(vec!["UNKNOWN_FIELD"]));
    // the mark alone, on an input without funders, under version 1
    let psbt1 = refund(&w, &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: None }], &[ret(payer(), 100_000, 0)]);
    assert_eq!(verdict(&s1, &w, &psbt1).err(), Some(vec!["UNKNOWN_FIELD"]));
    // version 2: another prefix, another subtype, a second field on the output, key data on the mark
    let s2 = init_state(v2(&w, &cold, caps()), &keys(), H);
    let good = || {
        refund(
            &w,
            &[Coin { t: &t, vout: 0, index: 5, branch: 0, gs: Some(&gs) }],
            &[ret(payer(), 100_000, 0), change(&w, 700_000 - FEE)],
        )
    };
    let stray =
        |prefix: &[u8], subtype: u8, key: &[u8]| ProprietaryKey { prefix: prefix.to_vec(), subtype, key: key.to_vec() };
    let mut p = good();
    p.inputs[0].proprietary.insert(stray(b"other", PSBT_IN_FUNDING_TX, &[2]), vec![1]);
    assert_eq!(verdict(&s2, &w, &p).err(), Some(vec!["UNKNOWN_FIELD"]));
    let mut p = good();
    p.inputs[0].proprietary.insert(stray(PSBT_PREFIX, 0x7f, &[2]), vec![1]);
    assert_eq!(verdict(&s2, &w, &p).err(), Some(vec!["UNKNOWN_FIELD"]));
    let mut p = good();
    p.outputs[0].proprietary.insert(stray(PSBT_PREFIX, 0x7f, &[]), vec![1]);
    assert_eq!(verdict(&s2, &w, &p).err(), Some(vec!["UNKNOWN_FIELD"]));
    let mut p = good();
    p.outputs[0].proprietary.clear();
    p.outputs[0].proprietary.insert(stray(PSBT_PREFIX, PSBT_OUT_RETURN_OF, &[0]), 0u32.to_le_bytes().to_vec());
    assert_eq!(verdict(&s2, &w, &p).err(), Some(vec!["UNKNOWN_FIELD"]));
    let mut p = good();
    p.proprietary.insert(stray(PSBT_PREFIX, PSBT_IN_FUNDING_TX, &[0]), vec![1]);
    assert_eq!(verdict(&s2, &w, &p).err(), Some(vec!["UNKNOWN_FIELD"]), "the global map admits nothing");
    // a mark of the wrong length
    let mut p = good();
    for v in p.outputs[0].proprietary.values_mut() {
        v.push(0);
    }
    assert_eq!(verdict(&s2, &w, &p).err(), Some(vec!["RETURN_SCRIPT"]));
    // funders offered for an input that is not the wallet's (the hint removed): no coin of ours to return
    let mut p = good();
    p.inputs[0].bip32_derivation.clear();
    assert_eq!(verdict(&s2, &w, &p).err(), Some(vec!["RETURN_SCRIPT"]));
    // and the unaltered transaction is accepted, so each refusal above is the alteration's
    assert_eq!(verdict(&s2, &w, &good()).err(), None);
}
