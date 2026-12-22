//! REQ-r20, enforcement: what a version 2 mandate does with a payment to a script the owner did not list.
//! (`return` has its own file, `return_r20.rs`; `voucher` is not wired in yet, so a payment that is not a return is
//! refused.)

mod common;

use common::*;
use signer_core::classify::classify;
use signer_core::judge::{judge, Verdict};
use signer_core::mandate::*;
use signer_core::state::State;

const H: u32 = 250_100;

fn v2(w: &Wallet, cold: &Wallet) -> Mandate {
    let mut m = base_mandate(w, cold);
    m.version = MANDATE_VERSION_2;
    m.destinations.unlisted = ClassCaps { max_per_tx: 0, max_per_window: 0 };
    m.destinations.payouts = Some(Payouts {
        ret: ClassCaps { max_per_tx: 1_000_000, max_per_window: 5_000_000 },
        voucher_max_per_window: 2_000_000,
        voucher_pk: None,
    });
    m.limits.max_fee_per_window = Some(500_000);
    assert_eq!(m.validate(), Ok(()));
    m
}

/// in: own(0,5) 2,000,000; out: `to` gets `amount`, the rest less the fee goes to own change (1,0)
fn payout(w: &Wallet, to: bitcoin::ScriptBuf, amount: u64) -> bitcoin::Psbt {
    let change = 2_000_000u64.checked_sub(amount).and_then(|v| v.checked_sub(2_000)).unwrap();
    build_psbt(
        w,
        &[In::Own { branch: 0, index: 5, amount: 2_000_000, hint: true }],
        &[Out { spk: to, amount, hint: None }, Out { spk: w.spk(1, 0), amount: change, hint: Some((1, 0)) }],
        2,
        false,
    )
    .psbt
}

fn verdict(s: &State, w: &Wallet, psbt: &bitcoin::Psbt) -> Result<(), Vec<&'static str>> {
    let c = match classify(&secp(), &psbt.serialize(), &w.account, &s.mandate, s.own_index_bound) {
        Ok(c) => c,
        Err(r) => return Err(r.0.iter().map(|x| x.code()).collect()),
    };
    match judge(s, &c, None) {
        Verdict::Accept { .. } => Ok(()),
        Verdict::Refuse { refusal, .. } => Err(refusal.0.iter().map(|x| x.code()).collect()),
    }
}

#[test]
fn version_2_refuses_a_payment_to_an_unknown_script_by_name() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold), &keys(), H);
    // the amount version 1 would have paid without a question
    assert_eq!(verdict(&s, &w, &payout(&w, foreign_spk(1), 500_000)), Err(vec!["DEST_UNKNOWN"]));
    // one satoshi
    assert_eq!(verdict(&s, &w, &payout(&w, foreign_spk(1), 1)), Err(vec!["DEST_UNKNOWN"]));
}

#[test]
fn version_2_refuses_a_zero_value_output_to_an_unknown_script() {
    // the case zero caps alone would let through: nothing is paid, and the output still names a script nobody
    // vouched for
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let s = init_state(v2(&w, &cold), &keys(), H);
    assert_eq!(verdict(&s, &w, &payout(&w, foreign_spk(1), 0)), Err(vec!["DEST_UNKNOWN"]));
}

#[test]
fn version_1_pays_the_same_transaction_and_version_2_still_pays_listed_and_own() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    // version 1: the unlisted budget pays it (this is the behaviour version 2 removes)
    let s1 = init_state(base_mandate(&w, &cold), &keys(), H);
    assert_eq!(verdict(&s1, &w, &payout(&w, foreign_spk(1), 500_000)), Ok(()));
    // version 2: a listed destination is paid as before
    let s2 = init_state(v2(&w, &cold), &keys(), H);
    assert_eq!(verdict(&s2, &w, &payout(&w, cold.spk(0, 3), 500_000)), Ok(()));
}

#[test]
fn usage_left_by_version_1_does_not_block_version_2() {
    // a wallet that moved from version 1 with unlisted usage still in the window: version 2's zero caps are not a
    // window cap, so a listed payment goes through
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let mut s = init_state(v2(&w, &cold), &keys(), H);
    spend_in_head(&mut s, 400_000, 400_000, 2_000);
    assert_eq!(verdict(&s, &w, &payout(&w, cold.spk(0, 3), 500_000)), Ok(()));
    // and the unknown script is still refused, by its own name only
    assert_eq!(verdict(&s, &w, &payout(&w, foreign_spk(1), 500_000)), Err(vec!["DEST_UNKNOWN"]));
}
