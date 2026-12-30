//! REQ-r23 D, issue #165 (found by the co-author, 2026-12-30): an own input raises the index bound for own outputs
//! only within the range an own output may use. His reproducer, turned into the refusal it must be, and the edge.

use signer_core::classify::classify;
use signer_core::judge::{judge, Verdict};
use signer_core::reason::{Reason, Refusal};
use signer_core::state::State;
use tee_signer_fuzz::fixtures::*;

fn ask(s: &State, w: &Wallet, ins: &[In], outs: &[Out]) -> Result<Verdict, Refusal> {
    let p = build_psbt(w, ins, outs, 2, false);
    let c = classify(&secp(), &p.psbt.serialize(), &w.account, &s.mandate, s.own_index_bound)?;
    Ok(judge(s, &c, None))
}

fn fresh() -> (Wallet, State) {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let mut s = init_state(base_mandate(&w, &cold), &keys(), 250_000);
    set_best(&mut s, 250_100);
    assert_eq!((s.mandate.limits.own_index_gap, s.own_index_bound), (100, [0, 0]));
    (w, s)
}

#[test]
fn finding_issue_165_a_small_coin_does_not_lift_the_index_limit_of_own_outputs() {
    const FAR: u32 = 2_000_000_000;
    const ALL: u64 = 5_000_000_000;
    let (w, s) = fresh();
    let coins = [In::Own { branch: 0, index: 5, amount: ALL, hint: true }];
    let to = |index: u32| [Out { spk: w.spk(1, index), amount: ALL - 1_000, hint: Some((1, index)) }];
    // all coins to a far change address: refused
    assert!(matches!(ask(&s, &w, &coins, &to(FAR)), Err(r) if r.0 == [Reason::ChangeIndexBeyondGap]));
    // a coin of 2,000 sat on that address is spent: accepted (an own input at any index), and the bound stays
    let small = [In::Own { branch: 1, index: FAR, amount: 2_000, hint: true }];
    let back = [Out { spk: w.spk(1, 0), amount: 1_000, hint: Some((1, 0)) }];
    let Ok(Verdict::Accept { state, .. }) = ask(&s, &w, &small, &back) else { panic!("an own input at any index") };
    assert_eq!(state.own_index_bound, [0, 1], "only the own output at change index 0 moved the bound");
    // the same payment to a neighbour of that address: still refused
    assert!(matches!(ask(&state, &w, &coins, &to(FAR + 50)), Err(r) if r.0 == [Reason::ChangeIndexBeyondGap]));
}

#[test]
fn an_own_input_raises_the_bound_only_within_the_output_range() {
    let (w, s) = fresh();
    let back = [Out { spk: w.spk(1, 0), amount: 1_000, hint: Some((1, 0)) }];
    // the last index an own output may use today (bound 0 + gap 100 - 1): the input raises the bound past it
    let edge = [In::Own { branch: 0, index: 99, amount: 2_000, hint: true }];
    let Ok(Verdict::Accept { state, .. }) = ask(&s, &w, &edge, &back) else { panic!("refused") };
    assert_eq!(state.own_index_bound, [100, 1]);
    // one beyond: spent, and the bound stays
    let beyond = [In::Own { branch: 0, index: 100, amount: 2_000, hint: true }];
    let Ok(Verdict::Accept { state, .. }) = ask(&s, &w, &beyond, &back) else { panic!("refused") };
    assert_eq!(state.own_index_bound, [0, 1]);
    // a store that was paid on receive index 5,000 spends that coin and gets its change at the next change index
    let paid = [In::Own { branch: 0, index: 5_000, amount: 1_000_000, hint: true }];
    let change = [Out { spk: w.spk(1, 1), amount: 999_000, hint: Some((1, 1)) }];
    let Ok(Verdict::Accept { state: after, .. }) = ask(&state, &w, &paid, &change) else { panic!("refused") };
    assert_eq!(after.own_index_bound, [0, 2]);
}
