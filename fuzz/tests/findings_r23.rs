//! REQ-r23 D2, issue #165 (found by the co-author, 2026-12-30): an own input raises the index bound for own outputs
//! by at most `ownIndexGap` above the bound the state held at entry. His reproducer, turned into the refusal it must
//! be; the edge; and the store of his review of PR #168, which the first form of the rule had locked out.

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
fn finding_issue_165_a_small_coin_lifts_the_index_limit_by_one_gap_only() {
    const FAR: u32 = 2_000_000_000;
    const ALL: u64 = 5_000_000_000;
    let (w, s) = fresh();
    let coins = [In::Own { branch: 0, index: 5, amount: ALL, hint: true }];
    let to = |index: u32| [Out { spk: w.spk(1, index), amount: ALL - 1_000, hint: Some((1, index)) }];
    // all coins to a far change address: refused
    assert!(matches!(ask(&s, &w, &coins, &to(FAR)), Err(r) if r.0 == [Reason::ChangeIndexBeyondGap]));
    // a coin of 2,000 sat on that address is spent: accepted (an own input at any index); the bound moves one gap
    let small = [In::Own { branch: 1, index: FAR, amount: 2_000, hint: true }];
    let back = [Out { spk: w.spk(1, 0), amount: 1_000, hint: Some((1, 0)) }];
    let Ok(Verdict::Accept { state, .. }) = ask(&s, &w, &small, &back) else { panic!("an own input at any index") };
    assert_eq!(state.own_index_bound, [0, 100], "one gap above the entry bound, not two billion");
    // the same payment to a neighbour of that address: still refused
    assert!(matches!(ask(&state, &w, &coins, &to(FAR + 50)), Err(r) if r.0 == [Reason::ChangeIndexBeyondGap]));
}

#[test]
fn an_own_input_raises_the_bound_by_at_most_one_gap() {
    let (w, s) = fresh();
    let back = [Out { spk: w.spk(1, 0), amount: 1_000, hint: Some((1, 0)) }];
    // the last index an own output may use today (bound 0 + gap 100 - 1): the input raises the bound past it
    let edge = [In::Own { branch: 0, index: 99, amount: 2_000, hint: true }];
    let Ok(Verdict::Accept { state, .. }) = ask(&s, &w, &edge, &back) else { panic!("refused") };
    assert_eq!(state.own_index_bound, [100, 1]);
    // one beyond: the same bound, the cap
    let beyond = [In::Own { branch: 0, index: 100, amount: 2_000, hint: true }];
    let Ok(Verdict::Accept { state, .. }) = ask(&s, &w, &beyond, &back) else { panic!("refused") };
    assert_eq!(state.own_index_bound, [100, 1]);
    // several far inputs in one transaction: one gap, not one each (measured against the bound at entry)
    let many: Vec<In> =
        [5_000, 6_000, 7_000].iter().map(|&index| In::Own { branch: 0, index, amount: 2_000, hint: true }).collect();
    let all_back = [Out { spk: w.spk(1, 0), amount: 5_000, hint: Some((1, 0)) }];
    let Ok(Verdict::Accept { state, .. }) = ask(&s, &w, &many, &all_back) else { panic!("refused") };
    assert_eq!(state.own_index_bound, [100, 1]);
}

/// The store of the co-author's review: it is paid on receive addresses far apart and wants to pay its own recent
/// receive address. The bound follows by one gap per signing, and the payment passes once it is within range.
#[test]
fn a_store_paid_on_far_receive_addresses_catches_up_one_gap_per_signing() {
    let (w, mut s) = fresh();
    let spend = |s: &State, index: u32| {
        let coin = [In::Own { branch: 0, index, amount: 1_000_000, hint: true }];
        let change = [Out { spk: w.spk(1, 0), amount: 999_000, hint: Some((1, 0)) }];
        let Ok(Verdict::Accept { state, .. }) = ask(s, &w, &coin, &change) else { panic!("refused at {index}") };
        state
    };
    let to_own_602 = |s: &State| {
        let coin = [In::Own { branch: 1, index: 0, amount: 1_000_000, hint: true }];
        let out = [Out { spk: w.spk(0, 602), amount: 999_000, hint: Some((0, 602)) }];
        ask(s, &w, &coin, &out)
    };
    for (index, bound) in [(150, 100), (300, 200), (450, 300), (600, 400)] {
        s = spend(&s, index);
        assert_eq!(s.own_index_bound[0], bound);
    }
    assert!(matches!(to_own_602(&s), Err(r) if r.0 == [Reason::ChangeIndexBeyondGap]), "500 is not past 602 yet");
    s = spend(&s, 600);
    s = spend(&s, 600);
    assert_eq!(s.own_index_bound[0], 600);
    let Ok(Verdict::Accept { state, .. }) = to_own_602(&s) else { panic!("the store's own recent address") };
    assert_eq!(state.own_index_bound[0], 603);
}
