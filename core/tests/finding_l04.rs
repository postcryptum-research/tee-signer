//! L-04 (2026-12-02 re-audit) reproducer, committed before the fix (`9ee6a9c`) asserting today's behaviour: the per-window
//! caps were summed over FIXED windows, so the whole cap spent in the last block of one window and again in the first
//! block of the next left 2 × cap within two blocks. Inverted by REQ-r15's sliding window: the second spend is
//! `CAP_WINDOW`.

mod common;

use common::*;
use signer_core::classify::classify;
use signer_core::judge::{judge, Verdict};
use signer_core::reason::Reason;

#[test]
fn finding_l04_two_caps_leave_across_a_window_boundary_in_two_blocks() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut m = base_mandate(&w, &cold);
    m.limits.window_max_outflow = 1_000_000;
    let len = m.limits.window_blocks;
    let mut s0 = init_state(m, &k, 0);
    let start = s0.window.origin;
    let last = start.checked_add(len).and_then(|x| x.checked_sub(1)).unwrap();
    set_best(&mut s0, last);
    let secp = secp();
    let spend = |idx: u32| {
        build_psbt(
            &w,
            &[In::Own { branch: 0, index: idx, amount: 2_000_000, hint: true }],
            &[
                Out { spk: foreign_spk(1), amount: 900_000, hint: None },
                Out { spk: w.spk(1, idx), amount: 1_098_000, hint: Some((1, idx)) },
            ],
            2,
            false,
        )
        .psbt
        .serialize()
    };
    // the last block of the old fixed window: 902_000 of the 1_000_000 cap
    let c = classify(&secp, &spend(5), &w.account, &s0.mandate, s0.own_index_bound).unwrap();
    let Verdict::Accept { state: mut s1, .. } = judge(&s0, &c, None) else { panic!("first spend accepted") };
    assert_eq!(s1.window.outflow_sum(), Some(902_000));
    // one block later, where the next fixed window began: refused — the sliding window still counts the first spend
    set_best(&mut s1, last.checked_add(1).unwrap());
    let c = classify(&secp, &spend(6), &w.account, &s1.mandate, s1.own_index_bound).unwrap();
    let Verdict::Refuse { refusal, .. } = judge(&s1, &c, None) else {
        panic!("2 × 902_000 within two blocks accepted")
    };
    assert_eq!(refusal.0, vec![Reason::CapWindow]);
}
