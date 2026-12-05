//! Issue #40 (review of main at 54e4000): the trusted-label usage list had no bound at judge time, while a sealed
//! state with more than `MAX_TRUSTED` = 64 usage entries does not decode. A mandate holds at most 64 trusted entries,
//! so the 65th label with spending inside one window takes owner-signed policy changes inside that window (a
//! tightening removes a label, a loosening adds another before the window has passed). The property: every state the
//! judge step accepts decodes; the payment that would add the 65th label is refused instead.
#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small fixture values — reason on this line

mod common;

use common::*;
use signer_core::classify::classify;
use signer_core::judge::{judge, Verdict};
use signer_core::state::State;

/// 64 labels with spending still inside the window, none of them the mandate's "cold" (as left behind by tightenings).
fn full_usage_list(s: &mut State) {
    let ring = s.window.ring_len();
    let head = s.window.head_slot();
    s.window.trusted = (0..64)
        .map(|i| {
            let mut r = vec![0u64; ring];
            r[head] = 1_000;
            (format!("old-{i:02}"), r)
        })
        .collect();
}

fn pay_cold(w: &Wallet, cold: &Wallet) -> Vec<u8> {
    build_psbt(
        w,
        &[In::Own { branch: 0, index: 5, amount: 2_000_000, hint: true }],
        &[
            Out { spk: cold.spk(0, 0), amount: 500_000, hint: None },
            Out { spk: w.spk(1, 0), amount: 1_499_000, hint: Some((1, 0)) },
        ],
        2,
        false,
    )
    .psbt
    .serialize()
}

#[test]
fn the_65th_label_with_usage_is_refused_and_the_state_still_decodes() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut s = init_state(base_mandate(&w, &cold), &k, 250_000);
    full_usage_list(&mut s);
    assert!(State::decode(&s.encode()).is_ok(), "64 usage entries decode");
    let p = pay_cold(&w, &cold);
    let c = classify(&secp(), &p, &w.account, &s.mandate, s.own_index_bound).unwrap();
    match judge(&s, &c, None) {
        Verdict::Accept { state, .. } => {
            panic!(
                "accepted with {} usage entries; the committed state decodes: {}",
                state.window.trusted.len(),
                State::decode(&state.encode()).is_ok()
            )
        }
        Verdict::Refuse { disarm, .. } => {
            assert!(disarm.is_none(), "the refusal changes no state");
        }
    }
}

#[test]
fn a_label_already_in_the_list_is_still_charged_at_64() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut s = init_state(base_mandate(&w, &cold), &k, 250_000);
    full_usage_list(&mut s);
    s.window.trusted[63].0 = "cold".into();
    let p = pay_cold(&w, &cold);
    let c = classify(&secp(), &p, &w.account, &s.mandate, s.own_index_bound).unwrap();
    match judge(&s, &c, None) {
        Verdict::Accept { state, .. } => {
            assert_eq!(state.window.trusted.len(), 64);
            assert!(State::decode(&state.encode()).is_ok());
        }
        Verdict::Refuse { refusal, .. } => panic!("refused: {:?}", refusal.0),
    }
}
