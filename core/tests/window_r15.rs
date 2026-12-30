//! REQ-r15 (L-04): the bucketed sliding window — the vectors of the REQ's §4, negative first. W = 144 in the fixture
//! mandate: buckets of b = 12, N = 12, a ring of 13; the cap holds over ANY 144 consecutive blocks, and a further spend
//! is accepted again N·b + 1 … (N + 1)·b = 145 … 156 blocks after the one that used the budget (REQ-r16 §3).
#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small fixture heights and amounts — reason on this line

mod common;

use common::*;
use signer_core::classify::classify;
use signer_core::judge::{judge, Verdict};
use signer_core::mandate::Mandate;
use signer_core::reason::Reason;
use signer_core::update::Message;
use signer_core::state::{window_geometry, State, Window, MAX_BUCKETS, STATE_VERSION_WINDOW};

fn payout(w: &Wallet, dest: bitcoin::ScriptBuf, amount: u64, fee: u64) -> Vec<u8> {
    build_psbt(
        w,
        &[In::Own { branch: 0, index: 5, amount: 2_000_000, hint: true }],
        &[
            Out { spk: dest, amount, hint: None },
            Out { spk: w.spk(1, 0), amount: 2_000_000 - amount - fee, hint: Some((1, 0)) },
        ],
        2,
        false,
    )
    .psbt
    .serialize()
}

fn verdict(s: &State, w: &Wallet, psbt: &[u8]) -> Result<State, Vec<Reason>> {
    let c = classify(&secp(), psbt, &w.account, &s.mandate, s.own_index_bound).unwrap();
    match judge(s, &c, None) {
        Verdict::Accept { state, .. } => Ok(state),
        Verdict::Refuse { refusal, .. } => Err(refusal.0),
    }
}

/// A full cap spent in bucket 5 (height `h`); a further spend is refused at `h + W − 1` and at the last block of bucket
/// `5 + N`, and accepted from the first block of bucket `5 + N + 1` — both sides of the expiry edge, for one capped sum.
fn edge(m: Mandate, fill: impl Fn(&mut State), psbt: impl Fn(&Wallet) -> Vec<u8>, reason: Reason) {
    let (w, k) = (wallet(0x01), keys());
    let mut s = init_state(m, &k, 250_000);
    let o = s.window.origin;
    let h = o + 5 * 12 + 3;
    set_best(&mut s, h);
    s.roll_window();
    fill(&mut s);
    let p = psbt(&w);
    for (at, what) in
        [(h, "the same block"), (h + 144 - 1, "W − 1 later"), (o + 18 * 12 - 1, "the last block of bucket 5 + N")]
    {
        let mut t = s.clone();
        set_best(&mut t, at);
        assert_eq!(verdict(&t, &w, &p).unwrap_err(), vec![reason.clone()], "{what} ({at}): must refuse");
    }
    let mut t = s.clone();
    set_best(&mut t, o + 18 * 12);
    assert!(
        verdict(&t, &w, &p).is_ok(),
        "the first block of bucket 5 + N + 1 ({}): the spend has left the ring",
        o + 18 * 12
    );
}

#[test]
fn the_expiry_edge_for_every_capped_sum() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let unlisted = |w: &Wallet| payout(w, foreign_spk(1), 100_000, 2_000);
    // net outflow
    let mut m = base_mandate(&w, &cold);
    m.limits.window_max_outflow = 1_000_000;
    edge(m, |s| spend_in_head(s, 1_000_000, 0, 0), unlisted, Reason::CapWindow);
    // unlisted
    let mut m = base_mandate(&w, &cold);
    m.destinations.unlisted.max_per_window = 1_000_000;
    edge(m, |s| spend_in_head(s, 0, 1_000_000, 0), unlisted, Reason::CapUnlistedWindow);
    // fees
    let mut m = base_mandate(&w, &cold);
    m.limits.max_fee_per_window = Some(10_000);
    edge(m, |s| spend_in_head(s, 0, 0, 10_000), unlisted, Reason::FeeWindow);
    // a trusted label
    let mut m = base_mandate(&w, &cold);
    m.destinations.trusted[0].max_per_window = 1_000_000;
    let to_cold = |w: &Wallet| payout(w, wallet(0x02).spk(0, 0), 100_000, 2_000);
    edge(
        m,
        |s| {
            let mut r = vec![0; s.window.ring_len()];
            r[s.window.head_slot()] = 1_000_000;
            s.window.trusted = vec![("cold".into(), r)];
        },
        to_cold,
        Reason::CapTrustedWindow("cold".into()),
    );
}

/// REQ-r16 §3 (issue #41): the budget a spend used returns `N·b + 1 … (N + 1)·b` blocks after it — both ends, for a
/// window the bucket divides (`W = 144`: 145 … 156) and one it does not (`W = 133`, the same `b = 12`, `N = 12`:
/// 145 … 156, that is `W + 12 … W + 23`). The refusal one block before each end, the acceptance at it.
#[test]
fn the_reaccept_delay_at_both_ends_for_w_144_and_w_133() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let p = payout(&w, foreign_spk(1), 100_000, 2_000);
    for window in [144u32, 133] {
        let mut m = base_mandate(&w, &cold);
        m.limits.window_blocks = window;
        m.limits.window_max_outflow = 1_000_000;
        assert!(m.validate().is_ok());
        assert_eq!(window_geometry(window), (12, 13), "W = {window}: b = 12, a ring of N + 1 = 13");
        let (b, n) = (12u32, 12u32);
        let base = init_state(m, &k, 250_000);
        let o = base.window.origin;
        // the spend in the LAST block of bucket 5 returns soonest (N·b + 1), in the FIRST block latest ((N + 1)·b)
        for (h, delay) in [(o + 5 * b + b - 1, n * b + 1), (o + 5 * b, (n + 1) * b)] {
            let mut s = base.clone();
            set_best(&mut s, h);
            s.roll_window();
            spend_in_head(&mut s, 1_000_000, 0, 0);
            let mut t = s.clone();
            set_best(&mut t, h + delay - 1);
            assert_eq!(
                verdict(&t, &w, &p).unwrap_err(),
                vec![Reason::CapWindow],
                "W = {window}: {} blocks after the spend it still counts",
                delay - 1
            );
            let mut t = s.clone();
            set_best(&mut t, h + delay);
            assert!(verdict(&t, &w, &p).is_ok(), "W = {window}: accepted again {delay} blocks after the spend");
        }
    }
}

#[test]
fn a_partial_budget_slides_bucket_by_bucket() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut m = base_mandate(&w, &cold);
    m.limits.window_max_outflow = 3 * 302_000;
    let mut s = init_state(m, &k, 250_000);
    let o = s.window.origin;
    let p = payout(&w, foreign_spk(1), 300_000, 2_000);
    // three spends in buckets 0, 4 and 8
    for b in [0u32, 4, 8] {
        set_best(&mut s, o + b * 12);
        s = verdict(&s, &w, &p).unwrap();
    }
    // a fourth is refused until bucket 0 leaves the ring (bucket 13), then accepted
    set_best(&mut s, o + 13 * 12 - 1);
    assert_eq!(verdict(&s, &w, &p).unwrap_err(), vec![Reason::CapWindow]);
    set_best(&mut s, o + 13 * 12);
    s = verdict(&s, &w, &p).unwrap();
    assert_eq!(s.window.outflow_sum(), Some(3 * 302_000));
}

#[test]
fn a_reorg_below_the_head_charges_into_the_head() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut s = init_state(base_mandate(&w, &cold), &k, 250_000);
    let o = s.window.origin;
    set_best(&mut s, o + 50 * 12);
    s.roll_window();
    assert_eq!(s.window.head, 50);
    // the chain view drops 3 buckets: the head stays, the charge lands in it and expires with it, not earlier
    set_best(&mut s, o + 47 * 12);
    let p = payout(&w, foreign_spk(1), 100_000, 2_000);
    let s1 = verdict(&s, &w, &p).unwrap();
    assert_eq!(s1.window.head, 50);
    assert_eq!(s1.window.outflow[s1.window.head_slot()], 102_000);
    let mut t = s1.clone();
    set_best(&mut t, o + 63 * 12 - 1);
    t.roll_window();
    assert_eq!(t.window.outflow_sum(), Some(102_000), "counts until bucket 50 + N + 1");
    set_best(&mut t, o + 63 * 12);
    t.roll_window();
    assert_eq!(t.window.outflow_sum(), Some(0));
}

#[test]
fn the_geometry_for_short_exact_odd_and_maximal_windows() {
    assert_eq!(window_geometry(1), (1, 2));
    assert_eq!(window_geometry(11), (1, 12), "W < 12: b = 1, N = W");
    assert_eq!(window_geometry(12), (1, 13));
    assert_eq!(window_geometry(13), (2, 8), "b = 2, N = 7");
    assert_eq!(window_geometry(144), (12, 13));
    let (b, r) = window_geometry(signer_core::mandate::bounds::MAX_WINDOW_BLOCKS);
    assert_eq!((b, r), (4380, 13));
    for wb in 1..=2000u32 {
        let (b, r) = window_geometry(wb);
        let n = u32::try_from(r - 1).unwrap();
        assert!(r <= MAX_BUCKETS && n * b >= wb && (n - 1) * b < wb, "W {wb}: b {b}, N {n}");
    }
}

#[test]
fn a_longer_window_collapses_the_ring_into_the_head_and_the_same_length_keeps_it() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut s = init_state(base_mandate(&w, &cold), &k, 250_000);
    let o = s.window.origin;
    spend_in_head(&mut s, 400, 0, 0);
    set_best(&mut s, o + 30);
    s.roll_window();
    spend_in_head(&mut s, 50, 0, 0);
    assert_eq!(s.window.outflow_sum(), Some(450));
    // the same length: the ring is kept
    let kept = s.window.clone();
    s.roll_window();
    assert_eq!(s.window, kept);
    // a lengthening (the only window change a tightening may make): b = 24, every past charge in one bucket at best
    s.mandate.limits.window_blocks = 288;
    s.roll_window();
    assert_eq!((s.window.bucket, s.window.ring_len(), s.window.origin, s.window.head), (24, 13, o + 30, 0));
    assert_eq!(s.window.outflow_sum(), Some(450), "nothing dropped");
    // and it counts for a full new window from now
    set_best(&mut s, o + 30 + 13 * 24 - 1);
    s.roll_window();
    assert_eq!(s.window.outflow_sum(), Some(450));
}

#[test]
fn decode_round_trips_the_ring_and_refuses_a_malformed_one() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut s = init_state(base_mandate(&w, &cold), &k, 250_000);
    spend_in_head(&mut s, 5 * 100_000_000 - 1_000, 0, 0);
    let v4 = s.encode();
    assert_eq!(u16::from_le_bytes([v4[0], v4[1]]), STATE_VERSION_WINDOW);
    assert_eq!(State::decode(&v4).unwrap(), s);
    // REQ-r16 §2: the committed vectors are states of this build's version (a v1 state no longer decodes)
    let j: serde_json::Value = serde_json::from_str(include_str!("../../vectors/r1/refuse-cap-window.json")).unwrap();
    let bytes = hex::decode(j["state_hex"].as_str().unwrap()).unwrap();
    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), STATE_VERSION_WINDOW);
    assert_eq!(State::decode(&bytes).unwrap().window.outflow_sum(), Some(5 * 100_000_000 - 1_000));
    // malformed rings: lengths that differ, a bucket of 0, a ring of 1
    let bad = |f: &dyn Fn(&mut Window)| {
        let mut t = s.clone();
        f(&mut t.window);
        assert!(State::decode(&t.encode()).is_err());
    };
    bad(&|w| w.fees.push(0));
    bad(&|w| w.trusted = vec![("cold".into(), vec![0; 3])]);
    bad(&|w| w.bucket = 0);
    bad(&|w| {
        w.outflow.truncate(1);
        w.unlisted.truncate(1);
        w.fees.truncate(1);
    });
    // a ring longer than MAX_BUCKETS
    bad(&|w| {
        for r in [&mut w.outflow, &mut w.unlisted, &mut w.fees] {
            r.resize(MAX_BUCKETS + 1, 0);
        }
    });
}

#[test]
fn a_sum_over_the_ring_that_overflows_is_refused() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut s = init_state(base_mandate(&w, &cold), &k, 250_000);
    s.window.outflow[1] = u64::MAX;
    s.window.outflow[2] = 1;
    let p = payout(&w, foreign_spk(1), 100_000, 2_000);
    assert_eq!(verdict(&s, &w, &p).unwrap_err(), vec![Reason::Overflow]);
}

/// The differential invariant (REQ-r15 §4): a pseudo-random run of spends through the real judge; for every W-block
/// interval the accepted net outflow, summed by brute force, stays within the cap — and the run both accepts and refuses.
#[test]
fn differential_no_window_of_w_blocks_ever_exceeds_the_cap() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    for (seed, cap, wb) in [(1u64, 1_000_000u64, 144u32), (7, 700_000, 13), (42, 800_000, 11), (99, 1_500_000, 150)] {
        let mut m = base_mandate(&w, &cold);
        m.limits.window_max_outflow = cap;
        m.limits.window_blocks = wb;
        m.timelock_blocks = m.timelock_blocks.max(wb);
        let mut s = init_state(m, &k, 250_000);
        let mut h = s.window.origin;
        let mut x = seed;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut accepted: Vec<(u32, u64)> = Vec::new();
        let mut refused = 0;
        for _ in 0..300 {
            h += u32::try_from(rnd(u64::from(wb) / 3 + 2)).unwrap();
            set_best(&mut s, h);
            let amount = 10_000 + rnd(400_000);
            let p = payout(&w, foreign_spk(1), amount, 2_000);
            match verdict(&s, &w, &p) {
                Ok(ns) => {
                    accepted.push((h, amount + 2_000));
                    s = ns;
                }
                Err(r) => {
                    assert!(r.iter().all(|x| matches!(x, Reason::CapWindow | Reason::CapUnlistedWindow)), "{r:?}");
                    refused += 1;
                }
            }
        }
        assert!(
            accepted.len() > 10 && refused > 10,
            "seed {seed}: the run must both accept and refuse ({} accepted, {refused} refused)",
            accepted.len()
        );
        let (lo, hi) = (accepted[0].0, accepted.last().unwrap().0);
        for start in lo.saturating_sub(wb)..=hi {
            let sum: u64 = accepted.iter().filter(|(t, _)| *t >= start && *t < start + wb).map(|(_, a)| a).sum();
            assert!(sum <= cap, "seed {seed}, W {wb}: {sum} left in the {wb} blocks from {start}, over the cap {cap}");
        }
    }
}

/// REQ-r23 C, issue #164 (found by the co-author, 2026-12-30; his test). REQ-r15 §2: usage moved by a new window length counts for one full new window from the change, however many
/// requests were refused meanwhile. An update that applies at once, then one that waits the timelock.
#[test]
fn a_full_window_empties_after_its_length_changed() {
    for length in [288u32, 72] {
        let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
        let mut s = init_state(base_mandate(&w, &cold), &k, 250_000);
        spend_in_head(&mut s, 400_000_000, 0, 0);
        let mut m = s.mandate.clone();
        m.limits.window_blocks = length;
        m.limits.window_max_outflow = 300_000_000;
        let mut msg = Message::PolicyUpdate { enclave_id: ENCLAVE_ID, nonce: 1, mandate: m.encode(), sig: [0; 64] };
        k.owner.sign(&mut msg);
        let mut s = s.apply_message(&msg).unwrap();
        let from = s.pending.as_ref().map_or(250_000, |p| p.activation_height);
        let (bucket, ring) = window_geometry(length);
        let gone = from + bucket * u32::try_from(ring).unwrap();
        let p = payout(&w, foreign_spk(1), 100_000, 2_000);
        set_best(&mut s, gone - 1);
        assert_eq!(verdict(&s, &w, &p).unwrap_err(), vec![Reason::CapWindow], "window {length}: still counted");
        set_best(&mut s, gone);
        assert!(verdict(&s, &w, &p).is_ok(), "window {length}: a full new window later the old usage must be gone");
    }
}

/// REQ-r23 C, question C1: usage that had already left the OLD window does not come back with a new length. Four
/// payouts' worth of outflow, 1,000 quiet blocks, then the owner lowers the limit below that usage and doubles the
/// window: the change applies at once and a small payment is accepted right then. It depends on heights only — no
/// operation was sealed between the payouts and the change.
#[test]
fn usage_that_left_the_old_window_does_not_come_back_with_a_new_length() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut s = init_state(base_mandate(&w, &cold), &k, 250_000);
    spend_in_head(&mut s, 400_000_000, 0, 0);
    set_best(&mut s, 251_000);
    let mut m = s.mandate.clone();
    m.limits.window_blocks = 288;
    m.limits.window_max_outflow = 300_000_000;
    let mut msg = Message::PolicyUpdate { enclave_id: ENCLAVE_ID, nonce: 1, mandate: m.encode(), sig: [0; 64] };
    k.owner.sign(&mut msg);
    let s = s.apply_message(&msg).unwrap();
    assert!(s.pending.is_none(), "a tightening: in force at once");
    assert_eq!(s.window.outflow_sum(), Some(0), "nothing of the old usage was still inside the old window");
    assert!(verdict(&s, &w, &payout(&w, foreign_spk(1), 100_000, 2_000)).is_ok());
}
