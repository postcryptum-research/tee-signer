//! REQ-r22, issue #159 (found by the co-author, 2026-12-30): the first trusted entry that covers a script decides its
//! caps and its counter, and two entries may cover one script. `compare` looked entries up by label, so an update
//! that only changed their order was a tightening and applied at once: a cap raised without the timelock. The rule
//! now: a tightening keeps the same entries at the same positions. The vectors of the request, by number.
use signer_core::classify::classify;
use signer_core::judge::{judge, Verdict};
use signer_core::mandate::{compare, Change, Mandate, Matcher, TrustedDest};
use signer_core::reason::Reason;
use signer_core::state::State;
use signer_core::update::Message;
use tee_signer_fuzz::fixtures::*;

fn pay(s: &State, w: &Wallet, cold: &Wallet, amount: u64) -> Verdict {
    let own = 60_000_000;
    let p = build_psbt(
        w,
        &[In::Own { branch: 0, index: 5, amount: own, hint: true }],
        &[
            Out { spk: cold.spk(0, 0), amount, hint: None },
            Out { spk: w.spk(1, 0), amount: own - amount - 1_000, hint: Some((1, 0)) },
        ],
        2,
        false,
    );
    let c = classify(&secp(), &p.psbt.serialize(), &w.account, &s.mandate, s.own_index_bound).unwrap();
    judge(s, &c, None)
}

fn address(label: &str, spk: bitcoin::ScriptBuf, cap: u64) -> TrustedDest {
    TrustedDest {
        label: label.into(),
        matcher: Matcher::Address { script_pubkey: spk.to_bytes() },
        max_per_tx: cap,
        max_per_window: cap,
    }
}

/// `[tight (the address A, 100,000 sat), cold (a descriptor that covers A)]`, and a third entry that overlaps neither.
fn three(w: &Wallet, cold: &Wallet) -> Mandate {
    let mut m = base_mandate(w, cold);
    assert_eq!(m.destinations.trusted.len(), 1, "the fixture's one descriptor entry");
    m.destinations.trusted.insert(0, address("tight", cold.spk(0, 0), 100_000));
    m.destinations.trusted.push(address("exchange", wallet(0x07).spk(0, 3), 200_000));
    assert_eq!(m.validate(), Ok(()));
    m
}

fn both_ways(a: &Mandate, b: &Mandate) -> (Change, Change) {
    assert_eq!((a.validate(), b.validate()), (Ok(()), Ok(())));
    (compare(a, b).unwrap(), compare(b, a).unwrap())
}

/// Vector 1, the co-author's test inverted: the swap is a loosening both ways, waits, and until its height the cap of
/// the entry that came first still decides.
#[test]
fn finding_issue_159_a_swap_of_two_trusted_entries_waits_the_timelock() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut installed = three(&w, &cold);
    installed.destinations.trusted.truncate(2);
    let mut swapped = installed.clone();
    swapped.destinations.trusted.swap(0, 1);
    assert_eq!(both_ways(&installed, &swapped), (Change::Loosening, Change::Loosening));

    let mut s = init_state(installed.clone(), &k, 250_000);
    set_best(&mut s, 250_100);
    let Verdict::Accept { state: s, .. } = pay(&s, &w, &cold, 50_000) else { panic!("inside the tight cap") };
    let refused = |v: Verdict| match v {
        Verdict::Refuse { refusal, .. } => refusal.0.contains(&Reason::CapTrustedTx("tight".into())),
        Verdict::Accept { .. } => false,
    };
    assert!(refused(pay(&s, &w, &cold, 50_000_000)), "the tight cap before the update");

    let mut m = Message::PolicyUpdate { enclave_id: ENCLAVE_ID, nonce: 1, mandate: swapped.encode(), sig: [0; 64] };
    k.owner.sign(&mut m);
    let mut s = s.apply_message(&m).unwrap();
    let at = s.pending.as_ref().expect("the swap waits").activation_height;
    assert_eq!(at, 250_100 + installed.timelock_blocks);
    assert_eq!(s.mandate, installed, "nothing changed at once");
    assert!(refused(pay(&s, &w, &cold, 50_000_000)), "the tight cap at the same height, after the update");
    set_best(&mut s, at - 1);
    assert!(refused(pay(&s, &w, &cold, 50_000_000)), "the tight cap one block before the timelock ends");
    set_best(&mut s, at);
    assert!(matches!(pay(&s, &w, &cold, 50_000_000), Verdict::Accept { .. }), "the new order, from its height on");
}

/// Vector 2, and the pair the co-author ran in his review of the request: the swap with caps lowered as well — every
/// one, or one by a single satoshi — is a loosening in both directions.
#[test]
fn a_swap_is_a_loosening_whatever_happens_to_the_caps() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let mut installed = three(&w, &cold);
    installed.destinations.trusted.truncate(2);
    let mut all_lower = installed.clone();
    all_lower.destinations.trusted.swap(0, 1);
    for t in &mut all_lower.destinations.trusted {
        t.max_per_tx /= 2;
        t.max_per_window /= 2;
    }
    assert_eq!(both_ways(&installed, &all_lower), (Change::Loosening, Change::Loosening));
    let mut one_lower = installed.clone();
    one_lower.destinations.trusted.swap(0, 1);
    one_lower.destinations.trusted[0].max_per_tx -= 1;
    assert_eq!(both_ways(&installed, &one_lower), (Change::Loosening, Change::Loosening));
}

/// Vector 3, the behaviour that must not change: the same order with a cap lowered is a tightening, and applies at
/// once.
#[test]
fn the_same_order_with_a_cap_lowered_is_still_a_tightening_at_once() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let installed = three(&w, &cold);
    for i in 0..3 {
        let mut lower = installed.clone();
        lower.destinations.trusted[i].max_per_tx -= 1;
        assert_eq!(both_ways(&installed, &lower), (Change::Tightening, Change::Loosening), "entry {i}");
        let mut s = init_state(installed.clone(), &k, 250_000);
        set_best(&mut s, 250_100);
        let mut m = Message::PolicyUpdate { enclave_id: ENCLAVE_ID, nonce: 1, mandate: lower.encode(), sig: [0; 64] };
        k.owner.sign(&mut m);
        let s = s.apply_message(&m).unwrap();
        assert!(s.pending.is_none() && s.mandate == lower, "entry {i}: in force at once");
    }
}

/// Vectors 4, 5 and 7: an entry removed from the middle, three entries rotated, and two entries that do not overlap
/// swapped (the owner who only sorts the file) — each a loosening both ways.
#[test]
fn a_removal_a_rotation_and_a_harmless_swap_all_wait() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let installed = three(&w, &cold);
    let mut removed = installed.clone();
    removed.destinations.trusted.remove(1);
    assert_eq!(both_ways(&installed, &removed), (Change::Loosening, Change::Loosening), "vector 4");
    // the last entry removed, and one added at the end: every position that both lists have still agrees, so only
    // the comparison of the two lengths says it
    let mut shorter = installed.clone();
    shorter.destinations.trusted.pop();
    assert_eq!(both_ways(&installed, &shorter), (Change::Loosening, Change::Loosening), "the last entry removed");
    let mut rotated = installed.clone();
    rotated.destinations.trusted.rotate_left(1);
    assert_eq!(both_ways(&installed, &rotated), (Change::Loosening, Change::Loosening), "vector 5");
    let mut sorted = installed.clone();
    sorted.destinations.trusted.swap(1, 2); // the descriptor and an address of another wallet: no script in common
    assert_eq!(both_ways(&installed, &sorted), (Change::Loosening, Change::Loosening), "vector 7");
}

/// Vector 6 and the class property as the co-author restated it: the harness's own check, on the pair that the old
/// property did not see — the swap with one cap lowered by a satoshi, a tightening in one direction only under the
/// old rule. Green here; with `compare` looking entries up by label again it fails with the line `R22 (a→b)`
/// (`fuzz/injected-defects.sh`).
#[test]
fn the_harness_states_the_class_on_the_entry_that_decides() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let mut installed = three(&w, &cold);
    installed.destinations.trusted.truncate(2);
    let mut lowered = installed.clone();
    lowered.destinations.trusted.swap(0, 1);
    lowered.destinations.trusted[0].max_per_tx -= 1;
    for (a, b) in [(&installed, &lowered), (&lowered, &installed)] {
        let (a, b) = (a.encode(), b.encode());
        let mut data = u16::try_from(a.len()).unwrap().to_le_bytes().to_vec();
        data.extend_from_slice(&a);
        data.extend_from_slice(&b);
        tee_signer_fuzz::targets::mandate_compare(&data);
    }
}

/// Issue #176, item 2 (the co-author's review of #178, point 1): the harness's own probes see a gap that grows. Only
/// the gap of the one descriptor entry differs; the first index the wider entry adds has no entry in the narrower
/// list and the descriptor's entry in the wider one. With index 0 alone no probe differs, and the property on the
/// deciding entry is silent about a `compare` that calls a wider descriptor a tightening.
#[test]
fn issue_176_the_order_probes_see_a_gap_that_grows() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let wide = base_mandate(&w, &cold);
    let mut narrow = wide.clone();
    let Matcher::Descriptor { gap, .. } = &mut narrow.destinations.trusted[0].matcher else { panic!("the fixture") };
    assert!(*gap >= 8, "the fixture's gap leaves room past the indices 0, 1, 2");
    *gap /= 2;
    assert_eq!((narrow.validate(), wide.validate()), (Ok(()), Ok(())));
    let (_, fx, fy) = tee_signer_fuzz::targets::trusted_order_probes(&narrow, &wide).expect("inside the bound");
    assert!(
        fx.iter().zip(&fy).any(|(a, b)| a.is_none() && *b == Some(0)),
        "no probe lies past the narrower gap: {fx:?} / {fy:?}"
    );
    // and `compare` itself: the wider descriptor waits the timelock, in both directions
    assert_eq!(both_ways(&narrow, &wide), (Change::Loosening, Change::Loosening));
}

/// The co-author's review of #178, point 2: entries that overlap on one xpub made the wide set of probes too
/// expensive for the harness's bound (the matcher scans a later entry only while a probe is unmatched), and the pair
/// was not probed at all. It is now asked with index 0 alone, as before the wide set.
#[test]
fn issue_176_a_list_too_expensive_for_the_wide_probes_is_still_probed_at_index_zero() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let mut m = base_mandate(&w, &cold);
    let first = m.destinations.trusted[0].clone();
    m.destinations.trusted.clear();
    let mut branches_in_all = 0usize;
    for (i, g) in [700u32, 800, 900, 1000].into_iter().enumerate() {
        let mut e = first.clone();
        e.label = format!("cold-{i}");
        let Matcher::Descriptor { gap, branches, .. } = &mut e.matcher else { panic!("the fixture") };
        *gap = g;
        *branches = vec![0, 1];
        branches_in_all += branches.len();
        m.destinations.trusted.push(e);
    }
    assert_eq!(m.validate(), Ok(()));
    let (probes, fx, fy) = tee_signer_fuzz::targets::trusted_order_probes(&m, &m).expect("probed at index 0");
    // index 0 alone: one probe per branch of every entry of both lists, each decided by the first entry
    assert_eq!(probes.len(), branches_in_all * 2);
    assert!(fx.iter().chain(&fy).all(|d| *d == Some(0)), "{fx:?} / {fy:?}");
}
