//! The full re-audit of 2026-12-06 (`main` at `daf2ba4`), the findings in `core/`: reproducers, committed before the
//! fixes (REQ-r17).
//!
//! H-1: an update that takes an address out of a trusted class — the entry removed, or its descriptor narrowed — was
//! classified as a tightening and applied at once. The address then falls into the unlisted class, whose caps may be
//! higher, and its usage starts from zero: the holder of a stolen owner key raises what may be paid to it without the
//! timelock the recovery key cancels in.
//!
//! F4: a pending mandate with another checkpoint, maturing while the chain is frozen by a deep reorg, replaced the
//! chain view and cleared the freeze — outside the owner's re-pin.
//!
//! F13: a fee-rate cap too large to multiply was no cap; the mandate's validation accepted it.
#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small fixture values — reason on this line

mod common;

use common::*;
use signer_core::mandate::{self, Change, Checkpoint, Mandate, Matcher};
use signer_core::state::{Pending, State};
use signer_core::update::Message;

const H: u32 = 250_100;

fn update(signer: &P256Key, m: &Mandate, nonce: u64) -> Message {
    let mut msg = Message::PolicyUpdate { enclave_id: ENCLAVE_ID, nonce, mandate: m.encode(), sig: [0; 64] };
    signer.sign(&mut msg);
    msg
}

/// A mandate whose trusted destination is held tighter than the unlisted class: 1 sat against 0.01 BTC a transaction.
fn tight_cold(w: &Wallet, cold: &Wallet) -> Mandate {
    let mut m = base_mandate(w, cold);
    m.destinations.trusted[0].max_per_tx = 1;
    m.destinations.trusted[0].max_per_window = 1;
    m
}

#[test]
fn h1_removing_a_trusted_destination_is_a_loosening() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let installed = tight_cold(&w, &cold);
    let mut new = installed.clone();
    new.destinations.trusted.clear();
    assert_eq!(
        mandate::compare(&installed, &new),
        Ok(Change::Loosening),
        "the removed entry's addresses become unlisted: 0.01 BTC a transaction where 1 sat was the cap"
    );
}

#[test]
fn h1_narrowing_a_trusted_descriptor_is_a_loosening() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let installed = tight_cold(&w, &cold);
    // a smaller gap: the addresses past it leave the class
    let mut gap = installed.clone();
    let Matcher::Descriptor { gap: g, .. } = &mut gap.destinations.trusted[0].matcher else { panic!("descriptor") };
    *g = 5;
    assert_eq!(mandate::compare(&installed, &gap), Ok(Change::Loosening), "gap 20 → 5");
    // a branch dropped: its addresses leave the class
    let mut two = installed.clone();
    let Matcher::Descriptor { branches, .. } = &mut two.destinations.trusted[0].matcher else { panic!("descriptor") };
    *branches = vec![0, 1];
    let mut one = two.clone();
    let Matcher::Descriptor { branches, .. } = &mut one.destinations.trusted[0].matcher else { panic!("descriptor") };
    *branches = vec![0];
    assert_eq!(mandate::compare(&two, &one), Ok(Change::Loosening), "branches [0, 1] → [0]");
}

#[test]
fn h1_the_removal_waits_the_installed_timelock() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let installed = tight_cold(&w, &cold);
    let mut s = init_state(installed.clone(), &k, 250_000);
    set_best(&mut s, H);
    let mut new = installed.clone();
    new.destinations.trusted.clear();
    let s2 = s.apply_message(&update(&k.owner, &new, 1)).expect("a valid owner update");
    assert_eq!(s2.mandate, installed, "the installed mandate still judges");
    let p = s2.pending.as_ref().expect("pending after the class change");
    assert_eq!(p.activation_height, H + installed.timelock_blocks);
    // the recovery key cancels it inside the timelock
    let mut cancel = Message::Cancel { enclave_id: ENCLAVE_ID, nonce: 2, sig: [0; 64] };
    k.recovery.sign(&mut cancel);
    let s3 = s2.apply_message(&cancel).expect("the recovery key cancels");
    assert!(s3.pending.is_none());
    assert_eq!(s3.mandate, installed);
}

/// The control: the caps of an entry that stays may still be lowered at once.
#[test]
fn h1_lowering_the_caps_of_an_entry_that_stays_is_still_a_tightening() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let installed = base_mandate(&w, &cold);
    let mut new = installed.clone();
    new.destinations.trusted[0].max_per_tx = 1;
    new.destinations.trusted[0].max_per_window = 1;
    assert_eq!(mandate::compare(&installed, &new), Ok(Change::Tightening));
}

#[test]
fn f4_a_matured_pending_does_not_clear_a_deep_reorg_freeze() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let installed = base_mandate(&w, &cold);
    let mut s: State = init_state(installed.clone(), &k, 250_000);
    set_best(&mut s, H);
    // a loosening with a forward checkpoint, parked; its height is reached; then the chain freezes
    let mut new = installed.clone();
    new.destinations.unlisted.max_per_tx = 2_000_000;
    new.checkpoint = Checkpoint { hash: header_hash(H), height: H, time: H * 600, ..installed.checkpoint };
    let sig = owner_sig_for(&k, &new, 1);
    s.pending = Some(Pending { mandate: new, sig, nonce: 1, activation_height: H });
    s.chain.frozen = true;
    let view = s.chain.clone();
    s.activate_pending();
    assert!(s.chain.frozen, "the freeze is the owner's to end, by a re-pin");
    assert_eq!(s.chain, view, "the chain view is not replaced");
    assert_eq!(s.mandate, installed, "nothing activates while the chain is frozen");
    assert!(s.pending.is_some(), "the pending mandate stays, for the owner or the recovery key to cancel");
}

#[test]
fn f13_a_fee_rate_cap_too_large_to_apply_is_not_a_valid_mandate() {
    let (w, cold) = (wallet(0x01), wallet(0x02));
    let mut m = base_mandate(&w, &cold);
    assert_eq!(m.validate(), Ok(()));
    m.limits.max_fee_rate = u64::MAX;
    assert!(m.validate().is_err(), "u64::MAX sat/vB multiplies to an overflow at any size: the judge skipped the cap");
}
