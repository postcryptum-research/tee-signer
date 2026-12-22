//! State transitions: mandate updates (tightening at once, loosening timelocked, the classifier
//! failing toward loosening), cancel / unfreeze / rearm / rotate / recover, window rolling,
//! and the hollow-test mutations (each guard removed ⇒ its vector goes green).

mod common;

use common::*;
use signer_core::classify::classify;
use signer_core::judge::{judge, Verdict};
use signer_core::mandate::*;
use signer_core::reason::Reason;
use signer_core::state::State;
use signer_core::update::Message;

const H: u32 = 250_100;

fn fx() -> (Wallet, Wallet, Keys) {
    (wallet(0x01), wallet(0x02), keys())
}

fn update(keys: &Keys, signer: &P256Key, m: &Mandate, nonce: u64) -> Message {
    let _ = keys;
    let mut msg = Message::PolicyUpdate { enclave_id: ENCLAVE_ID, nonce, mandate: m.encode(), sig: [0; 64] };
    signer.sign(&mut msg);
    msg
}

fn first_reason(r: &signer_core::reason::Refusal) -> &'static str {
    r.0[0].code()
}

#[test]
fn mandate_codec_and_validate() {
    let (w, cold, _) = fx();
    let m = base_mandate(&w, &cold);
    assert_eq!(m.validate(), Ok(()));
    let bytes = m.encode();
    let back = Mandate::decode(&bytes).unwrap();
    assert_eq!(back, m);
    assert_eq!(back.hash(), m.hash());
    // trailing byte refused
    let mut t = bytes.clone();
    t.push(0);
    assert!(Mandate::decode(&t).is_err());
    // validation failures
    let mut bad = m.clone();
    bad.timelock_blocks = 0;
    assert_eq!(bad.validate(), Err(Invalid::Timelock));
    // REQ-r10-F02: the cap — one year of blocks is the last accepted value
    let mut cap = m.clone();
    cap.timelock_blocks = bounds::MAX_TIMELOCK_BLOCKS;
    assert_eq!(cap.validate(), Ok(()));
    cap.timelock_blocks = bounds::MAX_TIMELOCK_BLOCKS + 1;
    assert_eq!(cap.validate(), Err(Invalid::Timelock));
    let mut bad = m.clone();
    bad.limits.own_index_gap = 101;
    assert_eq!(bad.validate(), Err(Invalid::Limits));
    let mut bad = m.clone();
    bad.freshness.required = true;
    assert_eq!(bad.validate(), Err(Invalid::Freshness));
    let mut bad = m.clone();
    bad.destinations.trusted.push(bad.destinations.trusted[0].clone());
    assert_eq!(bad.validate(), Err(Invalid::Label));
    let mut bad = m.clone();
    bad.destinations.trusted[0].matcher = Matcher::Address { script_pubkey: vec![0x51] };
    assert_eq!(bad.validate(), Err(Invalid::AddressScript));
    let mut bad = m.clone();
    bad.wallet.account.coin = 0;
    assert_eq!(bad.validate(), Err(Invalid::AccountPath));
    let mut bad = m.clone();
    bad.not_after_height = bad.checkpoint.height;
    assert_eq!(bad.validate(), Err(Invalid::Validity));
}

#[test]
fn tightening_applies_at_once_and_loosening_waits() {
    let (w, cold, k) = fx();
    let base = base_mandate(&w, &cold);
    let s0 = init_state(base.clone(), &k, H);

    // tightening: lower the unlisted cap
    let mut t = base.clone();
    t.destinations.unlisted.max_per_tx = 500_000;
    assert_eq!(compare(&base, &t), Ok(Change::Tightening));
    let s1 = s0.apply_message(&update(&k, &k.owner, &t, 1)).unwrap();
    assert_eq!(s1.mandate, t);
    assert_eq!(s1.nonce, 1);
    assert!(s1.pending.is_none());

    // loosening: raise it back
    let mut l = t.clone();
    l.destinations.unlisted.max_per_tx = 2_000_000;
    assert_eq!(compare(&t, &l), Ok(Change::Loosening));
    let s2 = s1.apply_message(&update(&k, &k.owner, &l, 2)).unwrap();
    assert_eq!(s2.mandate, t, "installed mandate unchanged while pending");
    let p = s2.pending.as_ref().unwrap();
    assert_eq!(p.activation_height, H + 144);
    assert_eq!(p.mandate, l);

    // a second update while pending is refused
    let mut l2 = l.clone();
    l2.limits.max_per_tx = 2 * BTC;
    let e = s2.apply_message(&update(&k, &k.owner, &l2, 3)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_PENDING");

    // the pending mandate activates once the chain reaches the activation height
    let mut s3 = s2.clone();
    set_best(&mut s3, H + 143);
    s3.activate_pending();
    assert_eq!(s3.mandate, t);
    set_best(&mut s3, H + 144);
    s3.activate_pending();
    assert_eq!(s3.mandate, l);
    assert!(s3.pending.is_none());
}

#[test]
fn classifier_fails_toward_loosening() {
    let (w, cold, _) = fx();
    let base = base_mandate(&w, &cold);
    type Case = (&'static str, Box<dyn Fn(&mut Mandate)>, Change);
    let cases: Vec<Case> = vec![
        ("identical", Box::new(|_| {}), Change::Tightening),
        // REQ-r17 §1 (H-1): the set of trusted classes may not change in a tightening — a removal takes addresses into
        // `unlisted`, so it waits the timelock like an addition (this case expected `Tightening` before R17)
        ("remove trusted", Box::new(|m| m.destinations.trusted.clear()), Change::Loosening),
        (
            "add trusted",
            Box::new(|m| {
                m.destinations.trusted.push(TrustedDest {
                    label: "exch".into(),
                    matcher: Matcher::Address { script_pubkey: foreign_spk(1).to_bytes() },
                    max_per_tx: 1,
                    max_per_window: 1,
                })
            }),
            Change::Loosening,
        ),
        (
            "trusted matcher gap lowered",
            Box::new(|m| {
                if let Matcher::Descriptor { gap, .. } = &mut m.destinations.trusted[0].matcher {
                    *gap = 5
                }
            }),
            Change::Loosening, // REQ-r17 §1 (H-1): the addresses past the gap leave the class (`Tightening` before R17)
        ),
        (
            "trusted matcher gap raised",
            Box::new(|m| {
                if let Matcher::Descriptor { gap, .. } = &mut m.destinations.trusted[0].matcher {
                    *gap = 50
                }
            }),
            Change::Loosening,
        ),
        (
            "trusted matcher branch added",
            Box::new(|m| {
                if let Matcher::Descriptor { branches, .. } = &mut m.destinations.trusted[0].matcher {
                    branches.push(1)
                }
            }),
            Change::Loosening,
        ),
        (
            "trusted matcher key changed",
            Box::new(|m| {
                m.destinations.trusted[0].matcher =
                    Matcher::Descriptor { xpub: wallet(0x03).xpub_bytes(), branches: vec![0], gap: 20 }
            }),
            Change::Loosening,
        ),
        ("trusted cap lowered", Box::new(|m| m.destinations.trusted[0].max_per_tx = 1), Change::Tightening),
        ("trusted cap raised", Box::new(|m| m.destinations.trusted[0].max_per_window = 10 * BTC), Change::Loosening),
        ("window longer", Box::new(|m| m.limits.window_blocks = 288), Change::Tightening),
        ("window shorter", Box::new(|m| m.limits.window_blocks = 72), Change::Loosening),
        ("fee per window added", Box::new(|m| m.limits.max_fee_per_window = Some(1)), Change::Tightening),
        ("fee rate raised", Box::new(|m| m.limits.max_fee_rate = 101), Change::Loosening),
        ("payjoin toward none", Box::new(|m| m.rules.payjoin = PayjoinRule::None), Change::Tightening),
        ("payjoin opened", Box::new(|m| m.rules.payjoin = PayjoinRule::OutflowAllowed), Change::Loosening),
        ("rbf off", Box::new(|m| m.rules.rbf = false), Change::Tightening),
        ("opreturn allowed", Box::new(|m| m.rules.op_return = OpReturnRule::ZeroValue), Change::Loosening),
        (
            "checkpoint forward",
            Box::new(|m| {
                m.checkpoint.height = 250_050;
                m.checkpoint.hash = header_hash(250_050)
            }),
            Change::Tightening,
        ),
        (
            "checkpoint backward",
            Box::new(|m| {
                m.checkpoint.height = 249_999;
                m.checkpoint.hash = header_hash(249_999)
            }),
            Change::Loosening,
        ),
        // F-2026-11-20-01 (RESP-r10-F01 leg 1): same height with different content is not "forward"
        ("checkpoint same height, other hash", Box::new(|m| m.checkpoint.hash[0] ^= 1), Change::Loosening),
        ("checkpoint same height, other time", Box::new(|m| m.checkpoint.time += 1), Change::Loosening),
        ("checkpoint same height, other bits", Box::new(|m| m.checkpoint.bits ^= 1), Change::Loosening),
        (
            "checkpoint same height, other period start",
            Box::new(|m| m.checkpoint.period_start_time += 1),
            Change::Loosening,
        ),
        ("checkpoint same height, other period bits", Box::new(|m| m.checkpoint.period_bits ^= 1), Change::Loosening),
        (
            "freshness enabled (a precondition added)",
            Box::new(|m| {
                m.freshness.required = true;
                m.freshness.witness_pk = Some(p256_key(0xc3).pk)
            }),
            Change::Tightening,
        ),
        ("tip lag lowered", Box::new(|m| m.freshness.max_tip_lag = 1), Change::Tightening),
        ("validity shortened", Box::new(|m| m.not_after_height = 260_000), Change::Tightening),
        ("validity extended", Box::new(|m| m.not_after_height = 400_000), Change::Loosening),
        ("timelock raised", Box::new(|m| m.timelock_blocks = 1000), Change::Tightening),
        ("timelock lowered", Box::new(|m| m.timelock_blocks = 1), Change::Loosening),
        (
            "tighten one loosen another",
            Box::new(|m| {
                m.limits.max_per_tx = 1;
                m.limits.max_fee_abs = 1_000_000
            }),
            Change::Loosening,
        ),
    ];
    for (name, f, want) in cases {
        let mut m = base.clone();
        f(&mut m);
        assert_eq!(compare(&base, &m), Ok(want), "{name}");
        // C-R10-5 (the fuzz oracle, both directions): two distinct mandates are never mutually tightening
        if m != base && want == Change::Tightening {
            assert_eq!(compare(&m, &base), Ok(Change::Loosening), "{name}: reverse direction");
        }
    }
    // witness key set when required: adding a key is tightening only together with required
    let mut with_key = base.clone();
    with_key.freshness.required = true;
    with_key.freshness.witness_pk = Some(p256_key(0xc3).pk);
    let mut other_key = with_key.clone();
    other_key.freshness.witness_pk = Some(p256_key(0xd4).pk);
    assert_eq!(compare(&with_key, &other_key), Ok(Change::Loosening), "witness key change is loosening");
    let mut dropped = with_key.clone();
    dropped.freshness.required = false;
    assert_eq!(compare(&with_key, &dropped), Ok(Change::Loosening));
    // immutables
    let mut net = base.clone();
    net.network = Network::Mainnet;
    assert_eq!(compare(&base, &net), Err(Immutable::Network));
    let mut wal = base.clone();
    wal.wallet.fingerprint = [9; 4];
    assert_eq!(compare(&base, &wal), Err(Immutable::Wallet));
}

#[test]
fn update_refusals() {
    let (w, cold, k) = fx();
    let base = base_mandate(&w, &cold);
    let s0 = init_state(base.clone(), &k, H);
    let mut t = base.clone();
    t.destinations.unlisted.max_per_tx = 500_000;
    // wrong signer
    let e = s0.apply_message(&update(&k, &k.recovery, &t, 1)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_SIG");
    // wrong nonce
    let e = s0.apply_message(&update(&k, &k.owner, &t, 2)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_NONCE");
    // replay of an accepted nonce
    let s1 = s0.apply_message(&update(&k, &k.owner, &t, 1)).unwrap();
    let e = s1.apply_message(&update(&k, &k.owner, &t, 1)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_NONCE");
    // wrong enclave id
    let mut msg = update(&k, &k.owner, &t, 2);
    if let Message::PolicyUpdate { enclave_id, .. } = &mut msg {
        *enclave_id = [0; 32];
    }
    k.owner.sign(&mut msg);
    let e = s1.apply_message(&msg).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_SIG");
    // network and wallet immutable
    let mut net = base.clone();
    net.network = Network::Mainnet;
    net.wallet.account.coin = 0;
    let e = s1.apply_message(&update(&k, &k.owner, &net, 2)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_NETWORK");
    let mut wal = base.clone();
    wal.wallet.fingerprint = [9; 4];
    let e = s1.apply_message(&update(&k, &k.owner, &wal, 2)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_WALLET");
    // invalid mandate
    let mut inv = base.clone();
    inv.timelock_blocks = 0;
    let e = s1.apply_message(&update(&k, &k.owner, &inv, 2)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_INVALID");
    // checkpoint ahead of the verified chain, or not a header this enclave verified
    let mut ahead = base.clone();
    ahead.checkpoint.height = H + 1;
    ahead.checkpoint.hash = header_hash(H + 1);
    let e = s1.apply_message(&update(&k, &k.owner, &ahead, 2)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_INVALID");
    let mut unknown = base.clone();
    unknown.checkpoint.height = H - 1;
    unknown.checkpoint.hash = [0xcd; 32];
    let e = s1.apply_message(&update(&k, &k.owner, &unknown, 2)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_INVALID");
    // a verified recent header is accepted as the new checkpoint (and the chain view is kept) — with
    // every field as this enclave recorded it (RESP-r10-F01 leg 2)
    let mut known = base.clone();
    known.checkpoint = pinned_checkpoint(&s1, H - 3);
    known.destinations.unlisted.max_per_tx = 400_000; // tightening; the checkpoint moves forward (250_000 → H-3)
    let s_known = s1.apply_message(&update(&k, &k.owner, &known, 2)).unwrap();
    assert!(s_known.pending.is_none(), "forward checkpoint to a verified header + tightening applies at once");
    assert_eq!(s_known.mandate.checkpoint.height, H - 3);
    assert_eq!(s_known.chain.best.unwrap().height, H, "the chain view is kept, not reset");
    // non-canonical bytes
    let mut bytes = t.encode();
    bytes.push(0);
    let mut msg = Message::PolicyUpdate { enclave_id: ENCLAVE_ID, nonce: 2, mandate: bytes, sig: [0; 64] };
    k.owner.sign(&mut msg);
    let e = s1.apply_message(&msg).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_INVALID");
    // message codec round trip
    let msg = update(&k, &k.owner, &t, 2);
    assert_eq!(Message::decode(&msg.encode()).unwrap(), msg);
}

#[test]
fn cancel_unfreeze_rearm_rotate_recover() {
    let (w, cold, k) = fx();
    let base = base_mandate(&w, &cold);
    let s0 = init_state(base.clone(), &k, H);
    let mut l = base.clone();
    l.limits.max_per_tx = 2 * BTC;
    let s1 = s0.apply_message(&update(&k, &k.owner, &l, 1)).unwrap();
    assert!(s1.pending.is_some());

    // cancel by the recovery key
    let mut c = Message::Cancel { enclave_id: ENCLAVE_ID, nonce: 2, sig: [0; 64] };
    k.recovery.sign(&mut c);
    let s2 = s1.apply_message(&c).unwrap();
    assert!(s2.pending.is_none());
    // cancel by a stranger
    let mut c = Message::Cancel { enclave_id: ENCLAVE_ID, nonce: 3, sig: [0; 64] };
    k.witness.sign(&mut c);
    assert_eq!(first_reason(&s2.apply_message(&c).unwrap_err()), "POLICY_SIG");

    // freeze is unauthenticated; unfreeze needs the owner
    let mut s3 = s2.clone();
    s3.freeze();
    assert!(s3.frozen);
    let mut u = Message::Unfreeze { enclave_id: ENCLAVE_ID, nonce: 3, sig: [0; 64] };
    k.recovery.sign(&mut u);
    assert_eq!(first_reason(&s3.apply_message(&u).unwrap_err()), "POLICY_SIG");
    k.owner.sign(&mut u);
    let s4 = s3.apply_message(&u).unwrap();
    assert!(!s4.frozen);

    // rearm raises seq, never lowers it
    let mut s5 = s4.clone();
    s5.armed = false;
    s5.seq = 10;
    let mut r = Message::Rearm { enclave_id: ENCLAVE_ID, nonce: 4, seq: 7, sig: [0; 64] };
    k.owner.sign(&mut r);
    let s6 = s5.apply_message(&r).unwrap();
    assert!(s6.armed);
    assert_eq!(s6.seq, 10);
    let mut r = Message::Rearm { enclave_id: ENCLAVE_ID, nonce: 5, seq: 12, sig: [0; 64] };
    k.owner.sign(&mut r);
    let s7 = s6.apply_message(&r).unwrap();
    assert_eq!(s7.seq, 12);
    // replayed rearm (same nonce) refused
    assert_eq!(first_reason(&s7.apply_message(&r).unwrap_err()), "POLICY_NONCE");

    // rotate owner: timelocked
    let new_owner = p256_key(0xe5);
    let mut ro = Message::RotateOwner { enclave_id: ENCLAVE_ID, nonce: 6, new_owner_pk: new_owner.pk, sig: [0; 64] };
    k.owner.sign(&mut ro);
    let s8 = s7.apply_message(&ro).unwrap();
    assert_eq!(s8.owner_pk, k.owner.pk);
    assert_eq!(s8.pending_owner.as_ref().unwrap().activation_height, H + 144);
    let mut s9 = s8.clone();
    set_best(&mut s9, H + 144);
    s9.activate_pending();
    assert_eq!(s9.owner_pk, new_owner.pk);
    // the old owner can no longer update
    let mut t = base.clone();
    t.limits.max_per_tx = 1;
    assert_eq!(first_reason(&s9.apply_message(&update(&k, &k.owner, &t, 7)).unwrap_err()), "POLICY_SIG");
    let s10 = s9.apply_message(&update(&k, &new_owner, &t, 7)).unwrap();
    assert_eq!(s10.mandate.limits.max_per_tx, 1);
    // rotate to the recovery key is refused
    let mut ro = Message::RotateOwner { enclave_id: ENCLAVE_ID, nonce: 8, new_owner_pk: k.recovery.pk, sig: [0; 64] };
    new_owner.sign(&mut ro);
    assert_eq!(first_reason(&s10.apply_message(&ro).unwrap_err()), "POLICY_INVALID");

    // recover: immediate, voids anything pending
    let mut l = s10.mandate.clone();
    l.limits.max_per_tx = 3 * BTC;
    let s11 = s10.apply_message(&update(&k, &new_owner, &l, 8)).unwrap();
    assert!(s11.pending.is_some());
    let fresh = p256_key(0xf6);
    let mut rc = Message::Recover { enclave_id: ENCLAVE_ID, nonce: 9, new_owner_pk: fresh.pk, sig: [0; 64] };
    new_owner.sign(&mut rc);
    assert_eq!(first_reason(&s11.apply_message(&rc).unwrap_err()), "POLICY_SIG", "owner cannot recover");
    k.recovery.sign(&mut rc);
    let s12 = s11.apply_message(&rc).unwrap();
    assert_eq!(s12.owner_pk, fresh.pk);
    assert!(s12.pending.is_none());
    // state round trip through sealing encoding
    assert_eq!(State::decode(&s12.encode()).unwrap(), s12);
    // and it is read to its end: one more byte is not a state. (Until 2026-12-22 only a fuzz seed held this, and
    // from R18 on that seed was of an older version and held nothing — issue #109.)
    let mut longer = s12.encode();
    longer.push(0);
    assert!(State::decode(&longer).is_err(), "a state with a byte after its end decodes");
}

/// The chain authorisation is read to its end as well (the same gap, found by removing each decoder's end check in
/// turn: the co-author's review of pull request #110).
#[test]
fn a_chain_authorisation_with_a_byte_after_its_end_does_not_decode() {
    use signer_core::proto::ChainAuth;
    let a = ChainAuth { r: [7; 32], sig: [8; 64], k_pk: [4; 65] };
    let bytes = a.encode();
    assert_eq!(ChainAuth::decode(&bytes).as_ref(), Ok(&a));
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(ChainAuth::decode(&longer).is_err());
    assert!(ChainAuth::decode(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn window_slides_by_buckets_and_never_moves_back() {
    // REQ-r15: W = 144 → buckets of b = 12, N = 12, a ring of 13; origin 250_000 (the checkpoint)
    let (w, cold, k) = fx();
    let base = base_mandate(&w, &cold);
    let mut s = init_state(base, &k, 250_000);
    assert_eq!((s.window.origin, s.window.head, s.window.bucket, s.window.ring_len()), (250_000, 0, 12, 13));
    spend_in_head(&mut s, 123, 0, 0);
    // the old fixed boundary (250_144) no longer resets anything: the spend counts until its bucket leaves the ring
    set_best(&mut s, 250_144);
    s.roll_window();
    assert_eq!(s.window.head, 12);
    assert_eq!(s.window.outflow_sum(), Some(123), "W blocks later the spend still counts (the conservative tail)");
    set_best(&mut s, 250_155);
    s.roll_window();
    assert_eq!(s.window.outflow_sum(), Some(123), "still inside N + 1 buckets");
    set_best(&mut s, 250_156);
    s.roll_window();
    assert_eq!(s.window.head, 13);
    assert_eq!(s.window.outflow_sum(), Some(0), "bucket 0 left the ring at W + b blocks");
    spend_in_head(&mut s, 7, 0, 0);
    // a jump of more than N + 1 buckets zeroes the whole ring
    set_best(&mut s, 250_156 + 20 * 12);
    s.roll_window();
    assert_eq!(s.window.head, 33);
    assert_eq!(s.window.outflow_sum(), Some(0));
    // a chain view behind the head never moves it back; a charge then goes into the head
    spend_in_head(&mut s, 9, 0, 0);
    set_best(&mut s, 250_000);
    s.roll_window();
    assert_eq!(s.window.head, 33);
    assert_eq!(s.window.outflow_sum(), Some(9));
    assert_eq!(s.window.start_height(), 250_000 + (33 - 12) * 12);
}

#[test]
fn judge_charges_before_signing_second_spend_hits_window() {
    let (w, cold, k) = fx();
    let mut base = base_mandate(&w, &cold);
    base.limits.window_max_outflow = 1_500_000;
    let s0 = init_state(base, &k, H);
    let secp = secp();
    let psbt = build_psbt(
        &w,
        &[In::Own { branch: 0, index: 5, amount: 2_000_000, hint: true }],
        &[
            Out { spk: foreign_spk(1), amount: 900_000, hint: None },
            Out { spk: w.spk(1, 0), amount: 1_098_000, hint: Some((1, 0)) },
        ],
        2,
        false,
    )
    .psbt;
    let bytes = psbt.serialize();
    let c = classify(&secp, &bytes, &w.account, &s0.mandate, s0.own_index_bound).unwrap();
    let Verdict::Accept { state: s1, .. } = judge(&s0, &c, None) else { panic!("first accept") };
    assert_eq!(s1.window.outflow_sum(), Some(902_000));
    assert_eq!(s1.own_index_bound, [6, 1]);
    // the same transaction again against the charged state: over the window
    let Verdict::Refuse { refusal, .. } = judge(&s1, &c, None) else { panic!("second must refuse") };
    assert_eq!(refusal.0, vec![Reason::CapWindow]);
}

#[cfg(feature = "hollow-test")]
mod hollow {
    //! Remove a guard ⇒ its vector goes green. Each of these is a proof that the guard is load-bearing.
    use super::*;
    use bitcoin::{Amount, TxOut};
    use signer_core::classify::{classify_with_guards, ClassifyGuards};
    use signer_core::judge::{judge_with_guards, Guards};

    #[test]
    fn i2_without_prevtx_requirement_the_lying_witness_utxo_signs() {
        let (w, cold, k) = fx();
        let s = init_state(base_mandate(&w, &cold), &k, H);
        let secp = secp();
        // the coin is really 2_000_000; the host claims 1_000_000 so the 1_000_000 it pockets looks like change math
        let mut psbt = build_psbt(
            &w,
            &[In::Own { branch: 0, index: 5, amount: 2_000_000, hint: true }],
            &[
                Out { spk: foreign_spk(1), amount: 900_000, hint: None },
                Out { spk: w.spk(1, 0), amount: 98_000, hint: Some((1, 0)) },
            ],
            2,
            false,
        )
        .psbt;
        psbt.inputs[0].non_witness_utxo = None;
        psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(1_000_000), script_pubkey: w.spk(0, 5) });
        let bytes = psbt.serialize();
        assert!(classify(&secp, &bytes, &w.account, &s.mandate, s.own_index_bound).is_err(), "guard on: refused");
        let g = ClassifyGuards { require_prevtx: false, ..Default::default() };
        let c = classify_with_guards(&secp, &bytes, &w.account, &s.mandate, s.own_index_bound, g).unwrap();
        assert!(
            matches!(judge(&s, &c, None), Verdict::Accept { .. }),
            "guard off: the lie signs (fee 1_002_000 hidden)"
        );
    }

    #[test]
    fn i3_without_script_verification_change_to_foreign_key_signs() {
        let (w, cold, k) = fx();
        let s = init_state(base_mandate(&w, &cold), &k, H);
        let secp = secp();
        let mut psbt = build_psbt(
            &w,
            &[In::Own { branch: 0, index: 5, amount: 2_000_000, hint: true }],
            &[
                Out { spk: foreign_spk(1), amount: 900_000, hint: None },
                Out { spk: w.spk(1, 0), amount: 1_098_000, hint: Some((1, 0)) },
            ],
            2,
            false,
        )
        .psbt;
        psbt.unsigned_tx.output[1].script_pubkey = foreign_spk(5); // hint still claims our change path
        let bytes = psbt.serialize();
        assert!(classify(&secp, &bytes, &w.account, &s.mandate, s.own_index_bound).is_err(), "guard on: refused");
        let g = ClassifyGuards { verify_own_output_script: false, ..Default::default() };
        let c = classify_with_guards(&secp, &bytes, &w.account, &s.mandate, s.own_index_bound, g).unwrap();
        assert!(
            matches!(judge(&s, &c, None), Verdict::Accept { .. }),
            "guard off: 1_098_000 to a foreign key signs as 'change'"
        );
    }

    #[test]
    fn i5_i11_without_commit_the_window_never_fills() {
        let (w, cold, k) = fx();
        let mut base = base_mandate(&w, &cold);
        base.limits.window_max_outflow = 1_500_000;
        let s0 = init_state(base, &k, H);
        let secp = secp();
        let psbt = build_psbt(
            &w,
            &[In::Own { branch: 0, index: 5, amount: 2_000_000, hint: true }],
            &[
                Out { spk: foreign_spk(1), amount: 900_000, hint: None },
                Out { spk: w.spk(1, 0), amount: 1_098_000, hint: Some((1, 0)) },
            ],
            2,
            false,
        )
        .psbt;
        let c = classify(&secp, &psbt.serialize(), &w.account, &s0.mandate, s0.own_index_bound).unwrap();
        let g = Guards { commit_before_sign: false, ..Default::default() };
        let Verdict::Accept { state: s1, .. } = judge_with_guards(&s0, &c, None, g) else { panic!() };
        assert_eq!(s1.window.outflow_sum(), Some(0), "guard off: nothing charged");
        assert!(
            matches!(judge_with_guards(&s1, &c, None, g), Verdict::Accept { .. }),
            "guard off: signs again past the window"
        );
    }

    #[test]
    fn window_caps_guard_is_load_bearing() {
        let (w, cold, k) = fx();
        let mut s = init_state(base_mandate(&w, &cold), &k, H);
        spend_in_head(&mut s, 5 * BTC - 1_000, 0, 0);
        let secp = secp();
        let psbt = build_psbt(
            &w,
            &[In::Own { branch: 0, index: 5, amount: 2_000_000, hint: true }],
            &[
                Out { spk: foreign_spk(1), amount: 900_000, hint: None },
                Out { spk: w.spk(1, 0), amount: 1_098_000, hint: Some((1, 0)) },
            ],
            2,
            false,
        )
        .psbt;
        let c = classify(&secp, &psbt.serialize(), &w.account, &s.mandate, s.own_index_bound).unwrap();
        assert!(matches!(judge(&s, &c, None), Verdict::Refuse { .. }));
        let g = Guards { window_caps: false, ..Default::default() };
        assert!(matches!(judge_with_guards(&s, &c, None, g), Verdict::Accept { .. }));
    }
}

/// The checkpoint this enclave would accept for its own recent header at `height`: every field from
/// the record and the chain's current-period values (RESP-r10-F01 leg 2).
fn pinned_checkpoint(s: &State, height: u32) -> Checkpoint {
    let r = s.chain.recent.iter().find(|r| r.height == height).expect("a recent header");
    Checkpoint {
        hash: r.hash,
        height: r.height,
        time: r.time,
        bits: r.bits,
        period_start_time: s.chain.period_start_time,
        period_bits: s.chain.period_bits,
    }
}

/// F-2026-11-20-01, leg 2 (RESP-r10-F01): on the unfrozen path a changed checkpoint is accepted only
/// when every field is pinned by the enclave's own header record; the period fields only within the
/// current retarget period. Vectors 3–8 of the fix REQ.
#[test]
fn checkpoint_install_validates_every_field_fail_closed() {
    let (w, cold, k) = fx();
    let base = base_mandate(&w, &cold);
    let s1 = init_state(base.clone(), &k, H);
    let good = pinned_checkpoint(&s1, H - 3);
    let refused = |name: &str, c: Checkpoint| {
        let mut m = base.clone();
        m.checkpoint = c;
        let e = s1.apply_message(&update(&k, &k.owner, &m, 1)).unwrap_err();
        assert_eq!(first_reason(&e), "POLICY_INVALID", "{name}");
    };
    // the real hash with any other field forged is an internally inconsistent checkpoint — refused,
    // never documented-and-trusted
    refused("wrong time", Checkpoint { time: good.time + 1, ..good });
    refused("wrong bits", Checkpoint { bits: good.bits ^ 1, ..good });
    refused("wrong period start", Checkpoint { period_start_time: good.period_start_time + 1, ..good });
    refused("wrong period bits", Checkpoint { period_bits: good.period_bits ^ 1, ..good });
    refused("wrong hash", Checkpoint { hash: [0xcd; 32], ..good });
    // the installed height with different content (the F-01 reproducer at install): leg 1 would make it
    // loosening, leg 2 refuses it first — it is not this enclave's record of height 250_000
    let mut same_h = base.checkpoint;
    same_h.time += 1;
    refused("same height, other content", same_h);
    // positive: a genuine mid-period header, all fields the enclave's own
    let mut m = base.clone();
    m.checkpoint = good;
    let s2 = s1.apply_message(&update(&k, &k.owner, &m, 1)).unwrap();
    assert!(s2.pending.is_none(), "forward to a verified header, nothing else changed: applies at once");
    assert_eq!(s2.mandate.checkpoint, good);
    assert_eq!(s2.chain.best.unwrap().height, H, "the chain view is kept, not reset");

    // the retarget boundary: best just past one, so `recent` straddles it
    let b = 252_000; // 125 * 2016
    let mut s3 = init_state(base.clone(), &k, b + 5);
    s3.chain.period_start_time = rec(b).time; // what apply_headers would have recorded at the boundary
    s3.chain.period_bits = rec(b).bits;
    // a header of the PREVIOUS period: its period fields are not derivable while unfrozen — refused even
    // with every field matching the record (fail-closed, vector 6)
    let prev = s3.chain.recent.iter().find(|r| r.height == b - 1).unwrap();
    let mut m = base.clone();
    m.checkpoint = Checkpoint {
        hash: prev.hash,
        height: prev.height,
        time: prev.time,
        bits: prev.bits,
        period_start_time: s3.chain.prev_period_start_time,
        period_bits: prev.bits,
    };
    let e = s3.apply_message(&update(&k, &k.owner, &m, 1)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_INVALID", "previous-period header is not re-pinnable while unfrozen");
    // the forgery that ONLY the current-period boundary gate refuses (RESP-r10-F01 impl, the auditor's
    // condition): a real previous-period header, every field as recorded, stamped with the CURRENT period's start
    // time and bits — it looks internally consistent and passes every equality check; those period values are
    // simply not that header's, and nothing but the gate says so
    let mut m = base.clone();
    m.checkpoint = Checkpoint {
        hash: prev.hash,
        height: prev.height,
        time: prev.time,
        bits: prev.bits,
        period_start_time: s3.chain.period_start_time,
        period_bits: s3.chain.period_bits,
    };
    let e = s3.apply_message(&update(&k, &k.owner, &m, 1)).unwrap_err();
    assert_eq!(
        first_reason(&e),
        "POLICY_INVALID",
        "previous-period header stamped with the current period's values: only the boundary gate refuses it"
    );
    // boundary-aligned (the period's first block): accepted — period fields equal its own time/bits
    let mut m = base.clone();
    m.checkpoint = pinned_checkpoint(&s3, b);
    assert_eq!((m.checkpoint.period_start_time, m.checkpoint.period_bits), (m.checkpoint.time, m.checkpoint.bits));
    let s4 = s3.apply_message(&update(&k, &k.owner, &m, 1)).unwrap();
    assert_eq!(s4.mandate.checkpoint.height, b);
    // mid-period: accepted with the chain's period values
    let mut m = base.clone();
    m.checkpoint = pinned_checkpoint(&s3, b + 3);
    let s5 = s3.apply_message(&update(&k, &k.owner, &m, 1)).unwrap();
    assert_eq!(s5.mandate.checkpoint.height, b + 3);
}

/// RESP-r10-F01 C-F01-1/2 (the brick regression): while the chain is frozen by a deep reorg a re-pin —
/// same height with different content, or forward — applies AT ONCE, resets the chain from the new
/// checkpoint and clears the freeze; it is checkpoint-only. Vectors 12–14 of the fix REQ.
#[test]
fn frozen_repin_applies_at_once_and_is_checkpoint_only() {
    let (w, cold, k) = fx();
    let base = base_mandate(&w, &cold);
    let mut s1 = init_state(base.clone(), &k, H);
    s1.chain.frozen = true;
    // same-height, different content (a reorg deeper than max_reorg landing at the same tip height)
    let mut same = base.clone();
    same.checkpoint.hash = [0xaa; 32];
    same.checkpoint.time += 600;
    let s2 = s1.apply_message(&update(&k, &k.owner, &same, 1)).unwrap();
    assert!(s2.pending.is_none(), "a frozen re-pin never waits: the block-height timelock cannot run while frozen");
    assert_eq!(s2.mandate.checkpoint, same.checkpoint);
    assert!(!s2.chain.frozen, "the freeze is cleared");
    assert_eq!(s2.chain.best.unwrap().hash, [0xaa; 32], "the chain restarts from the new checkpoint");
    assert_eq!(s2.chain.best.unwrap().height, base.checkpoint.height);
    assert_eq!(s2.nonce, 1);
    // forward
    let mut fwd = base.clone();
    fwd.checkpoint.height = H + 7;
    fwd.checkpoint.hash = [0xbb; 32];
    let s3 = s1.apply_message(&update(&k, &k.owner, &fwd, 1)).unwrap();
    assert!(s3.pending.is_none() && !s3.chain.frozen);
    assert_eq!(s3.chain.best.unwrap().height, H + 7);
    assert_eq!(s3.mandate.checkpoint, fwd.checkpoint);
    // checkpoint-only: a frozen re-pin that also changes any other field is refused (C-F01-2) — whether
    // that change would be tightening or loosening when unfrozen
    for (name, f) in [
        (
            "loosening elsewhere",
            Box::new(|m: &mut Mandate| m.destinations.unlisted.max_per_tx *= 2) as Box<dyn Fn(&mut Mandate)>,
        ),
        ("tightening elsewhere", Box::new(|m: &mut Mandate| m.limits.max_fee_abs /= 2)),
        ("trusted removed", Box::new(|m: &mut Mandate| m.destinations.trusted.clear())),
        ("timelock raised", Box::new(|m: &mut Mandate| m.timelock_blocks += 1)),
    ] {
        let mut m = same.clone();
        f(&mut m);
        let e = s1.apply_message(&update(&k, &k.owner, &m, 1)).unwrap_err();
        assert_eq!(first_reason(&e), "POLICY_INVALID", "frozen re-pin with {name}");
    }
    // while frozen with the checkpoint UNCHANGED nothing else is accepted: `frozen_update_without_repin_is_refused`
}

/// REQ-r10-O01 (RESP: DESIGN-PASS): while the chain is frozen, a `PolicyUpdate` that does not re-pin the
/// checkpoint is refused `CHAIN_REORG` before the nonce is consumed — a tightening would be a no-op, a
/// loosening would park in `pending` for ever and block the re-pin. Vectors 1, 2, 2b, 5, 6 of the REQ.
#[test]
fn frozen_update_without_repin_is_refused() {
    let (w, cold, k) = fx();
    let base = base_mandate(&w, &cold);
    let s0 = init_state(base.clone(), &k, H);
    let mut s1 = s0.clone();
    s1.chain.frozen = true;
    let mut tight = base.clone();
    tight.limits.max_fee_abs /= 2;
    let mut loose = base.clone();
    loose.destinations.unlisted.max_per_tx *= 2;
    let mut repin = base.clone();
    repin.checkpoint.hash = [0xaa; 32];
    // v1: a tightening while frozen ⇒ CHAIN_REORG, and the nonce is NOT consumed — the re-pin at the same
    // nonce is still accepted afterwards
    let e = s1.apply_message(&update(&k, &k.owner, &tight, 1)).unwrap_err();
    assert_eq!(first_reason(&e), "CHAIN_REORG");
    assert_eq!(s1.nonce, 0);
    let after = s1.apply_message(&update(&k, &k.owner, &repin, 1)).unwrap();
    assert!(!after.chain.frozen && after.nonce == 1, "nonce 1 was not consumed by the refused update");
    // v2: a loosening while frozen ⇒ CHAIN_REORG, nothing parks in pending
    let e = s1.apply_message(&update(&k, &k.owner, &loose, 1)).unwrap_err();
    assert_eq!(first_reason(&e), "CHAIN_REORG");
    let after = s1.apply_message(&update(&k, &k.owner, &repin, 1)).unwrap();
    assert!(after.pending.is_none() && !after.chain.frozen);
    // v2b: an identical re-submit while frozen ⇒ CHAIN_REORG too (the no-change corner of compare)
    let e = s1.apply_message(&update(&k, &k.owner, &base, 1)).unwrap_err();
    assert_eq!(first_reason(&e), "CHAIN_REORG");
    // v5 (control): unfrozen, the same updates take the ordinary path
    let s_t = s0.apply_message(&update(&k, &k.owner, &tight, 1)).unwrap();
    assert!(s_t.pending.is_none() && s_t.mandate.limits.max_fee_abs == tight.limits.max_fee_abs);
    let s_l = s0.apply_message(&update(&k, &k.owner, &loose, 1)).unwrap();
    assert!(s_l.pending.is_some(), "a loosening waits the timelock when unfrozen");
    // v6: a pending queued unfrozen, then the chain freezes: the re-pin is refused POLICY_PENDING (pending
    // gates every update, uniformly); Cancel clears it; then the re-pin applies and ends the freeze
    let mut s2 = s_l.clone();
    s2.chain.frozen = true;
    let e = s2.apply_message(&update(&k, &k.owner, &repin, 2)).unwrap_err();
    assert_eq!(first_reason(&e), "POLICY_PENDING");
    let mut c = Message::Cancel { enclave_id: ENCLAVE_ID, nonce: 2, sig: [0; 64] };
    k.owner.sign(&mut c);
    let s3 = s2.apply_message(&c).unwrap();
    assert!(s3.pending.is_none() && s3.chain.frozen);
    let s4 = s3.apply_message(&update(&k, &k.owner, &repin, 3)).unwrap();
    assert!(!s4.chain.frozen, "the re-pin ends the freeze");
    assert_eq!(s4.chain.best.unwrap().hash, [0xaa; 32]);
    assert_eq!(s4.nonce, 3);
}

/// RESP-r10-F01 C-F01-3: the state constructor refuses an invalid mandate (vector 10).
#[test]
fn new_at_init_refuses_an_invalid_mandate() {
    let (w, cold, k) = fx();
    let mut bad = base_mandate(&w, &cold);
    bad.destinations.trusted.push(bad.destinations.trusted[0].clone()); // duplicate label
    let sig = owner_sig_for(&k, &bad, 0);
    assert_eq!(State::new_at_init(ENCLAVE_ID, k.owner.pk, k.recovery.pk, bad, sig).map(|_| ()), Err(Invalid::Label));
    let good = base_mandate(&w, &cold);
    let sig = owner_sig_for(&k, &good, 0);
    assert!(State::new_at_init(ENCLAVE_ID, k.owner.pk, k.recovery.pk, good, sig).is_ok());
}

/// REQ-r10-F02 (fuzz finding F-2026-11-21-01): `apply_arm` and `apply_anchor` verify the owner's signature against
/// the owner AT the operation — a due rotation activates first, as in every `apply_message` arm. Both directions:
/// before the activation height the old owner signs and the new one is refused; at/after it the new owner signs
/// and the key being retired is refused; without a rotation nothing changes.
#[test]
fn arm_and_anchor_verify_against_the_owner_at_the_operation() {
    let (w, cold, k) = fx();
    let base = base_mandate(&w, &cold);
    let s0 = init_state(base.clone(), &k, H);
    let challenge = [0x11u8; 32];
    let ak = p256_key(0xd4);
    let mut nv_name = [0u8; signer_core::tpm_attest::NV_NAME_LEN];
    nv_name[1] = 0x0B; // TPM_ALG_SHA256
                       // REQ-r12: the override carries the owner's expected policy — the digest of the state AS IT WILL BE after a
                       // due activation, which is what the owner's record holds (their own authorized rotation, at its height)
    let arm = |nonce: u64, signer: &P256Key, policy: [u8; 32]| {
        let mut m = Message::Arm {
            enclave_id: ENCLAVE_ID,
            nonce,
            boot_challenge: challenge,
            seq_seen: 0,
            ops_seen: 0,
            expected_policy: policy,
            sig: [0; 64],
        };
        signer.sign(&mut m);
        m
    };
    let anchor = |nonce: u64, signer: &P256Key, policy: [u8; 32]| {
        let mut m = Message::Anchor {
            enclave_id: ENCLAVE_ID,
            nonce,
            boot_challenge: challenge,
            ak_pk: ak.pk,
            nv_name,
            counter: 5,
            chain: None,
            seq_seen: 0,
            ops_seen: 0,
            expected_policy: policy,
            sig: [0; 64],
        };
        signer.sign(&mut m);
        m
    };
    let activated_digest = |s: &State| {
        let mut a = s.clone();
        a.activate_pending();
        a.policy_digest()
    };
    // control: no rotation in flight — the owner arms and anchors
    let p0 = s0.policy_digest();
    assert!(s0.apply_arm(&arm(1, &k.owner, p0), &challenge).is_ok());
    assert!(s0.apply_anchor(&anchor(1, &k.owner, p0), &challenge, 6, None).is_ok());
    // a rotation to the witness key, due at H + 144
    let mut rot = Message::RotateOwner { enclave_id: ENCLAVE_ID, nonce: 1, new_owner_pk: k.witness.pk, sig: [0; 64] };
    k.owner.sign(&mut rot);
    let s1 = s0.apply_message(&rot).unwrap();
    assert_eq!(s1.pending_owner.as_ref().unwrap().activation_height, H + 144);
    // before the activation height: the old owner is still the owner, the new one is not yet
    let before = s1.clone();
    let pb = before.policy_digest();
    assert!(before.apply_arm(&arm(2, &k.owner, pb), &challenge).is_ok(), "old owner arms before the rotation is due");
    assert_eq!(first_reason(&before.apply_arm(&arm(2, &k.witness, pb), &challenge).unwrap_err()), "POLICY_SIG");
    assert!(before.apply_anchor(&anchor(2, &k.owner, pb), &challenge, 6, None).is_ok());
    assert_eq!(
        first_reason(&before.apply_anchor(&anchor(2, &k.witness, pb), &challenge, 6, None).unwrap_err()),
        "POLICY_SIG"
    );
    // at the activation height: the rotation activates with the operation — the NEW owner signs, the key being
    // retired is refused (F-2026-11-21-01: it used to be the other way round for Arm/Anchor only)
    let mut due = s1.clone();
    set_best(&mut due, H + 144);
    let pd = activated_digest(&due);
    let armed =
        due.apply_arm(&arm(2, &k.witness, pd), &challenge).expect("the new owner arms at the activation height");
    assert_eq!(armed.owner_pk, k.witness.pk);
    assert!(armed.pending_owner.is_none() && armed.nonce == 2);
    assert_eq!(
        first_reason(&due.apply_arm(&arm(2, &k.owner, pd), &challenge).unwrap_err()),
        "POLICY_SIG",
        "the retired key must not arm"
    );
    let anchored = due
        .apply_anchor(&anchor(2, &k.witness, pd), &challenge, 6, None)
        .expect("the new owner anchors at the activation height");
    assert_eq!(anchored.tpm.as_ref().map(|t| t.expected), Some(6));
    assert_eq!(
        first_reason(&due.apply_anchor(&anchor(2, &k.owner, pd), &challenge, 6, None).unwrap_err()),
        "POLICY_SIG",
        "the retired key must not re-root the anchor"
    );
    // and apply_message agrees (it always did): a Cancel by the new owner at the activation height is accepted
    let mut c = Message::Cancel { enclave_id: ENCLAVE_ID, nonce: 2, sig: [0; 64] };
    k.witness.sign(&mut c);
    assert!(due.apply_message(&c).is_ok());
}
