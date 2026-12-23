//! REQ-r12 — the attended override sees every operation: the operation count, the policy digest bound into
//! `Arm`/`Anchor`, the one shared comparison, the encodings. Pure, on the host, as inside the enclave.

mod common;

use common::*;
use signer_core::reason::Refusal;
use signer_core::receipt::{Receipt, RECEIPT_VERSION_1, RECEIPT_VERSION_2};
use signer_core::state::{State, STATE_VERSION_WINDOW};
use signer_core::update::Message;

const H: u32 = 100_000;

fn first_reason(r: &Refusal) -> &'static str {
    r.0[0].code()
}

fn fx() -> (Wallet, Wallet, Keys) {
    (wallet(1), wallet(2), keys())
}

fn arm(k: &Keys, nonce: u64, challenge: [u8; 32], seq_seen: u64, ops_seen: u64, policy: [u8; 32]) -> Message {
    let mut m = Message::Arm {
        enclave_id: ENCLAVE_ID,
        nonce,
        boot_challenge: challenge,
        seq_seen,
        ops_seen,
        expected_policy: policy,
        sig: [0; 64],
    };
    k.owner.sign(&mut m);
    m
}

fn anchor(k: &Keys, nonce: u64, challenge: [u8; 32], seq_seen: u64, ops_seen: u64, policy: [u8; 32]) -> Message {
    let ak = p256_key(0xd4);
    let mut nv_name = [0u8; signer_core::tpm_attest::NV_NAME_LEN];
    nv_name[1] = 0x0B;
    let mut m = Message::Anchor {
        enclave_id: ENCLAVE_ID,
        nonce,
        boot_challenge: challenge,
        ak_pk: ak.pk,
        nv_name,
        counter: 5,
        chain: None,
        seq_seen,
        ops_seen,
        expected_policy: policy,
        sig: [0; 64],
    };
    k.owner.sign(&mut m);
    m
}

/// §2.9: the policy check comes first — a reverted policy refuses `ARM_POLICY_MISMATCH` whatever the counts say,
/// and a matching policy with the counts ahead of the blob refuses `ARM_OPS_BEHIND` / `ARM_SEQ_BEHIND`.
#[test]
fn override_refuses_a_policy_mismatch_before_the_counts() {
    let (w, cold, k) = fx();
    let s = init_state(base_mandate(&w, &cold), &k, H);
    let c = [0x11u8; 32];
    let p = s.policy_digest();
    assert!(s.apply_arm(&arm(&k, 1, c, 0, s.ops, p), &c).is_ok(), "the honest override applies");
    let wrong = [0x99u8; 32];
    assert_eq!(first_reason(&s.apply_arm(&arm(&k, 1, c, 0, 0, wrong), &c).unwrap_err()), "ARM_POLICY_MISMATCH");
    // the counts are ahead AND the policy is wrong: the policy refusal comes first
    assert_eq!(
        first_reason(&s.apply_arm(&arm(&k, 1, c, 99, 99, wrong), &c).unwrap_err()),
        "ARM_POLICY_MISMATCH",
        "the policy is the hard gate, checked before any count"
    );
    let ops_ahead = s.ops.checked_add(1).unwrap();
    assert_eq!(first_reason(&s.apply_arm(&arm(&k, 1, c, 0, ops_ahead, p), &c).unwrap_err()), "ARM_OPS_BEHIND");
    let seq_ahead = s.seq.checked_add(1).unwrap();
    assert_eq!(first_reason(&s.apply_arm(&arm(&k, 1, c, seq_ahead, 0, p), &c).unwrap_err()), "ARM_SEQ_BEHIND");
}

/// §2.3 parity: `apply_arm` and `apply_anchor` refuse identically on the same bindings — one shared helper.
#[test]
fn arm_and_anchor_refuse_identically_on_the_same_bindings() {
    let (w, cold, k) = fx();
    let s = init_state(base_mandate(&w, &cold), &k, H);
    let c = [0x11u8; 32];
    let p = s.policy_digest();
    let wrong = [0x77u8; 32];
    let cases: [(u64, u64, [u8; 32]); 6] = [
        (0, s.ops, p),
        (0, s.ops.checked_add(1).unwrap(), p),
        (s.seq.checked_add(1).unwrap(), 0, p),
        (0, 0, wrong),
        (5, 5, wrong),
        (u64::MAX, u64::MAX, p),
    ];
    for (seq_seen, ops_seen, policy) in cases {
        let a = s.apply_arm(&arm(&k, 1, c, seq_seen, ops_seen, policy), &c).map(|_| ()).map_err(|r| first_reason(&r));
        let b = s
            .apply_anchor(&anchor(&k, 1, c, seq_seen, ops_seen, policy), &c, 6, None)
            .map(|_| ())
            .map_err(|r| first_reason(&r));
        assert_eq!(a, b, "arm and anchor must agree on ({seq_seen}, {ops_seen}, {})", hex::encode(policy));
    }
}

/// §2.8: the digest covers every field it names (C-R12-2 includes the TPM binding), and nothing else moves it.
#[test]
fn policy_digest_moves_with_every_named_field_and_no_other() {
    let (w, cold, k) = fx();
    let s = init_state(base_mandate(&w, &cold), &k, H);
    let p = s.policy_digest();
    let mut t = s.clone();
    t.frozen = true;
    assert_ne!(t.policy_digest(), p, "frozen");
    let mut t = s.clone();
    t.owner_pk = k.witness.pk;
    assert_ne!(t.policy_digest(), p, "owner_pk");
    let mut t = s.clone();
    t.recovery_pk = k.witness.pk;
    assert_ne!(t.policy_digest(), p, "recovery_pk");
    let mut t = s.clone();
    t.pending_owner = Some(signer_core::state::PendingOwner { new_owner_pk: k.witness.pk, activation_height: H });
    assert_ne!(t.policy_digest(), p, "pending_owner");
    let mut t = s.clone();
    let mut m2 = s.mandate.clone();
    m2.limits.max_per_tx = m2.limits.max_per_tx.checked_sub(1).unwrap();
    t.pending = Some(signer_core::state::Pending { mandate: m2.clone(), sig: [0; 64], nonce: 1, activation_height: H });
    assert_ne!(t.policy_digest(), p, "pending");
    let mut t = s.clone();
    t.mandate = m2;
    assert_ne!(t.policy_digest(), p, "mandate");
    let mut t = s.clone();
    let mut nv = [0u8; signer_core::tpm_attest::NV_NAME_LEN];
    nv[1] = 0x0B;
    t.tpm =
        Some(signer_core::tpm_attest::TpmAnchor { ak_pk: p256_key(0xd4).pk, nv_name: nv, expected: 3, chain: None });
    assert_ne!(t.policy_digest(), p, "tpm_bound (C-R12-2)");
    // and the excluded fields do not move it: the chain view, the window, the counts, the TPM's expected value
    let mut t = s.clone();
    set_best(&mut t, H.checked_add(10).unwrap());
    spend_in_head(&mut t, 1234, 0, 0);
    t.seq = 9;
    t.ops = 9;
    t.own_index_bound = [3, 4];
    assert_eq!(t.policy_digest(), p, "chain, window, counts and the own-index bound are not policy");
}

/// §2.6 + REQ-r15: the current version (5) round-trips `ops`, the TPM anchor as an option (REQ-r18: with its chain) and the window ring.
/// REQ-r16 §2 (issue #41): a build decodes its own version only — a well-formed version-3, -2 or -1 blob is refused,
/// and so is the current body under any other version number.
#[test]
fn state_encoding_roundtrips_and_other_versions_are_refused() {
    let (w, cold, k) = fx();
    let mut s = init_state(base_mandate(&w, &cold), &k, H);
    s.ops = 17;
    let bytes = s.encode();
    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), STATE_VERSION_WINDOW);
    let back = State::decode(&bytes).unwrap();
    assert_eq!(back, s);
    let mut nv = [0u8; signer_core::tpm_attest::NV_NAME_LEN];
    nv[1] = 0x0B;
    s.tpm =
        Some(signer_core::tpm_attest::TpmAnchor { ak_pk: p256_key(0xd4).pk, nv_name: nv, expected: 3, chain: None });
    spend_in_head(&mut s, 777, 0, 0);
    assert_eq!(State::decode(&s.encode()).unwrap(), s, "v4 with the anchor present");
    // older layouts, built from the v4 bytes: the window section (v4: origin, head, bucket, three rings, trusted
    // rings; v1–v3: start, three sums, trusted sums) and the tail differ
    let v4 = s.encode();
    let anchor_len =
        1usize.checked_add(65).and_then(|x| x.checked_add(nv.len())).and_then(|x| x.checked_add(9)).unwrap(); // … ‖ counter ‖ the chain's option byte
    let tail_len = 16usize.checked_add(anchor_len).and_then(|x| x.checked_add(8)).unwrap(); // own_index_bound ‖ seq ‖ anchor ‖ ops
    let ring_bytes = s.window.ring_len().checked_mul(8).and_then(|x| x.checked_add(4)).unwrap();
    // REQ-r20 (version 6): five rings — outflow, unlisted, fees, returns, voucher payments
    let window_len = 12usize.checked_add(ring_bytes.checked_mul(5).unwrap()).and_then(|x| x.checked_add(4)).unwrap();
    let w_end = v4.len().checked_sub(tail_len).unwrap();
    let w_start = w_end.checked_sub(window_len).unwrap();
    let mut v3_window = s.window.origin.to_le_bytes().to_vec();
    for sum in [777u64, 0, 0] {
        v3_window.extend_from_slice(&sum.to_le_bytes());
    }
    v3_window.extend_from_slice(&0u32.to_le_bytes()); // no trusted usage
    let body = |version: u16, tail: &[u8]| {
        let mut b = version.to_le_bytes().to_vec();
        b.extend_from_slice(&v4[2..w_start]);
        b.extend_from_slice(&v3_window);
        b.extend_from_slice(&v4[w_end..w_end.checked_add(16).unwrap()]);
        b.extend_from_slice(tail);
        b
    };
    let anchor_and_ops = &v4[w_end.checked_add(16).unwrap()..];
    assert!(State::decode(&body(3, anchor_and_ops)).is_err(), "a well-formed version-3 blob is refused");
    let mut v2_tail = s.tpm.as_ref().unwrap().ak_pk.to_vec();
    v2_tail.extend_from_slice(&nv);
    v2_tail.extend_from_slice(&3u64.to_le_bytes());
    assert!(State::decode(&body(2, &v2_tail)).is_err(), "a well-formed version-2 blob is refused");
    assert!(State::decode(&body(1, &[])).is_err(), "a well-formed version-1 blob is refused");
    // REQ-r18: version 4 is this body without the anchor's chain option (one byte, after tag ‖ key ‖ Name ‖ counter)
    let mut v4_tail = anchor_and_ops.to_vec();
    assert_eq!(v4_tail.remove(108), 0, "the state under test has no chain");
    let mut as_v4 = v4[..w_end.checked_add(16).unwrap()].to_vec();
    as_v4[..2].copy_from_slice(&4u16.to_le_bytes());
    as_v4.extend_from_slice(&v4_tail);
    assert!(State::decode(&as_v4).is_err(), "a well-formed version-4 blob is refused");
    // REQ-r20: version 5 is this body without the two rings of version 6 (returns, voucher payments), which sit
    // after the three older rings
    let rings3_end = w_start.checked_add(12).and_then(|x| x.checked_add(ring_bytes.checked_mul(3).unwrap())).unwrap();
    let rings5_end = rings3_end.checked_add(ring_bytes.checked_mul(2).unwrap()).unwrap();
    let mut as_v5 = v4[..rings3_end].to_vec();
    as_v5[..2].copy_from_slice(&5u16.to_le_bytes());
    as_v5.extend_from_slice(&v4[rings5_end..]);
    assert!(State::decode(&as_v5).is_err(), "a well-formed version-5 blob is refused");
    let mut v5_as_current = as_v5.clone();
    v5_as_current[..2].copy_from_slice(&STATE_VERSION_WINDOW.to_le_bytes());
    assert!(State::decode(&v5_as_current).is_err(), "a version-5 body is not a state of this build");
    // the current body under every other version number
    for version in [0u16, 1, 2, 3, 4, 5, 7, u16::MAX] {
        let mut b = v4.clone();
        b[..2].copy_from_slice(&version.to_le_bytes());
        assert!(State::decode(&b).is_err(), "version {version} is refused");
    }
}

/// `bump_ops` is checked: the count never wraps or saturates — a seal at the limit is refused by the shell.
#[test]
fn bump_ops_is_checked() {
    let (w, cold, k) = fx();
    let mut s = init_state(base_mandate(&w, &cold), &k, H);
    assert_eq!(
        s.ops, 0,
        "the pure constructor starts at 0; the shell's INSTALL seal makes the installed blob operation 1"
    );
    assert!(s.bump_ops().is_some());
    assert_eq!(s.ops, 1);
    s.ops = u64::MAX;
    assert!(s.bump_ops().is_none());
}

/// The receipt carries `ops` (version 2) and a version-1 receipt still decodes with `ops = 0`.
#[test]
fn receipt_v2_carries_ops_and_v1_decodes() {
    let r = Receipt {
        enclave_id: ENCLAVE_ID,
        seq: 4,
        txid: [1; 32],
        net_outflow: 5,
        unlisted: 5,
        trusted: vec![],
        fee: 1,
        height: H,
        mandate_hash: [2; 32],
        pending_hash: None,
        nonce: 3,
        ops: 11,
        ret: 700,
        voucher: 900,
    };
    let bytes = r.encode();
    assert_eq!(Receipt::decode(&bytes).unwrap(), r);
    // a version-2 receipt (before REQ-r20): the same fields without the trailing sums of returns and vouchers
    let mut v2 = RECEIPT_VERSION_2.to_le_bytes().to_vec();
    v2.extend_from_slice(&bytes[2..bytes.len().checked_sub(16).unwrap()]);
    let d = Receipt::decode(&v2).expect("a version-2 receipt decodes");
    assert_eq!((d.ops, d.ret, d.voucher), (11, 0, 0));
    // a version-1 receipt: without the trailing ops as well
    let mut v1 = RECEIPT_VERSION_1.to_le_bytes().to_vec();
    v1.extend_from_slice(&bytes[2..bytes.len().checked_sub(24).unwrap()]);
    let d = Receipt::decode(&v1).expect("a version-1 receipt decodes");
    assert_eq!((d.ops, d.ret, d.voucher), (0, 0, 0));
    assert_eq!((d.seq, d.nonce), (4, 3));
    // a version does not read another's length: the current bytes under an older version number are refused
    let mut wrong = RECEIPT_VERSION_2.to_le_bytes().to_vec();
    wrong.extend_from_slice(&bytes[2..]);
    assert!(Receipt::decode(&wrong).is_err());
}

/// The v1 `Arm`/`Anchor` wire shape (no `ops_seen`, no `expected_policy`) does not decode: no downgrade.
#[test]
fn v1_override_messages_do_not_decode() {
    let (_, _, k) = fx();
    let m = arm(&k, 1, [0x11; 32], 0, 0, [0; 32]);
    let bytes = m.encode();
    // strip the two R12 fields (8 + 32 bytes) from before the 64-byte signature
    let cut = bytes.len().checked_sub(64).and_then(|x| x.checked_sub(40)).unwrap();
    let mut v1 = bytes[..cut].to_vec();
    v1.extend_from_slice(&bytes[bytes.len().checked_sub(64).unwrap()..]);
    assert!(Message::decode(&v1).is_err(), "an old owner tool's Arm is refused by the decoder");
    assert_eq!(Message::decode(&bytes).unwrap(), m);
}
