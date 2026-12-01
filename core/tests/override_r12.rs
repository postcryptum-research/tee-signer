//! REQ-r12 — the attended override sees every operation: the operation count, the policy digest bound into
//! `Arm`/`Anchor`, the one shared comparison, the encodings. Pure, on the host, as inside the enclave.

mod common;

use common::*;
use signer_core::reason::Refusal;
use signer_core::receipt::{Receipt, RECEIPT_VERSION_1};
use signer_core::state::{State, STATE_VERSION, STATE_VERSION_OPS, STATE_VERSION_TPM};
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
            .apply_anchor(&anchor(&k, 1, c, seq_seen, ops_seen, policy), &c, 6)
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
    t.tpm = Some(signer_core::tpm_attest::TpmAnchor { ak_pk: p256_key(0xd4).pk, nv_name: nv, expected: 3 });
    assert_ne!(t.policy_digest(), p, "tpm_bound (C-R12-2)");
    // and the excluded fields do not move it: the chain view, the window, the counts, the TPM's expected value
    let mut t = s.clone();
    set_best(&mut t, H.checked_add(10).unwrap());
    t.window.outflow = 1234;
    t.seq = 9;
    t.ops = 9;
    t.own_index_bound = [3, 4];
    assert_eq!(t.policy_digest(), p, "chain, window, counts and the own-index bound are not policy");
}

/// §2.6: version 3 round-trips `ops` and the TPM anchor as an option; a version-1 or -2 blob decodes with `ops = 0`.
#[test]
fn state_encoding_v3_roundtrips_and_old_versions_decode_with_ops_zero() {
    let (w, cold, k) = fx();
    let mut s = init_state(base_mandate(&w, &cold), &k, H);
    s.ops = 17;
    let bytes = s.encode();
    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), STATE_VERSION_OPS);
    let back = State::decode(&bytes).unwrap();
    assert_eq!(back, s);
    let mut nv = [0u8; signer_core::tpm_attest::NV_NAME_LEN];
    nv[1] = 0x0B;
    s.tpm = Some(signer_core::tpm_attest::TpmAnchor { ak_pk: p256_key(0xd4).pk, nv_name: nv, expected: 3 });
    assert_eq!(State::decode(&s.encode()).unwrap(), s, "v3 with the anchor present");
    // a version-2 blob (REQ-r9 layout: the anchor's three fields inline, no ops) and a version-1 blob (no anchor):
    // built from the v3 bytes by rewriting the tail, which is where the two layouts differ
    let v3 = s.encode();
    let tail_len =
        1usize.checked_add(65).and_then(|x| x.checked_add(nv.len())).and_then(|x| x.checked_add(16)).unwrap(); // option tag ‖ ak ‖ nv ‖ expected ‖ ops
    let head = &v3[2..v3.len().checked_sub(tail_len).unwrap()];
    let mut v2 = STATE_VERSION_TPM.to_le_bytes().to_vec();
    v2.extend_from_slice(head);
    v2.extend_from_slice(&s.tpm.as_ref().unwrap().ak_pk);
    v2.extend_from_slice(&nv);
    v2.extend_from_slice(&3u64.to_le_bytes());
    let d2 = State::decode(&v2).expect("a version-2 blob decodes");
    assert_eq!(d2.ops, 0, "no operation count before REQ-r12");
    assert_eq!(d2.tpm, s.tpm);
    let mut v1 = STATE_VERSION.to_le_bytes().to_vec();
    v1.extend_from_slice(head);
    let d1 = State::decode(&v1).expect("a version-1 blob decodes");
    assert_eq!((d1.ops, d1.tpm.clone()), (0, None));
    assert_eq!(u16::from_le_bytes([d1.encode()[0], d1.encode()[1]]), STATE_VERSION_OPS, "re-seals as version 3");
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
    };
    let bytes = r.encode();
    assert_eq!(Receipt::decode(&bytes).unwrap(), r);
    // a version-1 receipt: the same fields without the trailing ops
    let mut v1 = RECEIPT_VERSION_1.to_le_bytes().to_vec();
    v1.extend_from_slice(&bytes[2..bytes.len().checked_sub(8).unwrap()]);
    let d = Receipt::decode(&v1).expect("a version-1 receipt decodes");
    assert_eq!(d.ops, 0);
    assert_eq!((d.seq, d.nonce), (4, 3));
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
