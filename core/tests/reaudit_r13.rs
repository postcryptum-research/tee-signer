//! R13 (the full re-audit of 2026-12-02) — the core's own vectors: the trusted index fails closed
//! (F-2026-12-02-03), the identity card v2 binds both keys and a v1 card no longer decodes
//! (F-2026-12-02-01), and every field of the status response is under the attestation (F-2026-12-02-04).

mod common;

use common::*;
use signer_core::classify::{classify, OutputClass};
use signer_core::judge::{judge, Verdict};
use signer_core::proto::{IdentityCard, StatusResponse, IDENTITY_DOMAIN, STATUS_ATTEST_DOMAIN};
use signer_core::reason::Reason;

const H: u32 = 250_010;

/// F-03 §3: a `Trusted { dest }` index the mandate of record does not have is a refusal, never a default
/// destination with zero caps and an empty label (`unwrap_or_default` before R13).
#[test]
fn a_trusted_index_outside_the_list_is_refused_trusted_index() {
    let (w, cold, k) = (wallet(1), wallet(2), keys());
    let s0 = init_state(base_mandate(&w, &cold), &k, H);
    let secp = secp();
    let psbt = build_psbt(
        &w,
        &[In::Own { branch: 0, index: 5, amount: 2_000_000, hint: true }],
        &[
            Out { spk: cold.spk(0, 3), amount: 500_000, hint: None },
            Out { spk: w.spk(1, 0), amount: 1_498_000, hint: Some((1, 0)) },
        ],
        2,
        false,
    )
    .psbt;
    let mut c = classify(&secp, &psbt.serialize(), &w.account, &s0.mandate, s0.own_index_bound).unwrap();
    let trusted = c
        .outputs
        .iter()
        .position(|o| matches!(o, OutputClass::Trusted { dest: 0, .. }))
        .expect("the payout to cold is trusted #0");
    assert!(matches!(judge(&s0, &c, None), Verdict::Accept { .. }), "the honest classification is accepted");
    // the same classification with the index pointing past the list (a stale or forged classification)
    let OutputClass::Trusted { amount, .. } = c.outputs[trusted] else { unreachable!() };
    c.outputs[trusted] = OutputClass::Trusted { dest: s0.mandate.destinations.trusted.len(), amount };
    let Verdict::Refuse { refusal, disarm } = judge(&s0, &c, None) else {
        panic!("an index outside the list must refuse")
    };
    assert_eq!(refusal.0, vec![Reason::TrustedIndex]);
    assert!(disarm.is_none(), "a refusal of the input, not of the state");
    assert_eq!(Reason::TrustedIndex.code(), "TRUSTED_INDEX");
}

fn card(owner_pk: [u8; 65], recovery_pk: [u8; 65]) -> IdentityCard {
    IdentityCard {
        mrenclave: [0xee; 32],
        network: 2,
        xpub: [0x11; 78],
        fingerprint: [1, 2, 3, 4],
        identity_pk: [2; 33],
        tier: "T0-nosgx".into(),
        owner_pk,
        recovery_pk,
        genesis: None,
        chain_birth: None,
    }
}

/// F-01 §1: the card names both keys; a card for the same wallet with another recovery (or owner) key has other
/// bytes and another digest; the domain is v2; a v1 card (the same fields without the keys) does not decode.
#[test]
fn the_identity_card_v2_binds_both_keys_and_a_v1_card_does_not_decode() {
    let k = keys();
    let c = card(k.owner.pk, k.recovery.pk);
    let other_recovery = card(k.owner.pk, k.witness.pk);
    let other_owner = card(k.witness.pk, k.recovery.pk);
    assert_ne!(c.encode(), other_recovery.encode(), "the bytes bind the recovery key");
    assert_ne!(c.digest(), other_recovery.digest(), "and so does the digest the enclave signs");
    assert_ne!(c.encode(), other_owner.encode(), "the bytes bind the owner key");
    assert_ne!(c.digest(), other_owner.digest());
    assert_eq!(
        IDENTITY_DOMAIN, "tee-signer/identity/v3",
        "R14: the card is v3; a v2 or v1 card never verifies under it"
    );
    let bytes = c.encode();
    let back = IdentityCard::decode(&bytes).expect("decodes");
    assert_eq!(back, c, "roundtrip, keys included");
    // R14: a v2 card is the same fields without the genesis option byte; a v1 card has no keys either
    let v2 = &bytes[..bytes.len().checked_sub(1).unwrap()];
    assert!(IdentityCard::decode(v2).is_err(), "a v2 card does not decode as a v3 card");
    let v1 = &bytes[..bytes.len().checked_sub(131).unwrap()];
    assert!(IdentityCard::decode(v1).is_err(), "a v1 card does not decode as a v2 card");
    // a card whose key is one byte short or long is not a card
    assert!(IdentityCard::decode(&bytes[..bytes.len().checked_sub(1).unwrap()]).is_err());
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(IdentityCard::decode(&longer).is_err(), "trailing bytes refused");
}

fn status() -> StatusResponse {
    let k = keys();
    StatusResponse {
        installed: true,
        tier: "T0-nosgx".into(),
        mrenclave: [0xee; 32],
        session_id: [7; 16],
        network: 2,
        xpub: [0x11; 78],
        fingerprint: [1, 2, 3, 4],
        identity_pk: [2; 33],
        nonce: 3,
        seq: 4,
        frozen: false,
        armed: true,
        chain_frozen: false,
        best_height: 250_010,
        best_hash: [9; 32],
        window_start: 250_000,
        window_outflow: 1,
        window_unlisted: 2,
        window_fees: 3,
        mandate_hash: [0xaa; 32],
        pending: None,
        pending_owner: None,
        clock_label: "signet: weak PoW".into(),
        boot_armed: true,
        boot_challenge: [0x22; 32],
        auto_arm: false,
        tpm_bound: true,
        tpm_expected: 42,
        tpm_last_fresh: true,
        tpm_chain: None,
        ops: 5,
        policy_digest: [0xdd; 32],
        owner_pk: k.owner.pk,
        recovery_pk: k.recovery.pk,
        pending_owner_pk: None,
        attest_sig: [0; 64],
    }
}

/// F-04 §4: the attestation covers the WHOLE response — every field but the signature changes the digest; the
/// domain is v2 (a v1 attestation, over the eight-field tuple, never verifies against it); the encoding roundtrips.
#[test]
fn every_status_field_is_under_the_attestation() {
    let base = status();
    assert_eq!(STATUS_ATTEST_DOMAIN, "tee-signer/status-attest/v2");
    assert_eq!(StatusResponse::decode(&base.encode()).expect("decodes"), base, "roundtrip");
    let d0 = base.attest_digest();
    type Mutation = (&'static str, fn(&mut StatusResponse));
    let mutations: [Mutation; 34] = [
        ("installed", |s| s.installed = !s.installed),
        ("tier", |s| s.tier = "T2-sgx".into()),
        ("mrenclave", |s| s.mrenclave[0] ^= 1),
        ("session_id", |s| s.session_id[0] ^= 1),
        ("network", |s| s.network = 3),
        ("xpub", |s| s.xpub[5] ^= 1),
        ("fingerprint", |s| s.fingerprint[0] ^= 1),
        ("identity_pk", |s| s.identity_pk[1] ^= 1),
        ("nonce", |s| s.nonce = s.nonce.checked_add(1).unwrap()),
        ("seq", |s| s.seq = s.seq.checked_add(1).unwrap()),
        ("frozen", |s| s.frozen = !s.frozen),
        ("armed", |s| s.armed = !s.armed),
        ("chain_frozen", |s| s.chain_frozen = !s.chain_frozen),
        ("best_height", |s| s.best_height = s.best_height.checked_add(1).unwrap()),
        ("best_hash", |s| s.best_hash[0] ^= 1),
        ("window_start", |s| s.window_start = s.window_start.checked_add(1).unwrap()),
        ("window_outflow", |s| s.window_outflow = s.window_outflow.checked_add(1).unwrap()),
        ("window_unlisted", |s| s.window_unlisted = s.window_unlisted.checked_add(1).unwrap()),
        ("window_fees", |s| s.window_fees = s.window_fees.checked_add(1).unwrap()),
        ("mandate_hash", |s| s.mandate_hash[0] ^= 1),
        ("pending", |s| s.pending = Some(([1; 32], 250_200))),
        ("pending_owner", |s| s.pending_owner = Some(250_300)),
        ("clock_label", |s| s.clock_label = "regtest".into()),
        ("boot_armed", |s| s.boot_armed = !s.boot_armed),
        ("boot_challenge", |s| s.boot_challenge[0] ^= 1),
        ("auto_arm", |s| s.auto_arm = !s.auto_arm),
        ("tpm_bound", |s| s.tpm_bound = !s.tpm_bound),
        ("tpm_expected", |s| s.tpm_expected = s.tpm_expected.checked_add(1).unwrap()),
        ("tpm_last_fresh", |s| s.tpm_last_fresh = !s.tpm_last_fresh),
        ("ops", |s| s.ops = s.ops.checked_add(1).unwrap()),
        ("policy_digest", |s| s.policy_digest[0] ^= 1),
        ("owner_pk", |s| s.owner_pk[1] ^= 1),
        ("recovery_pk", |s| s.recovery_pk[1] ^= 1),
        ("pending_owner_pk", |s| s.pending_owner_pk = Some([0x04; 65])),
    ];
    for (name, m) in mutations {
        let mut s = base.clone();
        m(&mut s);
        assert_ne!(s, base, "{name}: the mutation changed the field");
        assert_ne!(s.attest_digest(), d0, "{name} is under the attestation");
        assert_eq!(StatusResponse::decode(&s.encode()).expect("decodes"), s, "{name}: roundtrip");
    }
    // the signature itself is the one field outside the digest (it cannot sign itself)
    let mut s = base.clone();
    s.attest_sig[0] ^= 1;
    assert_eq!(s.attest_digest(), d0, "attest_sig is not part of the attested body");
    // the identity key signs the digest and a verifier with the key checks it
    let secp = secp();
    let sk = bitcoin::secp256k1::SecretKey::from_slice(&[0x71; 32]).unwrap();
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk).serialize();
    let mut signed = base.clone();
    signed.identity_pk = pk;
    signed.attest_sig = signer_core::sign::sign_digest_secp(&secp, &sk, &signed.attest_digest());
    assert!(signer_core::sign::verify_digest_secp(&secp, &pk, &signed.attest_digest(), &signed.attest_sig));
    let relayed = StatusResponse::decode(&signed.encode()).unwrap();
    assert!(
        signer_core::sign::verify_digest_secp(&secp, &pk, &relayed.attest_digest(), &relayed.attest_sig),
        "verifies after a relay as bytes"
    );
    let mut tampered = relayed.clone();
    tampered.mandate_hash[0] ^= 1;
    assert!(
        !signer_core::sign::verify_digest_secp(&secp, &pk, &tampered.attest_digest(), &tampered.attest_sig),
        "the displayed mandate cannot be altered under the signature"
    );
}

/// R14 (C-R13-4): the card v3 binds the genesis anchor — its key, its index and the birth counter — so a host that
/// strips or substitutes the anchor at `INIT`, or reports another birth counter, changes the bytes the enclave signs.
#[test]
fn the_identity_card_v3_binds_the_genesis_anchor() {
    use signer_core::proto::GenesisId;
    let k = keys();
    let mut name = [0x5a; 34];
    name[0] = 0x00;
    name[1] = 0x0b;
    let g = GenesisId { ak_pk: k.witness.pk, nv_name: name, chain: None };
    let mut c = card(k.owner.pk, k.recovery.pk);
    let none = c.clone();
    c.genesis = Some((g.clone(), 2000));
    let mut other_key = c.clone();
    other_key.genesis = Some((GenesisId { ak_pk: k.owner.pk, nv_name: name, chain: None }, 2000));
    let mut other_name = c.clone();
    let mut n2 = name;
    n2[33] ^= 1;
    other_name.genesis = Some((GenesisId { ak_pk: k.witness.pk, nv_name: n2, chain: None }, 2000));
    let mut other_counter = c.clone();
    other_counter.genesis = Some((g, 1999));
    for (what, o) in [
        ("stripped", &none),
        ("another key", &other_key),
        ("another index", &other_name),
        ("another counter", &other_counter),
    ] {
        assert_ne!(c.digest(), o.digest(), "the signed digest binds the genesis anchor: {what}");
    }
    let bytes = c.encode();
    assert!(bytes.len() <= signer_core::proto::MAX_CARD_BYTES);
    assert_eq!(IdentityCard::decode(&bytes).unwrap(), c, "roundtrip with the genesis");
    assert!(IdentityCard::decode(&bytes[..bytes.len().checked_sub(1).unwrap()]).is_err(), "a truncated genesis");
}
