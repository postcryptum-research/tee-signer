//! REQ-r18 / REQ-r18a (issue #63) — the chain index: the pure parts.
//!
//! Beside the counter, the TPM holds an extend-type NV index that it extends only under `TPM2_PolicySigned` by one
//! P-256 key, K, which exists only in the enclave. Every seal of a bound state draws r, makes the child expect
//! SHA-256(v ‖ r) and signs the one extend that takes the index there; of the children sealed from one parent, one
//! is ever reached. The counter stops an older blob; the chain stops a sibling.
//!
//! Here: K from the seed, the Names and hashes the TPM computes (TPM 2.0 Part 1 §16, Part 3 §23.3 and §31.8), the
//! signature, and the reader of a certify proof over the index. Bytes in, verdict out; fixed-size buffers, no
//! allocation, no arithmetic. The values are checked against a physical TPM's in the tests.
//!
//! An authorisation names the index and r, not the value it extends from (the TPM's command hash does not cover the
//! contents). One kept unspent and used later moves the index to a value no blob expects: a lockout for the owner's
//! `Anchor` to resolve, never an expected value — every expectation is SHA-256(an attested value ‖ a fresh r).

use crate::reason::Reason;
use crate::tpm_attest::{certified_contents, ALG_SHA256, NV_NAME_LEN};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use zeroize::Zeroize;

/// `TPM_CC_NV_Extend`.
const CC_NV_EXTEND: u32 = 0x0000_0136;
/// `TPM_CC_PolicySigned`.
const CC_POLICY_SIGNED: u32 = 0x0000_0160;
/// The chain index's attributes, fixed: POLICYWRITE | NT=EXTEND | OWNERREAD | AUTHREAD | NO_DA. Written by policy
/// only; not orderly (an orderly extend index is unwritten after every TPM Reset). An index with any other
/// attribute has another Name, and its attestations are refused `TPM_INDEX`.
pub const CHAIN_ATTRIBUTES: u32 = 0x0206_0048;
/// `TPMA_NV_WRITTEN`: set by the first extend, and part of the Name.
const NV_WRITTEN: u32 = 0x2000_0000;
/// The length of r and of the index's value.
pub const CHAIN_LEN: usize = 32;
/// The session nonce K signs: exactly this long (RESP-r18 c3). A signature without the nonce is not bound to a
/// session and authorises the same extend for ever (probe 2, row 10).
pub const SESSION_NONCE_LEN: usize = 32;
/// What K signs: nonceTPM (32) ‖ expiration (4, zero) ‖ cpHash (32). No other message of this project is 68 bytes
/// hashed once with SHA-256 under a P-256 key: the owner's and the witness's messages carry a domain tag, a TPM
/// attestation begins with `TPM_GENERATED`, and Bitcoin signatures are secp256k1.
pub const TO_SIGN_LEN: usize = 68;
/// The HKDF info of K. Versioned; shares nothing with a BIP32 path or with the seal.
const K_LABEL: &[u8] = b"tee-signer/tpm-extend-auth/v1";

/// K: the key whose signature the chain index's policy demands. Derived from the wallet seed, used for nothing but
/// [`authorise_extend`] and [`authorise_first_extend_at_init`].
pub struct ChainKey(p256::ecdsa::SigningKey);

impl ChainKey {
    /// K = HKDF-SHA256(salt none, ikm seed, info label ‖ try) as a P-256 scalar; a value that is not a valid scalar
    /// (zero or ≥ n: once in 2³² draws) takes the next `try`. `None` only if all 256 fail.
    pub fn derive(seed: &[u8]) -> Option<Self> {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, seed);
        let mut info = [0u8; 30];
        info[..29].copy_from_slice(K_LABEL);
        for attempt in 0..=u8::MAX {
            info[29] = attempt;
            let mut okm = [0u8; 32];
            hk.expand(&info, &mut okm).ok()?;
            let key = p256::ecdsa::SigningKey::from_slice(&okm);
            okm.zeroize();
            if let Ok(k) = key {
                return Some(ChainKey(k));
            }
        }
        None
    }

    /// K's public key, SEC1 uncompressed: what `tpm-setup` builds the index's policy from, and the owner's tool
    /// the Names.
    pub fn public(&self) -> [u8; 65] {
        let mut pk = [0u8; 65];
        pk.copy_from_slice(self.0.verifying_key().to_encoded_point(false).as_bytes());
        pk
    }

    /// The policy digest of the chain index: `PolicySigned(K)`.
    pub fn policy(&self) -> [u8; 32] {
        policy_signed_digest(&key_name(&self.public()))
    }

    /// Deterministic (RFC 6979) ECDSA over SHA-256 of the 68 bytes.
    fn sign(&self, session_nonce: &[u8], cphash: &[u8; 32]) -> Option<[u8; 64]> {
        if session_nonce.len() != SESSION_NONCE_LEN {
            return None; // c3: refused, nothing signed
        }
        let mut m = [0u8; TO_SIGN_LEN];
        m[..32].copy_from_slice(session_nonce);
        // m[32..36]: expiration 0 — the authorisation lives exactly as long as its session
        m[36..].copy_from_slice(cphash);
        let sig: p256::ecdsa::Signature = self.0.sign_prehash(&crate::sha256(&m)).ok()?;
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig.to_bytes());
        Some(out)
    }
}

/// An authorisation for one extend: the data and K's signature. The host presents the signature in the policy
/// session whose nonce it deposited, then extends with `r`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendAuth {
    /// The data the index is extended with.
    pub r: [u8; CHAIN_LEN],
    /// K's signature, raw r ‖ s.
    pub sig: [u8; 64],
    /// The value the index holds after this extend.
    pub child: [u8; CHAIN_LEN],
}

/// Authorise the extend that takes a WRITTEN index from `v` to SHA-256(v ‖ r). Every seal of a bound state.
pub fn authorise_extend(
    k: &ChainKey,
    handle: u32,
    session_nonce: &[u8],
    v: &[u8; CHAIN_LEN],
    r: &[u8; CHAIN_LEN],
) -> Option<ExtendAuth> {
    let name = chain_name(handle, &k.policy(), true);
    let sig = k.sign(session_nonce, &nv_extend_cphash(&name, r))?;
    Some(ExtendAuth { r: *r, sig, child: child_value(v, r) })
}

/// Authorise the FIRST extend, from the unwritten index to SHA-256(0³² ‖ r). **For `INIT` alone** (REQ-r18a §3b):
/// an unspent authorisation of this kind is accepted by a deleted and re-created index (probe 2, row 9), and an
/// unwritten index cannot be attested, so there must be exactly one per K — `INIT` creates the seed, hence K. The
/// shell's test `the_first_extend_has_one_site` holds the callers at one, in `build_init`; a release build has no
/// other way into `build_init` than `INIT` (the `nm` gate of the enclave build keeps `TEST_INIT` out).
pub fn authorise_first_extend_at_init(
    k: &ChainKey,
    handle: u32,
    session_nonce: &[u8],
    r: &[u8; CHAIN_LEN],
) -> Option<ExtendAuth> {
    let name = chain_name(handle, &k.policy(), false);
    let sig = k.sign(session_nonce, &nv_extend_cphash(&name, r))?;
    Some(ExtendAuth { r: *r, sig, child: child_value(&[0u8; CHAIN_LEN], r) })
}

/// What an extend-type index holds after extending `v` with `r`.
pub fn child_value(v: &[u8; CHAIN_LEN], r: &[u8; CHAIN_LEN]) -> [u8; CHAIN_LEN] {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(v);
    b[32..].copy_from_slice(r);
    crate::sha256(&b)
}

fn name_of(public_area: &[u8]) -> [u8; NV_NAME_LEN] {
    let mut n = [0u8; NV_NAME_LEN];
    n[..2].copy_from_slice(&ALG_SHA256.to_be_bytes());
    n[2..].copy_from_slice(&crate::sha256(public_area));
    n
}

/// The Name a TPM gives K's public key loaded with `TPM2_LoadExternal` under the fixed template: ECC, SHA-256 name
/// algorithm, sign | decrypt | userWithAuth, no policy, no symmetric, no scheme, NIST P-256, no KDF.
pub fn key_name(pk: &[u8; 65]) -> [u8; NV_NAME_LEN] {
    let mut t = [0u8; 86];
    t[..18].copy_from_slice(&[
        0x00, 0x23, 0x00, 0x0B, 0x00, 0x06, 0x00, 0x40, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10,
    ]);
    t[18..20].copy_from_slice(&32u16.to_be_bytes());
    t[20..52].copy_from_slice(&pk[1..33]);
    t[52..54].copy_from_slice(&32u16.to_be_bytes());
    t[54..].copy_from_slice(&pk[33..]);
    name_of(&t)
}

/// The policy digest of `PolicySigned(key)` with an empty policyRef, from a zero session digest.
pub fn policy_signed_digest(key: &[u8; NV_NAME_LEN]) -> [u8; 32] {
    let mut b = [0u8; 70];
    b[32..36].copy_from_slice(&CC_POLICY_SIGNED.to_be_bytes());
    b[36..].copy_from_slice(key);
    crate::sha256(&crate::sha256(&b))
}

/// The chain index's Name, before the first extend and after it. Computed, never taken from the host: an index of
/// another kind, size or policy has another Name.
pub fn chain_name(handle: u32, policy: &[u8; 32], written: bool) -> [u8; NV_NAME_LEN] {
    let attributes = if written { CHAIN_ATTRIBUTES | NV_WRITTEN } else { CHAIN_ATTRIBUTES };
    let mut p = [0u8; 46];
    p[..4].copy_from_slice(&handle.to_be_bytes());
    p[4..6].copy_from_slice(&ALG_SHA256.to_be_bytes());
    p[6..10].copy_from_slice(&attributes.to_be_bytes());
    p[10..12].copy_from_slice(&32u16.to_be_bytes());
    p[12..44].copy_from_slice(policy);
    p[44..].copy_from_slice(&32u16.to_be_bytes());
    name_of(&p)
}

/// The command-parameter hash of `TPM2_NV_Extend(authHandle = index, nvIndex = index, data = r)`.
pub fn nv_extend_cphash(index: &[u8; NV_NAME_LEN], r: &[u8; CHAIN_LEN]) -> [u8; 32] {
    let mut b = [0u8; 106];
    b[..4].copy_from_slice(&CC_NV_EXTEND.to_be_bytes());
    b[4..38].copy_from_slice(index);
    b[38..72].copy_from_slice(index);
    b[72..74].copy_from_slice(&32u16.to_be_bytes());
    b[74..].copy_from_slice(r);
    crate::sha256(&b)
}

/// The value an honest `TPM2_NV_Certify` certifies for the WRITTEN chain index of K at `handle`, for this nonce,
/// under this attestation key. Reasons as for the counter: `TPM_PARSE`, `TPM_NONCE`, `TPM_INDEX`, `TPM_SIG`.
pub fn certified_chain(
    attest: &[u8],
    sig: &[u8; 64],
    ak_pk: &[u8; 65],
    handle: u32,
    k_policy: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<[u8; CHAIN_LEN], Reason> {
    let name = chain_name(handle, k_policy, true);
    let mut v = [0u8; CHAIN_LEN];
    certified_contents(attest, sig, ak_pk, &name, nonce, &mut v)?;
    Ok(v)
}

/// RESP-r18 c6: the live counter and, for a binding with a chain, the live chain value — both read from the ONE
/// deposited proof, both over the ONE nonce. `chain` is the handle and K's policy when the binding has a chain.
/// A chain attestation that is missing is `TPM_REQUIRED`; one nobody asked for is `TPM_PARSE` — refused, never
/// ignored.
pub fn certified_pair(
    proof: &crate::proto::TpmProof,
    ak_pk: &[u8; 65],
    nv_name: &[u8; NV_NAME_LEN],
    chain: Option<(u32, &[u8; 32])>,
    nonce: &[u8; 32],
) -> Result<(u64, Option<[u8; CHAIN_LEN]>), Reason> {
    let counter = crate::tpm_attest::certified_counter(&proof.attest, &proof.sig, ak_pk, nv_name, nonce)?;
    match (chain, proof.chain.as_ref()) {
        (None, None) => Ok((counter, None)),
        (None, Some(_)) => Err(Reason::TpmParse),
        (Some(_), None) => Err(Reason::TpmRequired),
        (Some((handle, k_policy)), Some((attest, sig))) => {
            Ok((counter, Some(certified_chain(attest, sig, ak_pk, handle, k_policy, nonce)?)))
        }
    }
}

/// RESP-r18 c1: a bound state opens only when the counter equals its expectation AND, with a chain, the chain
/// equals its expectation. Either mismatch is `STATE_STALE`. `k_policy` is K's policy digest; a binding with a
/// chain and no K to check it against is refused.
pub fn verify_bound(
    proof: &crate::proto::TpmProof,
    anchor: &crate::tpm_attest::TpmAnchor,
    k_policy: Option<&[u8; 32]>,
    nonce: &[u8; 32],
) -> Result<(), Reason> {
    let chain = match (anchor.chain.as_ref(), k_policy) {
        (None, _) => None,
        (Some(c), Some(p)) => Some((c.handle, p)),
        (Some(_), None) => return Err(Reason::TpmRequired),
    };
    let (counter, value) = certified_pair(proof, &anchor.ak_pk, &anchor.nv_name, chain, nonce)?;
    if counter != anchor.expected || value != anchor.chain.as_ref().map(|c| c.value) {
        return Err(Reason::StateStale);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h<const N: usize>(s: &str) -> [u8; N] {
        <[u8; N]>::try_from(hex::decode(s).unwrap().as_slice()).unwrap()
    }

    /// Captured from a physical TPM 2.0 (firmware TPM, tpm2-tools 5.6), 2026-12-09: a P-256 key loaded with
    /// `tpm2_loadexternal -G ecc` and the Name the TPM reported for it.
    #[test]
    fn key_name_matches_a_physical_tpm() {
        let pk: [u8; 65] = h("042890d692efcab1b3d6015e143b9962705fa48fe8b6b940c273f72e485f8ab069a7cd38a0eacebb3edb7393d481ee3c790804ba39bf16e2bb4213f5daed8e3e1a");
        assert_eq!(key_name(&pk), h::<34>("000b5dee8555287c49baf5084da1b3c096a72f4c7b292fb9a4445a9d5867a3a60edb"));
    }

    /// Captured from the same TPM: one authorised first extend at index 0x01800263 — key Name → policy → the two
    /// Names → the command hash the tool computed.
    #[test]
    fn policy_names_and_cphash_match_a_physical_tpm() {
        let key: [u8; 34] = h("000bd7e387308723fc5ad9d259e484c35d519336238163db810a59b178a53e380b49");
        let policy = policy_signed_digest(&key);
        assert_eq!(policy, h::<32>("ab6d539046ae4fccd571477521c600463159bea7e28a80cbc339a5539cfa92ca"));
        let unwritten = chain_name(0x0180_0263, &policy, false);
        assert_eq!(unwritten, h::<34>("000b43b47237ab0f59d946abf5708b211ced5d34d439b5b4f589ca26dbf3be4198e1"));
        assert_eq!(
            chain_name(0x0180_0263, &policy, true),
            h::<34>("000b83bec1953055ebc5ef26c5b920510969a65808e3cefe5194a9fbeafbab075f54")
        );
        // the tool's r was 16 bytes; this design's is 32, so the layout is checked on the captured bytes by hand
        let r16: [u8; 16] = h("323c313ad2a7117c7c4c7f187ed2852d");
        let mut b = alloc::vec::Vec::new();
        b.extend_from_slice(&CC_NV_EXTEND.to_be_bytes());
        b.extend_from_slice(&unwritten);
        b.extend_from_slice(&unwritten);
        b.extend_from_slice(&16u16.to_be_bytes());
        b.extend_from_slice(&r16);
        assert_eq!(crate::sha256(&b), h::<32>("616a059fe38d126d60d1f1229c571f30d8f0ffc0630c03acdd511a987f176ab7"));
        // and the fixed-size builder is that layout with a 32-byte r
        let r = [0x5A; 32];
        let mut c = alloc::vec::Vec::new();
        c.extend_from_slice(&b[..72]);
        c.extend_from_slice(&32u16.to_be_bytes());
        c.extend_from_slice(&r);
        assert_eq!(nv_extend_cphash(&unwritten, &r), crate::sha256(&c));
    }

    #[test]
    fn k_is_a_function_of_the_seed_alone_and_signs_deterministically() {
        let (a, b, c) = (
            ChainKey::derive(&[7; 64]).unwrap(),
            ChainKey::derive(&[7; 64]).unwrap(),
            ChainKey::derive(&[8; 64]).unwrap(),
        );
        assert_eq!(a.public(), b.public());
        assert_ne!(a.public(), c.public());
        let (nonce, v, r) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let x = authorise_extend(&a, 0x0180_0263, &nonce, &v, &r).unwrap();
        assert_eq!(x, authorise_extend(&b, 0x0180_0263, &nonce, &v, &r).unwrap());
        assert_eq!(x.child, child_value(&v, &r));
        // the signature is K's, over SHA-256(nonce ‖ 0 ‖ cpHash of the WRITTEN Name)
        let mut m = [0u8; 68];
        m[..32].copy_from_slice(&nonce);
        m[36..].copy_from_slice(&nv_extend_cphash(&chain_name(0x0180_0263, &a.policy(), true), &r));
        assert!(crate::update::verify_p256(&a.public(), &crate::sha256(&m), &x.sig));
    }

    /// REQ-r19 A3: the curve stack changes, K's bytes do not. The constants below were produced by the stack of
    /// measurement 7aab5535… (p256 0.13.2 over crypto-bigint 0.5.5, sha2 0.10.9, hkdf 0.12.4) and are never
    /// regenerated: a wallet's chain index carries `PolicySigned(K)` in its Name, so a K that moved by one bit
    /// would lock every chain-born wallet out of its own index, and RFC 6979 makes the signature a function of
    /// the key and the message alone.
    #[test]
    fn the_curve_stack_change_moves_no_byte_of_k() {
        const FROZEN: [(u8, &str, &str, &str); 3] = [
            (
                0x07,
                concat!(
                    "04586951673ba2f8fbc28502c5d2df637c082253e5c2e28448d54252e72ef847b2c1936e129b018df583c740977b8b1b",
                    "02ff41f3542e3f9daf9d55bad21cd00532",
                ),
                concat!(
                    "429395d89556ae288d58fd82ad751723c8d5c9bebeeda9040f3899588e8e364ed94f69e530b365b363ae96aed3d422fd",
                    "05600a5a0044afca2bb8713dd83bf140",
                ),
                concat!(
                    "8d2bcc0d0fdb6f293d63b92595366168067096a940e0e3f152d2483f7ff11386601d11de1551a15c13df03e36a6f95a1",
                    "f2e49b9350a6d2af11390c8dc9c6b349",
                ),
            ),
            (
                0x42,
                concat!(
                    "04759303ff062e76ddd779d162607852e1856f6bedd3de5b5a4564547cd173466bcd0c4fda57830a68d26d20f66d57c5",
                    "0418d21317486b838c81ddc52a3e3cc3a8",
                ),
                concat!(
                    "70627741e680b71ec963f02df19b126bbde7cb8c19b7b93e94f5c14b3c6e74a3d2f0b427f8987b81f0f764b416cf4eb5",
                    "345f694f834d2fd44c3b5d4876a1616a",
                ),
                concat!(
                    "b527cb836ebfa07e6fb8fe0cee5f73084ad0ca78e3b52ab2faacfc137b13a1a3052743a072cd7b2339b42b79a4b42479",
                    "dbbd2c678ec64c5d41bc89c66e307188",
                ),
            ),
            (
                0xfe,
                concat!(
                    "047a49c560e6cb002b8b43d639c528b95022a2be37bd8f630168311cda2047c5d3a1434f1f8b9a4ceeedca2266d18b2e",
                    "34281f7f8d660519affdfbd438548bed61",
                ),
                concat!(
                    "954854415ce346cd4de2a77db64c063f7d316100f34dffb7acd8a73f4c4b56bd313687d485565af5c237b8d354236c92",
                    "145e126305acb9dd7c8675bf9ddb2737",
                ),
                concat!(
                    "ab77a4ac5584cd9c8589491b6959db8a945d7028af06ba0bf42daeea8e4e55b7586a94e5fe60a19c591fba13c8ea10eb",
                    "9bd43146baed5b8124ba574c1096aaa2",
                ),
            ),
        ];
        let (nonce, v, r) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        use alloc::string::{String, ToString};
        use alloc::vec::Vec;
        let got: Vec<(u8, String, String, String)> = FROZEN
            .iter()
            .map(|(byte, ..)| {
                let k = ChainKey::derive(&[*byte; 64]).unwrap();
                let first = authorise_first_extend_at_init(&k, 0x0180_0201, &nonce, &r).unwrap();
                let next = authorise_extend(&k, 0x0180_0201, &nonce, &v, &r).unwrap();
                (*byte, hex::encode(k.public()), hex::encode(first.sig), hex::encode(next.sig))
            })
            .collect();
        let frozen: Vec<(u8, String, String, String)> =
            FROZEN.iter().map(|(b, p, f, n)| (*b, p.to_string(), f.to_string(), n.to_string())).collect();
        assert_eq!(got, frozen, "(seed byte, K's public key, the first extend's signature, an extend's signature)");
    }

    #[test]
    fn the_first_extend_is_signed_over_the_unwritten_name() {
        let k = ChainKey::derive(&[9; 64]).unwrap();
        let (nonce, r) = ([1u8; 32], [3u8; 32]);
        let first = authorise_first_extend_at_init(&k, 0x0180_0263, &nonce, &r).unwrap();
        assert_eq!(first.child, child_value(&[0; 32], &r));
        let mut m = [0u8; 68];
        m[..32].copy_from_slice(&nonce);
        m[36..].copy_from_slice(&nv_extend_cphash(&chain_name(0x0180_0263, &k.policy(), false), &r));
        assert!(crate::update::verify_p256(&k.public(), &crate::sha256(&m), &first.sig));
        // and an ordinary authorisation, even from the zero value, is not one for the unwritten index
        let ordinary = authorise_extend(&k, 0x0180_0263, &nonce, &[0; 32], &r).unwrap();
        assert!(!crate::update::verify_p256(&k.public(), &crate::sha256(&m), &ordinary.sig));
    }

    /// RESP-r18 c3: any nonce length but 32 is refused and nothing is signed.
    #[test]
    fn a_session_nonce_of_any_other_length_is_refused() {
        let k = ChainKey::derive(&[9; 64]).unwrap();
        for len in [0usize, 1, 16, 31, 33, 64] {
            let nonce = alloc::vec![0xAB; len];
            assert!(authorise_extend(&k, 1, &nonce, &[0; 32], &[1; 32]).is_none(), "len {len}");
            assert!(authorise_first_extend_at_init(&k, 1, &nonce, &[1; 32]).is_none(), "len {len}");
        }
    }

    #[test]
    fn a_certify_of_the_chain_is_read_and_each_lie_has_its_reason() {
        use crate::tpm_attest::build_nv_attest_bytes;
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        let ak = p256::ecdsa::SigningKey::from_slice(&[0x21; 32]).unwrap();
        let mut ak_pk = [0u8; 65];
        ak_pk.copy_from_slice(ak.verifying_key().to_encoded_point(false).as_bytes());
        let k = ChainKey::derive(&[9; 64]).unwrap();
        let (handle, nonce, v) = (0x0180_0263u32, [4u8; 32], [6u8; 32]);
        let sign = |a: &[u8]| -> [u8; 64] {
            let s: p256::ecdsa::Signature = ak.sign_prehash(&crate::sha256(a)).unwrap();
            s.to_bytes().into()
        };
        let written = chain_name(handle, &k.policy(), true);
        let good = build_nv_attest_bytes(&[0; 34], &nonce, &written, &v);
        assert_eq!(certified_chain(&good, &sign(&good), &ak_pk, handle, &k.policy(), &nonce), Ok(v));
        // another nonce
        assert_eq!(certified_chain(&good, &sign(&good), &ak_pk, handle, &k.policy(), &[5; 32]), Err(Reason::TpmNonce));
        // the unwritten Name, another handle, another policy: not this index
        for name in [
            chain_name(handle, &k.policy(), false),
            chain_name(0x0180_0264, &k.policy(), true),
            chain_name(handle, &[0; 32], true),
        ] {
            let a = build_nv_attest_bytes(&[0; 34], &nonce, &name, &v);
            assert_eq!(certified_chain(&a, &sign(&a), &ak_pk, handle, &k.policy(), &nonce), Err(Reason::TpmIndex));
        }
        // a counter's 8 bytes where 32 are expected
        let short = build_nv_attest_bytes(&[0; 34], &nonce, &written, &[0; 8]);
        assert_eq!(certified_chain(&short, &sign(&short), &ak_pk, handle, &k.policy(), &nonce), Err(Reason::TpmParse));
        // a signature of another key
        let mut bad = sign(&good);
        bad[10] ^= 1;
        assert_eq!(certified_chain(&good, &bad, &ak_pk, handle, &k.policy(), &nonce), Err(Reason::TpmSig));
    }
}
