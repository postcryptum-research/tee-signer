//! REQ-r18 (issue #63) — the host's model of the chain index: an extend-type NV index that the TPM extends only
//! under `TPM2_PolicySigned` by one P-256 key (the enclave's K), bound to the session nonce and to the command.
//!
//! Untrusted plumbing, like the rest of `tpm.rs`: the `software` transport's stand-in for a real index, and the
//! harness the break-tests run on. The formulas here (key Name, policy digest, index Name, command hash) are
//! written from TPM 2.0 Part 1 §16 / Part 3 and checked against values captured from a physical TPM — on purpose
//! NOT taken from `signer-core`, so that the enclave's own computation is tested against a second one.

use anyhow::{anyhow, bail, Result};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256};

/// `TPM_CC_NV_Extend`.
const CC_NV_EXTEND: u32 = 0x0000_0136;
/// `TPM_CC_PolicySigned`.
const CC_POLICY_SIGNED: u32 = 0x0000_0160;
/// `TPM_ALG_SHA256`.
const ALG_SHA256: u16 = 0x000B;
/// POLICYWRITE | NT=EXTEND | OWNERREAD | AUTHREAD | NO_DA — written by policy only, never orderly.
pub const CHAIN_ATTRIBUTES: u32 = 0x0206_0048;
/// `TPMA_NV_WRITTEN`: set by the first extend, and part of the Name.
pub const NV_WRITTEN: u32 = 0x2000_0000;
/// A SHA-256 Name: algorithm id ‖ digest.
pub type Name = [u8; 34];

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn name_of(public_area: &[u8]) -> Name {
    let mut n = [0u8; 34];
    n[..2].copy_from_slice(&ALG_SHA256.to_be_bytes());
    n[2..].copy_from_slice(&sha(&[public_area]));
    n
}

/// The Name a TPM gives a P-256 public key loaded with `TPM2_LoadExternal` under the fixed template: ECC, SHA-256
/// name algorithm, attributes sign | decrypt | userWithAuth, no policy, no symmetric, no scheme, NIST P-256, no KDF.
pub fn key_name(sec1: &[u8; 65]) -> Result<Name> {
    if sec1[0] != 0x04 {
        bail!("not an uncompressed P-256 point");
    }
    let mut t = Vec::with_capacity(86);
    t.extend_from_slice(&[0x00, 0x23, 0x00, 0x0B, 0x00, 0x06, 0x00, 0x40, 0x00, 0x00]);
    t.extend_from_slice(&[0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10]);
    t.extend_from_slice(&[0x00, 0x20]);
    t.extend_from_slice(&sec1[1..33]);
    t.extend_from_slice(&[0x00, 0x20]);
    t.extend_from_slice(&sec1[33..65]);
    Ok(name_of(&t))
}

/// The policy digest of `PolicySigned(key)` with an empty policyRef, from a zero session digest.
pub fn policy_signed_digest(key: &Name) -> [u8; 32] {
    let first = sha(&[&[0u8; 32], &CC_POLICY_SIGNED.to_be_bytes(), key]);
    sha(&[&first])
}

/// The chain index's Name: before the first extend (`written == false`) and after it.
pub fn chain_name(handle: u32, policy: &[u8; 32], written: bool) -> Name {
    let attributes = if written { CHAIN_ATTRIBUTES | NV_WRITTEN } else { CHAIN_ATTRIBUTES };
    let mut p = Vec::with_capacity(46);
    p.extend_from_slice(&handle.to_be_bytes());
    p.extend_from_slice(&ALG_SHA256.to_be_bytes());
    p.extend_from_slice(&attributes.to_be_bytes());
    p.extend_from_slice(&32u16.to_be_bytes());
    p.extend_from_slice(policy);
    p.extend_from_slice(&32u16.to_be_bytes());
    name_of(&p)
}

/// The command-parameter hash of `TPM2_NV_Extend(authHandle = index, nvIndex = index, data)`.
pub fn nv_extend_cphash(index: &Name, data: &[u8]) -> Result<[u8; 32]> {
    let len = u16::try_from(data.len()).map_err(|_| anyhow!("extend data too long"))?;
    Ok(sha(&[&CC_NV_EXTEND.to_be_bytes(), index, index, &len.to_be_bytes(), data]))
}

/// What K signs for one extend: nonceTPM ‖ expiration (0) ‖ cpHash — 68 bytes; the TPM verifies an ECDSA
/// signature over its SHA-256.
pub fn to_sign(nonce_tpm: &[u8; 32], cphash: &[u8; 32]) -> [u8; 68] {
    let mut m = [0u8; 68];
    m[..32].copy_from_slice(nonce_tpm);
    m[36..].copy_from_slice(cphash);
    m
}

/// The index as a TPM holds it. `value == None` is "unwritten".
#[derive(Clone, Debug)]
pub struct ChainIndex {
    handle: u32,
    policy: [u8; 32],
    value: Option<[u8; 32]>,
    /// Live policy sessions: (id, nonceTPM). A session authorises one command and is gone. (The break-tests' half
    /// of the model: the `software` transport holds its one session itself.)
    #[cfg_attr(not(test), allow(dead_code))] // read by the model's tests only
    sessions: Vec<(u32, [u8; 32])>,
    #[cfg_attr(not(test), allow(dead_code))] // read by the model's tests only
    next_session: u32,
}

impl ChainIndex {
    /// `TPM2_NV_DefineSpace` under the owner's authorisation: anyone with root can do this, with any policy.
    pub fn define(handle: u32, policy: [u8; 32]) -> Self {
        ChainIndex { handle, policy, value: None, sessions: Vec::new(), next_session: 1 }
    }
    /// `TPM2_NV_UndefineSpace` then `TPM2_NV_DefineSpace`: the value is gone, the sessions are not (they belong to
    /// the TPM, not to the index) — which is why an unspent authorisation survives (probe 2, row 9).
    #[cfg(test)]
    pub fn recreate(&mut self, policy: [u8; 32]) {
        self.policy = policy;
        self.value = None;
    }
    pub fn name(&self) -> Name {
        chain_name(self.handle, &self.policy, self.value.is_some())
    }
    pub fn value(&self) -> Option<[u8; 32]> {
        self.value
    }
    pub fn policy(&self) -> [u8; 32] {
        self.policy
    }
    /// The index as a file held it (the `software` transport).
    pub fn restore(handle: u32, policy: [u8; 32], value: Option<[u8; 32]>) -> Self {
        ChainIndex { handle, policy, value, sessions: Vec::new(), next_session: 1 }
    }
    /// `TPM2_StartAuthSession` (policy): a fresh nonceTPM.
    #[cfg(test)]
    pub fn start_session(&mut self) -> Result<(u32, [u8; 32])> {
        use rand::RngCore;
        let mut nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        let id = self.next_session;
        self.next_session = id.checked_add(1).ok_or_else(|| anyhow!("sessions exhausted"))?;
        self.sessions.push((id, nonce));
        Ok((id, nonce))
    }
    /// `TPM2_PolicySigned` + `TPM2_NV_Extend` in session `id`: `key` must be the key the policy names, `sig`
    /// (raw r ‖ s) its signature over this session's nonce and this very command. A command that succeeds consumes
    /// the session; a refused one leaves it as it was (a TPM renews the nonce only on success).
    #[cfg(test)]
    pub fn extend(&mut self, id: u32, key: &[u8; 65], sig: &[u8; 64], data: &[u8]) -> Result<[u8; 32]> {
        let at =
            self.sessions.iter().position(|(i, _)| *i == id).ok_or_else(|| anyhow!("TPM_RC_VALUE: no such session"))?;
        let nonce = self.sessions[at].1;
        let new = self.extend_in(&nonce, key, sig, data)?;
        self.sessions.swap_remove(at);
        Ok(new)
    }
    /// The same two commands in a session the caller holds (the `software` transport keeps its one session itself:
    /// a session belongs to the TPM, and exists before the index does).
    pub fn extend_in(&mut self, nonce: &[u8; 32], key: &[u8; 65], sig: &[u8; 64], data: &[u8]) -> Result<[u8; 32]> {
        if policy_signed_digest(&key_name(key)?) != self.policy {
            bail!("TPM_RC_POLICY_FAIL: the key is not the one the index's policy names");
        }
        let cphash = nv_extend_cphash(&self.name(), data)?;
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|_| anyhow!("TPM_RC_KEY"))?;
        let s = p256::ecdsa::Signature::from_slice(sig).map_err(|_| anyhow!("TPM_RC_SIGNATURE"))?;
        vk.verify_prehash(&sha(&[&to_sign(nonce, &cphash)]), &s)
            .map_err(|_| anyhow!("TPM_RC_SIGNATURE: not K's signature over this session and this command"))?;
        let new = sha(&[&self.value.unwrap_or([0u8; 32]), data]);
        self.value = Some(new);
        Ok(new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashSigner;

    fn h<const N: usize>(s: &str) -> [u8; N] {
        <[u8; N]>::try_from(hex::decode(s).unwrap().as_slice()).unwrap()
    }

    /// Captured from a physical TPM 2.0 (firmware TPM, tpm2-tools 5.6), 2026-12-09: a P-256 key loaded with
    /// `tpm2_loadexternal -G ecc` and the Name the TPM reported for it.
    #[test]
    fn key_name_matches_a_physical_tpm() {
        let pk: [u8; 65] = h("042890d692efcab1b3d6015e143b9962705fa48fe8b6b940c273f72e485f8ab069a7cd38a0eacebb3edb7393d481ee3c790804ba39bf16e2bb4213f5daed8e3e1a");
        assert_eq!(
            key_name(&pk).unwrap(),
            h::<34>("000b5dee8555287c49baf5084da1b3c096a72f4c7b292fb9a4445a9d5867a3a60edb")
        );
    }

    /// Captured from the same TPM, one authorised first extend at index 0x01800263: key Name → policy → the two
    /// Names → the command hash the tool computed → the 68 bytes the tool asked to have signed.
    #[test]
    fn policy_names_and_cphash_match_a_physical_tpm() {
        let key: Name = h("000bd7e387308723fc5ad9d259e484c35d519336238163db810a59b178a53e380b49");
        let policy = policy_signed_digest(&key);
        assert_eq!(policy, h::<32>("ab6d539046ae4fccd571477521c600463159bea7e28a80cbc339a5539cfa92ca"));
        let unwritten = chain_name(0x0180_0263, &policy, false);
        let written = chain_name(0x0180_0263, &policy, true);
        assert_eq!(unwritten, h::<34>("000b43b47237ab0f59d946abf5708b211ced5d34d439b5b4f589ca26dbf3be4198e1"));
        assert_eq!(written, h::<34>("000b83bec1953055ebc5ef26c5b920510969a65808e3cefe5194a9fbeafbab075f54"));
        let r: [u8; 16] = h("323c313ad2a7117c7c4c7f187ed2852d");
        let cphash = nv_extend_cphash(&unwritten, &r).unwrap();
        assert_eq!(cphash, h::<32>("616a059fe38d126d60d1f1229c571f30d8f0ffc0630c03acdd511a987f176ab7"));
        let nonce: [u8; 32] = h("512602e55727714faa560fb619b446276f90a850114d9d866a48110b600a20ab");
        assert_eq!(
            to_sign(&nonce, &cphash).to_vec(),
            hex::decode("512602e55727714faa560fb619b446276f90a850114d9d866a48110b600a20ab00000000616a059fe38d126d60d1f1229c571f30d8f0ffc0630c03acdd511a987f176ab7").unwrap()
        );
    }

    struct K(p256::ecdsa::SigningKey);
    impl K {
        fn new(seed: u8) -> Self {
            K(p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap())
        }
        fn pk(&self) -> [u8; 65] {
            <[u8; 65]>::try_from(self.0.verifying_key().to_encoded_point(false).as_bytes()).unwrap()
        }
        fn policy(&self) -> [u8; 32] {
            policy_signed_digest(&key_name(&self.pk()).unwrap())
        }
        /// What the enclave does: sign (nonce, the command that extends `index` with `data`).
        fn authorise(&self, nonce: &[u8; 32], index: &Name, data: &[u8]) -> [u8; 64] {
            let d = sha(&[&to_sign(nonce, &nv_extend_cphash(index, data).unwrap())]);
            let s: p256::ecdsa::Signature = self.0.sign_prehash(&d).unwrap();
            s.to_bytes().into()
        }
    }

    /// The rows of `docs/audit/r18-probes/probe-signed-extend.sh`, on the model: what the physical TPM did there,
    /// the model does here.
    #[test]
    fn the_model_behaves_as_the_probed_tpm() {
        let k = K::new(0x11);
        let attacker = K::new(0x22);
        let mut ix = ChainIndex::define(0x0180_0263, k.policy());
        let unwritten = ix.name();

        // rows 2-3: only K's signature extends; the value is H(old || data)
        let (s, n) = ix.start_session().unwrap();
        assert!(ix.extend(s, &attacker.pk(), &attacker.authorise(&n, &unwritten, b"r1"), b"r1").is_err());
        assert_eq!(ix.value(), None);
        let (s1, n1) = ix.start_session().unwrap();
        let sig1 = k.authorise(&n1, &unwritten, b"r1");
        let v1 = ix.extend(s1, &k.pk(), &sig1, b"r1").unwrap();
        assert_eq!(v1, sha(&[&[0u8; 32], b"r1"]));
        assert_ne!(ix.name(), unwritten, "the Name changes with the first write");

        // row 4: a used session authorises nothing more; row 5: the signature is refused in another session
        assert!(ix.extend(s1, &k.pk(), &sig1, b"r1").is_err());
        let (s2, _) = ix.start_session().unwrap();
        assert!(ix.extend(s2, &k.pk(), &sig1, b"r1").is_err());

        // row 6: a signature for rA does not extend with rB
        let (s3, n3) = ix.start_session().unwrap();
        let sig_a = k.authorise(&n3, &ix.name(), b"rA");
        assert!(ix.extend(s3, &k.pk(), &sig_a, b"rB").is_err());
        assert_eq!(ix.value(), Some(v1));

        // row 7: re-created under the same policy — same Name, and the spent authorisation is refused
        ix.recreate(k.policy());
        assert_eq!(ix.name(), unwritten);
        let (s4, _) = ix.start_session().unwrap();
        assert!(ix.extend(s4, &k.pk(), &sig1, b"r1").is_err());
        assert_eq!(ix.value(), None);

        // row 8: re-created under the attacker's policy — the attacker extends it, and the Name is another
        ix.recreate(attacker.policy());
        assert_ne!(ix.name(), unwritten);
        let (s5, n5) = ix.start_session().unwrap();
        let name = ix.name();
        assert!(ix.extend(s5, &attacker.pk(), &attacker.authorise(&n5, &name, b"x"), b"x").is_ok());
        assert_ne!(ix.name(), chain_name(0x0180_0263, &k.policy(), true));
    }

    /// Probe 2, row 9 — the reason the first authorisation is issued by `INIT` alone: two
    /// authorisations over the unwritten index, the first used, the index re-created, the second is accepted.
    #[test]
    fn an_unspent_first_authorisation_survives_recreation() {
        let k = K::new(0x33);
        let mut ix = ChainIndex::define(0x0180_0263, k.policy());
        let unwritten = ix.name();
        let (sa, na) = ix.start_session().unwrap();
        let (sb, nb) = ix.start_session().unwrap();
        let (sig_a, sig_b) = (k.authorise(&na, &unwritten, b"rA"), k.authorise(&nb, &unwritten, b"rB"));
        assert_eq!(ix.extend(sa, &k.pk(), &sig_a, b"rA").unwrap(), sha(&[&[0u8; 32], b"rA"]));
        ix.recreate(k.policy());
        assert_eq!(ix.extend(sb, &k.pk(), &sig_b, b"rB").unwrap(), sha(&[&[0u8; 32], b"rB"]));
    }

    /// The property the fix rests on: from one value, of two authorised children only one is ever reached.
    #[test]
    fn of_two_authorised_children_one_is_reached() {
        let k = K::new(0x44);
        let mut ix = ChainIndex::define(0x0180_0263, k.policy());
        let (s0, n0) = ix.start_session().unwrap();
        let name = ix.name();
        let v = ix.extend(s0, &k.pk(), &k.authorise(&n0, &name, b"r0"), b"r0").unwrap();
        let written = ix.name();
        let (sa, na) = ix.start_session().unwrap();
        let (sb, nb) = ix.start_session().unwrap();
        let (sig_a, sig_b) = (k.authorise(&na, &written, b"rA"), k.authorise(&nb, &written, b"rB"));
        let va = ix.extend(sa, &k.pk(), &sig_a, b"rA").unwrap();
        assert_eq!(va, sha(&[&v, b"rA"]));
        // B's authorisation is still good for the TPM — and lands on a value no blob expects
        let vb = ix.extend(sb, &k.pk(), &sig_b, b"rB").unwrap();
        assert_eq!(vb, sha(&[&va, b"rB"]));
        assert_ne!(vb, sha(&[&v, b"rB"]), "the sibling's expectation is never reached");
    }

    /// The enclave's computation against this module's: what `signer-core` signs, the model of the TPM accepts —
    /// the first extend over the unwritten Name, then an ordinary one — and the values agree at each step.
    #[test]
    fn what_the_core_signs_the_model_accepts() {
        use signer_core::tpm_chain as core;
        let k = core::ChainKey::derive(&[0x5E; 64]).unwrap();
        let handle = 0x0180_0263;
        assert_eq!(k.policy(), policy_signed_digest(&key_name(&k.public()).unwrap()));
        let mut ix = ChainIndex::define(handle, k.policy());
        let (s0, n0) = ix.start_session().unwrap();
        let first = core::authorise_first_extend_at_init(&k, handle, &n0, &[0xA0; 32]).unwrap();
        assert_eq!(ix.extend(s0, &k.public(), &first.sig, &first.r).unwrap(), first.child);
        let (s1, n1) = ix.start_session().unwrap();
        let next = core::authorise_extend(&k, handle, &n1, &first.child, &[0xA1; 32]).unwrap();
        assert_eq!(ix.extend(s1, &k.public(), &next.sig, &next.r).unwrap(), next.child);
        // a first-extend authorisation is of no use on a written index, and an ordinary one of none on an unwritten
        let (s2, n2) = ix.start_session().unwrap();
        let again = core::authorise_first_extend_at_init(&k, handle, &n2, &[0xA2; 32]).unwrap();
        assert!(ix.extend(s2, &k.public(), &again.sig, &again.r).is_err());
        ix.recreate(k.policy());
        let (s3, n3) = ix.start_session().unwrap();
        let ordinary = core::authorise_extend(&k, handle, &n3, &[0; 32], &[0xA3; 32]).unwrap();
        assert!(ix.extend(s3, &k.public(), &ordinary.sig, &ordinary.r).is_err());
        assert_eq!(ix.value(), None);
    }
}
