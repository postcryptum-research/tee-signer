//! R14 part B (`REQ-r14-genesis-anchor-design-2026-12-03.md` §2, RESP-r14 Q5): the TPM's provenance, verified on the
//! owner's machine. The platform's certified attestation key (on Azure Trusted Launch: the AK at `0x81000003`, its
//! certificate in NV `0x01C101D0`, issued under Microsoft's CA) runs `TPM2_Certify` over OUR attestation key with the
//! owner's nonce; this module checks, against the bytes `signerd tpm-certify-ak` carried:
//!
//! 1. the platform AK certificate chains to the root file the owner gives, whose SHA-256 must equal the compiled-in
//!    pin — no runtime flag replaces it (changing the anchor is a rebuild and a review, C-R14-3) — through the
//!    intermediates given, every certificate valid at the owner's clock, every signature genuine (no EK certificate is
//!    required — C-R14-2);
//! 2. the certificate's RSA key equals the platform AK's public area;
//! 3. the certify signature verifies under that key over the attest bytes;
//! 4. the attest is a `TPM_ST_ATTEST_CERTIFY` over the owner's nonce whose certified Name is the Name of OUR AK's
//!    public area, and that public area's point is the `ak_pk` the owner pins (from `tpm-info`);
//! 5. (issue #39) that public area says what KIND of key was certified: `fixedTPM`, `fixedParent`,
//!    `sensitiveDataOrigin`, `restricted` and `sign` set, `decrypt` clear. A resident key that is not restricted would
//!    sign any digest its holder hands it, a forged `TPMS_ATTEST` included; the attributes are inside the Name the
//!    platform key certified, so the host cannot state others.
//!
//! [`check_counter_index`] is the same question for the counter (issue #39): the index whose Name the owner pins must
//! be a `TPM_NT_COUNTER` of 8 bytes — an ordinary index of that size is written backwards with `TPM2_NV_Write` and a
//! genuine key certifies whatever is there. The index's public area comes from the host; its Name binds it.
//!
//! Every refusal is named. The binding of the signer is the signature under the certified key: the attest's
//! `qualifiedSigner` is a Qualified Name (the hierarchy's chain of Names), not recomputable here, and is not read.
//! Nothing in the enclave calls this; the enclave pins the identity the owner verified (part A).
use anyhow::{anyhow, bail, Result};
use der::{Decode, Encode};
use rsa::signature::Verifier;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

/// The SHA-256 of the DER of the Azure vTPM root the tool pins: "Azure Virtual TPM Root Certificate Authority 2023"
/// (RSA-4096, valid 2023-06-01 … 2048-06-01), as Microsoft publishes it (pkiops `.crt` and the Trusted Launch FAQ —
/// the same bytes), verified independently by the auditor from their own download (C-R14-3, 2026-12-03).
/// Nothing at run time replaces it: another root is a rebuild and a review.
pub const AZURE_VTPM_ROOT_SHA256: &str = "e6c596b17f8ffefba5c300f714cfb1260c6028704ecf7becc4ab5018efb00e95";

const TPM_GENERATED: u32 = 0xff54_4347;
const ST_ATTEST_CERTIFY: u16 = 0x8017;
const ALG_RSA: u16 = 0x0001;
const ALG_SHA256: u16 = 0x000b;
const ALG_NULL: u16 = 0x0010;
const ALG_ECC: u16 = 0x0023;
const ALG_RSASSA: u16 = 0x0014;
const ALG_ECDSA: u16 = 0x0018;
const ECC_NIST_P256: u16 = 0x0003;
/// `TPMA_OBJECT` bits our attestation key must carry: fixedTPM (1), fixedParent (4), sensitiveDataOrigin (5),
/// restricted (16), sign (18) — what `signerd tpm-setup` creates.
const AK_ATTRIBUTES_REQUIRED: u32 = 0x0005_0032;
/// `TPMA_OBJECT` decrypt (17): a restricted key with both `sign` and `decrypt` is not a signing key.
const AK_ATTRIBUTES_FORBIDDEN: u32 = 0x0002_0000;
/// `TPM_NT` lives in bits 7:4 of `TPMA_NV`; `TPM_NT_COUNTER` is 1.
const NV_NT_SHIFT: u32 = 4;
const NV_NT_MASK: u32 = 0xF;
const NV_NT_COUNTER: u32 = 1;
const NV_COUNTER_SIZE: u16 = 8;
const MAX_TPM_BLOB: usize = 2048;
const MAX_CHAIN: usize = 6;
const MIN_RSA_BITS: usize = 2048;
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";

/// A bounds-checked big-endian reader; every read past the end is `None`.
struct Be<'a>(&'a [u8]);
impl<'a> Be<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn tpm2b(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

/// The parts of a `TPMT_PUBLIC` this check needs, and its Name (`nameAlg ‖ SHA-256(TPMT_PUBLIC)`).
#[derive(Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// An RSA key: modulus (big-endian) and public exponent.
    Rsa { n: Vec<u8>, e: u32 },
    /// A P-256 key: the uncompressed point.
    P256([u8; 65]),
}

/// Parse a marshalled `TPMT_PUBLIC` of an RSA or a P-256 key whose nameAlg is SHA-256; returns the key and its Name.
pub fn parse_public(b: &[u8]) -> Result<(PublicKey, [u8; 34])> {
    if b.len() > MAX_TPM_BLOB {
        bail!("AK_CERTIFY_PARSE: a public area of {} bytes", b.len());
    }
    let bad = || anyhow!("AK_CERTIFY_PARSE: the public area does not parse");
    let mut r = Be(b);
    let ty = r.u16().ok_or_else(bad)?;
    if r.u16().ok_or_else(bad)? != ALG_SHA256 {
        bail!("AK_CERTIFY_PARSE: the key's nameAlg is not SHA-256");
    }
    let _attributes = r.u32().ok_or_else(bad)?;
    let _policy = r.tpm2b().ok_or_else(bad)?;
    // symmetric: TPMT_SYM_DEF_OBJECT
    if r.u16().ok_or_else(bad)? != ALG_NULL {
        r.u16().ok_or_else(bad)?;
        r.u16().ok_or_else(bad)?;
    }
    let key = match ty {
        ALG_RSA => {
            // scheme: TPMT_RSA_SCHEME (scheme, then hashAlg unless NULL)
            if r.u16().ok_or_else(bad)? != ALG_NULL {
                r.u16().ok_or_else(bad)?;
            }
            let _bits = r.u16().ok_or_else(bad)?;
            let e = match r.u32().ok_or_else(bad)? {
                0 => 65_537,
                e => e,
            };
            let n = r.tpm2b().ok_or_else(bad)?.to_vec();
            PublicKey::Rsa { n, e }
        }
        ALG_ECC => {
            // scheme: TPMT_ECC_SCHEME — ECDAA (0x001a) carries a count; a key with it is not ours
            match r.u16().ok_or_else(bad)? {
                ALG_NULL => {}
                0x001a => bail!("AK_CERTIFY_PARSE: an ECDAA key"),
                _ => {
                    r.u16().ok_or_else(bad)?;
                }
            }
            if r.u16().ok_or_else(bad)? != ECC_NIST_P256 {
                bail!("AK_CERTIFY_PARSE: the ECC key is not on P-256");
            }
            if r.u16().ok_or_else(bad)? != ALG_NULL {
                r.u16().ok_or_else(bad)?;
            }
            let x = r.tpm2b().ok_or_else(bad)?;
            let y = r.tpm2b().ok_or_else(bad)?;
            if x.len() > 32 || y.len() > 32 {
                return Err(bad());
            }
            let mut pk = [0u8; 65];
            pk[0] = 0x04;
            pk[33usize.saturating_sub(x.len())..33].copy_from_slice(x);
            pk[65usize.saturating_sub(y.len())..].copy_from_slice(y);
            PublicKey::P256(pk)
        }
        _ => bail!("AK_CERTIFY_PARSE: key type 0x{ty:04x} is neither RSA nor ECC"),
    };
    if !r.0.is_empty() {
        bail!("AK_CERTIFY_PARSE: {} trailing bytes after the public area", r.0.len());
    }
    let mut name = [0u8; 34];
    name[..2].copy_from_slice(&ALG_SHA256.to_be_bytes());
    name[2..].copy_from_slice(&Sha256::digest(b));
    Ok((key, name))
}

/// The `objectAttributes` and the signing scheme (scheme, hash; `None` for `TPM_ALG_NULL`) of an ECC public area
/// [`parse_public`] accepted: type, nameAlg, attributes, authPolicy, the symmetric definition, then the scheme.
fn attributes_and_scheme(public: &[u8]) -> Result<(u32, Option<(u16, u16)>)> {
    let bad = || anyhow!("AK_CERTIFY_PARSE: the public area does not parse");
    let mut r = Be(public);
    r.take(4).ok_or_else(bad)?;
    let attributes = r.u32().ok_or_else(bad)?;
    r.tpm2b().ok_or_else(bad)?;
    if r.u16().ok_or_else(bad)? != ALG_NULL {
        r.take(4).ok_or_else(bad)?;
    }
    let scheme = match r.u16().ok_or_else(bad)? {
        ALG_NULL => None,
        s => Some((s, r.u16().ok_or_else(bad)?)),
    };
    Ok((attributes, scheme))
}

/// Issue #39: the counter index the owner pins by Name is a counter. `nv_public` is the marshalled `TPMS_NV_PUBLIC`
/// `signerd tpm-info` carries (untrusted); its Name must be the pinned one, so a host cannot hand another's.
pub fn check_counter_index(nv_public: &[u8], nv_name: &[u8; 34]) -> Result<()> {
    if nv_public.len() > MAX_TPM_BLOB {
        bail!("NV_INDEX_PARSE: a public area of {} bytes", nv_public.len());
    }
    let bad = || anyhow!("NV_INDEX_PARSE: the index's public area does not parse");
    let mut r = Be(nv_public);
    let _index = r.u32().ok_or_else(bad)?;
    if r.u16().ok_or_else(bad)? != ALG_SHA256 {
        bail!("NV_INDEX_PARSE: the index's nameAlg is not SHA-256");
    }
    let attributes = r.u32().ok_or_else(bad)?;
    let _policy = r.tpm2b().ok_or_else(bad)?;
    let size = r.u16().ok_or_else(bad)?;
    if !r.0.is_empty() {
        bail!("NV_INDEX_PARSE: {} trailing bytes after the index's public area", r.0.len());
    }
    let mut name = [0u8; 34];
    name[..2].copy_from_slice(&ALG_SHA256.to_be_bytes());
    name[2..].copy_from_slice(&Sha256::digest(nv_public));
    if name != *nv_name {
        bail!("NV_INDEX_NAME: the index's public area is not the one the pinned Name names");
    }
    let nt = attributes.checked_shr(NV_NT_SHIFT).unwrap_or(0) & NV_NT_MASK;
    if nt != NV_NT_COUNTER {
        bail!("NV_INDEX_KIND: the index is not a counter (TPM_NT {nt}, attributes 0x{attributes:08x}): its value can be written backwards");
    }
    if size != NV_COUNTER_SIZE {
        bail!("NV_INDEX_KIND: the index holds {size} bytes, a counter holds {NV_COUNTER_SIZE}");
    }
    Ok(())
}

/// The fields of a `TPMS_ATTEST` of type `TPM_ST_ATTEST_CERTIFY` this check reads.
#[derive(Debug, PartialEq, Eq)]
pub struct CertifyAttest {
    pub extra_data: Vec<u8>,
    pub certified_name: Vec<u8>,
}

/// Strict parse of a certify attest; nothing may trail.
pub fn parse_certify_attest(b: &[u8]) -> Result<CertifyAttest> {
    if b.len() > MAX_TPM_BLOB {
        bail!("AK_CERTIFY_PARSE: an attest of {} bytes", b.len());
    }
    let bad = || anyhow!("AK_CERTIFY_PARSE: the attest does not parse");
    let mut r = Be(b);
    if r.u32().ok_or_else(bad)? != TPM_GENERATED {
        bail!("AK_CERTIFY_PARSE: the attest is not TPM-generated (magic)");
    }
    if r.u16().ok_or_else(bad)? != ST_ATTEST_CERTIFY {
        bail!("AK_CERTIFY_PARSE: the attest is not a TPM2_Certify");
    }
    let _qualified_signer = r.tpm2b().ok_or_else(bad)?;
    let extra = r.tpm2b().ok_or_else(bad)?.to_vec();
    r.take(17).ok_or_else(bad)?; // clockInfo
    r.take(8).ok_or_else(bad)?; // firmwareVersion
    let name = r.tpm2b().ok_or_else(bad)?.to_vec();
    let _qualified_name = r.tpm2b().ok_or_else(bad)?;
    if !r.0.is_empty() {
        bail!("AK_CERTIFY_PARSE: {} trailing bytes after the attest", r.0.len());
    }
    Ok(CertifyAttest { extra_data: extra, certified_name: name })
}

/// What `signerd tpm-certify-ak` writes and the owner carries.
pub struct Evidence {
    pub attest: Vec<u8>,
    pub sig_alg: u16,
    pub sig: Vec<u8>,
    pub platform_ak_public: Vec<u8>,
    pub our_ak_public: Vec<u8>,
    pub ak_cert_der: Vec<u8>,
}

/// The verdict: what the tool records beside the genesis anchor.
#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    pub root_sha256: String,
    pub chain: Vec<String>,
}

/// Verify the evidence against the owner's pins (§ module doc). `now` is the owner's clock (Unix seconds).
pub fn verify(
    ev: &Evidence,
    our_ak_pk: &[u8; 65],
    nonce: &[u8; 32],
    root_der: &[u8],
    intermediates_der: &[Vec<u8>],
    pinned_root_sha256: &str,
    now: u64,
) -> Result<Verdict> {
    // the pinned root: `tpm-verify-ak` passes the compiled-in AZURE_VTPM_ROOT_SHA256, nothing else
    let root_sha = hex::encode(Sha256::digest(root_der));
    if root_sha != pinned_root_sha256 {
        bail!("AK_CERT_CHAIN: the root file's SHA-256 is {root_sha}, the pinned root is {pinned_root_sha256}");
    }
    let root = Certificate::from_der(root_der).map_err(|e| anyhow!("AK_CERT_CHAIN: the root: {e}"))?;
    let pool: Vec<Certificate> = intermediates_der
        .iter()
        .map(|d| Certificate::from_der(d).map_err(|e| anyhow!("AK_CERT_CHAIN: an intermediate: {e}")))
        .collect::<Result<_>>()?;
    let leaf = Certificate::from_der(&ev.ak_cert_der).map_err(|e| anyhow!("AK_CERT_CHAIN: the AK certificate: {e}"))?;
    let chain = build_chain(&leaf, &pool, &root, now)?;

    // the certificate names the platform AK
    let (platform, _) = parse_public(&ev.platform_ak_public)?;
    let PublicKey::Rsa { n, e } = platform else { bail!("AK_CERT_KEY: the platform AK is not an RSA key") };
    let cert_key = rsa_key_of(&leaf)?;
    {
        use rsa::traits::PublicKeyParts;
        let tpm_key = rsa::RsaPublicKey::new(rsa::BigUint::from_bytes_be(&n), rsa::BigUint::from(e))
            .map_err(|e| anyhow!("AK_CERT_KEY: the platform AK's key: {e}"))?;
        if tpm_key.n() != cert_key.n() || tpm_key.e() != cert_key.e() {
            bail!("AK_CERT_KEY: the certificate's key is not the platform AK's public area");
        }
    }

    // the certify signature under that key
    if ev.sig_alg != ALG_RSASSA {
        bail!("AK_CERTIFY_SIG: signature scheme 0x{:04x}; this build verifies RSASSA (PKCS#1 v1.5) only", ev.sig_alg);
    }
    let vk = rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(cert_key);
    let sig =
        rsa::pkcs1v15::Signature::try_from(ev.sig.as_slice()).map_err(|_| anyhow!("AK_CERTIFY_SIG: malformed"))?;
    vk.verify(&ev.attest, &sig)
        .map_err(|_| anyhow!("AK_CERTIFY_SIG: the certify signature does not verify under the platform AK"))?;

    // the attest: the owner's nonce, our AK's Name
    let a = parse_certify_attest(&ev.attest)?;
    if a.extra_data != nonce {
        bail!("AK_CERTIFY_NONCE: the certify is not over your nonce");
    }
    let (ours, our_name) = parse_public(&ev.our_ak_public)?;
    if ours != PublicKey::P256(*our_ak_pk) {
        bail!("AK_CERTIFY_NAME: the certified public area is not the attestation key you pin (tpm-info)");
    }
    if a.certified_name != our_name {
        bail!("AK_CERTIFY_NAME: the certified Name is not your attestation key's Name");
    }
    // what kind of key the platform certified: the attributes are inside that Name
    let (attributes, scheme) = attributes_and_scheme(&ev.our_ak_public)?;
    if attributes & AK_ATTRIBUTES_REQUIRED != AK_ATTRIBUTES_REQUIRED || attributes & AK_ATTRIBUTES_FORBIDDEN != 0 {
        bail!(
            "AK_ATTRIBUTES: the certified key's attributes are 0x{attributes:08x}; an attestation key has fixedTPM, \
             fixedParent, sensitiveDataOrigin, restricted and sign set and decrypt clear (0x{AK_ATTRIBUTES_REQUIRED:08x}) \
             — a key without `restricted` signs whatever its holder hands it"
        );
    }
    // the key's whole type fixed at the pin (the auditor's addition): ECDSA over SHA-256, what the enclave verifies
    if scheme != Some((ALG_ECDSA, ALG_SHA256)) {
        bail!("AK_ATTRIBUTES: the certified key's signing scheme is {scheme:x?}; an attestation key of this build is ECDSA with SHA-256");
    }
    Ok(Verdict { root_sha256: root_sha, chain })
}

fn rsa_key_of(c: &Certificate) -> Result<rsa::RsaPublicKey> {
    use rsa::pkcs8::DecodePublicKey;
    let spki = c.tbs_certificate().subject_public_key_info().to_der()?;
    rsa::RsaPublicKey::from_public_key_der(&spki)
        .map_err(|e| anyhow!("AK_CERT_CHAIN: {}: not an RSA key: {e}", c.tbs_certificate().subject()))
}

/// Walk `leaf` → `pool` → `root`, every signature verified, every certificate valid at `now`, CA flags and
/// `pathLenConstraint` honoured, RSA keys of 2048 bits or more, the inner algorithm equal to the outer.
fn build_chain(leaf: &Certificate, pool: &[Certificate], root: &Certificate, now: u64) -> Result<Vec<String>> {
    let root_subject = root.tbs_certificate().subject().to_der()?;
    valid_at(root, now)?;
    let mut names = vec![leaf.tbs_certificate().subject().to_string()];
    let mut cur = leaf;
    let mut cas_below: usize = 0;
    for _ in 0..MAX_CHAIN {
        valid_at(cur, now)?;
        let issuer_name = cur.tbs_certificate().issuer().to_der()?;
        let issuer = if issuer_name == root_subject {
            root
        } else {
            pool.iter()
                .find(|c| c.tbs_certificate().subject().to_der().map(|s| s == issuer_name).unwrap_or(false))
                .ok_or_else(|| anyhow!("AK_CERT_CHAIN: no issuer given for {}", cur.tbs_certificate().subject()))?
        };
        let bc = basic_constraints(issuer);
        if !bc.as_ref().map(|b| b.ca).unwrap_or(false) {
            bail!("AK_CERT_CHAIN: {} is not a CA certificate", issuer.tbs_certificate().subject());
        }
        if let Some(max) = bc.and_then(|b| b.path_len_constraint) {
            if cas_below > usize::from(max) {
                bail!("AK_CERT_CHAIN: {} allows {max} CA certificate(s) below it", issuer.tbs_certificate().subject());
            }
        }
        verify_signature(cur, issuer)?;
        names.push(issuer.tbs_certificate().subject().to_string());
        if std::ptr::eq(issuer, root) {
            return Ok(names);
        }
        cur = issuer;
        cas_below = cas_below.checked_add(1).ok_or_else(|| anyhow!("chain depth overflow"))?;
    }
    bail!("AK_CERT_CHAIN: longer than {MAX_CHAIN}")
}

fn valid_at(c: &Certificate, now: u64) -> Result<()> {
    let v = c.tbs_certificate().validity();
    let nb = v.not_before.to_unix_duration().as_secs();
    let na = v.not_after.to_unix_duration().as_secs();
    if now < nb || now > na {
        bail!("AK_CERT_CHAIN: {} is not valid now (valid {nb}–{na}, now {now})", c.tbs_certificate().subject());
    }
    Ok(())
}

fn basic_constraints(c: &Certificate) -> Option<x509_cert::ext::pkix::BasicConstraints> {
    c.tbs_certificate()
        .extensions()?
        .iter()
        .find(|e| e.extn_id.to_string() == OID_BASIC_CONSTRAINTS)
        .and_then(|e| x509_cert::ext::pkix::BasicConstraints::from_der(e.extn_value.as_bytes()).ok())
}

fn verify_signature(cert: &Certificate, issuer: &Certificate) -> Result<()> {
    use rsa::traits::PublicKeyParts;
    let subject = cert.tbs_certificate().subject().to_string();
    let outer = cert.signature_algorithm().oid.to_string();
    if cert.tbs_certificate().signature().oid.to_string() != outer {
        bail!("AK_CERT_CHAIN: {subject}: the signed (inner) signature algorithm differs from the outer");
    }
    let pk = rsa_key_of(issuer)?;
    if pk.n().bits() < MIN_RSA_BITS {
        bail!("AK_CERT_CHAIN: {}: an RSA-{} issuer key", issuer.tbs_certificate().subject(), pk.n().bits());
    }
    let tbs = cert.tbs_certificate().to_der()?;
    let sig = cert.signature().as_bytes().ok_or_else(|| anyhow!("AK_CERT_CHAIN: {subject}: signature bits"))?;
    let sig = rsa::pkcs1v15::Signature::try_from(sig).map_err(|_| anyhow!("AK_CERT_CHAIN: {subject}: signature"))?;
    let ok = match outer.as_str() {
        OID_SHA256_WITH_RSA => rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(pk).verify(&tbs, &sig).is_ok(),
        OID_SHA384_WITH_RSA => rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha384>::new(pk).verify(&tbs, &sig).is_ok(),
        OID_SHA512_WITH_RSA => rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha512>::new(pk).verify(&tbs, &sig).is_ok(),
        other => bail!("AK_CERT_CHAIN: {subject}: signature algorithm {other} is not RSA PKCS#1 v1.5 with SHA-2"),
    };
    if !ok {
        bail!("AK_CERT_CHAIN: {subject}: the signature does not verify under {}", issuer.tbs_certificate().subject());
    }
    Ok(())
}

/// DER certificates from a file holding PEM blocks or one DER certificate.
pub fn read_certs(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    match std::str::from_utf8(bytes) {
        Ok(s) if s.contains("-----BEGIN CERTIFICATE-----") => {
            crate::piv_attest::pem_certs(s)?.iter().map(|c| Ok(c.to_der()?)).collect()
        }
        _ => Ok(vec![bytes.to_vec()]),
    }
}

#[cfg(test)]
mod real_azure_chain {
    //! Microsoft's PUBLIC certificates, as published (2026-12-03): the root "Azure Virtual TPM Root Certificate Authority
    //! 2023" (`microsoft.com/pkiops/certs/…2023.crt` and the Trusted Launch FAQ's PEM — the same bytes, SHA-256
    //! E6C596B1…EFB00E95) and the intermediate "Global Virtual TPM CA - 03" from the FAQ. No node was read: this proves our
    //! chain code accepts the real algorithms (RSA-4096 root, RSA-2048 CA, sha384WithRSA, pathLen 0) before C-R14-3.
    use super::*;

    const ROOT: &[u8] = include_bytes!("../tests/data/azure-vtpm-root-2023.pem");
    const ICA03: &[u8] = include_bytes!("../tests/data/azure-vtpm-global-ca-03.pem");
    const NOW: u64 = 1_764_806_400; // 2025-12-04, inside the CA's validity (2025-04-24 … 2027-04-24)

    fn cert(b: &[u8]) -> Certificate {
        let der = read_certs(b).unwrap();
        assert_eq!(der.len(), 1);
        Certificate::from_der(&der[0]).unwrap()
    }

    #[test]
    fn the_published_azure_root_and_ca_03_verify_under_our_chain_code() {
        let (root, ica) = (cert(ROOT), cert(ICA03));
        let fp = hex::encode(<Sha256 as sha2::Digest>::digest(root.to_der().unwrap()));
        assert_eq!(fp, "e6c596b17f8ffefba5c300f714cfb1260c6028704ecf7becc4ab5018efb00e95");
        assert_eq!(AZURE_VTPM_ROOT_SHA256, fp, "the compiled-in pin is the published root");
        let names = build_chain(&ica, &[], &root, NOW).unwrap();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(
            names[0].contains("Global Virtual TPM CA - 03") && names[1].contains("Azure Virtual TPM Root"),
            "{names:?}"
        );
        // the real root refuses outside the CA's validity and a tampered CA
        assert!(build_chain(&ica, &[], &root, 1_900_000_000).unwrap_err().to_string().starts_with("AK_CERT_CHAIN"));
        let mut der = ica.to_der().unwrap();
        let i = der.len().checked_sub(10).unwrap();
        der[i] ^= 1;
        let bad = Certificate::from_der(&der).unwrap();
        assert!(build_chain(&bad, &[], &root, NOW).unwrap_err().to_string().contains("does not verify"));
    }

    /// The intermediates of the project's own node, read on 2026-12-06 (the first real `tpm-certify-ak`): its AK
    /// certificate is issued by "Azure Cloud Virtual TPM CA - 16" (RSA-4096, sha512WithRSA, pathLen 0), itself issued by
    /// "Azure Cloud Virtual TPM CA 2025" (RSA-4096, sha384WithRSA, pathLen 1) under the same pinned root — not by CA-03.
    /// Both were fetched from the URLs the certificates name (Authority Information Access). The node's own
    /// certificate is not in the repository (its subject is the VM's id), so this test walks CA-16 → CA-2025 → root:
    /// the sha512 link, a pool that must be searched, and the refusal when the middle certificate is not supplied.
    #[test]
    fn the_nodes_intermediates_ca_16_and_ca_2025_verify_to_the_pinned_root() {
        const CA16: &[u8] = include_bytes!("../tests/data/azure-cloud-vtpm-ca-16.pem");
        const CA2025: &[u8] = include_bytes!("../tests/data/azure-cloud-vtpm-ca-2025.pem");
        const NOW_2026: u64 = 1_796_515_200; // 2026-12-06, inside both validities
        let (root, ca16, ca2025) = (cert(ROOT), cert(CA16), cert(CA2025));
        let names = build_chain(&ca16, &[cert(ICA03), ca2025.clone()], &root, NOW_2026).unwrap();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(
            names[0].contains("Azure Cloud Virtual TPM CA - 16")
                && names[1].contains("Azure Cloud Virtual TPM CA 2025")
                && names[2].contains("Azure Virtual TPM Root"),
            "{names:?}"
        );
        // without its issuer, or with only another of Microsoft's intermediates, the walk does not reach the root
        assert!(build_chain(&ca16, &[], &root, NOW_2026).unwrap_err().to_string().starts_with("AK_CERT_CHAIN"));
        assert!(build_chain(&ca16, &[cert(ICA03)], &root, NOW_2026)
            .unwrap_err()
            .to_string()
            .starts_with("AK_CERT_CHAIN"));
        // one bit of the sha512-signed certificate flipped: refused
        let mut der = ca16.to_der().unwrap();
        let i = der.len().checked_sub(10).unwrap();
        der[i] ^= 1;
        let bad = Certificate::from_der(&der).unwrap();
        assert!(build_chain(&bad, &[ca2025], &root, NOW_2026).unwrap_err().to_string().starts_with("AK_CERT_CHAIN"));
    }
}

#[cfg(test)]
mod tests {
    //! Throwaway material built here (never an Azure key): a root → intermediate → platform-AK certificate chain from
    //! keys generated at run time, a software `TPMT_PUBLIC` for each key and a software certify attest signed with the
    //! platform key. Positive, then each refusal by name.
    use super::*;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use rsa::traits::PublicKeyParts;
    use std::sync::OnceLock;

    const NOW: u64 = 1_800_000_000; // 2027-01-15

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = body.len();
        if n < 0x80 {
            out.push(u8::try_from(n).unwrap());
        } else {
            let be = n.to_be_bytes();
            let first = be.iter().position(|b| *b != 0).unwrap();
            out.push(0x80 | u8::try_from(be.len().checked_sub(first).unwrap()).unwrap());
            out.extend_from_slice(&be[first..]);
        }
        out.extend_from_slice(body);
        out
    }
    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }
    fn name(cn: &str) -> Vec<u8> {
        seq(&[&tlv(0x31, &seq(&[&tlv(0x06, &[0x55, 0x04, 0x03]), &tlv(0x0c, cn.as_bytes())]))])
    }
    const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    fn cert(
        subject: &str,
        issuer: &str,
        key: &rsa::RsaPrivateKey,
        signer: &rsa::RsaPrivateKey,
        ca: bool,
        until: &[u8],
    ) -> Vec<u8> {
        let alg = seq(&[&tlv(0x06, SHA256_RSA), &[0x05, 0x00]]);
        let spki = key.to_public_key().to_public_key_der().unwrap();
        let ext = if ca {
            let bc =
                seq(&[&tlv(0x06, &[0x55, 0x1d, 0x13]), &[0x01, 0x01, 0xff], &tlv(0x04, &seq(&[&[0x01, 0x01, 0xff]]))]);
            tlv(0xa3, &seq(&[&bc]))
        } else {
            Vec::new()
        };
        let tbs = seq(&[
            &tlv(0xa0, &tlv(0x02, &[0x02])),
            &tlv(0x02, &[0x01]),
            &alg,
            &name(issuer),
            &seq(&[&tlv(0x17, b"250101000000Z"), &tlv(0x17, until)]),
            &name(subject),
            spki.as_bytes(),
            &ext,
        ]);
        let sig = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(signer.clone()).sign(&tbs).to_vec();
        let mut bits = vec![0];
        bits.extend_from_slice(&sig);
        seq(&[&tbs, &alg, &tlv(0x03, &bits)])
    }
    fn keys() -> &'static [rsa::RsaPrivateKey; 3] {
        static K: OnceLock<[rsa::RsaPrivateKey; 3]> = OnceLock::new();
        K.get_or_init(|| std::array::from_fn(|_| rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap()))
    }
    fn rsa_public(k: &rsa::RsaPrivateKey) -> Vec<u8> {
        let n = k.n().to_bytes_be();
        let mut v = Vec::new();
        v.extend_from_slice(&ALG_RSA.to_be_bytes());
        v.extend_from_slice(&ALG_SHA256.to_be_bytes());
        v.extend_from_slice(&0x0005_0072u32.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes()); // empty policy
        v.extend_from_slice(&ALG_NULL.to_be_bytes()); // symmetric
        v.extend_from_slice(&ALG_RSASSA.to_be_bytes());
        v.extend_from_slice(&ALG_SHA256.to_be_bytes());
        v.extend_from_slice(&2048u16.to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes()); // exponent 65537
        v.extend_from_slice(&u16::try_from(n.len()).unwrap().to_be_bytes());
        v.extend_from_slice(&n);
        v
    }
    fn ecc_public(pk: &[u8; 65]) -> Vec<u8> {
        ecc_public_with(pk, 0x0005_0072)
    }
    fn ecc_public_with(pk: &[u8; 65], attributes: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&ALG_ECC.to_be_bytes());
        v.extend_from_slice(&ALG_SHA256.to_be_bytes());
        v.extend_from_slice(&attributes.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes());
        v.extend_from_slice(&ALG_NULL.to_be_bytes());
        v.extend_from_slice(&ALG_ECDSA.to_be_bytes());
        v.extend_from_slice(&ALG_SHA256.to_be_bytes());
        v.extend_from_slice(&ECC_NIST_P256.to_be_bytes());
        v.extend_from_slice(&ALG_NULL.to_be_bytes()); // kdf
        v.extend_from_slice(&32u16.to_be_bytes());
        v.extend_from_slice(&pk[1..33]);
        v.extend_from_slice(&32u16.to_be_bytes());
        v.extend_from_slice(&pk[33..]);
        v
    }
    fn attest(nonce: &[u8], certified: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&TPM_GENERATED.to_be_bytes());
        v.extend_from_slice(&ST_ATTEST_CERTIFY.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes()); // qualifiedSigner (not read)
        v.extend_from_slice(&u16::try_from(nonce.len()).unwrap().to_be_bytes());
        v.extend_from_slice(nonce);
        v.extend_from_slice(&[0; 17]);
        v.extend_from_slice(&[0; 8]);
        v.extend_from_slice(&u16::try_from(certified.len()).unwrap().to_be_bytes());
        v.extend_from_slice(certified);
        v.extend_from_slice(&0u16.to_be_bytes()); // qualifiedName
        v
    }
    struct Fx {
        ev: Evidence,
        our_pk: [u8; 65],
        root: Vec<u8>,
        inter: Vec<u8>,
        root_sha: String,
    }
    fn fixture() -> Fx {
        let k = keys();
        let root = cert("Throwaway vTPM Root", "Throwaway vTPM Root", &k[0], &k[0], true, b"491231000000Z");
        let inter = cert("Throwaway vTPM CA", "Throwaway vTPM Root", &k[1], &k[0], true, b"491231000000Z");
        let leaf = cert("Throwaway platform AK", "Throwaway vTPM CA", &k[2], &k[1], false, b"491231000000Z");
        let our = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let our_pk: [u8; 65] = our.verifying_key().to_sec1_point(false).as_bytes().try_into().unwrap();
        let our_public = ecc_public(&our_pk);
        let (_, our_name) = parse_public(&our_public).unwrap();
        let att = attest(&[0x11; 32], &our_name);
        let sig = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(k[2].clone()).sign(&att).to_vec();
        let root_sha = hex::encode(Sha256::digest(&root));
        Fx {
            ev: Evidence {
                attest: att,
                sig_alg: ALG_RSASSA,
                sig,
                platform_ak_public: rsa_public(&k[2]),
                our_ak_public: our_public,
                ak_cert_der: leaf,
            },
            our_pk,
            root,
            inter,
            root_sha,
        }
    }
    fn run(f: &Fx) -> Result<Verdict> {
        verify(&f.ev, &f.our_pk, &[0x11; 32], &f.root, std::slice::from_ref(&f.inter), &f.root_sha, NOW)
    }
    fn refused(f: &Fx, code: &str) {
        let e = run(f).unwrap_err().to_string();
        assert!(e.starts_with(code), "expected {code}: {e}");
    }

    #[test]
    fn a_genuine_throwaway_provenance_verifies() {
        let v = run(&fixture()).unwrap();
        assert_eq!(v.chain, ["CN=Throwaway platform AK", "CN=Throwaway vTPM CA", "CN=Throwaway vTPM Root"]);
    }

    #[test]
    fn each_refusal_by_name() {
        let k = keys();
        // a root other than the pinned one
        let mut f = fixture();
        f.root_sha = "00".repeat(32);
        refused(&f, "AK_CERT_CHAIN");
        // the build's pin (Microsoft's root) refuses this throwaway root — what `tpm-verify-ak` passes
        let f = fixture();
        let e =
            verify(&f.ev, &f.our_pk, &[0x11; 32], &f.root, std::slice::from_ref(&f.inter), AZURE_VTPM_ROOT_SHA256, NOW)
                .unwrap_err();
        assert!(e.to_string().starts_with("AK_CERT_CHAIN"), "{e}");
        // the intermediate missing
        let f = fixture();
        let e = verify(&f.ev, &f.our_pk, &[0x11; 32], &f.root, &[], &f.root_sha, NOW).unwrap_err();
        assert!(e.to_string().contains("no issuer"), "{e}");
        // an expired leaf
        let mut f = fixture();
        f.ev.ak_cert_der = cert("Throwaway platform AK", "Throwaway vTPM CA", &k[2], &k[1], false, b"260101000000Z");
        refused(&f, "AK_CERT_CHAIN");
        // a leaf whose key is not the platform AK's public area
        let mut f = fixture();
        f.ev.platform_ak_public = rsa_public(&k[1]);
        refused(&f, "AK_CERT_KEY");
        // a signature by another key
        let mut f = fixture();
        f.ev.sig = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(k[1].clone()).sign(&f.ev.attest).to_vec();
        refused(&f, "AK_CERTIFY_SIG");
        // another nonce (re-signed, so only the nonce check can refuse)
        let mut f = fixture();
        let (_, our_name) = parse_public(&f.ev.our_ak_public).unwrap();
        f.ev.attest = attest(&[0x12; 32], &our_name);
        f.ev.sig = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(k[2].clone()).sign(&f.ev.attest).to_vec();
        refused(&f, "AK_CERTIFY_NONCE");
        // the Name of another AK certified
        let mut f = fixture();
        let mut other = f.our_pk;
        other[64] ^= 1;
        let (_, other_name) = parse_public(&ecc_public(&other)).unwrap();
        f.ev.attest = attest(&[0x11; 32], &other_name);
        f.ev.sig = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(k[2].clone()).sign(&f.ev.attest).to_vec();
        refused(&f, "AK_CERTIFY_NAME");
        // our public area naming another point than the pinned ak_pk
        let mut f = fixture();
        f.our_pk[64] ^= 1;
        refused(&f, "AK_CERTIFY_NAME");
        // a truncated attest (re-signed)
        let mut f = fixture();
        f.ev.attest.pop();
        f.ev.sig = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(k[2].clone()).sign(&f.ev.attest).to_vec();
        refused(&f, "AK_CERTIFY_PARSE");
        // a public area whose nameAlg is not SHA-256
        let mut f = fixture();
        f.ev.our_ak_public[3] = 0x04; // SHA-1
        refused(&f, "AK_CERTIFY_PARSE");
        // a PSS-tagged signature: refused by name, not misread
        let mut f = fixture();
        f.ev.sig_alg = 0x0016;
        refused(&f, "AK_CERTIFY_SIG");
    }

    /// Issue #39: a key resident in the genuine TPM and validly certified, but of the wrong kind. Each case re-signs
    /// the certify over the altered public area's Name, so only the attribute check can refuse.
    #[test]
    fn a_validly_certified_key_of_the_wrong_kind_is_refused() {
        let k = keys();
        let certified_with = |attributes: u32| {
            let mut f = fixture();
            f.ev.our_ak_public = ecc_public_with(&f.our_pk, attributes);
            let (_, name) = parse_public(&f.ev.our_ak_public).unwrap();
            f.ev.attest = attest(&[0x11; 32], &name);
            f.ev.sig = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(k[2].clone()).sign(&f.ev.attest).to_vec();
            f
        };
        // what tpm-setup creates (with userWithAuth and noDA): accepted
        run(&certified_with(0x0005_0472)).unwrap();
        for (attributes, what) in [
            (0x0004_0072, "not restricted: signs any digest"),
            (0x0001_0072, "restricted but not a signing key"),
            (0x0007_0072, "sign and decrypt both"),
            (0x0005_0070, "not fixedTPM: the key can leave the TPM"),
            (0x0005_0062, "not fixedParent"),
            (0x0005_0052, "not sensitiveDataOrigin: the private part was imported"),
            (0, "no attributes"),
        ] {
            let e = run(&certified_with(attributes)).unwrap_err().to_string();
            assert!(e.starts_with("AK_ATTRIBUTES"), "{what} (0x{attributes:08x}): {e}");
        }
        // the right attributes, another scheme: ECDSA over SHA-384 (the hash sits 14 bytes into this fixture's area)
        let mut f = fixture();
        assert_eq!(&f.ev.our_ak_public[12..16], &[0x00, 0x18, 0x00, 0x0b]);
        f.ev.our_ak_public[15] = 0x0c;
        let (_, name) = parse_public(&f.ev.our_ak_public).unwrap();
        f.ev.attest = attest(&[0x11; 32], &name);
        f.ev.sig = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(k[2].clone()).sign(&f.ev.attest).to_vec();
        refused(&f, "AK_ATTRIBUTES");
    }

    fn nv_public(attributes: u32, size: u16) -> (Vec<u8>, [u8; 34]) {
        let mut v = Vec::new();
        v.extend_from_slice(&0x0180_0100u32.to_be_bytes());
        v.extend_from_slice(&ALG_SHA256.to_be_bytes());
        v.extend_from_slice(&attributes.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
        v.extend_from_slice(&size.to_be_bytes());
        let mut name = [0u8; 34];
        name[..2].copy_from_slice(&ALG_SHA256.to_be_bytes());
        name[2..].copy_from_slice(&Sha256::digest(&v));
        (v, name)
    }

    /// Issue #39: the index is pinned by Name; the Name must name a counter.
    #[test]
    fn the_pinned_index_must_be_a_counter() {
        let nv_err = |p: &[u8], n: &[u8; 34]| check_counter_index(p, n).unwrap_err().to_string();
        // a counter, AUTHREAD | AUTHWRITE | NO_DA | WRITTEN — as tpm-setup defines it and the first increment leaves it
        let (p, n) = nv_public(0x2204_0014, 8);
        check_counter_index(&p, &n).unwrap();
        // an ORDINARY index of 8 bytes whose Name matches: NV_Write sets it to any value
        let (p, n) = nv_public(0x2204_0004, 8);
        assert!(nv_err(&p, &n).starts_with("NV_INDEX_KIND"));
        // a bit field, an extend index, a PIN index
        for nt in [2u32, 4, 8, 9] {
            let (p, n) = nv_public(0x2204_0004 | (nt << 4), 8);
            assert!(nv_err(&p, &n).starts_with("NV_INDEX_KIND"), "TPM_NT {nt}");
        }
        // a counter-typed public area of another size
        let (p, n) = nv_public(0x2204_0014, 32);
        assert!(nv_err(&p, &n).starts_with("NV_INDEX_KIND"));
        // a counter's public area handed for another index's Name (the host lying about which index)
        let (p, _) = nv_public(0x2204_0014, 8);
        let (_, other) = nv_public(0x2204_0004, 8);
        assert!(nv_err(&p, &other).starts_with("NV_INDEX_NAME"));
        // truncated, trailing, another nameAlg
        let (p, n) = nv_public(0x2204_0014, 8);
        assert!(nv_err(&p[..p.len() - 1], &n).starts_with("NV_INDEX_PARSE"));
        let mut t = p.clone();
        t.push(0);
        assert!(nv_err(&t, &n).starts_with("NV_INDEX_PARSE"));
        let mut t = p.clone();
        t[5] = 0x04;
        assert!(nv_err(&t, &n).starts_with("NV_INDEX_PARSE"));
    }
}
