//! REQ-r9 — the `tss` transport: a local TPM 2.0 (the node's vTPM, or an operator's physical one)
//! reached through the TSS stack, with the attestation key and the counter index at handles the
//! operator names **explicitly** (C-R9-E: nothing is ever picked, probed or evicted for you).
//!
//! Two halves:
//! * the **runtime** (`TssTpm`): `NV_Certify` / `NV_Increment` / the reads behind `tpm-info`, on a
//!   raw ESAPI context (`tss-esapi` 7.7 has no safe `nv_certify`; the `unsafe` is confined here and
//!   every out-buffer is copied and freed before returning);
//! * the **setup** (`tpm-setup` / `tpm-teardown`): a restricted P-256 attestation key under the owner
//!   hierarchy persisted at `--ak-handle`, and a `TPMA_NV_COUNTER` index at `--nv-index`. Setup
//!   refuses an occupied handle or index; teardown removes exactly the two objects `tpm-setup`
//!   recorded in its `--out` file (the key's public point and the index Name must match — a
//!   destructive operation resolves its exact target, RESP-r9 Q8) and only if they also match this
//!   module's own templates (another project's key or index is refused, not touched).
//!
//! Authorization: `SIGNERD_TPM_AUTH` (any string) becomes the authValue of both objects
//! (SHA-256 of the string, so the length is free). Unset = empty auth: fine for an isolated test
//! TPM; on a shared TPM a co-tenant could increment the counter (a liveness denial, never a
//! rollback) or ask for certifies — set it on the product path (RESP-r9 tss note).
//!
//! All of this is host-side plumbing: a lying transport only makes the enclave refuse.

use std::ffi::{c_void, CString};
use std::ptr::null_mut;
use std::str::FromStr as _;

use anyhow::{anyhow, bail, Context as _, Result};
use signer_core::proto::TpmProof;
use signer_core::tpm_attest::NV_NAME_LEN;
use tss_esapi::constants::tss::{
    TPM2_ALG_ECC, TPM2_ALG_ECDSA, TPM2_ALG_NULL, TPM2_ALG_RSAPSS, TPM2_ALG_RSASSA, TPM2_ALG_SHA256,
};
use tss_esapi::tss2_esys as sys;

use crate::tpm::{TpmInfo, TpmTransport};

/// Persistent object handles (`TPM2_HT_PERSISTENT`).
pub const PERSISTENT_FIRST: u32 = 0x8100_0000;
pub const PERSISTENT_LAST: u32 = 0x81FF_FFFF;
/// NV index handles (`TPM2_HT_NV_INDEX`).
pub const NV_FIRST: u32 = 0x0100_0000;
pub const NV_LAST: u32 = 0x01FF_FFFF;
/// The default TCTI: the kernel resource manager.
pub const DEFAULT_TCTI: &str = "device:/dev/tpmrm0";

/// `tss:<tcti>?ak=0x81......&nv=0x01......` — the TCTI may be empty (= `device:/dev/tpmrm0`); both
/// handles are mandatory, in their ranges, hex with `0x`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TssSpec {
    pub tcti: String,
    pub ak: u32,
    pub nv: u32,
    /// REQ-r18: the NV index of the chain (`chain=0x01……`). Optional: without it the state is bound to the counter
    /// alone. The index is defined by the daemon at `INIT`, never by `tpm-setup` (its policy names the enclave's key).
    pub chain: Option<u32>,
}

impl TssSpec {
    pub fn parse(rest: &str) -> Result<Self> {
        let (tcti, query) = rest.split_once('?').ok_or_else(|| anyhow!("tss: missing `?ak=0x…&nv=0x…`"))?;
        let tcti = if tcti.is_empty() { DEFAULT_TCTI.to_string() } else { tcti.to_string() };
        let (mut ak, mut nv, mut chain) = (None, None, None);
        for kv in query.split('&').filter(|s| !s.is_empty()) {
            match kv.split_once('=') {
                Some(("ak", v)) => ak = Some(parse_handle(v, "ak")?),
                Some(("nv", v)) => nv = Some(parse_handle(v, "nv")?),
                Some(("chain", v)) => chain = Some(parse_handle(v, "chain")?),
                _ => bail!("tss: unknown parameter `{kv}` (ak=, nv=, chain= only)"),
            }
        }
        let spec = TssSpec {
            tcti,
            ak: ak.ok_or_else(|| anyhow!("tss: `ak=0x81……` (the attestation key's persistent handle) is mandatory"))?,
            nv: nv.ok_or_else(|| anyhow!("tss: `nv=0x01……` (the counter's NV index) is mandatory"))?,
            chain,
        };
        spec.check_ranges()?;
        Ok(spec)
    }

    pub fn check_ranges(&self) -> Result<()> {
        if !(PERSISTENT_FIRST..=PERSISTENT_LAST).contains(&self.ak) {
            bail!(
                "ak handle 0x{:08x} is not in the persistent range 0x{PERSISTENT_FIRST:08x}–0x{PERSISTENT_LAST:08x}",
                self.ak
            );
        }
        if !(NV_FIRST..=NV_LAST).contains(&self.nv) {
            bail!("nv index 0x{:08x} is not in the NV range 0x{NV_FIRST:08x}–0x{NV_LAST:08x}", self.nv);
        }
        if let Some(c) = self.chain {
            if !(NV_FIRST..=NV_LAST).contains(&c) {
                bail!("chain index 0x{c:08x} is not in the NV range 0x{NV_FIRST:08x}–0x{NV_LAST:08x}");
            }
            if c == self.nv {
                bail!("the chain index and the counter index are two objects: both are 0x{c:08x}");
            }
        }
        Ok(())
    }

    pub fn describe(&self) -> String {
        let chain = self.chain.map(|c| format!("&chain=0x{c:08x}")).unwrap_or_default();
        format!("tss:{}?ak=0x{:08x}&nv=0x{:08x}{chain}", self.tcti, self.ak, self.nv)
    }
}

/// `0x81000200` → 0x81000200. Hex with the prefix only: a handle is never a decimal.
pub fn parse_handle(s: &str, what: &str) -> Result<u32> {
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| anyhow!("{what}: `{s}` must be hex with 0x"))?;
    u32::from_str_radix(hex, 16).map_err(|_| anyhow!("{what}: `{s}` is not a 32-bit hex handle"))
}

/// `SIGNERD_TPM_AUTH` → the 32-byte authValue shared by the key and the index; `None` when unset or
/// empty.
fn auth_value() -> Option<[u8; 32]> {
    std::env::var("SIGNERD_TPM_AUTH").ok().filter(|s| !s.is_empty()).map(|s| signer_core::sha256(s.as_bytes()))
}

// ---------------------------------------------------------------------------------------------
// raw ESAPI context (runtime)

/// One ESAPI context over one TCTI. Not thread-safe by construction; the daemon holds its
/// transport behind its state mutex and never calls it from two threads at once.
struct Esys {
    ctx: *mut sys::ESYS_CONTEXT,
    tcti: *mut sys::TSS2_TCTI_CONTEXT,
}

// SAFETY: raw pointers to heap objects owned by this struct; the ESAPI contract is "one call at a
// time", which the owning `Daemon` guarantees through its mutex. Moving the struct between threads
// is fine.
unsafe impl Send for Esys {}

fn rc(code: sys::TSS2_RC, what: &str) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(anyhow!("TPM {what}: rc 0x{code:08x} (`tpm2_rc_decode 0x{code:x}`)"))
    }
}

impl Esys {
    fn connect(tcti_conf: &str) -> Result<Self> {
        let c = CString::new(tcti_conf).context("tcti string")?;
        let mut tcti: *mut sys::TSS2_TCTI_CONTEXT = null_mut();
        // SAFETY: a valid NUL-terminated string and an out-pointer; on success `tcti` is a context
        // this struct owns and finalizes in `drop`.
        rc(unsafe { sys::Tss2_TctiLdr_Initialize(c.as_ptr(), &mut tcti) }, &format!("tcti `{tcti_conf}`"))?;
        let mut ctx: *mut sys::ESYS_CONTEXT = null_mut();
        // SAFETY: `tcti` is the context just initialized; a NULL ABI version means "default".
        let r = unsafe { sys::Esys_Initialize(&mut ctx, tcti, null_mut()) };
        if r != 0 {
            // SAFETY: finalizing the context we own, exactly once.
            unsafe { sys::Tss2_TctiLdr_Finalize(&mut tcti) };
            rc(r, "Esys_Initialize")?;
        }
        Ok(Esys { ctx, tcti })
    }

    /// An ESYS object for a handle that already exists in the TPM (persistent or NV).
    fn tr_from_handle(&mut self, handle: u32) -> Result<sys::ESYS_TR> {
        let mut tr: sys::ESYS_TR = 0;
        // SAFETY: valid context; `tr` is an out-param.
        let r = unsafe {
            sys::Esys_TR_FromTPMPublic(
                self.ctx,
                handle,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                &mut tr,
            )
        };
        rc(r, &format!("object 0x{handle:08x} (not in the TPM? run `signerd tpm-setup`)"))?;
        Ok(tr)
    }

    fn set_auth(&mut self, tr: sys::ESYS_TR, auth: &[u8; 32]) -> Result<()> {
        // SAFETY: a fully initialized TPM2B with size ≤ buffer.
        let mut a: sys::TPM2B_AUTH = unsafe { std::mem::zeroed() };
        a.size = 32;
        a.buffer[..32].copy_from_slice(auth);
        // SAFETY: valid context, a resolved ESYS_TR, a pointer to a live struct.
        rc(unsafe { sys::Esys_TR_SetAuth(self.ctx, tr, &a) }, "TR_SetAuth")
    }

    /// The uncompressed P-256 point of an ECC key (`04 ‖ x ‖ y`).
    fn read_public_p256(&mut self, tr: sys::ESYS_TR) -> Result<[u8; 65]> {
        let mut pubp: *mut sys::TPM2B_PUBLIC = null_mut();
        let mut name: *mut sys::TPM2B_NAME = null_mut();
        let mut qn: *mut sys::TPM2B_NAME = null_mut();
        // SAFETY: valid context and out-params; ReadPublic takes no authorization.
        let r = unsafe {
            sys::Esys_ReadPublic(
                self.ctx,
                tr,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                &mut pubp,
                &mut name,
                &mut qn,
            )
        };
        rc(r, "ReadPublic")?;
        // SAFETY: on success ESAPI returned allocated, initialized structures; copied then freed.
        let out = unsafe {
            let p = &*pubp;
            let res = if p.publicArea.type_ != TPM2_ALG_ECC {
                Err(anyhow!("the key at the ak handle is not an ECC key"))
            } else {
                let e = &p.publicArea.unique.ecc;
                let (x, y) = (
                    pad32(crate::tpm::tpm2b_bytes(&e.x.buffer, e.x.size, "AK public x")?)?,
                    pad32(crate::tpm::tpm2b_bytes(&e.y.buffer, e.y.size, "AK public y")?)?,
                );
                let mut pk = [0u8; 65];
                pk[0] = 0x04;
                pk[1..33].copy_from_slice(&x);
                pk[33..].copy_from_slice(&y);
                Ok(pk)
            };
            sys::Esys_Free(pubp as *mut c_void);
            sys::Esys_Free(name as *mut c_void);
            sys::Esys_Free(qn as *mut c_void);
            res
        }?;
        Ok(out)
    }

    /// The index Name (`alg ‖ digest`, 34 bytes for SHA-256) and its public area as the TPM marshals it
    /// (`TPMS_NV_PUBLIC`: index, nameAlg, attributes, authPolicy, dataSize — the bytes the Name is the hash of;
    /// issue #39: the owner's tool checks from them that the index is a counter).
    fn nv_name(&mut self, tr: sys::ESYS_TR) -> Result<([u8; NV_NAME_LEN], Vec<u8>)> {
        let mut nvpub: *mut sys::TPM2B_NV_PUBLIC = null_mut();
        let mut name: *mut sys::TPM2B_NAME = null_mut();
        // SAFETY: valid context and out-params; NV_ReadPublic takes no authorization.
        let r = unsafe {
            sys::Esys_NV_ReadPublic(
                self.ctx,
                tr,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                &mut nvpub,
                &mut name,
            )
        };
        rc(r, "NV_ReadPublic")?;
        // SAFETY: as above.
        let out = unsafe {
            let n = &*name;
            let res = crate::tpm::tpm2b_bytes(&n.name, n.size, "NV index Name").and_then(|b| {
                <[u8; NV_NAME_LEN]>::try_from(b)
                    .map_err(|_| anyhow!("NV index Name is {} bytes, expected {NV_NAME_LEN} (SHA-256 index)", n.size))
            });
            let p = &(*nvpub).nvPublic;
            let res = res.and_then(|name| {
                let policy = crate::tpm::tpm2b_bytes(&p.authPolicy.buffer, p.authPolicy.size, "NV index policy")?;
                let mut public = Vec::new();
                public.extend_from_slice(&p.nvIndex.to_be_bytes());
                public.extend_from_slice(&p.nameAlg.to_be_bytes());
                public.extend_from_slice(&p.attributes.to_be_bytes());
                public.extend_from_slice(&p.authPolicy.size.to_be_bytes());
                public.extend_from_slice(policy);
                public.extend_from_slice(&p.dataSize.to_be_bytes());
                Ok((name, public))
            });
            sys::Esys_Free(nvpub as *mut c_void);
            sys::Esys_Free(name as *mut c_void);
            res
        }?;
        Ok(out)
    }

    /// The counter value (8 bytes big-endian), read with the index's own auth.
    fn nv_read_counter(&mut self, tr: sys::ESYS_TR) -> Result<u64> {
        let mut data: *mut sys::TPM2B_MAX_NV_BUFFER = null_mut();
        // SAFETY: valid context; the password session carries the auth set with `set_auth`.
        let r = unsafe {
            sys::Esys_NV_Read(
                self.ctx,
                tr,
                tr,
                sys::ESYS_TR_PASSWORD,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                8,
                0,
                &mut data,
            )
        };
        rc(r, "NV_Read")?;
        // SAFETY: as above.
        let out = unsafe {
            let d = &*data;
            let res = crate::tpm::tpm2b_bytes(&d.buffer, d.size, "NV_Read data").and_then(|b| {
                <[u8; 8]>::try_from(b)
                    .map(u64::from_be_bytes)
                    .map_err(|_| anyhow!("NV_Read returned {} bytes, expected 8", d.size))
            });
            sys::Esys_Free(data as *mut c_void);
            res
        }?;
        Ok(out)
    }

    /// `TPM2_NV_Certify(ak, nv)` over `nonce`: the raw `TPMS_ATTEST` and the ECDSA signature as
    /// `r ‖ s`, low-s (the enclave accepts only the low half, `tpm_attest::verify_nv_certify`).
    fn nv_certify(
        &mut self,
        ak: sys::ESYS_TR,
        nv: sys::ESYS_TR,
        nonce: &[u8; 32],
        size: u16,
    ) -> Result<(Vec<u8>, [u8; 64])> {
        // SAFETY: zeroed TPM2Bs are valid (size 0); we then fill size and bytes.
        let mut qd: sys::TPM2B_DATA = unsafe { std::mem::zeroed() };
        qd.size = 32;
        qd.buffer[..32].copy_from_slice(nonce);
        // SAFETY: a zeroed scheme with `TPM2_ALG_NULL` = "the key's own scheme" (the AK is
        // restricted, so its ECDSA/SHA-256 scheme is fixed in the key).
        let mut scheme: sys::TPMT_SIG_SCHEME = unsafe { std::mem::zeroed() };
        scheme.scheme = TPM2_ALG_NULL;
        let mut attest: *mut sys::TPM2B_ATTEST = null_mut();
        let mut sig: *mut sys::TPMT_SIGNATURE = null_mut();
        // SAFETY: valid context, resolved objects, live input structs, out-params. Session 1
        // authorizes the signing key, session 2 the index (its own authValue).
        let r = unsafe {
            sys::Esys_NV_Certify(
                self.ctx,
                ak,
                nv,
                nv,
                sys::ESYS_TR_PASSWORD,
                sys::ESYS_TR_PASSWORD,
                sys::ESYS_TR_NONE,
                &qd,
                &scheme,
                size,
                0,
                &mut attest,
                &mut sig,
            )
        };
        rc(r, "NV_Certify")?;
        // SAFETY: allocated, initialized by ESAPI; copied out then freed. Reading the `ecdsa`
        // union member is guarded by `sigAlg`.
        let out = unsafe {
            let a = &*attest;
            let s = &*sig;
            let res = if let Err(e) = crate::tpm::tpm2b_bytes(&a.attestationData, a.size, "NV_Certify attest") {
                Err(e)
            } else if s.sigAlg != TPM2_ALG_ECDSA {
                Err(anyhow!("NV_Certify returned signature alg 0x{:04x}, expected ECDSA", s.sigAlg))
            } else if s.signature.ecdsa.hash != TPM2_ALG_SHA256 {
                Err(anyhow!("NV_Certify signed with hash 0x{:04x}, expected SHA-256", s.signature.ecdsa.hash))
            } else {
                let e = &s.signature.ecdsa;
                let bytes = crate::tpm::tpm2b_bytes(&a.attestationData, a.size, "NV_Certify attest")?.to_vec();
                low_s(
                    &pad32(crate::tpm::tpm2b_bytes(&e.signatureR.buffer, e.signatureR.size, "NV_Certify r")?)?,
                    &pad32(crate::tpm::tpm2b_bytes(&e.signatureS.buffer, e.signatureS.size, "NV_Certify s")?)?,
                )
                .map(|sig64| (bytes, sig64))
            };
            sys::Esys_Free(attest as *mut c_void);
            sys::Esys_Free(sig as *mut c_void);
            res
        }?;
        Ok(out)
    }

    fn nv_increment(&mut self, nv: sys::ESYS_TR) -> Result<()> {
        // SAFETY: valid context; the index authorizes itself through the password session.
        let r = unsafe {
            sys::Esys_NV_Increment(self.ctx, nv, nv, sys::ESYS_TR_PASSWORD, sys::ESYS_TR_NONE, sys::ESYS_TR_NONE)
        };
        rc(r, "NV_Increment")
    }
}

/// `TPM_SE_POLICY`.
const TPM2_SE_POLICY: u8 = 0x01;
/// `TPM_ECC_NIST_P256`.
const TPM2_ECC_NIST_P256: u16 = 0x0003;
/// The attributes `TPM2_LoadExternal` gives the enclave's public key: sign | decrypt | userWithAuth. Part of the
/// key's Name, so part of the index's policy: the enclave computes the same (`signer_core::tpm_chain::key_name`).
const EXTERNAL_KEY_ATTRIBUTES: u32 = 0x0006_0040;

// REQ-r18 (issue #63): the chain index. Five raw commands; the enclave decides what is extended — these only carry
// its authorisation to the TPM, which checks the signature itself.
impl Esys {
    /// `TPM2_StartAuthSession` (policy, SHA-256, unbound, unsalted): the session and its nonceTPM.
    fn policy_session(&mut self) -> Result<(sys::ESYS_TR, [u8; 32])> {
        // SAFETY: a zeroed TPMT_SYM_DEF is valid; the algorithm is then set to NULL (no parameter encryption).
        let mut sym: sys::TPMT_SYM_DEF = unsafe { std::mem::zeroed() };
        sym.algorithm = TPM2_ALG_NULL;
        let mut session: sys::ESYS_TR = 0;
        // SAFETY: valid context, live input struct, an out-param; a NULL nonceCaller lets ESAPI draw one.
        let r = unsafe {
            sys::Esys_StartAuthSession(
                self.ctx,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                std::ptr::null(),
                TPM2_SE_POLICY,
                &sym,
                TPM2_ALG_SHA256,
                &mut session,
            )
        };
        rc(r, "StartAuthSession (policy)")?;
        let mut nonce: *mut sys::TPM2B_NONCE = null_mut();
        // SAFETY: valid context, the session just created, an out-param.
        let r = unsafe { sys::Esys_TRSess_GetNonceTPM(self.ctx, session, &mut nonce) };
        if r != 0 {
            self.flush(session);
            rc(r, "TRSess_GetNonceTPM")?;
        }
        // SAFETY: allocated and initialized by ESAPI; copied out then freed.
        let out = unsafe {
            let n = &*nonce;
            let res = crate::tpm::tpm2b_bytes(&n.buffer, n.size, "nonceTPM").and_then(|b| {
                <[u8; 32]>::try_from(b).map_err(|_| anyhow!("nonceTPM is {} bytes, expected 32", n.size))
            });
            sys::Esys_Free(nonce as *mut c_void);
            res
        };
        match out {
            Ok(n) => Ok((session, n)),
            Err(e) => {
                self.flush(session);
                Err(e)
            }
        }
    }

    /// `TPM2_FlushContext`, best effort: a session the TPM already dropped is not an error worth a line.
    fn flush(&mut self, tr: sys::ESYS_TR) {
        // SAFETY: valid context; an unknown handle only yields an error code.
        let _ = unsafe { sys::Esys_FlushContext(self.ctx, tr) };
    }

    /// Forget an ESYS object for a persistent or NV handle (nothing changes in the TPM).
    fn close(&mut self, mut tr: sys::ESYS_TR) {
        // SAFETY: valid context; the handle is ours and not used after this.
        let _ = unsafe { sys::Esys_TR_Close(self.ctx, &mut tr) };
    }

    /// `TPM2_LoadExternal` of a P-256 public key (no private part, the NULL hierarchy).
    fn load_public_p256(&mut self, pk: &[u8; 65]) -> Result<sys::ESYS_TR> {
        if pk[0] != 0x04 {
            bail!("the enclave's chain key is not an uncompressed P-256 point");
        }
        // SAFETY: a zeroed TPM2B_PUBLIC is valid; every field the template names is then set.
        let mut p: sys::TPM2B_PUBLIC = unsafe { std::mem::zeroed() };
        p.publicArea.type_ = TPM2_ALG_ECC;
        p.publicArea.nameAlg = TPM2_ALG_SHA256;
        p.publicArea.objectAttributes = EXTERNAL_KEY_ATTRIBUTES;
        // SAFETY: writing the `eccDetail` / `ecc` members of unions in a zeroed struct of type ECC.
        unsafe {
            let e = &mut p.publicArea.parameters.eccDetail;
            e.symmetric.algorithm = TPM2_ALG_NULL;
            e.scheme.scheme = TPM2_ALG_NULL;
            e.curveID = TPM2_ECC_NIST_P256;
            e.kdf.scheme = TPM2_ALG_NULL;
            let u = &mut p.publicArea.unique.ecc;
            u.x.size = 32;
            u.x.buffer[..32].copy_from_slice(&pk[1..33]);
            u.y.size = 32;
            u.y.buffer[..32].copy_from_slice(&pk[33..]);
        }
        let mut key: sys::ESYS_TR = 0;
        // SAFETY: valid context, a NULL private part, a live public struct, an out-param.
        let r = unsafe {
            sys::Esys_LoadExternal(
                self.ctx,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                std::ptr::null(),
                &p,
                sys::ESYS_TR_RH_NULL,
                &mut key,
            )
        };
        rc(r, "LoadExternal (the enclave's chain key)")?;
        Ok(key)
    }

    /// `TPM2_PolicySigned`: `key`'s signature over this session's nonce, expiration 0 and `cphash`.
    fn policy_signed(
        &mut self,
        key: sys::ESYS_TR,
        session: sys::ESYS_TR,
        nonce: &[u8; 32],
        cphash: &[u8; 32],
        sig64: &[u8; 64],
    ) -> Result<()> {
        // SAFETY: zeroed TPM2Bs and a zeroed signature are valid; sizes and bytes are then filled.
        let mut n: sys::TPM2B_NONCE = unsafe { std::mem::zeroed() };
        n.size = 32;
        n.buffer[..32].copy_from_slice(nonce);
        let mut cp: sys::TPM2B_DIGEST = unsafe { std::mem::zeroed() };
        cp.size = 32;
        cp.buffer[..32].copy_from_slice(cphash);
        let policy_ref: sys::TPM2B_NONCE = unsafe { std::mem::zeroed() };
        let mut sig: sys::TPMT_SIGNATURE = unsafe { std::mem::zeroed() };
        sig.sigAlg = TPM2_ALG_ECDSA;
        // SAFETY: writing the `ecdsa` member of the union, selected by `sigAlg` above.
        unsafe {
            let e = &mut sig.signature.ecdsa;
            e.hash = TPM2_ALG_SHA256;
            e.signatureR.size = 32;
            e.signatureR.buffer[..32].copy_from_slice(&sig64[..32]);
            e.signatureS.size = 32;
            e.signatureS.buffer[..32].copy_from_slice(&sig64[32..]);
        }
        // SAFETY: valid context, resolved objects, live input structs; the two out-params are not wanted (NULL).
        let r = unsafe {
            sys::Esys_PolicySigned(
                self.ctx,
                key,
                session,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                &n,
                &cp,
                &policy_ref,
                0,
                &sig,
                null_mut(),
                null_mut(),
            )
        };
        rc(r, "PolicySigned")
    }

    /// `TPM2_NV_Extend(index, data)` authorised by the policy session.
    fn nv_extend(&mut self, nv: sys::ESYS_TR, session: sys::ESYS_TR, data: &[u8; 32]) -> Result<()> {
        // SAFETY: a zeroed TPM2B is valid; size and bytes are then filled.
        let mut d: sys::TPM2B_MAX_NV_BUFFER = unsafe { std::mem::zeroed() };
        d.size = 32;
        d.buffer[..32].copy_from_slice(data);
        // SAFETY: valid context, resolved objects, a live input struct.
        let r = unsafe { sys::Esys_NV_Extend(self.ctx, nv, nv, session, sys::ESYS_TR_NONE, sys::ESYS_TR_NONE, &d) };
        rc(r, "NV_Extend")
    }

    /// `TPM2_NV_DefineSpace` (owner hierarchy) of the chain index: 32 bytes, extend-type, written by its policy
    /// only, read with its own auth or the owner's, no dictionary lockout, not orderly.
    fn nv_define_chain(&mut self, handle: u32, policy: &[u8; 32], auth: Option<[u8; 32]>) -> Result<()> {
        // SAFETY: zeroed structs are valid; every field is then set.
        let mut a: sys::TPM2B_AUTH = unsafe { std::mem::zeroed() };
        if let Some(v) = auth {
            a.size = 32;
            a.buffer[..32].copy_from_slice(&v);
        }
        let mut p: sys::TPM2B_NV_PUBLIC = unsafe { std::mem::zeroed() };
        p.nvPublic.nvIndex = handle;
        p.nvPublic.nameAlg = TPM2_ALG_SHA256;
        p.nvPublic.attributes = crate::tpm_chain::CHAIN_ATTRIBUTES;
        p.nvPublic.authPolicy.size = 32;
        p.nvPublic.authPolicy.buffer[..32].copy_from_slice(policy);
        p.nvPublic.dataSize = 32;
        let mut tr: sys::ESYS_TR = 0;
        // SAFETY: valid context, live input structs, an out-param; the owner hierarchy authorises by password.
        let r = unsafe {
            sys::Esys_NV_DefineSpace(
                self.ctx,
                sys::ESYS_TR_RH_OWNER,
                sys::ESYS_TR_PASSWORD,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                &a,
                &p,
                &mut tr,
            )
        };
        rc(r, &format!("NV_DefineSpace 0x{handle:08x} (the chain index)"))?;
        self.close(tr);
        Ok(())
    }
}

impl Drop for Esys {
    fn drop(&mut self) {
        // SAFETY: both were initialized in `connect` and are finalized exactly once, ESAPI first.
        unsafe {
            sys::Esys_Finalize(&mut self.ctx);
            sys::Tss2_TctiLdr_Finalize(&mut self.tcti);
        }
    }
}

/// TPM2B_ECC_PARAMETER values are curve-sized but may come shorter; left-pad to 32.
fn pad32(b: &[u8]) -> Result<[u8; 32]> {
    let pad = 32usize.checked_sub(b.len()).ok_or_else(|| anyhow!("field element of {} bytes", b.len()))?;
    let mut out = [0u8; 32];
    out[pad..].copy_from_slice(b);
    Ok(out)
}

/// `r ‖ s` with `s` in the low half of the order (a TPM may emit either half).
fn low_s(r: &[u8; 32], s: &[u8; 32]) -> Result<[u8; 64]> {
    let sig = p256::ecdsa::Signature::from_scalars(*r, *s)
        .map_err(|_| anyhow!("TPM signature is not a valid P-256 (r, s)"))?;
    let sig = sig.normalize_s();
    let mut out = [0u8; 64];
    out.copy_from_slice(&sig.to_bytes());
    Ok(out)
}

/// The runtime transport.
pub struct TssTpm {
    spec: TssSpec,
    esys: Esys,
    ak: sys::ESYS_TR,
    nv: sys::ESYS_TR,
    /// REQ-r18: the one live policy session and its nonceTPM.
    session: Option<(sys::ESYS_TR, [u8; 32])>,
}

impl TssTpm {
    /// Connect, resolve both handles (they must already exist — `tpm-setup`), apply the auth.
    pub fn open(spec: TssSpec) -> Result<Self> {
        let mut esys = Esys::connect(&spec.tcti)?;
        let ak = esys.tr_from_handle(spec.ak)?;
        let nv = esys.tr_from_handle(spec.nv)?;
        if let Some(a) = auth_value() {
            esys.set_auth(ak, &a)?;
            esys.set_auth(nv, &a)?;
        }
        Ok(TssTpm { spec, esys, ak, nv, session: None })
    }

    /// The chain index as it is in the TPM now — resolved at every use: its Name changes at the first extend, and
    /// root may delete it under a running daemon. `None`: nothing at the handle.
    fn chain_tr(&mut self) -> Option<sys::ESYS_TR> {
        let tr = self.esys.tr_from_handle(self.spec.chain?).ok()?;
        if let Some(a) = auth_value() {
            if self.esys.set_auth(tr, &a).is_err() {
                self.esys.close(tr);
                return None;
            }
        }
        Some(tr)
    }
}

impl Drop for TssTpm {
    fn drop(&mut self) {
        if let Some((s, _)) = self.session.take() {
            self.esys.flush(s);
        }
    }
}

impl TpmTransport for TssTpm {
    fn describe(&self) -> String {
        self.spec.describe()
    }
    fn info(&mut self) -> Result<TpmInfo> {
        let (nv_name, nv_public) = self.esys.nv_name(self.nv)?;
        Ok(TpmInfo {
            ak_pk_hex: hex::encode(self.esys.read_public_p256(self.ak)?),
            nv_name_hex: hex::encode(nv_name),
            nv_public_hex: hex::encode(nv_public),
            counter: self.esys.nv_read_counter(self.nv)?,
            transport: self.describe(),
            chain_handle: self.spec.chain,
            chain_name_hex: match self.chain_tr() {
                Some(tr) => {
                    let name = self.esys.nv_name(tr).map(|(n, _)| hex::encode(n));
                    self.esys.close(tr);
                    Some(name?)
                }
                None => None,
            },
        })
    }
    fn certify(&mut self, nonce: &[u8; 32]) -> Result<TpmProof> {
        let (attest, sig) = self.esys.nv_certify(self.ak, self.nv, nonce, 8)?;
        // the chain's attestation rides in the same deposit, over the same nonce. An index that is not there, or
        // not yet written (TPM_RC_NV_UNINITIALIZED), has none: the enclave then refuses a state that expects one.
        let chain = match self.chain_tr() {
            Some(tr) => {
                let r = self.esys.nv_certify(self.ak, tr, nonce, 32);
                self.esys.close(tr);
                match r {
                    Ok(pair) => Some(pair),
                    Err(e) => {
                        tracing::debug!("the chain index gave no attestation: {e:#}");
                        None
                    }
                }
            }
            None => None,
        };
        Ok(TpmProof { attest, sig, chain })
    }
    fn chain_handle(&self) -> Option<u32> {
        self.spec.chain
    }
    fn chain_session(&mut self) -> Result<[u8; 32]> {
        if self.spec.chain.is_none() {
            bail!("SIGNERD_TPM names no chain index (`&chain=0x01……`)");
        }
        if let Some((old, _)) = self.session.take() {
            self.esys.flush(old);
        }
        let (session, nonce) = self.esys.policy_session()?;
        self.session = Some((session, nonce));
        Ok(nonce)
    }
    fn chain_define(&mut self, k_pk: &[u8; 65]) -> Result<()> {
        let handle = self.spec.chain.ok_or_else(|| anyhow!("SIGNERD_TPM names no chain index (`&chain=0x01……`)"))?;
        if let Some(tr) = self.chain_tr() {
            self.esys.close(tr);
            bail!("REFUSED: NV index 0x{handle:08x} is already defined by someone — never undefined; pick a free one for `chain=` (`tpm2_getcap handles-nv-index`)");
        }
        let policy = crate::tpm_chain::policy_signed_digest(&crate::tpm_chain::key_name(k_pk)?);
        self.esys.nv_define_chain(handle, &policy, auth_value())
    }
    fn chain_extend(&mut self, auth: &signer_core::proto::ChainAuth) -> Result<()> {
        let (session, nonce) = self.session.take().ok_or_else(|| anyhow!("no policy session was started"))?;
        let r = (|| {
            let nv = self.chain_tr().ok_or_else(|| anyhow!("the chain index is not in the TPM"))?;
            let r = (|| {
                let (name, _) = self.esys.nv_name(nv)?;
                let cphash = crate::tpm_chain::nv_extend_cphash(&name, &auth.r)?;
                let key = self.esys.load_public_p256(&auth.k_pk)?;
                let signed = self.esys.policy_signed(key, session, &nonce, &cphash, &auth.sig);
                self.esys.flush(key);
                signed?;
                self.esys.nv_extend(nv, session, &auth.r)
            })();
            self.esys.close(nv);
            r
        })();
        self.esys.flush(session);
        r
    }
    fn increment(&mut self) -> Result<u64> {
        self.esys.nv_increment(self.nv)?;
        self.esys.nv_read_counter(self.nv)
    }
}

// ---------------------------------------------------------------------------------------------
// R14 part B: the TPM's provenance — the platform's certified AK certifies ours (one-shot, never the daemon)

/// Azure Trusted Launch: the platform attestation key is `0x81000003`, its certificate in NV `0x01C101D0` — the
/// defaults of `signerd tpm-certify-ak` (`--platform-ak`, `--platform-ak-cert-nv`).
/// The largest NV read asked for at once (below every TPM's MAX_NV_BUFFER_SIZE).
const NV_CHUNK: u16 = 512;
/// A certificate larger than this is not read.
const MAX_CERT_NV: u16 = 8192;

/// What `signerd tpm-certify-ak` writes for the owner's `tpm-verify-ak`.
#[derive(serde::Serialize)]
pub struct AkEvidence {
    pub attest_hex: String,
    pub sig_alg: u16,
    pub sig_hex: String,
    pub platform_ak_public_hex: String,
    pub our_ak_public_hex: String,
    pub ak_cert_der_hex: String,
}

impl Esys {
    /// The marshalled `TPMT_PUBLIC` of a loaded object (the owner recomputes its Name from these bytes).
    fn read_public_raw(&mut self, tr: sys::ESYS_TR) -> Result<Vec<u8>> {
        let mut pubp: *mut sys::TPM2B_PUBLIC = null_mut();
        let mut name: *mut sys::TPM2B_NAME = null_mut();
        let mut qn: *mut sys::TPM2B_NAME = null_mut();
        // SAFETY: valid context and out-params; ReadPublic takes no authorization.
        let r = unsafe {
            sys::Esys_ReadPublic(
                self.ctx,
                tr,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                &mut pubp,
                &mut name,
                &mut qn,
            )
        };
        rc(r, "ReadPublic")?;
        let mut buf = vec![0u8; 1024];
        let mut off: sys::size_t = 0;
        // SAFETY: ESAPI returned an initialized TPM2B_PUBLIC; the marshaller writes at most `buf.len()` bytes and
        // reports the length in `off`; the three allocations are freed once, after the copy.
        let r = unsafe {
            let m = sys::Tss2_MU_TPMT_PUBLIC_Marshal(
                &(*pubp).publicArea,
                buf.as_mut_ptr(),
                buf.len() as sys::size_t,
                &mut off,
            );
            sys::Esys_Free(pubp as *mut c_void);
            sys::Esys_Free(name as *mut c_void);
            sys::Esys_Free(qn as *mut c_void);
            m
        };
        rc(r, "Tss2_MU_TPMT_PUBLIC_Marshal")?;
        buf.truncate(usize::try_from(off).map_err(|_| anyhow!("marshalled length"))?);
        Ok(buf)
    }

    /// The whole content of an NV index, read under the owner hierarchy's (empty) authorization in chunks.
    fn nv_read_all_owner(&mut self, tr: sys::ESYS_TR) -> Result<Vec<u8>> {
        let mut nvpub: *mut sys::TPM2B_NV_PUBLIC = null_mut();
        let mut name: *mut sys::TPM2B_NAME = null_mut();
        // SAFETY: valid context and out-params; NV_ReadPublic takes no authorization.
        let r = unsafe {
            sys::Esys_NV_ReadPublic(
                self.ctx,
                tr,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                sys::ESYS_TR_NONE,
                &mut nvpub,
                &mut name,
            )
        };
        rc(r, "NV_ReadPublic (certificate index)")?;
        // SAFETY: initialized by ESAPI; read once, then freed.
        let size = unsafe {
            let n = (*nvpub).nvPublic.dataSize;
            sys::Esys_Free(nvpub as *mut c_void);
            sys::Esys_Free(name as *mut c_void);
            n
        };
        if size == 0 || size > MAX_CERT_NV {
            bail!("the certificate index holds {size} bytes");
        }
        let mut out = Vec::with_capacity(usize::from(size));
        let mut offset: u16 = 0;
        while offset < size {
            let n = NV_CHUNK.min(size.saturating_sub(offset));
            let mut data: *mut sys::TPM2B_MAX_NV_BUFFER = null_mut();
            // SAFETY: valid context; the owner hierarchy authorizes through a password session (empty auth).
            let r = unsafe {
                sys::Esys_NV_Read(
                    self.ctx,
                    sys::ESYS_TR_RH_OWNER,
                    tr,
                    sys::ESYS_TR_PASSWORD,
                    sys::ESYS_TR_NONE,
                    sys::ESYS_TR_NONE,
                    n,
                    offset,
                    &mut data,
                )
            };
            rc(r, "NV_Read (certificate index, owner authorization)")?;
            // SAFETY: as above.
            let chunk = unsafe {
                let d = &*data;
                let res = crate::tpm::tpm2b_bytes(&d.buffer, d.size, "NV_Read data").map(|b| b.to_vec());
                sys::Esys_Free(data as *mut c_void);
                res
            }?;
            if chunk.len() != usize::from(n) {
                bail!("NV_Read returned {} bytes, asked {n}", chunk.len());
            }
            out.extend_from_slice(&chunk);
            offset = offset.checked_add(n).ok_or_else(|| anyhow!("NV offset overflow"))?;
        }
        // a DER certificate is followed by padding in some indices: keep the SEQUENCE's own length
        der_prefix(&out)
    }

    /// `TPM2_Certify(object, sign)` over `nonce`: the raw attest, the signature scheme and the RSA signature bytes.
    fn certify_rsa(
        &mut self,
        object: sys::ESYS_TR,
        sign: sys::ESYS_TR,
        nonce: &[u8; 32],
    ) -> Result<(Vec<u8>, u16, Vec<u8>)> {
        // SAFETY: zeroed TPM2Bs are valid (size 0); filled below.
        let mut qd: sys::TPM2B_DATA = unsafe { std::mem::zeroed() };
        qd.size = 32;
        qd.buffer[..32].copy_from_slice(nonce);
        // SAFETY: a zeroed scheme with `TPM2_ALG_NULL` = the signing key's own scheme.
        let mut scheme: sys::TPMT_SIG_SCHEME = unsafe { std::mem::zeroed() };
        scheme.scheme = TPM2_ALG_NULL;
        let mut attest: *mut sys::TPM2B_ATTEST = null_mut();
        let mut sig: *mut sys::TPMT_SIGNATURE = null_mut();
        // SAFETY: valid context, resolved objects, live inputs, out-params. Session 1 authorizes the certified object
        // (our AK, its authValue set), session 2 the signing key (the platform AK, empty auth).
        let r = unsafe {
            sys::Esys_Certify(
                self.ctx,
                object,
                sign,
                sys::ESYS_TR_PASSWORD,
                sys::ESYS_TR_PASSWORD,
                sys::ESYS_TR_NONE,
                &qd,
                &scheme,
                &mut attest,
                &mut sig,
            )
        };
        rc(r, "Certify")?;
        // SAFETY: initialized by ESAPI; the rsassa and rsapss members share one layout and are read only for those
        // algorithms; copied out, then freed.
        let out = unsafe {
            let a = &*attest;
            let s = &*sig;
            let res = (|| {
                let bytes = crate::tpm::tpm2b_bytes(&a.attestationData, a.size, "Certify attest")?.to_vec();
                if s.sigAlg != TPM2_ALG_RSASSA && s.sigAlg != TPM2_ALG_RSAPSS {
                    bail!("Certify returned signature alg 0x{:04x}; the platform AK is expected to be RSA", s.sigAlg);
                }
                let r = &s.signature.rsassa.sig;
                let sig = crate::tpm::tpm2b_bytes(&r.buffer, r.size, "Certify signature")?.to_vec();
                Ok((bytes, s.sigAlg, sig))
            })();
            sys::Esys_Free(attest as *mut c_void);
            sys::Esys_Free(sig as *mut c_void);
            res
        }?;
        Ok(out)
    }
}

/// The DER SEQUENCE at the start of `b` (its own length), refusing anything that is not one.
fn der_prefix(b: &[u8]) -> Result<Vec<u8>> {
    let bad = || anyhow!("the certificate index does not hold a DER certificate");
    if b.len() < 4 || b[0] != 0x30 {
        return Err(bad());
    }
    let (len, hdr) = match b[1] {
        n if n < 0x80 => (usize::from(n), 2usize),
        0x81 => (usize::from(b[2]), 3),
        0x82 => (usize::from(u16::from_be_bytes([b[2], b[3]])), 4),
        _ => return Err(bad()),
    };
    let end = hdr.checked_add(len).ok_or_else(bad)?;
    b.get(..end).map(|x| x.to_vec()).ok_or_else(bad)
}

/// `signerd tpm-certify-ak`: read the platform AK's certificate and public area, our AK's public area, and have the
/// platform AK certify ours over the owner's nonce. Read-only on the TPM apart from the signature it asks for.
pub fn certify_ak(spec: &TssSpec, platform_ak: u32, cert_nv: u32, nonce: &[u8; 32]) -> Result<AkEvidence> {
    let mut esys = Esys::connect(&spec.tcti)?;
    let ours = esys.tr_from_handle(spec.ak)?;
    if let Some(a) = auth_value() {
        esys.set_auth(ours, &a)?;
    }
    let platform = esys.tr_from_handle(platform_ak)?;
    let cert_index = esys.tr_from_handle(cert_nv)?;
    let ak_cert = esys.nv_read_all_owner(cert_index)?;
    let platform_public = esys.read_public_raw(platform)?;
    let our_public = esys.read_public_raw(ours)?;
    let (attest, sig_alg, sig) = esys.certify_rsa(ours, platform, nonce)?;
    Ok(AkEvidence {
        attest_hex: hex::encode(attest),
        sig_alg,
        sig_hex: hex::encode(sig),
        platform_ak_public_hex: hex::encode(platform_public),
        our_ak_public_hex: hex::encode(our_public),
        ak_cert_der_hex: hex::encode(ak_cert),
    })
}

// ---------------------------------------------------------------------------------------------
// setup / teardown (safe tss-esapi API; one-shot commands, never run by the daemon)

mod setup {
    use super::*;
    use tss_esapi::attributes::{NvIndexAttributesBuilder, ObjectAttributesBuilder};
    use tss_esapi::constants::nv_index_type::NvIndexType;
    use tss_esapi::constants::CapabilityType;
    use tss_esapi::handles::{
        KeyHandle, NvIndexHandle, NvIndexTpmHandle, ObjectHandle, PersistentTpmHandle, TpmHandle,
    };
    use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
    use tss_esapi::interface_types::dynamic_handles::Persistent;
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth, Provision};
    use tss_esapi::structures::{
        Auth, CapabilityData, EccPoint, EccScheme, HashScheme, KeyDerivationFunctionScheme, NvPublic, NvPublicBuilder,
        Public, PublicBuilder, PublicEccParametersBuilder, SymmetricDefinitionObject,
    };
    use tss_esapi::tcti_ldr::TctiNameConf;
    use tss_esapi::Context;

    fn connect(tcti: &str) -> Result<Context> {
        let conf = TctiNameConf::from_str(tcti).map_err(|e| anyhow!("tcti `{tcti}`: {e}"))?;
        Context::new(conf).map_err(|e| anyhow!("TPM context: {e}"))
    }

    /// Is `handle` listed by `TPM2_GetCapability(HANDLES)` in its range? (The C-R6-2 / C-R9-E
    /// check: an occupied handle is never reused, never evicted.)
    fn listed(ctx: &mut Context, range_first: u32, range_last: u32, handle: u32) -> Result<bool> {
        let mut from = range_first;
        loop {
            let (data, more) =
                ctx.get_capability(CapabilityType::Handles, from, 64).map_err(|e| anyhow!("TPM capability: {e}"))?;
            let CapabilityData::Handles(list) = data else { return Ok(false) };
            let handles: Vec<u32> = list.into_inner().into_iter().map(u32::from).collect();
            if handles.contains(&handle) {
                return Ok(true);
            }
            match (more, handles.last()) {
                (true, Some(last)) if *last < range_last => from = last.saturating_add(1),
                _ => return Ok(false),
            }
        }
    }

    /// The attestation key: a **restricted** P-256 ECDSA/SHA-256 signing primary under the owner
    /// hierarchy. Restricted = the TPM signs only structures it generated itself (`TPM_GENERATED`
    /// magic), so no host can obtain this key's signature over a forged `TPMS_ATTEST`.
    fn ak_template() -> Result<Public> {
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_sign_encrypt(true)
            .with_restricted(true)
            .with_decrypt(false)
            .build()
            .map_err(|e| anyhow!("ak attributes: {e}"))?;
        let ecc = PublicEccParametersBuilder::new()
            .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)))
            .with_curve(EccCurve::NistP256)
            .with_is_signing_key(true)
            .with_is_decryption_key(false)
            .with_restricted(true)
            .with_symmetric(SymmetricDefinitionObject::Null)
            .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
            .build()
            .map_err(|e| anyhow!("ak ecc parameters: {e}"))?;
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(ecc)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(|e| anyhow!("ak template: {e}"))
    }

    /// The uncompressed point `04 ‖ x ‖ y` of an ECC public area (`None` for anything else).
    fn public_point(public: &Public) -> Option<Vec<u8>> {
        let Public::Ecc { unique, .. } = public else { return None };
        let (x, y) = (pad32(unique.x().value()).ok()?, pad32(unique.y().value()).ok()?);
        let mut pk = vec![0x04u8];
        pk.extend_from_slice(&x);
        pk.extend_from_slice(&y);
        Some(pk)
    }

    /// Does a public area match `ak_template` (so the object is one of ours)?
    fn is_our_ak(public: &Public) -> bool {
        match public {
            Public::Ecc { object_attributes: a, parameters, .. } => {
                a.restricted()
                    && a.sign_encrypt()
                    && !a.decrypt()
                    && a.fixed_tpm()
                    && a.fixed_parent()
                    && a.sensitive_data_origin()
                    && a.user_with_auth()
                    && parameters.ecc_curve() == EccCurve::NistP256
                    && parameters.ecc_scheme() == EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256))
            }
            _ => false,
        }
    }

    /// The counter index: 8 bytes, `COUNTER`, readable/writable with its own auth, no dictionary
    /// lockout, optionally hybrid (`ORDERLY`: RAM-resident, written to NV at orderly shutdown and
    /// at boundaries — saves a physical TPM's flash; an unorderly shutdown jumps it *forward*,
    /// which the enclave reports as `STATE_STALE` until the owner re-anchors).
    fn counter_public(nv: u32, orderly: bool) -> Result<NvPublic> {
        let attrs = NvIndexAttributesBuilder::new()
            .with_nv_index_type(NvIndexType::Counter)
            .with_auth_read(true)
            .with_auth_write(true)
            .with_no_da(true)
            .with_orderly(orderly)
            .build()
            .map_err(|e| anyhow!("nv attributes: {e}"))?;
        NvPublicBuilder::new()
            .with_nv_index(NvIndexTpmHandle::new(nv).map_err(|e| anyhow!("nv index: {e}"))?)
            .with_index_name_algorithm(HashingAlgorithm::Sha256)
            .with_index_attributes(attrs)
            .with_data_area_size(8)
            .build()
            .map_err(|e| anyhow!("nv public: {e}"))
    }

    /// Does an index's public area match `counter_public` (either orderly flavour)?
    fn is_our_counter(p: &NvPublic) -> bool {
        let a = p.attributes();
        p.data_size() == 8
            && a.index_type().map(|t| t == NvIndexType::Counter).unwrap_or(false)
            && a.auth_read()
            && a.auth_write()
            && a.no_da()
            && !a.owner_write()
            && !a.policy_write()
            && !a.pp_write()
            && !a.platform_create()
    }

    /// `signerd tpm-setup`: create both objects at the named handles. Refuses either if occupied.
    pub fn setup(spec: &TssSpec, orderly: bool) -> Result<TpmInfo> {
        spec.check_ranges()?;
        let mut ctx = connect(&spec.tcti)?;
        if listed(&mut ctx, PERSISTENT_FIRST, PERSISTENT_LAST, spec.ak)? {
            bail!(
                "REFUSED: persistent handle 0x{:08x} is already in use by another key — never evicted; pick a free one with --ak-handle (`tpm2_getcap handles-persistent`)",
                spec.ak
            );
        }
        if listed(&mut ctx, NV_FIRST, NV_LAST, spec.nv)? {
            bail!(
                "REFUSED: NV index 0x{:08x} is already defined by someone — never undefined; pick a free one with --nv-index (`tpm2_getcap handles-nv-index`)",
                spec.nv
            );
        }
        // REQ-r18: the chain index is NOT created here — its policy names a key the enclave derives at `INIT`, and
        // the daemon defines it then. Setup only refuses a handle that is not free, before anything is created.
        if let Some(c) = spec.chain {
            if listed(&mut ctx, NV_FIRST, NV_LAST, c)? {
                bail!("REFUSED: NV index 0x{c:08x} (named for the chain) is already defined by someone — never undefined; pick a free one with --chain-index (`tpm2_getcap handles-nv-index`)");
            }
        }
        let auth = match auth_value() {
            Some(a) => Some(Auth::try_from(a.to_vec()).map_err(|e| anyhow!("auth: {e}"))?),
            None => None,
        };
        // the attestation key
        let template = ak_template()?;
        let created = ctx
            .execute_with_nullauth_session(|c| {
                c.create_primary(Hierarchy::Owner, template, auth.clone(), None, None, None)
            })
            .map_err(|e: tss_esapi::Error| anyhow!("CreatePrimary (owner hierarchy): {e}"))?;
        let target = PersistentTpmHandle::new(spec.ak).map_err(|e| anyhow!("ak handle: {e}"))?;
        let key: ObjectHandle = created.key_handle.into();
        ctx.execute_with_nullauth_session(|c| c.evict_control(Provision::Owner, key, Persistent::Persistent(target)))
            .map_err(|e: tss_esapi::Error| anyhow!("EvictControl → 0x{:08x}: {e}", spec.ak))?;
        let _ = ctx.flush_context(key);
        // the counter: define, then the first increment initialises it (an unwritten index can be
        // neither read nor certified)
        let public = counter_public(spec.nv, orderly)?;
        let nv: NvIndexHandle = match ctx
            .execute_with_nullauth_session(|c| c.nv_define_space(Provision::Owner, auth.clone(), public))
        {
            Ok(h) => h,
            Err(e) => {
                // #23: the key is not left behind at its handle — no setup record exists yet for
                // `tpm-teardown` to find it by; evicted again here, best effort, and said either way
                let cleanup = ctx
                    .execute_without_session(|c| c.tr_from_tpm_public(TpmHandle::Persistent(target)))
                    .map_err(|ce| anyhow!("{ce}"))
                    .and_then(|obj| {
                        ctx.execute_with_nullauth_session(|c| {
                            c.evict_control(Provision::Owner, obj, Persistent::Persistent(target))
                        })
                        .map_err(|ce| anyhow!("{ce}"))
                    });
                let note = match cleanup {
                        Ok(_) => format!("the key created at 0x{:08x} was evicted again", spec.ak),
                        Err(ce) => format!(
                            "the key created at 0x{:08x} could NOT be evicted ({ce}) — remove it by hand: tpm2_evictcontrol -C o -c 0x{:08x}",
                            spec.ak, spec.ak
                        ),
                    };
                bail!("NV_DefineSpace 0x{:08x}: {e}; {note}", spec.nv);
            }
        };
        if let Some(a) = auth.as_ref() {
            ctx.tr_set_auth(nv.into(), a.clone()).map_err(|e| anyhow!("nv auth: {e}"))?;
        }
        ctx.execute_with_nullauth_session(|c| c.nv_increment(NvAuth::NvIndex(nv), nv))
            .map_err(|e: tss_esapi::Error| anyhow!("first NV_Increment: {e}"))?;
        drop(ctx);
        // read everything back through the runtime path — the same code the daemon will run
        let mut t = TssTpm::open(spec.clone())?;
        t.info()
    }

    /// REQ-r18: remove the chain index at `c`, and nothing else. It did not exist when `tpm-setup` wrote its record,
    /// so the record must be a `tpm-info` taken after `INIT` — the exact target is the index whose Name that record
    /// holds (the Name before or after the first extend: they differ in one attribute bit), and it must match this
    /// module's template. Checked before anything is removed.
    fn remove_chain_index(
        ctx: &mut Context,
        tcti: &str,
        c: u32,
        recorded: &TpmInfo,
        setup_file: &std::path::Path,
    ) -> Result<String> {
        if listed(ctx, NV_FIRST, NV_LAST, c)? {
            let want = recorded.chain_name_hex.as_deref().ok_or_else(|| {
                anyhow!(
                    "REFUSED: an index is defined at 0x{c:08x} and {} does not record a chain index — give a `tpm-info` taken after init, or leave --chain-index out to keep the index",
                    setup_file.display()
                )
            })?;
            let (name, public) = {
                let mut esys = Esys::connect(tcti)?;
                let tr = esys.tr_from_handle(c)?;
                let r = esys.nv_name(tr);
                esys.close(tr);
                r?
            };
            // TPMS_NV_PUBLIC: index(4) nameAlg(2) attributes(4) policySize(2) policy(32) dataSize(2)
            let ours = public.len() == 46
                && public[4..6] == [0x00, 0x0B]
                && public[10..12] == [0, 32]
                && public[44..46] == [0, 32]
                && <[u8; 4]>::try_from(&public[6..10])
                    .map(|a| {
                        u32::from_be_bytes(a) & !crate::tpm_chain::NV_WRITTEN == crate::tpm_chain::CHAIN_ATTRIBUTES
                    })
                    .unwrap_or(false);
            if !ours {
                bail!("REFUSED: NV index 0x{c:08x} is not a tee-signer chain index (attributes/size differ) — someone else's, not touched");
            }
            let policy = <[u8; 32]>::try_from(&public[12..44]).map_err(|_| anyhow!("chain index policy"))?;
            let names = [false, true].map(|w| crate::tpm_chain::chain_name(c, &policy, w));
            if !names.iter().any(|n| hex::encode(n) == want.to_ascii_lowercase()) || !names.contains(&name) {
                bail!(
                    "REFUSED: the index at 0x{c:08x} is not the one {} records (its Name differs) — not the recorded chain index, not touched",
                    setup_file.display()
                );
            }
            let h = NvIndexTpmHandle::new(c).map_err(|e| anyhow!("chain index: {e}"))?;
            let obj = ctx
                .execute_without_session(|x| x.tr_from_tpm_public(TpmHandle::NvIndex(h)))
                .map_err(|e| anyhow!("nv 0x{c:08x}: {e}"))?;
            let nv: NvIndexHandle = obj.into();
            ctx.execute_with_nullauth_session(|x| x.nv_undefine_space(Provision::Owner, nv))
                .map_err(|e: tss_esapi::Error| anyhow!("NV_UndefineSpace 0x{c:08x}: {e}"))?;
            Ok(format!("undefined chain index 0x{c:08x}"))
        } else {
            Ok(format!("chain index 0x{c:08x}: not present"))
        }
    }

    /// `signerd tpm-teardown --chain-only --chain-index …` (issue #75): the chain index alone, by the same exact-target
    /// rule. The attestation key and the counter are not named, so they cannot be touched: every later wallet on
    /// this server is born on them. The wallet whose chain index this was does not open here again.
    pub fn teardown_chain(tcti: &str, chain: u32, setup_file: &std::path::Path) -> Result<Vec<String>> {
        if !(NV_FIRST..=NV_LAST).contains(&chain) {
            bail!("chain index 0x{chain:08x} is not in the NV range 0x{NV_FIRST:08x}–0x{NV_LAST:08x}");
        }
        let recorded: TpmInfo = serde_json::from_str(
            &std::fs::read_to_string(setup_file)
                .with_context(|| format!("reading {} (a `tpm-info` taken after init)", setup_file.display()))?,
        )
        .with_context(|| format!("{}: not a tpm-setup/tpm-info record", setup_file.display()))?;
        if recorded.chain_name_hex.is_none() {
            bail!(
                "REFUSED: {} does not record a chain index — give a `tpm-info` taken after init",
                setup_file.display()
            );
        }
        let mut ctx = connect(tcti)?;
        Ok(vec![remove_chain_index(&mut ctx, tcti, chain, &recorded, setup_file)?])
    }

    /// `signerd tpm-teardown`: remove exactly the two objects `tpm-setup` recorded in `setup_file`
    /// (its `--out`: the key's public point and the index Name), each only if the object at the named
    /// handle IS that object and matches this module's template. Destroys the anchor of any state
    /// bound to them (the owner re-anchors).
    pub fn teardown(spec: &TssSpec, setup_file: &std::path::Path) -> Result<Vec<String>> {
        spec.check_ranges()?;
        let recorded: TpmInfo = serde_json::from_str(
            &std::fs::read_to_string(setup_file)
                .with_context(|| format!("reading {} (tpm-setup's --out)", setup_file.display()))?,
        )
        .with_context(|| format!("{}: not a tpm-setup/tpm-info record", setup_file.display()))?;
        let want_pk = hex::decode(&recorded.ak_pk_hex).context("setup file: ak_pk_hex")?;
        let want_name = hex::decode(&recorded.nv_name_hex).context("setup file: nv_name_hex")?;
        let mut ctx = connect(&spec.tcti)?;
        let mut done = Vec::new();
        if let Some(c) = spec.chain {
            done.push(remove_chain_index(&mut ctx, &spec.tcti, c, &recorded, setup_file)?);
        }
        // the index first (it is the one with a state behind it)
        if listed(&mut ctx, NV_FIRST, NV_LAST, spec.nv)? {
            let h = NvIndexTpmHandle::new(spec.nv).map_err(|e| anyhow!("nv index: {e}"))?;
            let obj = ctx
                .execute_without_session(|c| c.tr_from_tpm_public(TpmHandle::NvIndex(h)))
                .map_err(|e| anyhow!("nv 0x{:08x}: {e}", spec.nv))?;
            let nv: NvIndexHandle = obj.into();
            let (public, name) =
                ctx.execute_without_session(|c| c.nv_read_public(nv)).map_err(|e| anyhow!("NV_ReadPublic: {e}"))?;
            if name.value() != want_name.as_slice() {
                bail!(
                    "REFUSED: the index at 0x{:08x} is not the one {} records (its Name differs) — not the object tpm-setup created, not touched",
                    spec.nv,
                    setup_file.display()
                );
            }
            if !is_our_counter(&public) {
                bail!("REFUSED: NV index 0x{:08x} is not a tee-signer counter (attributes/size differ) — someone else's, not touched", spec.nv);
            }
            ctx.execute_with_nullauth_session(|c| c.nv_undefine_space(Provision::Owner, nv))
                .map_err(|e: tss_esapi::Error| anyhow!("NV_UndefineSpace 0x{:08x}: {e}", spec.nv))?;
            done.push(format!("undefined NV index 0x{:08x}", spec.nv));
        } else {
            done.push(format!("NV index 0x{:08x}: not present", spec.nv));
        }
        if listed(&mut ctx, PERSISTENT_FIRST, PERSISTENT_LAST, spec.ak)? {
            let target = PersistentTpmHandle::new(spec.ak).map_err(|e| anyhow!("ak handle: {e}"))?;
            let obj = ctx
                .execute_without_session(|c| c.tr_from_tpm_public(TpmHandle::Persistent(target)))
                .map_err(|e| anyhow!("ak 0x{:08x}: {e}", spec.ak))?;
            let key: KeyHandle = obj.into();
            let (public, _, _) =
                ctx.execute_without_session(|c| c.read_public(key)).map_err(|e| anyhow!("ReadPublic: {e}"))?;
            if public_point(&public).as_deref() != Some(want_pk.as_slice()) {
                bail!(
                    "REFUSED: the key at 0x{:08x} is not the one {} records (public key differs) — not the object tpm-setup created, not touched",
                    spec.ak,
                    setup_file.display()
                );
            }
            if !is_our_ak(&public) {
                bail!("REFUSED: the key at 0x{:08x} is not a tee-signer attestation key (template differs) — someone else's, not touched", spec.ak);
            }
            ctx.execute_with_nullauth_session(|c| {
                c.evict_control(Provision::Owner, obj, Persistent::Persistent(target))
            })
            .map_err(|e: tss_esapi::Error| anyhow!("EvictControl (remove) 0x{:08x}: {e}", spec.ak))?;
            done.push(format!("evicted attestation key 0x{:08x}", spec.ak));
        } else {
            done.push(format!("persistent handle 0x{:08x}: not present", spec.ak));
        }
        Ok(done)
    }
}

pub use setup::{setup, teardown, teardown_chain};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_parses_and_refuses() {
        let s = TssSpec::parse("device:/dev/tpmrm0?ak=0x81000200&nv=0x01800200").unwrap();
        assert_eq!(s, TssSpec { tcti: "device:/dev/tpmrm0".into(), ak: 0x8100_0200, nv: 0x0180_0200, chain: None });
        let c = TssSpec::parse("?ak=0x81000200&nv=0x01800200&chain=0x01800201").unwrap();
        assert_eq!(c.chain, Some(0x0180_0201));
        assert_eq!(TssSpec::parse(c.describe().strip_prefix("tss:").unwrap()).unwrap(), c, "describe round-trips");
        assert!(TssSpec::parse("?ak=0x81000200&nv=0x01800200&chain=0x01800200").is_err(), "one index, two roles");
        assert!(TssSpec::parse("?ak=0x81000200&nv=0x01800200&chain=0x81000201").is_err(), "not an NV handle");
        assert_eq!(TssSpec::parse("?ak=0x81000200&nv=0x01800200").unwrap().tcti, DEFAULT_TCTI);
        assert!(TssSpec::parse("device:/dev/tpmrm0").is_err(), "handles are mandatory");
        assert!(TssSpec::parse("?ak=0x81000200").is_err(), "nv is mandatory");
        assert!(TssSpec::parse("?nv=0x01800200").is_err(), "ak is mandatory");
        assert!(TssSpec::parse("?ak=0x01800200&nv=0x01800200").is_err(), "ak must be persistent");
        assert!(TssSpec::parse("?ak=0x81000200&nv=0x81000200").is_err(), "nv must be an NV index");
        assert!(TssSpec::parse("?ak=81000200&nv=0x01800200").is_err(), "0x prefix required");
        assert!(TssSpec::parse("?ak=0x81000200&nv=0x01800200&x=1").is_err(), "unknown parameter");
    }

    #[test]
    fn der_prefix_keeps_the_certificate_and_drops_padding() {
        let mut b = vec![0x30, 0x82, 0x00, 0x03, 1, 2, 3];
        b.extend_from_slice(&[0xff; 9]);
        assert_eq!(der_prefix(&b).unwrap(), vec![0x30, 0x82, 0x00, 0x03, 1, 2, 3]);
        assert!(der_prefix(&[0x30, 0x82, 0x00, 0x09, 1]).is_err(), "shorter than it says");
        assert!(der_prefix(&[0x31, 0x01, 0x00, 0x00]).is_err(), "not a SEQUENCE");
    }

    #[test]
    fn low_s_normalizes() {
        // n - 1 is a high s; the normalized form is 1 (same r)
        let n_minus_1 = hex::decode("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550").unwrap();
        let r = [7u8; 32];
        let out = low_s(&r, &<[u8; 32]>::try_from(n_minus_1.as_slice()).unwrap()).unwrap();
        assert_eq!(&out[..32], &r);
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(&out[32..], &one);
    }
}
