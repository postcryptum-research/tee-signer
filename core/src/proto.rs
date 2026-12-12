//! The ecall wire protocol: one dispatching ecall, canonical requests and responses.
//!
//! The enclave exposes a single `ecall_call(op, in, out)`; `op` selects the request type below,
//! `in` is the request's canonical bytes, `out` receives a canonical `Response`. Both sides
//! (`rcore` inside, `signerd` outside) use this module, so there is exactly one definition of
//! every byte that crosses the boundary. Everything in a request is untrusted host input; the
//! enclave decodes it with the strict decoder and refuses anything non-canonical.

use alloc::string::String;
use alloc::vec::Vec;

use crate::encoding::{Dec, DecodeError, Enc};

/// Operation codes.
pub mod op {
    /// `InitRequest` → `InitResponse` (keys generated, owner and recovery bound, no mandate yet).
    pub const INIT: u32 = 1;
    /// `SealedWith { sealed: keys-only blob, data: mandate, extra: owner sig }` → `SealedResponse`
    /// (the signed mandate installed; the blob becomes a full one).
    pub const INSTALL: u32 = 9;
    /// sealed → `StatusResponse`.
    pub const STATUS: u32 = 2;
    /// sealed → `PolicyResponse`.
    pub const POLICY: u32 = 3;
    /// `MessageRequest` → `SealedResponse`.
    pub const APPLY_MESSAGE: u32 = 4;
    /// sealed → `SealedResponse`.
    pub const FREEZE: u32 = 5;
    /// `HeadersRequest` → `HeadersResponse`.
    pub const HEADERS: u32 = 6;
    /// `JudgeRequest` → `JudgeResponse`.
    pub const JUDGE: u32 = 7;
    /// `SignRequest` → `SignResponse`.
    pub const SIGN: u32 = 8;
    /// `SealedWith { sealed, data: target_info[512] ‖ nonce[32] }` → `ReportResponse`: a report for
    /// the quoting enclave whose `report_data` binds the identity card and the verifier's nonce
    /// (`quote::DOMAIN`). Read-only; nothing secret leaves. REQ-r5 §3.
    pub const REPORT: u32 = 10;
    /// REQ-r9: no input → 32 random bytes, the nonce the next blob-reading call's counter proof
    /// must carry. Single-use: issuing a new one forgets the old one and any stored proof.
    pub const TPM_NONCE: u32 = 11;
    /// REQ-r9: `TpmProof` → empty `ok`. Stores the proof (unverified) for the next blob-reading
    /// call, which verifies it against the blob's expected counter and the live nonce, then consumes both.
    pub const TPM_PROOF: u32 = 12;
    /// REQ-r18: 32 bytes, the nonce of the TPM policy session the host opened for the next sealing call → empty
    /// `ok`. Single-use: the next call that seals a state with a chain signs its one extend over it and forgets
    /// it; any other length is refused and nothing is ever signed over it (RESP-r18 c3).
    pub const CHAIN_NONCE: u32 = 13;
    /// REQ-r18: no input → `ChainAuth`, the authorisation of the last seal of this load. Single take.
    pub const CHAIN_AUTH: u32 = 14;
    /// test builds only: `TestInitRequest` → `InitResponse`.
    pub const TEST_INIT: u32 = 100;
    /// test builds only: reset the volatile session (a new "enclave load") → empty `ok`.
    pub const TEST_RESET_SESSION: u32 = 101;
}

/// Upper bounds on request parts (the fixed enclave heap is sized from these).
pub mod limits {
    /// Sealed blob.
    pub const MAX_SEALED: usize = 512 * 1024;
    /// PSBT.
    pub const MAX_PSBT: usize = 256 * 1024;
    /// Headers per batch.
    pub const MAX_HEADERS: usize = 2048;
    /// A message.
    pub const MAX_MESSAGE: usize = 72 * 1024;
    /// Receipt / card / blob outputs.
    pub const MAX_SMALL: usize = 4096;
}

/// REQ-r9: a counter proof handed to the enclave before a blob-reading call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpmProof {
    /// `TPMS_ATTEST` bytes of a `TPM2_NV_Certify` over the pinned index with the issued nonce.
    pub attest: Vec<u8>,
    /// ECDSA P-256 signature over SHA-256(attest), raw `r ‖ s`, low-s.
    pub sig: [u8; 64],
    /// REQ-r18 (RESP-r18 c6): the same for the chain index, over the SAME nonce, in the SAME deposit — the two are
    /// taken and verified together or not at all. `None` for a binding without a chain.
    pub chain: Option<(Vec<u8>, [u8; 64])>,
}

/// REQ-r18: what `CHAIN_AUTH` returns — the one extend the last seal authorised, and K's public key (the host
/// defines the index from it after `INIT`, and names it to the TPM as the signer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainAuth {
    /// The data to extend the index with.
    pub r: [u8; 32],
    /// K's signature over the policy session's nonce and that extend, raw `r ‖ s`.
    pub sig: [u8; 64],
    /// K's public key, SEC1 uncompressed P-256.
    pub k_pk: [u8; 65],
}

impl ChainAuth {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.fixed(&self.r).fixed(&self.sig).fixed(&self.k_pk);
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = ChainAuth { r: d.fixed()?, sig: d.fixed()?, k_pk: d.fixed()? };
        d.finish()?;
        Ok(r)
    }
}

impl TpmProof {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.attest).fixed(&self.sig).option(self.chain.as_ref(), |e, (a, s)| {
            e.bytes(a).fixed(s);
        });
        e.finish()
    }
    /// Strict decode (attest bounded by `tpm_attest::MAX_ATTEST_LEN`).
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = TpmProof {
            attest: d.bytes(crate::tpm_attest::MAX_ATTEST_LEN)?,
            sig: d.fixed()?,
            chain: d.option(|d| Ok((d.bytes(crate::tpm_attest::MAX_ATTEST_LEN)?, d.fixed()?)))?,
        };
        d.finish()?;
        Ok(r)
    }
}

/// The response envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// `true` with a payload, or `false` with reasons (and possibly a payload: a sealed blob the
    /// host must persist even though the operation refused — disarm, chain freeze).
    pub ok: bool,
    /// Refusal identifiers (`reason::Reason::code`), empty when `ok`.
    pub reasons: Vec<String>,
    /// Operation-specific canonical payload.
    pub payload: Vec<u8>,
}

impl Response {
    /// Success.
    pub fn ok(payload: Vec<u8>) -> Self {
        Response { ok: true, reasons: Vec::new(), payload }
    }
    /// Refusal, optionally carrying a payload the host must act on (a sealed blob to persist).
    pub fn refuse(reasons: Vec<String>, payload: Vec<u8>) -> Self {
        Response { ok: false, reasons, payload }
    }
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bool(self.ok)
            .list(&self.reasons, |e, r| {
                e.str(r);
            })
            .bytes(&self.payload);
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let ok = d.bool()?;
        let reasons = d.list(64, |d| d.str(64))?;
        let payload = d.bytes(limits::MAX_SEALED.saturating_add(limits::MAX_PSBT).saturating_add(limits::MAX_SMALL))?;
        d.finish()?;
        Ok(Response { ok, reasons, payload })
    }
}

/// `INIT`: generate the keys and bind the owner and recovery keys. The mandate follows in
/// `INSTALL`, because it names the wallet fingerprint that only exists after this step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitRequest {
    /// Network byte (`mandate::Network`).
    pub network: u8,
    /// Owner key.
    pub owner_pk: [u8; 65],
    /// Recovery key.
    pub recovery_pk: [u8; 65],
    /// R14 (C-R13-4): the TPM the wallet is born bound to — the attestation key and the counter index Name the owner
    /// verified on their own machine. `None` on a deployment without a TPM. Host-relayed: the owner's tool checks
    /// the card's copy against what it sent (`CARD_ANCHOR_MISMATCH`).
    pub genesis: Option<GenesisId>,
}

/// R14: the identity of a TPM anchor without a counter value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisId {
    /// The TPM's attestation key, SEC1 uncompressed P-256.
    pub ak_pk: [u8; 65],
    /// The counter index Name (SHA-256 Name).
    pub nv_name: [u8; crate::tpm_attest::NV_NAME_LEN],
    /// REQ-r18: the handle of the chain index (`None`: the counter alone — the owner's stated choice).
    pub chain: Option<u32>,
}

impl GenesisId {
    fn enc(&self, e: &mut Enc) {
        e.fixed(&self.ak_pk).fixed(&self.nv_name).option(self.chain.as_ref(), |e, h| {
            e.u32(*h);
        });
    }
    fn dec(d: &mut Dec) -> Result<Self, DecodeError> {
        Ok(GenesisId { ak_pk: d.fixed()?, nv_name: d.fixed()?, chain: d.option(|d| d.u32())? })
    }
}

impl InitRequest {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u8(self.network)
            .fixed(&self.owner_pk)
            .fixed(&self.recovery_pk)
            .option(self.genesis.as_ref(), |e, g| g.enc(e));
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = InitRequest {
            network: d.u8()?,
            owner_pk: d.fixed()?,
            recovery_pk: d.fixed()?,
            genesis: d.option(GenesisId::dec)?,
        };
        d.finish()?;
        Ok(r)
    }
}

/// `SealedResponse`: operations whose only result is the new sealed blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedResponse {
    /// The sealed blob to persist.
    pub sealed: Vec<u8>,
}

impl SealedResponse {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.sealed);
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = SealedResponse { sealed: d.bytes(limits::MAX_SEALED)? };
        d.finish()?;
        Ok(r)
    }
}

/// `TEST_INIT` (test builds only): `InitRequest` plus the secrets and a ready core state, so
/// vectors replay with the known test wallet through the real ecalls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestInitRequest {
    /// The ordinary init request.
    pub init: InitRequest,
    /// BIP39 entropy (32 bytes).
    pub seed: [u8; 32],
    /// Identity secret key.
    pub identity_sk: [u8; 32],
    /// Core state bytes (a vector's `state_hex`); the blob is a full one.
    pub state: Vec<u8>,
}

impl TestInitRequest {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.init.encode()).fixed(&self.seed).fixed(&self.identity_sk).bytes(&self.state);
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let init = InitRequest::decode(&d.bytes(limits::MAX_MESSAGE)?)?;
        let r =
            TestInitRequest { init, seed: d.fixed()?, identity_sk: d.fixed()?, state: d.bytes(limits::MAX_SEALED)? };
        d.finish()?;
        Ok(r)
    }
}

/// `INIT` / `TEST_INIT` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitResponse {
    /// The sealed blob to persist.
    pub sealed: Vec<u8>,
    /// Account xpub, BIP32 serialization (78 bytes).
    pub xpub: [u8; 78],
    /// Master fingerprint.
    pub fingerprint: [u8; 4],
    /// Identity public key, compressed secp256k1.
    pub identity_pk: [u8; 33],
    /// Identity card, canonical bytes (`IdentityCard`).
    pub card: Vec<u8>,
    /// Identity signature over the card's digest.
    pub card_sig: [u8; 64],
    /// Recovery blob (ephemeral pubkey ‖ ciphertext ‖ tag).
    pub recovery_blob: Vec<u8>,
}

impl InitResponse {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.sealed)
            .fixed(&self.xpub)
            .fixed(&self.fingerprint)
            .fixed(&self.identity_pk)
            .bytes(&self.card)
            .fixed(&self.card_sig)
            .bytes(&self.recovery_blob);
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = InitResponse {
            sealed: d.bytes(limits::MAX_SEALED)?,
            xpub: d.fixed()?,
            fingerprint: d.fixed()?,
            identity_pk: d.fixed()?,
            card: d.bytes(MAX_CARD_BYTES)?,
            card_sig: d.fixed()?,
            recovery_blob: d.bytes(limits::MAX_SMALL)?,
        };
        d.finish()?;
        Ok(r)
    }
}

/// The identity card the owner stores at setup (`docs/ENCLAVE.md §5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCard {
    /// MRENCLAVE from the enclave's own report (zeros in a non-SGX test build).
    pub mrenclave: [u8; 32],
    /// Network byte.
    pub network: u8,
    /// Account xpub.
    pub xpub: [u8; 78],
    /// Master fingerprint.
    pub fingerprint: [u8; 4],
    /// Identity public key.
    pub identity_pk: [u8; 33],
    /// Tier label, e.g. `T1-debug`.
    pub tier: String,
    /// R13 (F-2026-12-02-01): the owner key the enclave bound at `INIT` — the one it will verify every owner
    /// message against. SEC1 uncompressed P-256. The owner's tool compares it with the key IT holds.
    pub owner_pk: [u8; 65],
    /// R13 (F-2026-12-02-01): the recovery key the enclave encrypted the recovery blob to. The owner's tool
    /// compares it with the key IT sent; a host that substituted its own key at `INIT` is seen here.
    pub recovery_pk: [u8; 65],
    /// R14 (C-R13-4): the TPM anchor the wallet was born bound to and the counter value the enclave certified at
    /// `INIT` (`None` without a TPM). The owner's tool compares the identity with the one IT sent and the counter with
    /// its own attested read taken before (`CARD_ANCHOR_MISMATCH`, `GENESIS_COUNTER_BEHIND`).
    pub genesis: Option<(GenesisId, u64)>,
    /// REQ-r18: for a wallet born with a chain — K's public key and the chain's birth value, SHA-256(0³² ‖ r₀). The
    /// owner's tool computes the index Names from the key and the handle above, and checks its attested read of the
    /// index against them. `None` exactly when `genesis` names no chain.
    pub chain_birth: Option<([u8; 65], [u8; 32])>,
}

/// The most an encoded identity card may be: the fixed fields (32+1+78+4+33+65+65), the tier string with its length
/// prefix, the genesis option (1+65+34+1+4+8) and the chain's birth (1+65+32) — generous, so a v4 card always fits.
pub const MAX_CARD_BYTES: usize = 640;

/// Signature domain of the identity card. `v4` (REQ-r18): the card names the chain; `v3` (R14) named the genesis anchor; an older card does not
/// decode under this version — a new measurement is a new wallet, there is no v2 wallet to keep.
pub const IDENTITY_DOMAIN: &str = "tee-signer/identity/v4";

impl IdentityCard {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.fixed(&self.mrenclave)
            .u8(self.network)
            .fixed(&self.xpub)
            .fixed(&self.fingerprint)
            .fixed(&self.identity_pk)
            .str(&self.tier)
            .fixed(&self.owner_pk)
            .fixed(&self.recovery_pk)
            .option(self.genesis.as_ref(), |e, (g, c)| {
                g.enc(e);
                e.u64(*c);
            })
            .option(self.chain_birth.as_ref(), |e, (k, v)| {
                e.fixed(k).fixed(v);
            });
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let c = IdentityCard {
            mrenclave: d.fixed()?,
            network: d.u8()?,
            xpub: d.fixed()?,
            fingerprint: d.fixed()?,
            identity_pk: d.fixed()?,
            tier: d.str(32)?,
            owner_pk: d.fixed()?,
            recovery_pk: d.fixed()?,
            genesis: d.option(|d| Ok((GenesisId::dec(d)?, d.u64()?)))?,
            chain_birth: d.option(|d| Ok((d.fixed()?, d.fixed()?)))?,
        };
        d.finish()?;
        Ok(c)
    }
    /// The digest the identity key signs.
    pub fn digest(&self) -> [u8; 32] {
        crate::domain_digest(IDENTITY_DOMAIN, &self.encode())
    }
}

/// `STATUS` response — every field public. Between `INIT` and `INSTALL` (`installed == false`)
/// only the identity fields are meaningful; the rest are zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusResponse {
    /// A mandate is installed (the blob is a full one).
    pub installed: bool,
    /// Tier label.
    pub tier: String,
    /// MRENCLAVE.
    pub mrenclave: [u8; 32],
    /// Per-load random session id.
    pub session_id: [u8; 16],
    /// Network byte.
    pub network: u8,
    /// Account xpub.
    pub xpub: [u8; 78],
    /// Fingerprint.
    pub fingerprint: [u8; 4],
    /// Identity public key.
    pub identity_pk: [u8; 33],
    /// Owner nonce.
    pub nonce: u64,
    /// Receipt sequence.
    pub seq: u64,
    /// Frozen.
    pub frozen: bool,
    /// Armed.
    pub armed: bool,
    /// Chain frozen by a deep reorg.
    pub chain_frozen: bool,
    /// Best height (0 if none).
    pub best_height: u32,
    /// Best hash.
    pub best_hash: [u8; 32],
    /// Window start height.
    pub window_start: u32,
    /// Window outflow so far.
    pub window_outflow: u64,
    /// Window unlisted so far.
    pub window_unlisted: u64,
    /// Window fees so far.
    pub window_fees: u64,
    /// Installed mandate hash.
    pub mandate_hash: [u8; 32],
    /// Pending mandate hash and activation height.
    pub pending: Option<([u8; 32], u32)>,
    /// Pending owner rotation activation height.
    pub pending_owner: Option<u32>,
    /// Weak-clock label for this network (signet/regtest), empty on mainnet.
    pub clock_label: String,
    /// REQ-r7: this enclave load has been approved by the owner (volatile; false after every load).
    pub boot_armed: bool,
    /// REQ-r7: the challenge drawn at this load, which the owner's `Arm` must carry.
    pub boot_challenge: [u8; 32],
    /// REQ-r7: built with the `auto-arm` feature (the pause after a restart compiled OUT; its own MRENCLAVE).
    pub auto_arm: bool,
    /// REQ-r9: the state pins a TPM counter (an anchor is set).
    pub tpm_bound: bool,
    /// REQ-r9: the counter value this blob expects (0 when unbound). `STATUS` itself reads the blob
    /// without a proof, so this is *possibly stale* by design (§2.6): information, never a decision.
    pub tpm_expected: u64,
    /// REQ-r9: the last counter proof verified in this enclave load was fresh (volatile).
    pub tpm_last_fresh: bool,
    /// REQ-r18: the chain index this blob is bound to and the value it expects there (`None`: no chain — unbound,
    /// or the counter alone). Possibly stale, like `tpm_expected`: information, never a decision.
    pub tpm_chain: Option<(u32, [u8; 32])>,
    /// REQ-r12: the operation count (0 before install).
    pub ops: u64,
    /// REQ-r12 §2.8: `State::policy_digest()` of the loaded blob (zeros before install).
    pub policy_digest: [u8; 32],
    /// R13 (F-2026-12-02-01/04): the owner key the loaded blob holds (the envelope's before install).
    pub owner_pk: [u8; 65],
    /// R13: the recovery key the loaded blob holds.
    pub recovery_pk: [u8; 65],
    /// R13 (F-2026-12-02-04): the new owner key of the pending rotation, so the owner's tool can recompute
    /// `policy_digest` from attested fields alone.
    pub pending_owner_pk: Option<[u8; 65]>,
    /// REQ-r12 §2.8, R13 (F-2026-12-02-04): the identity key's signature over `attest_digest()` — the WHOLE
    /// response under `status-attest/v3`; the owner's tool decodes the attested bytes, verifies this, and reads
    /// nothing else (`STATUS_UNATTESTED` otherwise).
    pub attest_sig: [u8; 64],
}

impl StatusResponse {
    /// Every field but the signature, in canonical order — what the attestation signs.
    fn encode_body(&self) -> Enc {
        let mut e = Enc::new();
        e.bool(self.installed)
            .str(&self.tier)
            .fixed(&self.mrenclave)
            .fixed(&self.session_id)
            .u8(self.network)
            .fixed(&self.xpub)
            .fixed(&self.fingerprint)
            .fixed(&self.identity_pk)
            .u64(self.nonce)
            .u64(self.seq)
            .bool(self.frozen)
            .bool(self.armed)
            .bool(self.chain_frozen)
            .u32(self.best_height)
            .fixed(&self.best_hash)
            .u32(self.window_start)
            .u64(self.window_outflow)
            .u64(self.window_unlisted)
            .u64(self.window_fees)
            .fixed(&self.mandate_hash)
            .option(self.pending.as_ref(), |e, (h, a)| {
                e.fixed(h).u32(*a);
            })
            .option(self.pending_owner.as_ref(), |e, a| {
                e.u32(*a);
            })
            .str(&self.clock_label)
            .bool(self.boot_armed)
            .fixed(&self.boot_challenge)
            .bool(self.auto_arm)
            .bool(self.tpm_bound)
            .u64(self.tpm_expected)
            .bool(self.tpm_last_fresh)
            .option(self.tpm_chain.as_ref(), |e, (h, v)| {
                e.u32(*h).fixed(v);
            })
            .u64(self.ops)
            .fixed(&self.policy_digest)
            .fixed(&self.owner_pk)
            .fixed(&self.recovery_pk)
            .option(self.pending_owner_pk.as_ref(), |e, pk| {
                e.fixed(pk);
            });
        e
    }
    /// Canonical bytes: the body, then the signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = self.encode_body();
        e.fixed(&self.attest_sig);
        e.finish()
    }

    /// REQ-r12 §2.8 (C-R12-4), R13 (F-2026-12-02-04): the digest the enclave's identity key signs over a status —
    /// `domain_digest(STATUS_ATTEST_DOMAIN, every field but the signature)`. Before R13 the digest covered a
    /// subset and the displayed `mandate_hash`, `frozen` and `pending` were read unverified; now a status is one
    /// attested structure, and the owner's tool uses only what it decoded from the attested bytes.
    pub fn attest_digest(&self) -> [u8; 32] {
        crate::domain_digest(STATUS_ATTEST_DOMAIN, &self.encode_body().finish())
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = StatusResponse {
            installed: d.bool()?,
            tier: d.str(32)?,
            mrenclave: d.fixed()?,
            session_id: d.fixed()?,
            network: d.u8()?,
            xpub: d.fixed()?,
            fingerprint: d.fixed()?,
            identity_pk: d.fixed()?,
            nonce: d.u64()?,
            seq: d.u64()?,
            frozen: d.bool()?,
            armed: d.bool()?,
            chain_frozen: d.bool()?,
            best_height: d.u32()?,
            best_hash: d.fixed()?,
            window_start: d.u32()?,
            window_outflow: d.u64()?,
            window_unlisted: d.u64()?,
            window_fees: d.u64()?,
            mandate_hash: d.fixed()?,
            pending: d.option(|d| Ok((d.fixed()?, d.u32()?)))?,
            pending_owner: d.option(|d| d.u32())?,
            clock_label: d.str(128)?,
            boot_armed: d.bool()?,
            boot_challenge: d.fixed()?,
            auto_arm: d.bool()?,
            tpm_bound: d.bool()?,
            tpm_expected: d.u64()?,
            tpm_last_fresh: d.bool()?,
            tpm_chain: d.option(|d| Ok((d.u32()?, d.fixed()?)))?,
            ops: d.u64()?,
            policy_digest: d.fixed()?,
            owner_pk: d.fixed()?,
            recovery_pk: d.fixed()?,
            pending_owner_pk: d.option(|d| d.fixed())?,
            attest_sig: d.fixed()?,
        };
        d.finish()?;
        Ok(r)
    }
}

/// REQ-r12 §2.8, R13: the domain of the status attestation's signature (distinct from the receipt's and the
/// card's). `v2`: the signature covers the whole response (F-2026-12-02-04).
pub const STATUS_ATTEST_DOMAIN: &str = "tee-signer/status-attest/v3";

/// `POLICY` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyResponse {
    /// Installed mandate bytes.
    pub mandate: Vec<u8>,
    /// Its owner signature.
    pub sig: [u8; 64],
    /// Owner nonce.
    pub nonce: u64,
    /// Pending: mandate bytes, signature, nonce, activation height.
    pub pending: Option<(Vec<u8>, [u8; 64], u64, u32)>,
}

impl PolicyResponse {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.mandate).fixed(&self.sig).u64(self.nonce).option(self.pending.as_ref(), |e, (m, s, n, a)| {
            e.bytes(m).fixed(s).u64(*n).u32(*a);
        });
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = PolicyResponse {
            mandate: d.bytes(crate::update::MAX_MANDATE_BYTES)?,
            sig: d.fixed()?,
            nonce: d.u64()?,
            pending: d.option(|d| Ok((d.bytes(crate::update::MAX_MANDATE_BYTES)?, d.fixed()?, d.u64()?, d.u32()?)))?,
        };
        d.finish()?;
        Ok(r)
    }
}

/// The `REPORT` binding (REQ-r5 §3): `report_data = SHA-256(DOMAIN ‖ nonce ‖ card bytes) ‖ 0[32]`.
pub mod quote {
    /// Domain separator in front of the nonce and the card.
    pub const DOMAIN: &[u8] = b"tee-signer/quote/v1";
    /// `sgx_target_info_t` size.
    pub const TARGET_INFO_LEN: usize = 512;
    /// Verifier nonce size.
    pub const NONCE_LEN: usize = 32;
    /// `REPORT` input: target_info ‖ nonce.
    pub const INPUT_LEN: usize = TARGET_INFO_LEN + NONCE_LEN;
    /// `sgx_report_t` size.
    pub const REPORT_LEN: usize = 432;
    /// Offset of `report_data` inside `sgx_report_t` (after the 320-byte body prefix).
    pub const REPORT_DATA_OFFSET: usize = 320;
    /// The bytes the enclave hashes into `report_data[..32]`.
    pub fn preimage(nonce: &[u8; NONCE_LEN], card_bytes: &[u8]) -> alloc::vec::Vec<u8> {
        let mut v =
            alloc::vec::Vec::with_capacity(DOMAIN.len().saturating_add(NONCE_LEN).saturating_add(card_bytes.len()));
        v.extend_from_slice(DOMAIN);
        v.extend_from_slice(nonce);
        v.extend_from_slice(card_bytes);
        v
    }
}

/// Response to `REPORT`: the raw `sgx_report_t` and the identity card whose hash it binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportResponse {
    /// `sgx_report_t`, 432 bytes, targeted at the quoting enclave.
    pub report: [u8; quote::REPORT_LEN],
    /// The card (public) recomputed from the envelope for this call.
    pub card: IdentityCard,
}

impl ReportResponse {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.fixed(&self.report).bytes(&self.card.encode());
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let report = d.fixed()?;
        let card = IdentityCard::decode(&d.bytes(MAX_CARD_BYTES)?)?;
        d.finish()?;
        Ok(ReportResponse { report, card })
    }
}

/// A request that carries the sealed blob and one more byte string (message, headers, PSBT…).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedWith {
    /// The sealed blob.
    pub sealed: Vec<u8>,
    /// The operation's bytes.
    pub data: Vec<u8>,
    /// A second optional byte string (the witness token for `JUDGE`).
    pub extra: Option<Vec<u8>>,
}

impl SealedWith {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.sealed).bytes(&self.data).option(self.extra.as_ref(), |e, x| {
            e.bytes(x);
        });
        e.finish()
    }
    /// Strict decode with a bound on `data`.
    pub fn decode(b: &[u8], max_data: usize) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = SealedWith {
            sealed: d.bytes(limits::MAX_SEALED)?,
            data: d.bytes(max_data)?,
            extra: d.option(|d| d.bytes(limits::MAX_MESSAGE))?,
        };
        d.finish()?;
        Ok(r)
    }
}

/// `JUDGE` success payload: the charged sealed blob and the summary fields a receipt will carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JudgeResponse {
    /// Charged sealed blob — persist before `SIGN`.
    pub sealed: Vec<u8>,
    /// Receipt preview (`receipt::Receipt` canonical bytes, unsigned).
    pub receipt: Vec<u8>,
}

impl JudgeResponse {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.sealed).bytes(&self.receipt);
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = JudgeResponse { sealed: d.bytes(limits::MAX_SEALED)?, receipt: d.bytes(limits::MAX_SMALL)? };
        d.finish()?;
        Ok(r)
    }
}

/// `SIGN` success payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignResponse {
    /// The PSBT with the enclave's partial signatures.
    pub psbt: Vec<u8>,
    /// Receipt canonical bytes.
    pub receipt: Vec<u8>,
    /// Identity signature over the receipt digest (compact).
    pub receipt_sig: [u8; 64],
    /// Session id of the signing enclave load.
    pub session_id: [u8; 16],
}

impl SignResponse {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.psbt).bytes(&self.receipt).fixed(&self.receipt_sig).fixed(&self.session_id);
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = SignResponse {
            psbt: d.bytes(limits::MAX_PSBT)?,
            receipt: d.bytes(limits::MAX_SMALL)?,
            receipt_sig: d.fixed()?,
            session_id: d.fixed()?,
        };
        d.finish()?;
        Ok(r)
    }
}

/// `HEADERS` success payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadersResponse {
    /// Sealed blob (chain view advanced, or frozen). Empty when the batch changed nothing (R17): the blob the host
    /// holds stays the current one.
    pub sealed: Vec<u8>,
    /// Headers newly on the main chain.
    pub accepted: u32,
    /// Best height after.
    pub best_height: u32,
}

impl HeadersResponse {
    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.bytes(&self.sealed).u32(self.accepted).u32(self.best_height);
        e.finish()
    }
    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(b);
        let r = HeadersResponse { sealed: d.bytes(limits::MAX_SEALED)?, accepted: d.u32()?, best_height: d.u32()? };
        d.finish()?;
        Ok(r)
    }
}
