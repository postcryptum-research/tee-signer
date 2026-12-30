//! The operations behind `rcore_call` (`docs/ENCLAVE.md §3`). Each takes untrusted bytes, opens
//! the sealed blob (if any), calls `signer-core`, and seals the result. Nothing here decides
//! policy; it marshals.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv, Xpub};
use bitcoin::secp256k1::{All, Secp256k1, SecretKey};
use zeroize::Zeroize;

use signer_core::classify::classify;
use signer_core::headers::apply_headers;
use signer_core::judge::{judge, liveness_gate, Verdict};
use signer_core::mandate::{AccountPath, Mandate, Network, ScriptType, WalletSpec};
use signer_core::proto::{self, op, IdentityCard, Response};
use signer_core::reason::{Reason, Refusal};
use signer_core::receipt::Receipt;
use signer_core::sign::{erase_xpriv, sign_digest_secp, sign_own_inputs};
use signer_core::state::State;
use signer_core::update::{parse_p256_pubkey, Message};
use signer_core::wallet::Account;

use crate::envelope::{Envelope, LastJudged};
use crate::{recovery, session, sgx};
use signer_core::bip39;

fn refuse(r: Refusal) -> Response {
    Response::refuse(r.0.iter().map(|x| x.code().to_string()).collect(), Vec::new())
}

fn refuse_with(r: Refusal, payload: Vec<u8>) -> Response {
    Response::refuse(r.0.iter().map(|x| x.code().to_string()).collect(), payload)
}

fn refuse_code(code: &str) -> Response {
    Response::refuse(alloc::vec![code.to_string()], Vec::new())
}

/// A secp256k1 context randomized from the hardware source at every entry (C-R10c).
fn secp() -> Secp256k1<All> {
    let mut s = Secp256k1::new();
    let mut seed = [0u8; 32];
    sgx::read_rand(&mut seed);
    s.seeded_randomize(&seed);
    seed.zeroize();
    s
}

fn network_from(b: u8) -> Option<Network> {
    match b {
        0 => Some(Network::Mainnet),
        1 => Some(Network::Testnet4),
        2 => Some(Network::Signet),
        3 => Some(Network::Regtest),
        _ => None,
    }
}

/// Everything the wallet side needs, derived from the seed for the duration of one call.
struct Keys {
    account_xpriv: Xpriv,
    account: Account,
    xpub: [u8; 78],
    fingerprint: [u8; 4],
}

impl Drop for Keys {
    fn drop(&mut self) {
        // L-05 (R13): erase the secret IN PLACE. `secret_bytes()` returns a copy — zeroising that copy, as the code
        // did before R13, left the account key's scalar and chain code in the enclave heap until the allocator
        // happened to reuse them.
        erase_xpriv(&mut self.account_xpriv);
    }
}

fn derive_keys(secp: &Secp256k1<All>, network: Network, seed: &[u8; 32]) -> Option<Keys> {
    // L-05 (R13): every intermediate secret is erased in place before it leaves scope — the mnemonic string, the
    // 64-byte BIP39 seed, the master key's scalar and chain code; only the account key survives, inside `Keys`
    let mut m = bip39::mnemonic(seed);
    let mut seed64 = bip39::seed(&m);
    m.zeroize();
    let master = Xpriv::new_master(network.to_bitcoin(), &seed64).ok();
    seed64.zeroize();
    let mut master = master?;
    let path = DerivationPath::from(alloc::vec![
        ChildNumber::from_hardened_idx(84).ok()?,
        ChildNumber::from_hardened_idx(network.coin_type()).ok()?,
        ChildNumber::from_hardened_idx(0).ok()?,
    ]);
    let derived = master.derive_priv(secp, &path).ok();
    let mut fingerprint = [0u8; 4];
    fingerprint.copy_from_slice(master.fingerprint(secp).as_bytes());
    erase_xpriv(&mut master);
    let account_xpriv = derived?;
    let xpub_obj = Xpub::from_priv(secp, &account_xpriv);
    let xpub = xpub_obj.encode();
    let account = Account {
        fingerprint,
        path: AccountPath { purpose: 84, coin: network.coin_type(), account: 0 },
        xpub: xpub_obj,
    };
    Some(Keys { account_xpriv, account, xpub, fingerprint })
}

fn identity_pk(secp: &Secp256k1<All>, sk: &[u8; 32]) -> Option<[u8; 33]> {
    let mut k = SecretKey::from_slice(sk).ok()?;
    let pk = k.public_key(secp).serialize();
    k.non_secure_erase(); // REQ-r17 §6: no copy of the identity key outlives its use
    Some(pk)
}

/// Sign `digest` with the identity key and erase the key object built for it (REQ-r17 §6): the one place the
/// identity key signs — the card, the status attestation, the receipt.
fn identity_sign(secp: &Secp256k1<All>, sk: &[u8; 32], digest: &[u8; 32]) -> Option<[u8; 64]> {
    let mut k = SecretKey::from_slice(sk).ok()?;
    let sig = sign_digest_secp(secp, &k, digest);
    k.non_secure_erase();
    Some(sig)
}

/// The tier as the card and STATUS carry it; an `auto-arm` build says so in the label itself,
/// so the fact travels with the measurement into every attestation (C-R7-7).
fn tier_label() -> String {
    #[cfg(feature = "auto-arm")]
    {
        alloc::format!("{}/AUTO_ARM", sgx::tier())
    }
    #[cfg(not(feature = "auto-arm"))]
    {
        sgx::tier().to_string()
    }
}

fn clock_label(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "",
        Network::Testnet4 => "testnet4: min-difficulty blocks allowed; the block clock is weaker than mainnet",
        Network::Signet => {
            "signet: proof-of-work is cheap; the block clock is a correctness device here, not a security one"
        }
        Network::Regtest => "regtest: no proof of work; windows and timelocks are not a defence",
    }
}

/// Dispatch one operation.
pub fn dispatch(op_code: u32, input: &[u8]) -> Response {
    let r = dispatch_op(op_code, input);
    // REQ-r18: the session nonce serves the ONE call it was deposited for. Whatever that call did — sealed, refused,
    // only reported — the nonce is gone after it; the three deposits that precede a call leave it.
    if !matches!(op_code, op::CHAIN_NONCE | op::TPM_NONCE | op::TPM_PROOF) {
        session::chain_nonce_clear();
    }
    r
}

fn dispatch_op(op_code: u32, input: &[u8]) -> Response {
    match op_code {
        op::INIT => init(input),
        op::INSTALL => install(input),
        op::STATUS => status(input),
        op::POLICY => policy(input),
        op::APPLY_MESSAGE => apply_message(input),
        op::FREEZE => freeze(input),
        op::HEADERS => headers(input),
        op::JUDGE => judge_op(input),
        op::SIGN => sign_op(input),
        op::REPORT => report(input),
        op::TPM_NONCE => tpm_nonce(),
        op::TPM_PROOF => tpm_proof(input),
        op::CHAIN_NONCE => chain_nonce(input),
        op::CHAIN_AUTH => chain_auth(),
        #[cfg(feature = "test-init")]
        op::TEST_INIT => test_init(input),
        #[cfg(feature = "test-init")]
        op::TEST_RESET_SESSION => {
            session::reset();
            Response::ok(Vec::new())
        }
        _ => refuse_code("UNKNOWN_OP"),
    }
}

/// The one door every op's sealed blob passes. R11 (C-EXT1-3): the bounds of a sealed state are trusted because
/// INSTALL and APPLY_MESSAGE validated them at the write site and the seal preserved them; the re-check here
/// makes that invariant explicit where a reader looks for it, and under `nosgx` (a container without a MAC)
/// it is the guard. It runs before any gate reads a bound and before `open_full_fresh` takes the single-use
/// counter proof — an invalid state refuses `STATE_INVALID` with the proof left unconsumed.
fn open(sealed: &[u8]) -> Result<Envelope, Response> {
    let env = Envelope::unseal(sealed).ok_or_else(|| refuse(Reason::StateUnsealable.into()))?;
    if let Some(state) = env.state.as_ref() {
        if state.mandate.validate().is_err() {
            return Err(refuse(Reason::StateInvalid.into()));
        }
    }
    Ok(env)
}

/// REQ-r9 (C-R9-C): how each op treats the blob it reads. `Fresh` ops change state or sign and
/// must see a fresh counter proof when the state is TPM-bound; `Stale` ops only report and are
/// labeled possibly-stale (REQ-r9 §2.6); `NoBlob` ops read no sealed state. Every op code in
/// `proto::op` is classified here — the test `freshness_table_is_complete` refuses a new op that is
/// not — and the handlers call the helper of their class.
#[allow(dead_code)] // the table is the reviewable classification and the test gate's input
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    /// Verifies the proof (`open_full_fresh`).
    Fresh,
    /// Reads without a proof, information only (`open` / `open_full_stale`).
    Stale,
    /// No sealed state is read.
    NoBlob,
}

/// The classification of every op (C-R9-C).
#[allow(dead_code)]
pub const FRESHNESS: &[(u32, Freshness)] = &[
    // INIT reads no blob; with a genesis anchor (R14) it consumes a proof of the named TPM, verified without an
    // expectation (there is none yet) — `genesis_at_init`
    (op::INIT, Freshness::NoBlob),
    (op::INSTALL, Freshness::Fresh),
    (op::STATUS, Freshness::Stale),
    (op::POLICY, Freshness::Stale),
    // APPLY_MESSAGE: Fresh for every message; `Anchor`, the attended override, opens the blob stale and
    // verifies the deposited proof itself against the SEALED TPM identity (REQ-r9a, see apply_message)
    (op::APPLY_MESSAGE, Freshness::Fresh),
    (op::FREEZE, Freshness::Fresh),
    (op::HEADERS, Freshness::Fresh),
    (op::JUDGE, Freshness::Fresh),
    (op::SIGN, Freshness::Fresh),
    (op::REPORT, Freshness::Stale),
    (op::TPM_NONCE, Freshness::NoBlob),
    (op::TPM_PROOF, Freshness::NoBlob),
    // REQ-r18: the session nonce in, the authorisation of the last seal out; neither reads a blob
    (op::CHAIN_NONCE, Freshness::NoBlob),
    (op::CHAIN_AUTH, Freshness::NoBlob),
    (op::TEST_INIT, Freshness::NoBlob),
    (op::TEST_RESET_SESSION, Freshness::NoBlob),
];

/// REQ-r12 §2.1: which sealing ops advance the operation count. Every op that seals a new blob is listed;
/// `HEADERS` is the one that does not (the chain view only; it seals at every block and converges on the
/// real tip). The flag is passed to `seal_or` by each op; the test `ops_table_is_complete` and the replay
/// test's differential invariant (`child.ops == parent.ops + [child differs outside {chain, tpm.expected}]`)
/// keep the table, the call sites and the states in agreement.
#[allow(dead_code)]
pub const OPS_ADVANCES: &[(u32, bool)] = &[
    (op::INIT, false), // the keys-only blob carries no State; the count starts at INSTALL (`ops = 1`)
    (op::INSTALL, true),
    (op::APPLY_MESSAGE, true),
    (op::FREEZE, true),
    (op::HEADERS, false),
    (op::JUDGE, true),
];

/// A full blob for an op that only reports (REQ-r9 §2.6): no counter proof, possibly stale.
fn open_full_stale(sealed: &[u8]) -> Result<(Envelope, State), Response> {
    let env = open(sealed)?;
    let state = env.state.clone().ok_or_else(|| refuse(Reason::StateUnsealable.into()))?;
    genesis_matches(&env, &state)?;
    Ok((env, state))
}

/// R14, C-R14-1: a wallet born bound stays bound to the TPM it was born to. The envelope's genesis identity and the
/// state's anchor are co-sealed under one MAC, so a host cannot pair them differently; this re-check on every open
/// and every seal asserts the invariant against an internal drift (a copy bug at `INSTALL`, a later re-pin to
/// another identity). A born-bound state without an anchor is the same drift. `ANCHOR_TPM_MISMATCH`.
fn genesis_matches(env: &Envelope, state: &State) -> Result<(), Response> {
    let Some(g) = env.genesis() else { return Ok(()) };
    match state.tpm.as_ref() {
        Some(t) if t.identity_digest() == g.identity_digest() => Ok(()),
        _ => Err(refuse(Reason::AnchorTpmMismatch.into())),
    }
}

/// R14: what `INIT`, `TEST_INIT` and `INSTALL` take at entry — the live nonce and the proof deposited for it, consumed
/// whatever follows (REQ-r9 Q5), so a refused call leaves nothing a second attempt could reuse.
type Deposited = Option<([u8; 32], Vec<u8>)>;

/// R14: verify the deposited proof against `ak_pk`/`nv_name`; with `expected`, the certified counter must equal it
/// (`STATE_STALE` otherwise). `tpm_last_fresh` reports this call's verdict; a verified proof marks the load as
/// working on an anchored lineage (R13 rules 3/4).
///
/// REQ-r18 (RESP-r18 c1, c6): `chain` is the binding's chain — its handle, K's policy and the value expected there.
/// The chain's attestation is read from the same deposit, over the same nonce, and must equal that value
/// (`STATE_STALE` otherwise); without a chain the deposit must carry none.
fn verify_deposited(
    deposited: Deposited,
    ak_pk: &[u8; 65],
    nv_name: &[u8; 34],
    expected: Option<u64>,
    chain: Option<(u32, [u8; 32], [u8; 32])>,
) -> Result<u64, Reason> {
    let r = (|| {
        let (nonce, bytes) = deposited.ok_or(Reason::TpmRequired)?;
        let proof = proto::TpmProof::decode(&bytes).map_err(|_| Reason::TpmParse)?;
        let (live, value) = signer_core::tpm_chain::certified_pair(
            &proof,
            ak_pk,
            nv_name,
            chain.as_ref().map(|(handle, policy, _)| (*handle, policy)),
            &nonce,
        )?;
        if expected.is_some_and(|e| e != live) || value != chain.map(|(_, _, v)| v) {
            return Err(Reason::StateStale);
        }
        Ok(live)
    })();
    session::tpm_set_last_fresh(r.is_ok());
    if r.is_ok() {
        session::note_anchored();
    }
    r
}

/// R14 (C-R13-4): the genesis anchor of an `INIT` (or `TEST_INIT`). Any deposited proof is consumed first, whatever
/// follows. Without a named TPM: `None`, the T1 path. With one: the identity must be well formed
/// (`INIT_ANCHOR_INVALID`), a proof must be there (`TPM_REQUIRED`) and verify over the live nonce; the counter it
/// certifies is the birth counter — the only counter taken without a sealed expectation, checked by the owner's
/// tool against its own attested read (`GENESIS_COUNTER_BEHIND`; RESP-r14 Q2: no floor in the host-relayed request).
fn genesis_at_init(
    g: Option<&proto::GenesisId>,
    deposited: Deposited,
) -> Result<Option<signer_core::tpm_attest::TpmAnchor>, Reason> {
    let Some(g) = g else { return Ok(None) };
    // REQ-r18: a named chain is recorded by its handle; its birth value is filled in by `build_init`, which holds
    // the seed and so K. The index does not exist yet (its policy names K), so nothing of it is proven here.
    let chain = g.chain.map(|handle| signer_core::tpm_attest::ChainAnchor { handle, value: [0; 32] });
    let anchor = signer_core::tpm_attest::TpmAnchor { ak_pk: g.ak_pk, nv_name: g.nv_name, expected: 0, chain };
    if !anchor.well_formed() {
        session::tpm_set_last_fresh(false);
        return Err(Reason::InitAnchorInvalid);
    }
    let born = verify_deposited(deposited, &g.ak_pk, &g.nv_name, None, None)?;
    Ok(Some(signer_core::tpm_attest::TpmAnchor { expected: born, ..anchor }))
}

/// R13 rule 1 / R14 / REQ-r23 A: the identity a keys-only blob is armed under — the same as that of the state
/// `INSTALL` makes of it (its enclave id, and its genesis anchor or none).
fn genesis_id(env: &Envelope, identity_pk: &[u8; 33]) -> [u8; 32] {
    arm_identity(&signer_core::sha256(identity_pk), env.genesis())
}

/// A full blob for an op that changes state or signs (REQ-r9 §2): when the state is TPM-bound the
/// host must have deposited, for the nonce this enclave issued, a `TPM2_NV_Certify` proof that the
/// live counter equals the value this very blob expects. Nonce and proof are consumed whatever the
/// verdict (single-use). A fresh proof also arms this load (auto-arm on `counter == expected`,
/// RESP-r9 Q4): the counter has proven the blob is the latest, which is what the owner's `Arm`
/// would attest.
fn open_full_fresh(sealed: &[u8]) -> Result<(Envelope, State), Response> {
    let (env, state) = open_full_stale(sealed)?;
    let Some(anchor) = state.tpm.as_ref() else {
        // R13 rule 4 (F-2026-12-02-02): once this load has verified a proof of an anchored lineage, a blob
        // WITHOUT an anchor is not a blob of this wallet's lineage — it is refused like a missing proof, never
        // waved through for having nothing to prove
        if session::anchored_seen() {
            session::tpm_set_last_fresh(false);
            return Err(refuse(Reason::TpmRequired.into()));
        }
        return Ok((env, state));
    };
    let Some((nonce, bytes)) = session::tpm_proof_take() else {
        session::tpm_set_last_fresh(false);
        return Err(refuse(Reason::TpmRequired.into()));
    };
    let Ok(proof) = proto::TpmProof::decode(&bytes) else {
        session::tpm_set_last_fresh(false);
        return Err(refuse(Reason::TpmParse.into()));
    };
    // REQ-r18 (c1): the counter AND, with a chain, the chain — one deposit, one nonce, both or refused
    let k_policy = match anchor.chain.as_ref() {
        None => None,
        Some(_) => match signer_core::tpm_chain::ChainKey::derive(&env.seed) {
            Some(k) => Some(k.policy()),
            None => {
                session::tpm_set_last_fresh(false);
                return Err(refuse_code("KEY_DERIVATION"));
            }
        },
    };
    match signer_core::tpm_chain::verify_bound(&proof, anchor, k_policy.as_ref(), &nonce) {
        Ok(()) => {
            session::tpm_set_last_fresh(true);
            session::note_anchored();
            // R13 rule 1: the arm the fresh proof grants is bound to THIS blob — its count and its anchor
            session::arm_at(state.ops, &anchor_id(&state));
        }
        Err(r) => {
            session::tpm_set_last_fresh(false);
            return Err(refuse(r.into()));
        }
    }
    Ok((env, state))
}

/// REQ-r18: an operation that will seal a state with a chain refuses at its door when no session nonce was
/// deposited for it (`TPM_NONCE`) — before it judges, charges or raises any mark of this load. `seal_or` checks
/// again when it takes the nonce; this is the early refusal that leaves the load as it was.
fn session_nonce_ready(chain: bool) -> Result<(), Response> {
    if chain && !session::chain_nonce_live() {
        session::tpm_set_last_fresh(false);
        return Err(refuse(Reason::TpmNonce.into()));
    }
    Ok(())
}

/// `open_full_fresh` for an operation that seals: with the early refusal of `session_nonce_ready`.
fn open_full_fresh_to_seal(sealed: &[u8]) -> Result<(Envelope, State), Response> {
    let (env, state) = open_full_fresh(sealed)?;
    session_nonce_ready(state.chain_handle().is_some())?;
    Ok((env, state))
}

/// The domain tag of the arm identity (REQ-r23 A1): the digest is used for nothing else.
const ARM_ID_TAG: &[u8; 20] = b"tee-signer/arm-id/v1";

/// R13 rule 1, REQ-r23 A (issue #166): the identity an approval of this load is granted for and checked against —
/// the WALLET (its enclave id) and its TPM (32 zero bytes without one). Without the wallet in it every state
/// without a TPM had one identity, and an `INIT` of any wallet, or an `Arm` by any wallet's owner, armed them all.
fn arm_identity(enclave_id: &[u8; 32], tpm: Option<&signer_core::tpm_attest::TpmAnchor>) -> [u8; 32] {
    let mut b = [0u8; 84];
    let (tag, rest) = b.split_at_mut(ARM_ID_TAG.len());
    tag.copy_from_slice(ARM_ID_TAG);
    let (id, anchor) = rest.split_at_mut(32);
    id.copy_from_slice(enclave_id);
    anchor.copy_from_slice(&tpm.map(|t| t.identity_digest()).unwrap_or([0; 32]));
    signer_core::sha256(&b)
}

/// The arm identity of an installed state.
fn anchor_id(s: &State) -> [u8; 32] {
    arm_identity(&s.enclave_id, s.tpm.as_ref())
}

/// REQ-r9a: the counter an `Anchor` pins — read from the proof the host deposited for THIS call,
/// verified against the identity the SEALED state names (the message's only on the first, binding
/// anchor), over the live nonce. Nonce and proof are consumed whatever the verdict (REQ-r9 Q5), so
/// a refused Anchor leaves nothing a second attempt could reuse. No proof → `TPM_REQUIRED`: there
/// is no path on which the message's static counter is trusted (C4).
/// Every refusing path, the proof-less one included, leaves `tpm_last_fresh` false, so a `STATUS` read
/// right after a refused Anchor reports this call's verdict, not the previous op's (auditor's note at the
/// IMPL-PASS, 2026-11-19; the flag is diagnostic — no decision reads it).
///
/// REQ-r18: for a state with a chain the same deposit must carry the chain's attestation, and its value is
/// returned beside the counter — the state will expect it (REQ-r18a §3b: an `Anchor` never starts a chain; an
/// unwritten index cannot be attested and so cannot be anchored).
fn anchor_live(
    env: &Envelope,
    s: &State,
    msg: &Message,
) -> Result<(u64, Option<[u8; 32]>), signer_core::reason::Refusal> {
    let Some((nonce, bytes)) = session::tpm_proof_take() else {
        session::tpm_set_last_fresh(false);
        return Err(Reason::TpmRequired.into());
    };
    let (ak_pk, nv_name) = match s.anchor_identity(msg) {
        Ok(identity) => identity,
        Err(r) => {
            session::tpm_set_last_fresh(false);
            return Err(r);
        }
    };
    // a malformed identity (not a P-256 point, not a SHA-256 Name) is a structural refusal, judged
    // before any proof is read against it — the same POLICY_INVALID the core gives in apply_anchor
    if !(signer_core::tpm_attest::TpmAnchor { ak_pk, nv_name, expected: 0, chain: None }).well_formed() {
        session::tpm_set_last_fresh(false);
        return Err(Reason::PolicyInvalid.into());
    }
    let Ok(proof) = proto::TpmProof::decode(&bytes) else {
        session::tpm_set_last_fresh(false);
        return Err(Reason::TpmParse.into());
    };
    let k_policy = match s.chain_handle() {
        None => None,
        Some(handle) => match signer_core::tpm_chain::ChainKey::derive(&env.seed) {
            Some(k) => Some((handle, k.policy())),
            None => {
                session::tpm_set_last_fresh(false);
                return Err(Reason::TpmRequired.into());
            }
        },
    };
    let chain = k_policy.as_ref().map(|(handle, policy)| (*handle, policy));
    match signer_core::tpm_chain::certified_pair(&proof, &ak_pk, &nv_name, chain, &nonce) {
        Ok(live) => {
            session::tpm_set_last_fresh(true);
            session::note_anchored(); // R13 rules 3/4: this load has worked on an anchored lineage
            Ok(live)
        }
        Err(r) => {
            session::tpm_set_last_fresh(false);
            Err(r.into())
        }
    }
}

/// The one seal helper (C-R9-B, REQ-r12): every blob this enclave seals goes through here. A TPM-bound
/// state leaves with `expected + 1` — the host increments the counter after persisting the blob — and,
/// when `advance_ops` (every op but `HEADERS`, `OPS_ADVANCES`), the operation count moves by one, here
/// and nowhere else. A count that cannot advance refuses the seal (`OVERFLOW`): never wrapped, never
/// saturated. **Any new sealing op must route through here and be added to `OPS_ADVANCES`** (RESP-r12 note b):
/// the table and `ops_table_is_complete` are the record of the rule, the single call site is the guarantee.
fn seal_or(env: &mut Envelope, advance_ops: bool) -> Result<Vec<u8>, Response> {
    if let Some(s) = env.state.as_ref() {
        genesis_matches(env, s)?; // C-R14-1 at the write site: a mismatched pair is never sealed
    }
    // REQ-r18: a state with a chain leaves expecting SHA-256(value ‖ r) for a fresh r, and this seal signs the one
    // extend that takes the index there — over the nonce of the policy session the host deposited for this call
    // (`TPM_NONCE` without one: nothing is signed, nothing is sealed). One seal, one r (RESP-r18 c5). The
    // authorisation is over the WRITTEN Name: the first extend of an index is `INIT`'s alone (`build_init`).
    let mut auth = None;
    if let Some(c) = env.state.as_ref().and_then(|s| s.tpm.as_ref()).and_then(|t| t.chain.as_ref()) {
        let Some(nonce) = session::chain_nonce_take() else { return Err(refuse(Reason::TpmNonce.into())) };
        let Some(k) = signer_core::tpm_chain::ChainKey::derive(&env.seed) else {
            return Err(refuse_code("KEY_DERIVATION"));
        };
        let mut r = [0u8; 32];
        sgx::read_rand(&mut r);
        let Some(a) = signer_core::tpm_chain::authorise_extend(&k, c.handle, &nonce, &c.value, &r) else {
            return Err(refuse(Reason::TpmNonce.into()));
        };
        auth = Some((a, k.public()));
    }
    if let Some(s) = env.state.as_mut() {
        if advance_ops && s.bump_ops().is_none() {
            return Err(refuse(Reason::Overflow.into()));
        }
        if s.bump_tpm(auth.as_ref().map(|(a, _)| a.child)).is_none() {
            return Err(refuse(Reason::Overflow.into())); // REQ-r17 §6: never saturated
        }
        // R13 rule 2: the operation mark follows every blob this load seals (HEADERS included — same count, but
        // a fresh load's mark rises to it), so an older blob is STATE_ROLLBACK from here on
        session::raise_ops(s.ops, s.nonce);
    }
    let sealed = env.seal().ok_or_else(|| refuse_code("SEAL_FAILED"))?;
    session::note_sealed(&sealed, None);
    if let Some((a, k_pk)) = auth.as_ref() {
        keep_chain_auth(a, k_pk); // only for a blob that was sealed
    }
    Ok(sealed)
}

/// REQ-r18: the authorisation of the blob just sealed, kept for the host's one `CHAIN_AUTH`.
fn keep_chain_auth(a: &signer_core::tpm_chain::ExtendAuth, k_pk: &[u8; 65]) {
    let mut b = [0u8; session::CHAIN_AUTH_LEN];
    b[..32].copy_from_slice(&a.r);
    b[32..96].copy_from_slice(&a.sig);
    b[96..].copy_from_slice(k_pk);
    session::chain_auth_store(&b);
}

/// REQ-r18: deposit the nonce of the TPM policy session the host opened for the next sealing call.
fn chain_nonce(input: &[u8]) -> Response {
    if !session::chain_nonce_store(input) {
        return refuse(Reason::TpmNonce.into());
    }
    Response::ok(Vec::new())
}

/// REQ-r18: the authorisation of the last seal of this load, once (`TPM_REQUIRED` when there is none).
fn chain_auth() -> Response {
    let Some(b) = session::chain_auth_take() else { return refuse(Reason::TpmRequired.into()) };
    let (mut r, mut sig, mut k_pk) = ([0u8; 32], [0u8; 64], [0u8; 65]);
    r.copy_from_slice(&b[..32]);
    sig.copy_from_slice(&b[32..96]);
    k_pk.copy_from_slice(&b[96..]);
    Response::ok(proto::ChainAuth { r, sig, k_pk }.encode())
}

/// REQ-r9: issue the nonce for the next blob-reading call.
fn tpm_nonce() -> Response {
    Response::ok(session::tpm_nonce_issue().to_vec())
}

/// REQ-r9: deposit the proof for the live nonce (verified by the next `Fresh` op, not here).
fn tpm_proof(input: &[u8]) -> Response {
    if proto::TpmProof::decode(input).is_err() {
        return refuse(Reason::TpmParse.into());
    }
    if !session::tpm_proof_store(input) {
        return refuse(Reason::TpmNonce.into());
    }
    Response::ok(Vec::new())
}

fn init(input: &[u8]) -> Response {
    let deposited = session::tpm_proof_take(); // R14: consumed whatever follows
    let req = match proto::InitRequest::decode(input) {
        Ok(r) => r,
        Err(_) => return refuse(Reason::PolicyInvalid.into()),
    };
    let Some(network) = network_from(req.network) else { return refuse(Reason::PolicyNetwork.into()) };
    if parse_p256_pubkey(&req.owner_pk).is_none()
        || parse_p256_pubkey(&req.recovery_pk).is_none()
        || req.owner_pk == req.recovery_pk
    {
        return refuse(Reason::PolicyInvalid.into());
    }
    let genesis = match genesis_at_init(req.genesis.as_ref(), deposited) {
        Ok(g) => g,
        Err(r) => return refuse(r.into()),
    };
    let secp = secp();
    let mut seed = [0u8; 32];
    sgx::read_rand(&mut seed);
    let mut identity_sk = [0u8; 32];
    loop {
        sgx::read_rand(&mut identity_sk);
        if SecretKey::from_slice(&identity_sk).is_ok() {
            break;
        }
    }
    let Some(idpk) = identity_pk(&secp, &identity_sk) else { return refuse_code("KEY_DERIVATION") };
    let arm_id = arm_identity(&signer_core::sha256(&idpk), genesis.as_ref());
    let r = build_init(secp, network, seed, identity_sk, req.owner_pk, req.recovery_pk, genesis, None);
    if r.ok {
        // init is an attended owner operation on a fresh enclave: the process it runs in is armed — for the
        // keys-only blob of THIS wallet (count 0, its enclave id, its genesis anchor or none) and what follows it
        // (R13 rule 1; REQ-r23 A: no other wallet's blob is armed by it)
        session::arm_at(0, &arm_id);
    }
    r
}

#[allow(clippy::too_many_arguments)]
fn build_init(
    secp: Secp256k1<All>,
    network: Network,
    mut seed: [u8; 32],
    mut identity_sk: [u8; 32],
    owner_pk: [u8; 65],
    recovery_pk: [u8; 65],
    mut genesis: Option<signer_core::tpm_attest::TpmAnchor>,
    state: Option<State>,
) -> Response {
    let Some(keys) = derive_keys(&secp, network, &seed) else {
        seed.zeroize();
        identity_sk.zeroize();
        return refuse_code("KEY_DERIVATION");
    };
    // REQ-r18 (REQ-r18a §3b, RESP-r18 c2): THE one place a signature over the UNWRITTEN Name is made. `INIT` draws
    // the seed, so K: one first-extend authorisation per K, by construction. The keys-only blob records the value
    // the index holds after it; `INSTALL` opens on that value and no other. The test `the_first_extend_has_one_site`
    // holds the count of callers at one.
    let mut first = None;
    if let Some(c) = genesis.as_mut().and_then(|g| g.chain.as_mut()) {
        // a test build's full state cannot be born with a chain: its seal would need a second authorisation
        let nonce = if state.is_some() { None } else { session::chain_nonce_take() };
        let k = signer_core::tpm_chain::ChainKey::derive(&seed);
        let mut r0 = [0u8; 32];
        sgx::read_rand(&mut r0);
        let a = match (nonce, k.as_ref()) {
            (Some(n), Some(k)) => signer_core::tpm_chain::authorise_first_extend_at_init(k, c.handle, &n, &r0),
            _ => None,
        };
        let (Some(a), Some(k)) = (a, k) else {
            seed.zeroize();
            identity_sk.zeroize();
            return refuse(Reason::TpmNonce.into());
        };
        c.value = a.child;
        first = Some((a, k.public()));
    }
    let Some(idpk) = identity_pk(&secp, &identity_sk) else { return refuse_code("KEY_DERIVATION") };
    let Some(blob) = recovery::encrypt(&recovery_pk, &keys.fingerprint, &keys.xpub, &seed) else {
        seed.zeroize();
        identity_sk.zeroize();
        return refuse_code("RECOVERY_BLOB");
    };
    // from here the envelope owns the secrets (its Drop erases them on every return below)
    let mut env = Envelope::born(network as u8, seed, identity_sk, owner_pk, recovery_pk, genesis, state);
    // R13 (F-2026-12-02-01): the card names the keys this enclave actually bound — from the request IT processed.
    // REQ-r19 B: built from the envelope by the one function `REPORT` uses, so the card `INIT` signs and the card a
    // quote covers are the same bytes by construction.
    let Some(card) = card_of(&env, &keys, &idpk) else { return refuse_code("KEY_DERIVATION") };
    let Some(card_sig) = identity_sign(&secp, &env.identity_sk, &card.digest()) else {
        return refuse_code("KEY_DERIVATION");
    };
    let sealed = match seal_or(&mut env, false) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some((a, k_pk)) = first.as_ref() {
        keep_chain_auth(a, k_pk);
    }
    let resp = proto::InitResponse {
        sealed,
        xpub: keys.xpub,
        fingerprint: keys.fingerprint,
        identity_pk: idpk,
        card: card.encode(),
        card_sig,
        recovery_blob: blob,
    };
    Response::ok(resp.encode())
}

fn install(input: &[u8]) -> Response {
    let deposited = session::tpm_proof_take(); // R14: consumed whatever follows
    let req = match proto::SealedWith::decode(input, signer_core::update::MAX_MANDATE_BYTES) {
        Ok(r) => r,
        Err(_) => return refuse(Reason::PolicyInvalid.into()),
    };
    let mut env = match open(&req.sealed) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if env.state.is_some() {
        return refuse(Reason::PolicyPending.into()); // already installed: use APPLY_MESSAGE
    }
    if let Err(r) = session_nonce_ready(env.genesis().is_some_and(|g| g.chain.is_some())) {
        return r;
    }
    match env.genesis() {
        // R14 (C-R13-4): a wallet born bound installs only on a live proof that the counter still stands where the
        // keys-only blob expects it (birth + 1) — once the lineage has written, the retained INIT blob is
        // STATE_STALE in any process; without a proof TPM_REQUIRED (on every build, RESP-r14 Q6). The verified proof
        // arms this blob like any fresh proof (R13 rule 1). Rule 3 does not apply: the proof IS the lineage's.
        Some(g) => {
            let Some(want) = g.expected.checked_add(1) else { return refuse(Reason::Overflow.into()) };
            // REQ-r18: and, with a chain, on the chain standing at its birth value — the value after the one first
            // extend `INIT` authorised. An index re-created since can never hold it again.
            let chain = match g.chain.as_ref() {
                None => None,
                Some(c) => match signer_core::tpm_chain::ChainKey::derive(&env.seed) {
                    Some(k) => Some((c.handle, k.policy(), c.value)),
                    None => return refuse_code("KEY_DERIVATION"),
                },
            };
            if let Err(r) = verify_deposited(deposited, &g.ak_pk, &g.nv_name, Some(want), chain) {
                return refuse(r.into());
            }
            let Some(idpk) = identity_pk(&secp(), &env.identity_sk) else { return refuse_code("KEY_DERIVATION") };
            session::arm_at(0, &genesis_id(&env, &idpk));
        }
        // R13 rule 3 (F-2026-12-02-02): a load that has worked on an anchored lineage installs no second, unanchored
        // one (R14: this is the rule-4 extension to envelopes — a genesis-less keys-only blob in an anchored load)
        None => {
            if session::anchored_seen() {
                return refuse(Reason::InstallAfterAnchor.into());
            }
        }
    }
    // a keys-only blob (count 0) behind the operation mark is an older blob like any other

    if !session::check_ops(0, 0, &req.sealed) {
        return refuse(Reason::StateRollback.into());
    }
    let Some(sig_bytes) = req.extra.as_deref() else { return refuse(Reason::PolicySig.into()) };
    let Ok(sig) = <[u8; 64]>::try_from(sig_bytes) else { return refuse(Reason::PolicySig.into()) };
    let Some(network) = network_from(env.network) else { return refuse(Reason::PolicyNetwork.into()) };
    let secp = secp();
    let Some(keys) = derive_keys(&secp, network, &env.seed) else { return refuse_code("KEY_DERIVATION") };
    let Some(idpk) = identity_pk(&secp, &env.identity_sk) else { return refuse_code("KEY_DERIVATION") };
    let enclave_id = signer_core::sha256(&idpk);
    // the mandate: signed by the bound owner as PolicyUpdate nonce 0 for this enclave
    let msg = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: req.data.clone(), sig };
    if !msg.verify(&env.owner_pk) {
        return refuse(Reason::PolicySig.into());
    }
    let Ok(mandate) = Mandate::decode(&req.data) else { return refuse(Reason::PolicyInvalid.into()) };
    if mandate.validate().is_err() {
        return refuse(Reason::PolicyInvalid.into());
    }
    if mandate.network != network {
        return refuse(Reason::PolicyNetwork.into());
    }
    let want = WalletSpec {
        fingerprint: keys.fingerprint,
        account: AccountPath { purpose: 84, coin: network.coin_type(), account: 0 },
        script_types: alloc::vec![ScriptType::P2wpkh],
    };
    if mandate.wallet != want {
        return refuse(Reason::PolicyWallet.into());
    }
    // RESP-r10-F01 C-F01-3: the state constructor validates the mandate itself (it already passed
    // above; this is the write-site invariant, not a second opinion)
    let Ok(mut state) = State::new_at_init(enclave_id, env.owner_pk, env.recovery_pk, mandate, sig) else {
        return refuse(Reason::PolicyInvalid.into());
    };
    // R14: the state is born bound — the genesis identity, expecting the counter this INSTALL was proven at; the
    // seal below moves it to +1 as for every write (seal → persist → increment)
    if let Some(g) = env.genesis() {
        let Some(want) = g.expected.checked_add(1) else { return refuse(Reason::Overflow.into()) };
        state.tpm = Some(signer_core::tpm_attest::TpmAnchor { expected: want, ..g.clone() });
    }
    env.state = Some(state);
    match seal_or(&mut env, true) {
        Ok(sealed) => Response::ok(proto::SealedResponse { sealed }.encode()),
        Err(r) => r,
    }
}

/// `REPORT` (REQ-r5 §3): a report for the quoting enclave with
/// `report_data = SHA-256(quote::DOMAIN ‖ nonce ‖ card bytes) ‖ 0[32]`. Read-only — no state
/// change, nothing secret in the output; the card is recomputed from the envelope at every call,
/// never cached. `target_info` and `nonce` are untrusted input of fixed size; anything else is
/// `ENCODING`. Allowed on a keys-only blob (the card exists from `INIT`).
fn report(input: &[u8]) -> Response {
    use signer_core::proto::quote;
    let req = match proto::SealedWith::decode(input, quote::INPUT_LEN) {
        Ok(r) => r,
        Err(_) => return refuse_code("ENCODING"),
    };
    if req.data.len() != quote::INPUT_LEN || req.extra.is_some() {
        return refuse_code("ENCODING");
    }
    let env = match open(&req.sealed) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let secp = secp();
    let Some(network) = network_from(env.network) else { return refuse(Reason::PolicyNetwork.into()) };
    let Some(keys) = derive_keys(&secp, network, &env.seed) else { return refuse_code("KEY_DERIVATION") };
    let Some(idpk) = identity_pk(&secp, &env.identity_sk) else { return refuse_code("KEY_DERIVATION") };
    // REQ-r19 B: the card `INIT` signed, rebuilt by the same function — never a card that lacks a field
    let Some(card) = card_of(&env, &keys, &idpk) else { return refuse_code("KEY_DERIVATION") };
    let mut target = [0u8; quote::TARGET_INFO_LEN];
    target.copy_from_slice(&req.data[..quote::TARGET_INFO_LEN]);
    let mut nonce = [0u8; quote::NONCE_LEN];
    nonce.copy_from_slice(&req.data[quote::TARGET_INFO_LEN..quote::INPUT_LEN]);
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(&signer_core::sha256(&quote::preimage(&nonce, &card.encode())));
    let Some(report) = sgx::report_for(&target, &report_data) else { return refuse_code("REPORT") };
    Response::ok(proto::ReportResponse { report, card }.encode())
}

fn status(input: &[u8]) -> Response {
    let env = match open(input) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let secp = secp();
    let Some(network) = network_from(env.network) else { return refuse(Reason::PolicyNetwork.into()) };
    let Some(keys) = derive_keys(&secp, network, &env.seed) else { return refuse_code("KEY_DERIVATION") };
    let Some(idpk) = identity_pk(&secp, &env.identity_sk) else { return refuse_code("KEY_DERIVATION") };
    let Some(s) = env.state.clone() else {
        // keys-only blob: identity and wallet facts, nothing else
        let r = proto::StatusResponse {
            installed: false,
            tier: tier_label(),
            mrenclave: sgx::mrenclave(),
            session_id: session::id(),
            network: env.network,
            xpub: keys.xpub,
            fingerprint: keys.fingerprint,
            identity_pk: idpk,
            nonce: 0,
            seq: 0,
            frozen: false,
            armed: true,
            chain_frozen: false,
            best_height: 0,
            best_hash: [0; 32],
            window_start: 0,
            window_outflow: 0,
            window_unlisted: 0,
            window_fees: 0,
            mandate_hash: [0; 32],
            pending: None,
            pending_owner: None,
            clock_label: clock_label(network).to_string(),
            boot_armed: session::armed_for(0, &genesis_id(&env, &idpk)),
            boot_challenge: session::challenge(),
            auto_arm: cfg!(feature = "auto-arm"),
            // R14: a keys-only blob born bound expects birth + 1 (what INSTALL will be proven at)
            tpm_bound: env.genesis().is_some(),
            tpm_expected: env.genesis().map(|g| g.expected.saturating_add(1)).unwrap_or(0),
            tpm_last_fresh: session::tpm_last_fresh(),
            tpm_chain: env.genesis().and_then(|g| g.chain.as_ref()).map(|c| (c.handle, c.value)),
            ops: 0,
            policy_digest: [0; 32],
            owner_pk: env.owner_pk,
            recovery_pk: env.recovery_pk,
            pending_owner_pk: None,
            attest_sig: [0; 64],
        };
        return attest_status(&secp, &env.identity_sk, r);
    };
    let mut st = s.clone();
    st.activate_pending();
    st.roll_window();
    let r = proto::StatusResponse {
        installed: true,
        tier: tier_label(),
        mrenclave: sgx::mrenclave(),
        session_id: session::id(),
        network: env.network,
        xpub: keys.xpub,
        fingerprint: keys.fingerprint,
        identity_pk: idpk,
        nonce: st.nonce,
        seq: st.seq,
        frozen: st.frozen,
        armed: st.armed,
        chain_frozen: st.chain.frozen,
        best_height: st.chain.best.map(|b| b.height).unwrap_or(0),
        best_hash: st.chain.best.map(|b| b.hash).unwrap_or([0; 32]),
        window_start: st.window.start_height(),
        window_outflow: st.window.outflow_sum().unwrap_or(u64::MAX),
        window_unlisted: st.window.unlisted_sum().unwrap_or(u64::MAX),
        window_fees: st.window.fees_sum().unwrap_or(u64::MAX),
        mandate_hash: st.mandate.hash(),
        pending: st.pending.as_ref().map(|p| (p.mandate.hash(), p.activation_height)),
        pending_owner: st.pending_owner.as_ref().map(|p| p.activation_height),
        clock_label: clock_label(network).to_string(),
        // R13 rule 1: armed for THIS blob (its count, its anchor), not a process-wide flag
        boot_armed: session::armed_for(s.ops, &anchor_id(&s)),
        boot_challenge: session::challenge(),
        auto_arm: cfg!(feature = "auto-arm"),
        tpm_bound: st.tpm.is_some(),
        tpm_expected: st.tpm.as_ref().map(|t| t.expected).unwrap_or(0),
        tpm_last_fresh: session::tpm_last_fresh(),
        tpm_chain: st.tpm.as_ref().and_then(|t| t.chain.as_ref()).map(|c| (c.handle, c.value)),
        ops: st.ops,
        policy_digest: st.policy_digest(),
        owner_pk: st.owner_pk,
        recovery_pk: st.recovery_pk,
        pending_owner_pk: st.pending_owner.as_ref().map(|p| p.new_owner_pk),
        attest_sig: [0; 64],
    };
    attest_status(&secp, &env.identity_sk, r)
}

/// REQ-r12 §2.8 (C-R12-4), R13 (F-2026-12-02-04): sign the status with the identity key under the
/// status-attestation domain, so the owner's tool can tell what the blob the enclave actually loaded says from
/// anything the host relays. The signature covers `attest_digest()`: the WHOLE response (v2) — the owner's tool
/// decodes the attested bytes the daemon relays and reads nothing else. It proves what the loaded blob says, not
/// that the blob is the latest — that is the counts' and the override's job.
fn attest_status(secp: &Secp256k1<All>, identity_sk: &[u8; 32], mut r: proto::StatusResponse) -> Response {
    let Some(sig) = identity_sign(secp, identity_sk, &r.attest_digest()) else { return refuse_code("KEY_DERIVATION") };
    r.attest_sig = sig;
    Response::ok(r.encode())
}

fn policy(input: &[u8]) -> Response {
    let (_, s) = match open_full_stale(input) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let r = proto::PolicyResponse {
        mandate: s.mandate.encode(),
        sig: s.mandate_sig,
        nonce: s.nonce,
        pending: s.pending.as_ref().map(|p| (p.mandate.encode(), p.sig, p.nonce, p.activation_height)),
    };
    Response::ok(r.encode())
}

fn apply_message(input: &[u8]) -> Response {
    let req = match proto::SealedWith::decode(input, proto::limits::MAX_MESSAGE) {
        // REQ-r17 §6: a message is one field; a third one that is present is refused, not ignored
        Ok(r) if r.extra.is_none() => r,
        _ => return refuse(Reason::PolicyInvalid.into()),
    };
    let Ok(msg) = Message::decode(&req.data) else { return refuse(Reason::PolicyInvalid.into()) };
    // REQ-r9 §2.5 + REQ-r9a: the owner's `Anchor` is the attended override for a counter mismatch, so
    // it opens the blob WITHOUT comparing the proof against the stale blob's expectation (C5) — a
    // stale blob could otherwise never be re-anchored. But it is NOT exempt from the proof (C4): the
    // deposited `TPM2_NV_Certify` is verified against the SEALED TPM identity (C1) over the live
    // nonce (C2), and its value — not the owner's static snapshot — becomes the new expectation, with
    // the owner's value as the lower bound (C3). Every other message needs the proof like any state
    // change.
    let opened = match &msg {
        Message::Anchor { .. } => open_full_stale(&req.sealed)
            .and_then(|(e, s)| session_nonce_ready(s.chain_handle().is_some()).map(|()| (e, s))),
        _ => open_full_fresh_to_seal(&req.sealed),
    };
    let (mut env, s) = match opened {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !session::check_seq(s.seq) {
        return refuse(Reason::SeqBehindSession.into());
    }
    if !session::check_ops(s.ops, s.nonce, &req.sealed) {
        // the op did not apply: the freshness flag reads false, as after every other refusal of a proof-gated op
        session::tpm_set_last_fresh(false);
        return refuse(Reason::StateRollback.into());
    }
    let result = match &msg {
        // REQ-r7: the boot-arm takes THIS load's challenge as data; the core stays pure
        Message::Arm { .. } => s.apply_arm(&msg, &session::challenge()),
        // REQ-r9a: the live, attested counter of the deposited proof pins the TPM; the core stays pure.
        // A refusal from the core after a verified proof (ANCHOR_COUNTER_BEHIND, owner signature, this
        // load's challenge, seq) clears the flag the proof set: `tpm_last_fresh` means "the last
        // proof-gated op applied on a fresh proof", uniformly — STATE_STALE on the Fresh path is the
        // same shape and already reads false (auditor's ruling, 2026-11-19).
        Message::Anchor { .. } => anchor_live(&env, &s, &msg).and_then(|(live, chain)| {
            s.apply_anchor(&msg, &session::challenge(), live, chain).inspect_err(|_| session::tpm_set_last_fresh(false))
        }),
        _ => s.apply_message(&msg),
    };
    match result {
        Ok(ns) => {
            // the HWM ratchets on every accepted blob, Arm included (C-R7-3): an armed process can
            // never be handed a blob older than the one it was armed on
            session::raise(ns.seq);
            let grants_arm = matches!(msg, Message::Arm { .. } | Message::Anchor { .. });
            env.state = Some(ns);
            match seal_or(&mut env, true) {
                Ok(sealed) => {
                    // R13 rule 1: the arm is granted on the blob just sealed — its count and its anchor (for
                    // an Anchor, the anchor it created)
                    if grants_arm {
                        if let Some(s) = env.state.as_ref() {
                            session::arm_at(s.ops, &anchor_id(s));
                        }
                    }
                    Response::ok(proto::SealedResponse { sealed }.encode())
                }
                Err(r) => r,
            }
        }
        Err(r) => refuse(r),
    }
}

fn freeze(input: &[u8]) -> Response {
    let (mut env, mut s) = match open_full_fresh_to_seal(input) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // REQ-r23 B (issue #163): the emergency stop checks both marks like every other operation. It used to check
    // none and still raise the blob's count, so an older blob was frozen until its count had caught up and then
    // came back with an `unfreeze`. A blob below a mark cannot sign in this load; freezing it stops nothing.
    if !session::check_seq(s.seq) {
        return refuse(Reason::SeqBehindSession.into());
    }
    if !session::check_ops(s.ops, s.nonce, input) {
        // the op did not apply: the freshness flag reads false, as after every other refusal of a proof-gated op
        session::tpm_set_last_fresh(false);
        return refuse(Reason::StateRollback.into());
    }
    s.freeze();
    env.state = Some(s);
    match seal_or(&mut env, true) {
        Ok(sealed) => Response::ok(proto::SealedResponse { sealed }.encode()),
        Err(r) => r,
    }
}

fn headers(input: &[u8]) -> Response {
    let req = match proto::SealedWith::decode(input, proto::limits::MAX_HEADERS.saturating_mul(80)) {
        // REQ-r17 §6: headers are one field; a third one that is present is refused, not ignored
        Ok(r) if r.extra.is_none() => r,
        _ => return refuse(Reason::HeaderInvalid.into()),
    };
    if req.data.len() % 80 != 0 {
        return refuse(Reason::HeaderInvalid.into());
    }
    let (mut env, mut s) = match open_full_fresh_to_seal(&req.sealed) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !session::check_seq(s.seq) {
        return refuse(Reason::SeqBehindSession.into());
    }
    if !session::check_ops(s.ops, s.nonce, &req.sealed) {
        // the op did not apply: the freshness flag reads false, as after every other refusal of a proof-gated op
        session::tpm_set_last_fresh(false);
        return refuse(Reason::StateRollback.into());
    }
    let hs: Vec<[u8; 80]> = req
        .data
        .chunks_exact(80)
        .map(|c| {
            let mut a = [0u8; 80];
            a.copy_from_slice(c);
            a
        })
        .collect();
    let before = s.chain.clone();
    let res = apply_headers(&mut s, &hs);
    let best_height = s.chain.best.map(|b| b.height).unwrap_or(0);
    // REQ-r17 §6: a batch that changed nothing — refused, or a fork with no more work — returns no blob: nothing
    // is sealed, and the host persists nothing and increments nothing (a probe costs no TPM write)
    if s.chain == before {
        return match res {
            Ok(accepted) => Response::ok(proto::HeadersResponse { sealed: Vec::new(), accepted, best_height }.encode()),
            Err(r) => refuse(r),
        };
    }
    env.state = Some(s);
    // HEADERS: the chain view only — the one seal that does not advance the operation count (REQ-r12 §2.1)
    let sealed = match seal_or(&mut env, false) {
        Ok(x) => x,
        Err(r) => return r,
    };
    session::note_sealed(&sealed, Some(&req.sealed));
    match res {
        Ok(accepted) => Response::ok(proto::HeadersResponse { sealed, accepted, best_height }.encode()),
        // a freeze is a state change the host must persist even though the batch refused
        Err(r) => refuse_with(r, proto::HeadersResponse { sealed, accepted: 0, best_height }.encode()),
    }
}

fn judge_op(input: &[u8]) -> Response {
    let req = match proto::SealedWith::decode(input, proto::limits::MAX_PSBT) {
        Ok(r) => r,
        Err(_) => return refuse(Reason::PsbtParse.into()),
    };
    let (mut env, mut s) = match open_full_fresh_to_seal(&req.sealed) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !session::check_seq(s.seq) {
        return refuse(Reason::SeqBehindSession.into());
    }
    if !session::check_ops(s.ops, s.nonce, &req.sealed) {
        // the op did not apply: the freshness flag reads false, as after every other refusal of a proof-gated op
        session::tpm_set_last_fresh(false);
        return refuse(Reason::StateRollback.into());
    }
    // REQ-r7 (C-R7-4): no judging, hence no charging and no signing, until the owner armed this load — R13 rule
    // 1: armed for THIS blob (its count, its anchor), never for another lineage
    #[cfg(not(feature = "auto-arm"))]
    if !session::armed_for(s.ops, &anchor_id(&s)) {
        return refuse(Reason::NotArmed.into());
    }
    // R13 (F-2026-12-02-03): the mandate of record is the one due at this height — activated HERE, before the
    // classification, so one mandate classifies and judges (the judge's own activation is then a no-op)
    s.activate_pending();
    let witness = match &req.extra {
        None => None,
        Some(b) => match Message::decode(b) {
            Ok(m @ Message::WitnessToken { .. }) => Some(m),
            _ => return refuse(Reason::FreshnessSig.into()),
        },
    };
    let secp = secp();
    let Some(network) = network_from(env.network) else { return refuse(Reason::PolicyNetwork.into()) };
    let Some(keys) = derive_keys(&secp, network, &env.seed) else { return refuse_code("KEY_DERIVATION") };
    let classified = match classify(&secp, &req.data, &keys.account, &s.mandate, s.own_index_bound) {
        Ok(c) => c,
        Err(r) => return refuse(r),
    };
    match judge(&s, &classified, witness.as_ref()) {
        Verdict::Accept { state, summary } => {
            let receipt = Receipt::from_summary(state.enclave_id, &summary).encode();
            session::raise(state.seq);
            env.last_judged = Some(LastJudged {
                psbt_hash: signer_core::sha256(&req.data),
                txid: summary.txid,
                seq: state.seq,
                mandate_hash: state.mandate.hash(),
                receipt: receipt.clone(),
            });
            env.state = Some(state);
            match seal_or(&mut env, true) {
                Ok(sealed) => Response::ok(proto::JudgeResponse { sealed, receipt }.encode()),
                Err(r) => r,
            }
        }
        Verdict::Refuse { refusal, disarm } => match disarm {
            None => refuse(refusal),
            Some(st) => {
                env.state = Some(st);
                match seal_or(&mut env, true) {
                    Ok(sealed) => refuse_with(refusal, proto::SealedResponse { sealed }.encode()),
                    Err(r) => r,
                }
            }
        },
    }
}

fn sign_op(input: &[u8]) -> Response {
    let req = match proto::SealedWith::decode(input, proto::limits::MAX_PSBT) {
        // REQ-r17 §6: SIGN takes no third field (the witness is JUDGE's); one that is present is refused, not ignored
        Ok(r) if r.extra.is_none() => r,
        _ => return refuse(Reason::PsbtParse.into()),
    };
    let (env, mut s) = match open_full_fresh(&req.sealed) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !session::check_seq(s.seq) {
        return refuse(Reason::SeqBehindSession.into());
    }
    if !session::check_ops(s.ops, s.nonce, &req.sealed) {
        // the op did not apply: the freshness flag reads false, as after every other refusal of a proof-gated op
        session::tpm_set_last_fresh(false);
        return refuse(Reason::StateRollback.into());
    }
    // REQ-r7 (C-R7-4): the signing entrypoint checks the volatile boot-arm itself, not only judge
    #[cfg(not(feature = "auto-arm"))]
    if !session::armed_for(s.ops, &anchor_id(&s)) {
        return refuse(Reason::NotArmed.into());
    }
    // R13 (F-2026-12-02-03): the same ordering as JUDGE — the mandate due at this height classifies
    s.activate_pending();
    // REQ-r17 §2 (F1): the liveness gates JUDGE refuses on, re-read from the blob in hand — the owner's freeze, the
    // rollback disarm, the deep-reorg freeze, the mandate's expiry. A refusal here changes no state.
    if let Err(r) = liveness_gate(&s) {
        return refuse(r.into());
    }
    // the two-phase rule: only the PSBT this very blob was charged for, byte for byte
    let Some(lj) = env.last_judged.as_ref() else { return refuse(Reason::PsbtParse.into()) };
    if lj.psbt_hash != signer_core::sha256(&req.data) || lj.seq != s.seq {
        return refuse(Reason::PsbtParse.into());
    }
    // REQ-r17-S1: and only under the mandate it was judged under. SIGN checks no cap — the caps were JUDGE's — so a
    // judgement must not outlive its policy: an owner's tightening applied since, or a pending change that matured in
    // the `activate_pending` above, makes the mandate in force another one, and the host judges again.
    if lj.mandate_hash != s.mandate.hash() {
        return refuse(Reason::PsbtParse.into());
    }
    let secp = secp();
    let Some(network) = network_from(env.network) else { return refuse(Reason::PolicyNetwork.into()) };
    let Some(keys) = derive_keys(&secp, network, &env.seed) else { return refuse_code("KEY_DERIVATION") };
    // classify again against the charged state's bounds minus nothing: the bytes are identical,
    // so the classification is identical; it is recomputed rather than stored (no state in the
    // blob that was not produced by the core)
    let mut bound = s.own_index_bound;
    // the charge raised the bounds; classification at sign time must see the pre-charge bounds
    // or wider — wider is fine (a larger search depth never admits a non-own key)
    bound[0] = bound[0].saturating_add(s.mandate.limits.own_index_gap);
    bound[1] = bound[1].saturating_add(s.mandate.limits.own_index_gap);
    let classified = match classify(&secp, &req.data, &keys.account, &s.mandate, bound) {
        Ok(c) => c,
        Err(r) => return refuse(r),
    };
    let Ok(mut psbt) = bitcoin::Psbt::deserialize(&req.data) else { return refuse(Reason::PsbtParse.into()) };
    if let Err(r) = sign_own_inputs(&secp, &mut psbt, &keys.account_xpriv, &classified) {
        return refuse(r);
    }
    let Ok(receipt) = Receipt::decode(&lj.receipt) else { return refuse(Reason::StateUnsealable.into()) };
    let Some(receipt_sig) = identity_sign(&secp, &env.identity_sk, &receipt.digest()) else {
        return refuse_code("KEY_DERIVATION");
    };
    let r = proto::SignResponse {
        psbt: psbt.serialize(),
        receipt: lj.receipt.clone(),
        receipt_sig,
        session_id: session::id(),
    };
    Response::ok(r.encode())
}

#[cfg(feature = "test-init")]
fn test_init(input: &[u8]) -> Response {
    let deposited = session::tpm_proof_take(); // R14: consumed whatever follows, as at INIT
    let req = match proto::TestInitRequest::decode(input) {
        Ok(r) => r,
        Err(_) => return refuse(Reason::PolicyInvalid.into()),
    };
    let Some(network) = network_from(req.init.network) else { return refuse(Reason::PolicyNetwork.into()) };
    let state = if req.state.is_empty() {
        None
    } else {
        match State::decode(&req.state) {
            Ok(s) => Some(s),
            Err(_) => return refuse(Reason::StateUnsealable.into()),
        }
    };
    // R14: a genesis anchor in the test request is proven exactly as at INIT (the harness deposits a proof)
    let genesis = match genesis_at_init(req.init.genesis.as_ref(), deposited) {
        Ok(g) => g,
        Err(r) => return refuse(r.into()),
    };
    let Some(idpk) = identity_pk(&secp(), &req.identity_sk) else { return refuse_code("KEY_DERIVATION") };
    // a ready-made state of the vectors names an enclave id of its own
    let enclave_id = state.as_ref().map_or_else(|| signer_core::sha256(&idpk), |s| s.enclave_id);
    let arm_id = arm_identity(&enclave_id, genesis.as_ref());
    let r =
        build_init(secp(), network, req.seed, req.identity_sk, req.init.owner_pk, req.init.recovery_pk, genesis, state);
    if r.ok {
        session::arm_at(0, &arm_id);
    }
    r
}

/// REQ-r19 B (issue #78): the identity card of the wallet in `env`. **The one place a card is built** — `INIT` signs
/// what this returns and `REPORT` hashes what this returns into `report_data`; the test `the_card_has_one_builder`
/// holds the count of `IdentityCard` literals in this file at one. Everything comes from the envelope (`keys` and
/// `identity_pk` are derived from its seed and identity key by the caller, which needs them anyway):
///
/// - the chain's birth value is `genesis.chain.value` — written once, by `build_init`, and never again: every later
///   seal moves the state's copy (`state.tpm.chain`), not this one, so it is the value the owner recorded at `INIT`
///   for the whole life of the wallet;
/// - K's public key is derived from the seed, as at `INIT`.
///
/// `None` only if K cannot be derived (the caller refuses): a wallet with a chain never gets a card without
/// `chain_birth`.
fn card_of(env: &Envelope, keys: &Keys, identity_pk: &[u8; 33]) -> Option<IdentityCard> {
    let chain_birth = match env.genesis().and_then(|g| g.chain.as_ref()) {
        None => None,
        Some(c) => Some((signer_core::tpm_chain::ChainKey::derive(&env.seed)?.public(), c.value)),
    };
    Some(IdentityCard {
        mrenclave: sgx::mrenclave(),
        network: env.network,
        xpub: keys.xpub,
        fingerprint: keys.fingerprint,
        identity_pk: *identity_pk,
        tier: tier_label(),
        owner_pk: env.owner_pk,
        recovery_pk: env.recovery_pk,
        genesis: env.genesis().map(card_genesis),
        chain_birth,
    })
}

/// R14: the card's copy of the genesis anchor — the identity and the birth counter.
fn card_genesis(g: &signer_core::tpm_attest::TpmAnchor) -> (proto::GenesisId, u64) {
    (proto::GenesisId { ak_pk: g.ak_pk, nv_name: g.nv_name, chain: g.chain.as_ref().map(|c| c.handle) }, g.expected)
}

#[allow(dead_code)]
fn _unused(_: String) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// C-R9-C: a new op code cannot appear without a freshness classification, and every classified
    /// op exists. The list below is the full `proto::op` module by hand — adding an op there without
    /// adding it here, or here without classifying it in `FRESHNESS`, fails this test.
    #[test]
    fn freshness_table_is_complete() {
        let all: &[u32] = &[
            op::INIT,
            op::INSTALL,
            op::STATUS,
            op::POLICY,
            op::APPLY_MESSAGE,
            op::FREEZE,
            op::HEADERS,
            op::JUDGE,
            op::SIGN,
            op::REPORT,
            op::TPM_NONCE,
            op::TPM_PROOF,
            op::CHAIN_NONCE,
            op::CHAIN_AUTH,
            op::TEST_INIT,
            op::TEST_RESET_SESSION,
        ];
        for o in all {
            assert!(FRESHNESS.iter().any(|(c, _)| c == o), "op {o} is not classified in FRESHNESS");
        }
        for (c, _) in FRESHNESS {
            assert!(all.contains(c), "FRESHNESS names an op {c} that does not exist");
        }
        // the ops that change state or sign are all Fresh; the pure reads are Stale
        for (c, f) in FRESHNESS {
            match *c {
                op::INSTALL | op::APPLY_MESSAGE | op::FREEZE | op::HEADERS | op::JUDGE | op::SIGN => {
                    assert_eq!(*f, Freshness::Fresh)
                }
                op::STATUS | op::POLICY | op::REPORT => assert_eq!(*f, Freshness::Stale),
                _ => assert_eq!(*f, Freshness::NoBlob),
            }
        }
    }

    /// RESP-r18 c2: the signature over the unwritten Name has one call site in the shell, in `build_init` — the
    /// path of `INIT` (and of the test build's `TEST_INIT`). A second caller fails this test before it can ship.
    #[test]
    fn the_first_extend_has_one_site() {
        let src = include_str!("ops.rs");
        let call = ["authorise_first_extend", "_at_init("].concat();
        assert_eq!(src.matches(call.as_str()).count(), 1, "exactly one call of the first-extend authorisation");
        let at = src.find(call.as_str()).unwrap();
        let before = &src[..at];
        // the last function header before the call, whatever its visibility
        let header = ["\nfn ", "\npub fn ", "\npub(crate) fn ", "\npub(super) fn "]
            .iter()
            .filter_map(|h| before.rfind(h))
            .max()
            .map(|i| &before[i..])
            .unwrap();
        assert!(header.starts_with("\nfn build_init("), "and it is in build_init");
    }

    /// REQ-r19 B (issue #78): the identity card is built in one place, `card_of`. A second literal of the type —
    /// the way `REPORT` came to drop a field `INIT` had — fails this test before it can ship. Nor is the envelope's
    /// birth anchor written anywhere after `build_init` took it: the card's birth value is that field,
    /// which is private to `envelope.rs` (its own test holds the rest).
    #[test]
    fn the_card_has_one_builder() {
        let src = include_str!("ops.rs");
        let literal = ["IdentityCard", " {"].concat();
        let sites: Vec<usize> = src.match_indices(literal.as_str()).map(|(i, _)| i).collect();
        assert_eq!(sites.len(), 1, "exactly one literal of the card");
        let before = &src[..sites[0]];
        let header = before.rfind("\nfn ").map(|i| &before[i..]).unwrap();
        assert!(header.starts_with("\nfn card_of("), "and it is in card_of");
        // the birth value the card reads is `Envelope`'s private field: this file cannot name it, so it cannot write
        // it — the compiler holds that, and `envelope::tests::nothing_rewrites_the_birth_anchor` holds the module
    }

    /// REQ-r12 §2.1: every op that seals a blob is classified in `OPS_ADVANCES`, exactly those, and `HEADERS`
    /// is the one that does not advance the count. The sealing set is the hand-kept list below; the replay
    /// test's differential invariant checks the call sites against the states they produce.
    #[test]
    fn ops_table_is_complete() {
        let sealing: &[u32] = &[op::INIT, op::INSTALL, op::APPLY_MESSAGE, op::FREEZE, op::HEADERS, op::JUDGE];
        for o in sealing {
            assert!(OPS_ADVANCES.iter().any(|(c, _)| c == o), "sealing op {o} is not classified in OPS_ADVANCES");
        }
        for (c, advances) in OPS_ADVANCES {
            assert!(sealing.contains(c), "OPS_ADVANCES names an op {c} that does not seal");
            assert_eq!(
                *advances,
                !matches!(*c, op::HEADERS | op::INIT),
                "op {c}: only HEADERS and INIT leave the count"
            );
            assert!(FRESHNESS.iter().any(|(f, _)| f == c), "op {c} is sealing but not in FRESHNESS");
        }
    }

    /// RESP-r20 condition 8: value leaves the enclave at two places, the wallet key's signature in `sign_op` and the
    /// seed, encrypted to the recovery key, in `build_init`. Any other use of the seed derives keys. A third place
    /// fails this test before it can ship. (Written by the co-author in the review of pull request #99.)
    #[test]
    fn value_leaves_at_two_places() {
        let src = include_str!("ops.rs");
        let code = &src[..src.find("\n#[cfg(test)]\nmod tests {").unwrap()];
        for (what, place) in [
            ("sign_own_inputs(", "\nfn sign_op("),
            ("keys.account_xpriv", "\nfn sign_op("),
            ("recovery::encrypt(", "\nfn build_init("),
        ] {
            assert_eq!(code.matches(what).count(), 1, "exactly one {what}");
            let before = &code[..code.find(what).unwrap()];
            assert!(before[before.rfind("\nfn ").unwrap()..].starts_with(place), "{what} is in {place}");
        }
        let derives = ["derive_keys(&secp, network, &env.seed)", "ChainKey::derive(&env.seed)"];
        let known: usize = derives.iter().map(|d| code.matches(d).count()).sum();
        assert_eq!(code.matches("env.seed").count(), known, "a use of the seed that derives no key");
    }
}
