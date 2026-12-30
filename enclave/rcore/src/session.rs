//! The volatile session: a random id and a random **boot challenge** drawn at first use, the
//! highest sequence this enclave load has produced, and whether the owner has **armed** this
//! load (REQ-r7). All of it lives in enclave memory only; a restart resets all of it
//! (`docs/ENCLAVE.md §4a`). None of it is ever sealed: a sealed "armed" would roll back and
//! forward with the blob, which is exactly what the boot-arm exists to refuse (C-R7-0, C-R7-2).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static INIT: AtomicBool = AtomicBool::new(false);
static SESSION_LO: AtomicU64 = AtomicU64::new(0);
static SESSION_HI: AtomicU64 = AtomicU64::new(0);
static CHALLENGE: [AtomicU64; 4] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
static HWM: AtomicU64 = AtomicU64::new(0);
/// R13 (F-2026-12-02-02 rule 2, L-01): the highest operation count this load has sealed or opened — raised by
/// every op that opens a blob and seals (`HEADERS` included); a blob below it is `STATE_ROLLBACK`. The `seq`
/// mark above stays for the signing-specific invariant (C-R7-3); this one sees every operation.
static HWM_OPS: AtomicU64 = AtomicU64::new(0);
/// REQ-r23 B2 (issue #163): the number of the owner's last message in any blob this load sealed. Only a verified
/// signature moves a state's `nonce`, while `FREEZE` needs none and raises the operation count in any load — so in
/// a load nobody approved an older blob can overtake the mark above. It cannot overtake this one.
static HWM_NONCE: AtomicU64 = AtomicU64::new(0);
/// The blob this load sealed last and the one its last header feed was made on, by their SHA-256. After its first
/// seal a load takes no other. The marks above say only that a blob is not older than this load's work: another
/// load of this enclave can seal one that is as new, with almost nothing of the budget used in it.
static OWN: [[AtomicU64; 4]; 2] = [const { [const { AtomicU64::new(0) }; 4] }; 2];
static OWN_SET: AtomicBool = AtomicBool::new(false);
/// R13 (rules 3 and 4): this load has verified a counter proof of an anchored lineage. From then on a keys-only
/// `INSTALL` is `INSTALL_AFTER_ANCHOR` and a tpm-less blob is `TPM_REQUIRED` on every proof-gated op.
static ANCHORED_SEEN: AtomicBool = AtomicBool::new(false);
/// R13 (rule 1): the arm is bound to the blob it was granted on — its operation count and its anchor identity
/// (`TpmAnchor::identity_digest`, zeros for none). A blob is armed only at or past that count AND under that
/// anchor; the arm never leaks from one lineage to another.
#[cfg(not(feature = "auto-arm"))]
static ARMED_AT_OPS: AtomicU64 = AtomicU64::new(0);
#[cfg(not(feature = "auto-arm"))]
static ARMED_AT_ANCHOR: [AtomicU64; 4] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
#[cfg(not(feature = "auto-arm"))]
static ARMED: AtomicBool = AtomicBool::new(false);

// REQ-r9: the TPM counter proof of the NEXT blob-reading ecall — a single live nonce (random,
// consumed on issue of the next one and on use), the proof bytes the host deposited for it, and
// whether the last verified proof was fresh. Volatile like everything here.
static TPM_NONCE: [AtomicU64; 4] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
static TPM_NONCE_LIVE: AtomicBool = AtomicBool::new(false);
/// Proof storage, as little-endian words: the largest `TpmProof` the decoder accepts (`TPM_PROOF_MAX`).
static TPM_PROOF: [AtomicU64; 146] = [const { AtomicU64::new(0) }; 146];
/// The most a deposited proof may be: the 72 words (`MAX_ATTEST_LEN` 512 + the 64-byte signature).
/// L-06 (R13): the largest proof `TpmProof::decode` accepts — the 4-byte length prefix, an attest of
/// `tpm_attest::MAX_ATTEST_LEN` (512) and the 64-byte signature; 580 bytes, 73 words. Before R13 the slot was 576
/// bytes: an attest of 509–512 bytes decoded but could not be deposited (`TPM_NONCE`), a size-dependent refusal no
/// vector covered. REQ-r18 (RESP-r18 c6): the one deposit carries the chain's attestation too — the option byte and
/// a second length prefix, attest and signature: 580 + 1 + 580 = 1161 bytes, 146 words. The `slot_sizes` test pins
/// the sum.
const TPM_PROOF_MAX: usize = 1161;
static TPM_PROOF_LEN: AtomicU64 = AtomicU64::new(0);
static TPM_PROOF_PRESENT: AtomicBool = AtomicBool::new(false);
static TPM_LAST_FRESH: AtomicBool = AtomicBool::new(false);

// REQ-r18: the chain index. The nonce of the TPM policy session the host opened for the next sealing call
// (deposited by the host; single-use), and the authorisation the last seal produced (r ‖ signature ‖ K's public
// key, 161 bytes; taken once). Volatile like everything here.
static CHAIN_NONCE: [AtomicU64; 4] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
static CHAIN_NONCE_LIVE: AtomicBool = AtomicBool::new(false);
/// r (32) ‖ signature (64) ‖ K's public key (65).
pub const CHAIN_AUTH_LEN: usize = 161;
static CHAIN_AUTH: [AtomicU64; 21] = [const { AtomicU64::new(0) }; 21];
static CHAIN_AUTH_PRESENT: AtomicBool = AtomicBool::new(false);

/// A little-endian word from exactly eight bytes; the callers hand it `chunks_exact(8)` pieces, so the
/// fallback is unreachable (and a zero word would be a wrong session id or challenge, which the owner's
/// `Arm` would then fail against — never silently accepted).
fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8]))
}

/// Draw the session id and the boot challenge once per load.
///
/// Two concurrent first callers cannot happen: `Enclave.config.xml` sets `TCSNum 1`, `TCSPolicy 1` — the
/// SGX runtime admits one ecall at a time from any host thread (and under `nosgx` the harness and the daemon
/// are single-threaded, `signerd` serialising its ecalls under one mutex besides); the enclave Makefile's
/// gate 8 and CI refuse a config that says otherwise (C-R11-2). If `TCSNum` is ever raised above 1, this
/// function must first become a proper once-init (an `AtomicBool` compare-exchange or a `Once`): the race
/// it would otherwise have is a torn session id / challenge, which the owner's `Arm` would then fail against.
fn ensure() {
    if INIT.load(Ordering::Acquire) {
        return;
    }
    // C-R7-1: in-enclave randomness (`sgx_read_rand`), never an OCALL to the host — a host-sourced
    // challenge could be replayed together with an old `Arm`.
    let mut b = [0u8; 48];
    crate::sgx::read_rand(&mut b);
    let mut words = b.chunks_exact(8);
    SESSION_LO.store(words.next().map_or(0, word), Ordering::Relaxed);
    SESSION_HI.store(words.next().map_or(0, word), Ordering::Relaxed);
    for (c, w) in CHALLENGE.iter().zip(words) {
        c.store(word(w), Ordering::Relaxed);
    }
    INIT.store(true, Ordering::Release);
}

/// The per-load session id.
pub fn id() -> [u8; 16] {
    ensure();
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&SESSION_LO.load(Ordering::Relaxed).to_le_bytes());
    out[8..].copy_from_slice(&SESSION_HI.load(Ordering::Relaxed).to_le_bytes());
    out
}

/// The per-load boot challenge the owner's `Arm` must carry (REQ-r7).
pub fn challenge() -> [u8; 32] {
    ensure();
    let mut out = [0u8; 32];
    for (w, c) in out.chunks_exact_mut(8).zip(CHALLENGE.iter()) {
        w.copy_from_slice(&c.load(Ordering::Relaxed).to_le_bytes());
    }
    out
}

/// Whether the owner has approved this load. False after every load until a valid `Arm`
/// (pause build); the `auto-arm` build compiles the pause out and is always armed (C-R7-8).
/// R13 rule 1: is a blob with this operation count and this anchor identity covered by the arm this load holds?
#[cfg(not(feature = "auto-arm"))]
pub fn armed_for(ops: u64, anchor: &[u8; 32]) -> bool {
    ensure();
    if !ARMED.load(Ordering::Acquire) || ops < ARMED_AT_OPS.load(Ordering::Acquire) {
        return false;
    }
    let mut at = [0u8; 32];
    for (chunk, w) in at.chunks_exact_mut(8).zip(ARMED_AT_ANCHOR.iter()) {
        chunk.copy_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
    }
    at == *anchor
}
/// `auto-arm` build (REQ-r7 §2.6, dev-signed only, its own MRENCLAVE): every blob is armed; the pause and its
/// binding are compiled out.
#[cfg(feature = "auto-arm")]
pub const fn armed_for(_ops: u64, _anchor: &[u8; 32]) -> bool {
    true
}

/// Record the owner's approval of this load (after `State::apply_arm` accepted the message).
/// R13 rule 1: grant the arm on the blob with this operation count and anchor identity (the sealed blob of an
/// accepted `Arm`/`Anchor`, the opened blob of a fresh counter proof, the keys-only blob of `INIT`).
#[cfg(not(feature = "auto-arm"))]
pub fn arm_at(ops: u64, anchor: &[u8; 32]) {
    ensure();
    ARMED_AT_OPS.store(ops, Ordering::Relaxed);
    for (w, chunk) in ARMED_AT_ANCHOR.iter().zip(anchor.chunks_exact(8)) {
        w.store(word(chunk), Ordering::Relaxed);
    }
    ARMED.store(true, Ordering::Release);
}
#[cfg(feature = "auto-arm")]
pub fn arm_at(_ops: u64, _anchor: &[u8; 32]) {}

/// Refuse an input state whose sequence is below what this session already produced.
pub fn check_seq(seq: u64) -> bool {
    ensure();
    seq >= HWM.load(Ordering::Acquire)
}

/// Record a sequence this session produced or armed on (monotonic). Every blob-reading ecall
/// that accepts a blob ratchets here, `Arm` included (C-R7-3): an armed process can never be
/// handed a blob older than the one it was armed on.
pub fn raise(seq: u64) {
    ensure();
    HWM.fetch_max(seq, Ordering::AcqRel);
}
/// R13 rule 2: a blob at or past the operation mark may be worked on; one below it is a rollback. REQ-r23 B2: and
/// so is one whose owner-message number is below the highest this load has sealed, and one this load did not seal.
pub fn check_ops(ops: u64, nonce: u64, blob: &[u8]) -> bool {
    ensure();
    ops >= HWM_OPS.load(Ordering::Acquire) && nonce >= HWM_NONCE.load(Ordering::Acquire) && own(blob)
}
/// Before this load's first seal every blob; after it the two of `OWN`.
fn own(blob: &[u8]) -> bool {
    let hash = signer_core::sha256(blob);
    let is =
        |at: &[AtomicU64; 4]| at.iter().zip(hash.chunks_exact(8)).all(|(w, c)| w.load(Ordering::Relaxed) == word(c));
    !OWN_SET.load(Ordering::Acquire) || OWN.iter().any(is)
}
/// This load sealed `blob`. A header feed names the blob it was made on as well: it does not raise the count, and a
/// host that could not write its result goes on with the blob it had.
pub fn note_sealed(blob: &[u8], fed: Option<&[u8]>) {
    ensure();
    for (at, b) in OWN.iter().zip([blob, fed.unwrap_or(blob)]) {
        for (w, c) in at.iter().zip(signer_core::sha256(b).chunks_exact(8)) {
            w.store(word(c), Ordering::Relaxed);
        }
    }
    OWN_SET.store(true, Ordering::Release);
}
/// Test builds only: the operation mark and the owner-message mark as they stand. Since REQ-r23 B3 a load takes
/// only its own last blob after its first seal, so for the states of one wallet B3 refuses first, with the same code
/// (`STATE_ROLLBACK`); a test reads the two marks here, or one that stopped rising would go unseen. The operation
/// mark still decides one answer by itself: the `INSTALL` of a second wallet after an `INIT` in a running load.
#[cfg(feature = "test-init")]
pub fn marks() -> (u64, u64) {
    ensure();
    (HWM_OPS.load(Ordering::Acquire), HWM_NONCE.load(Ordering::Acquire))
}
/// R13 rule 2, REQ-r23 B2: ratchet both marks to a blob this load sealed (never lowered).
pub fn raise_ops(ops: u64, nonce: u64) {
    ensure();
    HWM_OPS.fetch_max(ops, Ordering::AcqRel);
    HWM_NONCE.fetch_max(nonce, Ordering::AcqRel);
}
/// R13 rules 3/4: a counter proof of an anchored lineage verified in this load.
pub fn note_anchored() {
    ensure();
    ANCHORED_SEEN.store(true, Ordering::Release);
}
pub fn anchored_seen() -> bool {
    ensure();
    ANCHORED_SEEN.load(Ordering::Acquire)
}

/// REQ-r9: issue the nonce for the next blob-reading call. Random, in-enclave, single-use: a new
/// nonce forgets the previous one and any proof deposited for it (exactly one live nonce, C-R9 Q5).
pub fn tpm_nonce_issue() -> [u8; 32] {
    ensure();
    let mut b = [0u8; 32];
    crate::sgx::read_rand(&mut b);
    for (w, chunk) in TPM_NONCE.iter().zip(b.chunks_exact(8)) {
        w.store(word(chunk), Ordering::Relaxed);
    }
    TPM_PROOF_PRESENT.store(false, Ordering::Release);
    TPM_NONCE_LIVE.store(true, Ordering::Release);
    b
}

fn tpm_nonce_value() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, w) in out.chunks_exact_mut(8).zip(TPM_NONCE.iter()) {
        chunk.copy_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
    }
    out
}

/// REQ-r9: deposit the proof bytes (attest ‖ sig, unverified) for the live nonce. `false` when no
/// nonce is live or the proof is too long.
pub fn tpm_proof_store(bytes: &[u8]) -> bool {
    ensure();
    if !TPM_NONCE_LIVE.load(Ordering::Acquire) || bytes.len() > TPM_PROOF_MAX {
        return false;
    }
    // the proof as words, the last one zero-padded; words beyond the proof are zero (the length is kept)
    let mut chunks = bytes.chunks(8);
    for w in TPM_PROOF.iter() {
        let mut word_bytes = [0u8; 8];
        if let Some(c) = chunks.next() {
            word_bytes[..c.len()].copy_from_slice(c);
        }
        w.store(u64::from_le_bytes(word_bytes), Ordering::Relaxed);
    }
    TPM_PROOF_LEN.store(bytes.len() as u64, Ordering::Relaxed);
    TPM_PROOF_PRESENT.store(true, Ordering::Release);
    true
}

/// REQ-r9: take the live nonce and the deposited proof for THIS call, consuming both (single-use
/// whatever the verdict). `None` when either is missing.
pub fn tpm_proof_take() -> Option<([u8; 32], alloc::vec::Vec<u8>)> {
    ensure();
    let live = TPM_NONCE_LIVE.swap(false, Ordering::AcqRel);
    let present = TPM_PROOF_PRESENT.swap(false, Ordering::AcqRel);
    if !live || !present {
        return None;
    }
    let nonce = tpm_nonce_value();
    let len = usize::try_from(TPM_PROOF_LEN.load(Ordering::Relaxed)).ok()?;
    let mut out = alloc::vec::Vec::with_capacity(len);
    for w in TPM_PROOF.iter() {
        out.extend_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
    }
    out.truncate(len);
    Some((nonce, out))
}

/// REQ-r18 (RESP-r18 c3): deposit the nonce of the host's TPM policy session. Exactly 32 bytes, or refused and
/// nothing kept — a signature made without the session nonce authorises its extend in every session, for ever.
/// A new deposit replaces the old one.
pub fn chain_nonce_store(bytes: &[u8]) -> bool {
    ensure();
    if bytes.len() != 32 {
        CHAIN_NONCE_LIVE.store(false, Ordering::Release);
        return false;
    }
    for (w, chunk) in CHAIN_NONCE.iter().zip(bytes.chunks_exact(8)) {
        w.store(word(chunk), Ordering::Relaxed);
    }
    CHAIN_NONCE_LIVE.store(true, Ordering::Release);
    true
}

/// REQ-r18: take the deposited session nonce for THIS seal (single-use). `None` when there is none.
pub fn chain_nonce_take() -> Option<[u8; 32]> {
    ensure();
    if !CHAIN_NONCE_LIVE.swap(false, Ordering::AcqRel) {
        return None;
    }
    let mut out = [0u8; 32];
    for (chunk, w) in out.chunks_exact_mut(8).zip(CHAIN_NONCE.iter()) {
        chunk.copy_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
    }
    Some(out)
}

/// REQ-r18: is a session nonce deposited for this call? (A look, not a take.)
pub fn chain_nonce_live() -> bool {
    ensure();
    CHAIN_NONCE_LIVE.load(Ordering::Acquire)
}

/// REQ-r18: forget a deposited session nonce. Called after every operation that is not itself a deposit, so a nonce
/// serves the one call it was deposited for and a refused call leaves nothing for a later seal to sign over.
pub fn chain_nonce_clear() {
    CHAIN_NONCE_LIVE.store(false, Ordering::Release);
}

/// REQ-r18: keep the authorisation of the blob just sealed, replacing any earlier one.
pub fn chain_auth_store(bytes: &[u8; CHAIN_AUTH_LEN]) {
    ensure();
    let mut chunks = bytes.chunks(8);
    for w in CHAIN_AUTH.iter() {
        let mut word_bytes = [0u8; 8];
        if let Some(c) = chunks.next() {
            word_bytes[..c.len()].copy_from_slice(c);
        }
        w.store(u64::from_le_bytes(word_bytes), Ordering::Relaxed);
    }
    CHAIN_AUTH_PRESENT.store(true, Ordering::Release);
}

/// REQ-r18: hand the kept authorisation out, once.
pub fn chain_auth_take() -> Option<[u8; CHAIN_AUTH_LEN]> {
    ensure();
    if !CHAIN_AUTH_PRESENT.swap(false, Ordering::AcqRel) {
        return None;
    }
    let mut all = [0u8; 168];
    for (chunk, w) in all.chunks_exact_mut(8).zip(CHAIN_AUTH.iter()) {
        chunk.copy_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
    }
    let mut out = [0u8; CHAIN_AUTH_LEN];
    out.copy_from_slice(&all[..CHAIN_AUTH_LEN]);
    Some(out)
}

/// REQ-r9: record the verdict of the last proof-gated call (for `STATUS`): true only when that call
/// applied on a verified fresh proof; false after any refusal of it — a missing or failing proof, a
/// stale counter, or a core refusal behind a verified proof alike.
pub fn tpm_set_last_fresh(fresh: bool) {
    TPM_LAST_FRESH.store(fresh, Ordering::Release);
}

/// REQ-r9: whether the last proof-gated call in this load applied on a fresh proof. Reported by
/// `STATUS` only; no decision reads it — the refusal itself is authoritative.
pub fn tpm_last_fresh() -> bool {
    TPM_LAST_FRESH.load(Ordering::Acquire)
}

/// Test builds only: forget the session (simulates an enclave reload: new id, new challenge,
/// unarmed, HWM 0).
#[cfg(feature = "test-init")]
pub fn reset() {
    INIT.store(false, Ordering::Release);
    HWM.store(0, Ordering::Release);
    HWM_OPS.store(0, Ordering::Release);
    HWM_NONCE.store(0, Ordering::Release);
    OWN_SET.store(false, Ordering::Release);
    ANCHORED_SEEN.store(false, Ordering::Release);
    #[cfg(not(feature = "auto-arm"))]
    {
        ARMED.store(false, Ordering::Release);
        ARMED_AT_OPS.store(0, Ordering::Release);
        for w in ARMED_AT_ANCHOR.iter() {
            w.store(0, Ordering::Release);
        }
    }
    TPM_NONCE_LIVE.store(false, Ordering::Release);
    TPM_PROOF_PRESENT.store(false, Ordering::Release);
    TPM_LAST_FRESH.store(false, Ordering::Release);
    CHAIN_NONCE_LIVE.store(false, Ordering::Release);
    CHAIN_AUTH_PRESENT.store(false, Ordering::Release);
}

/// R13 rule 1, the belt's own vectors: the arm is a (count, anchor) pair, not a flag. Reachable from the ops only
/// behind the operation mark and the tpm-less refusal, so it is tested here directly.
#[cfg(all(test, not(feature = "auto-arm")))]
mod arm_binding {
    use super::*;

    /// One `#[test]`: both bodies mutate the session's process-wide statics (`reset`, the arm, the marks), so run in
    /// parallel by the harness they race — one's `reset` drops the other's arm mid-assertion (a flake seen in CI on
    /// PR #36). Sequential here, in one thread; the enclave code is unchanged.
    #[test]
    fn the_session_statics_in_sequence() {
        an_arm_covers_its_blob_and_later_ones_under_the_same_anchor_only();
        the_operation_mark_ratchets_and_the_anchor_flag_is_sticky_until_reset();
    }

    fn an_arm_covers_its_blob_and_later_ones_under_the_same_anchor_only() {
        reset();
        let a = [0x11u8; 32];
        let b = [0x22u8; 32];
        assert!(!armed_for(0, &[0; 32]), "a fresh load is unarmed for every blob");
        arm_at(7, &a);
        assert!(armed_for(7, &a) && armed_for(8, &a) && armed_for(u64::MAX, &a), "at or past the count, same anchor");
        assert!(!armed_for(6, &a), "a blob behind the count the arm was granted on is not armed");
        assert!(!armed_for(7, &b) && !armed_for(9, &b), "another anchor identity is not armed");
        assert!(!armed_for(9, &[0; 32]), "an unanchored blob is not armed by an arm granted on an anchored one");
        arm_at(3, &[0; 32]);
        assert!(armed_for(3, &[0; 32]) && !armed_for(3, &a), "a later grant replaces the binding");
        reset();
        assert!(!armed_for(3, &[0; 32]), "a reset drops the arm");
    }

    fn the_operation_mark_ratchets_and_the_anchor_flag_is_sticky_until_reset() {
        reset();
        assert!(check_ops(0, 0, &[]) && check_ops(5, 0, &[]));
        raise_ops(5, 1);
        assert!(!check_ops(4, 1, &[]) && check_ops(5, 1, &[]) && check_ops(6, 2, &[]));
        assert!(!check_ops(9, 0, &[]), "a count raised by freezing does not make up for a message of the owner's");
        raise_ops(2, 0);
        assert!(!check_ops(4, 1, &[]) && !check_ops(5, 0, &[]), "never lowered");
        assert!(!anchored_seen());
        note_anchored();
        assert!(anchored_seen());
        reset();
        assert!(check_ops(0, 0, &[]) && !anchored_seen());
        note_sealed(b"a", None);
        assert!(check_ops(0, 0, b"a") && !check_ops(9, 9, b"b"), "only what this load sealed last");
        note_sealed(b"b", Some(b"a"));
        assert!(check_ops(0, 0, b"a") && check_ops(0, 0, b"b"), "or what the header feed was made on");
        note_sealed(b"c", None);
        assert!(!check_ops(0, 0, b"a") && !check_ops(0, 0, b"b"));
        reset();
    }
}

#[cfg(test)]
mod slot_sizes {
    use super::*;

    /// L-06: the slot is exactly as large as the largest proof the decoder accepts, and the words cover it.
    #[test]
    fn the_proof_slot_matches_the_decoder_bound() {
        let one =
            4usize.checked_add(signer_core::tpm_attest::MAX_ATTEST_LEN).and_then(|n| n.checked_add(64)).expect("fits");
        let largest = one.checked_add(1).and_then(|n| n.checked_add(one)).expect("fits");
        assert_eq!(TPM_PROOF_MAX, largest, "(4 + MAX_ATTEST_LEN + 64) + the option byte + the same for the chain");
        let full = signer_core::proto::TpmProof {
            attest: alloc::vec![0xA5; signer_core::tpm_attest::MAX_ATTEST_LEN],
            sig: [1; 64],
            chain: Some((alloc::vec![0x5A; signer_core::tpm_attest::MAX_ATTEST_LEN], [2; 64])),
        };
        assert_eq!(full.encode().len(), TPM_PROOF_MAX, "the largest proof the decoder accepts");
        assert!(TPM_PROOF.len().checked_mul(8).expect("fits") >= TPM_PROOF_MAX, "the words cover the slot");
        assert!(
            TPM_PROOF.len().checked_sub(1).and_then(|n| n.checked_mul(8)).expect("fits") < TPM_PROOF_MAX,
            "no spare word"
        );
    }
}
