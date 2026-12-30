//! The policy state the enclave seals (`docs/DESIGN.md §3`) — without the secrets, which the
//! enclave shell keeps beside it in the same sealed blob — and the transitions that owner,
//! recovery and witness messages cause.
//!
//! Every transition is a pure function `&State → Result<State, Refusal>`. The enclave seals the
//! returned state before acting on it (commit → seal → act).

use alloc::vec::Vec;

use crate::encoding::{Dec, DecodeError, Enc};
use crate::mandate::{self, Checkpoint, Mandate, Network, WalletSpec};
use crate::reason::{Reason, Refusal};
use crate::update::{parse_p256_pubkey, Message};

/// The state encoding version of this build (REQ-r15: the window as a ring of buckets). REQ-r16 §2: a build decodes
/// its own version only — sealing is bound to the measurement, so no other build's state can reach `decode`, and a
/// migration path would be unreachable trusted code. The number still increments with every change of the encoding.
/// Spent numbers: 1 (before REQ-r9), 2 (REQ-r9, the TPM anchor), 3 (REQ-r12, the operation count), 4 (REQ-r15, the
/// ring of buckets), 5 (REQ-r18, the TPM chain). 6 is REQ-r20: the window counts returns and voucher payments, and the state remembers the
/// vouchers that have paid.
pub const STATE_VERSION_WINDOW: u16 = 6;
/// REQ-r12 §2.8: the domain of the policy digest the attended override is bound to.
pub const POLICY_DIGEST_DOMAIN: &str = "tee-signer/policy-digest/v1";

/// Max recent headers kept for the witness tip check and reorg detection.
pub const MAX_RECENT: usize = 2048;

/// Max trusted usage entries (= max trusted destinations): the bound of the decode AND of the judge step, which
/// refuses the payment that would add one more (REQ-r16 §1).
pub const MAX_TRUSTED_USAGE: usize = mandate::bounds::MAX_TRUSTED;

/// A pending (timelocked) mandate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The mandate to install.
    pub mandate: Mandate,
    /// The owner signature that authorised it.
    pub sig: [u8; 64],
    /// The nonce it was accepted under.
    pub nonce: u64,
    /// Height at or after which it installs.
    pub activation_height: u32,
}

/// A pending owner rotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingOwner {
    /// The key that becomes owner.
    pub new_owner_pk: [u8; 65],
    /// Height at or after which it applies.
    pub activation_height: u32,
}

/// One verified header, as the chain view keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderRec {
    /// Block hash (internal byte order).
    pub hash: [u8; 32],
    /// Height.
    pub height: u32,
    /// Timestamp.
    pub time: u32,
    /// `nBits`.
    pub bits: u32,
    /// Cumulative work from the checkpoint, `Work::to_le_bytes()`.
    pub work: [u8; 32],
}

/// What the enclave knows about the chain. Written only by `headers::apply_headers` (and reset
/// from a checkpoint at init or at a re-pin); never from a host assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainState {
    /// Best verified header, if any.
    pub best: Option<HeaderRec>,
    /// Recent verified headers of the main chain, oldest first, bounded by `MAX_RECENT`.
    pub recent: Vec<HeaderRec>,
    /// Timestamp of the first block of the current retarget period.
    pub period_start_time: u32,
    /// Timestamp of the first block of the previous period (needed when a fork point lies
    /// before the current period's first block).
    pub prev_period_start_time: u32,
    /// `nBits` of the current period's first block.
    pub period_bits: u32,
    /// Frozen by a reorg deeper than `maxReorg`; cleared by a mandate update that re-pins.
    pub frozen: bool,
}

impl ChainState {
    /// A chain view that starts from a checkpoint.
    pub fn from_checkpoint(c: &Checkpoint) -> Self {
        let work = bitcoin::pow::Target::from_compact(bitcoin::pow::CompactTarget::from_consensus(c.bits))
            .to_work()
            .to_le_bytes();
        let rec = HeaderRec { hash: c.hash, height: c.height, time: c.time, bits: c.bits, work };
        ChainState {
            best: Some(rec),
            recent: alloc::vec![rec],
            period_start_time: c.period_start_time,
            prev_period_start_time: 0,
            period_bits: c.period_bits,
            frozen: false,
        }
    }
}

/// The window's precision: a window of `W` blocks is cut into about this many buckets (REQ-r15 Q2, fixed in code).
pub const WINDOW_BUCKETS: u32 = 12;
/// The most ring slots a window holds: `N + 1` with `N ≤ WINDOW_BUCKETS`.
pub const MAX_BUCKETS: usize = 13;

/// The usage of the per-window caps, as a sliding window (REQ-r15, L-04).
///
/// The window of `W` blocks is cut into buckets of `b = ceil(W / 12)` blocks; `N = ceil(W / b)`. Bucket `i` covers the
/// heights `origin + i·b … origin + (i+1)·b − 1`. The rings hold the sums of the `N + 1` most recent buckets (slot
/// `i mod (N + 1)`), the newest being `head`; a cap is judged against the sum of all `N + 1` slots plus the candidate,
/// which counts every charge of any `W` consecutive blocks ending now: the cap holds over any `W` consecutive blocks,
/// exactly. A spend at height `h` in bucket `i` is counted until the head reaches bucket `i + N + 1`: a further spend
/// is accepted again `N·b + 1 … (N + 1)·b` blocks after `h` (145 … 156 for `W = 144`), that is 1 … `2b` blocks later
/// than a pure sliding window would return the budget, since `W ≤ N·b ≤ W + b − 1` (REQ-r15 §3 as corrected by
/// REQ-r16 §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// The height bucket 0 starts at.
    pub origin: u32,
    /// The newest bucket's index; never moves back.
    pub head: u32,
    /// The bucket length `b` the rings were built with (a mandate changing it collapses the rings).
    pub bucket: u32,
    /// Σ net outflow (fee included), per slot.
    pub outflow: Vec<u64>,
    /// Σ unlisted outputs, per slot.
    pub unlisted: Vec<u64>,
    /// Σ fees, per slot.
    pub fees: Vec<u64>,
    /// REQ-r20: Σ `return` outputs, per slot.
    pub ret: Vec<u64>,
    /// REQ-r20: Σ `voucher` outputs, per slot.
    pub voucher: Vec<u64>,
    /// Σ per trusted label, per slot (label copied so a tightening that removes an entry does not misattribute usage).
    pub trusted: Vec<(alloc::string::String, Vec<u64>)>,
}

/// `(b, N + 1)` for a window of `W` blocks: the bucket length and the ring length.
pub fn window_geometry(window_blocks: u32) -> (u32, usize) {
    let w = window_blocks.max(1);
    let b = w.div_ceil(WINDOW_BUCKETS).max(1);
    let n = w.div_ceil(b);
    // N ≤ 12 by construction (b ≥ W/12), so the ring length fits MAX_BUCKETS
    let ring = usize::try_from(n).unwrap_or(MAX_BUCKETS.saturating_sub(1)).saturating_add(1).min(MAX_BUCKETS);
    (b, ring)
}

/// Σ of a ring, or `None` on overflow (refused as `Overflow` by the judge).
pub fn ring_sum(ring: &[u64]) -> Option<u64> {
    ring.iter().try_fold(0u64, |a, v| a.checked_add(*v))
}

impl Window {
    /// An empty window whose bucket 0 starts at `origin`, for a window of `window_blocks`.
    pub fn new(origin: u32, window_blocks: u32) -> Self {
        let (bucket, ring) = window_geometry(window_blocks);
        Window {
            origin,
            head: 0,
            bucket,
            outflow: alloc::vec![0; ring],
            unlisted: alloc::vec![0; ring],
            fees: alloc::vec![0; ring],
            ret: alloc::vec![0; ring],
            voucher: alloc::vec![0; ring],
            trusted: Vec::new(),
        }
    }

    /// The ring length `N + 1`.
    pub fn ring_len(&self) -> usize {
        self.outflow.len()
    }

    /// The head bucket's slot.
    pub fn head_slot(&self) -> usize {
        let r = u32::try_from(self.ring_len().max(1)).unwrap_or(1);
        usize::try_from(self.head.checked_rem(r).unwrap_or(0)).unwrap_or(0)
    }

    /// Σ net outflow over the counted window.
    pub fn outflow_sum(&self) -> Option<u64> {
        ring_sum(&self.outflow)
    }
    /// Σ unlisted over the counted window.
    pub fn unlisted_sum(&self) -> Option<u64> {
        ring_sum(&self.unlisted)
    }
    /// Σ fees over the counted window.
    pub fn fees_sum(&self) -> Option<u64> {
        ring_sum(&self.fees)
    }
    /// REQ-r20: Σ returns over the counted window.
    pub fn ret_sum(&self) -> Option<u64> {
        ring_sum(&self.ret)
    }
    /// REQ-r20: Σ voucher payments over the counted window.
    pub fn voucher_sum(&self) -> Option<u64> {
        ring_sum(&self.voucher)
    }
    /// Σ for one trusted label over the counted window (0 for a label never charged).
    pub fn trusted_sum(&self, label: &str) -> Option<u64> {
        match self.trusted.iter().find(|(l, _)| l == label) {
            Some((_, r)) => ring_sum(r),
            None => Some(0),
        }
    }

    /// The first height of the head bucket.
    fn head_height(&self) -> u32 {
        self.origin.saturating_add(self.head.saturating_mul(self.bucket))
    }

    /// The first height of the oldest counted bucket (status only).
    pub fn start_height(&self) -> u32 {
        let n = u32::try_from(self.ring_len().saturating_sub(1)).unwrap_or(0);
        let oldest = self.head.saturating_sub(n);
        self.origin.saturating_add(oldest.saturating_mul(self.bucket))
    }

    /// Every past charge into one bucket at `at`, with the geometry of `window_blocks` — a window-length change and the
    /// v1–v3 → v4 migration (REQ-r15 Q3): saturating, since a larger usage is the stricter one.
    fn collapsed(&self, at: u32, window_blocks: u32) -> Self {
        let all = |r: &[u64]| r.iter().fold(0u64, |a, v| a.saturating_add(*v));
        let mut w = Window::new(at, window_blocks);
        w.outflow[0] = all(&self.outflow);
        w.unlisted[0] = all(&self.unlisted);
        w.fees[0] = all(&self.fees);
        w.ret[0] = all(&self.ret);
        w.voucher[0] = all(&self.voucher);
        let ring = w.ring_len();
        w.trusted = self
            .trusted
            .iter()
            .map(|(l, r)| {
                let mut v = alloc::vec![0; ring];
                v[0] = all(r);
                (l.clone(), v)
            })
            .collect();
        w
    }

    /// Advance the head to the bucket of `best`, zeroing the slots passed over. A `best` below the head's range (a reorg)
    /// moves nothing: the next charge goes into the head, counting longer (REQ-r15 Q4).
    fn advance_to(&mut self, best: u32) {
        let Some(off) = best.checked_sub(self.origin) else { return };
        let idx = off.checked_div(self.bucket.max(1)).unwrap_or(0);
        let Some(steps) = idx.checked_sub(self.head) else { return };
        if steps == 0 {
            return;
        }
        let ring = self.ring_len();
        let clear = usize::try_from(steps).unwrap_or(ring).min(ring);
        let r = u32::try_from(ring.max(1)).unwrap_or(1);
        for k in 1..=clear {
            let k = u32::try_from(k).unwrap_or(0);
            let slot = self.head.checked_rem(r).unwrap_or(0).checked_add(k).and_then(|x| x.checked_rem(r)).unwrap_or(0);
            let slot = usize::try_from(slot).unwrap_or(0);
            self.outflow[slot] = 0;
            self.unlisted[slot] = 0;
            self.fees[slot] = 0;
            self.ret[slot] = 0;
            self.voucher[slot] = 0;
            for (_, t) in self.trusted.iter_mut() {
                if let Some(v) = t.get_mut(slot) {
                    *v = 0;
                }
            }
        }
        self.head = idx;
        // labels whose usage has expired everywhere drop out (bounded list, canonical encoding)
        self.trusted.retain(|(_, t)| t.iter().any(|v| *v != 0));
    }
}

/// The sealed policy state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// `SHA-256(identity public key)`; every message names it.
    pub enclave_id: [u8; 32],
    /// Network fixed at init.
    pub network: Network,
    /// Wallet fixed at init.
    pub wallet: WalletSpec,
    /// Owner public key.
    pub owner_pk: [u8; 65],
    /// Recovery public key.
    pub recovery_pk: [u8; 65],
    /// Installed mandate.
    pub mandate: Mandate,
    /// Its owner signature.
    pub mandate_sig: [u8; 64],
    /// Last accepted owner/recovery nonce.
    pub nonce: u64,
    /// Pending mandate.
    pub pending: Option<Pending>,
    /// Pending owner rotation.
    pub pending_owner: Option<PendingOwner>,
    /// Frozen: no signing until `Unfreeze`.
    pub frozen: bool,
    /// Armed: false after a suspected rollback until `Rearm`.
    pub armed: bool,
    /// Chain view.
    pub chain: ChainState,
    /// Current window.
    pub window: Window,
    /// Highest own index seen + 1, per branch (0 = receive, 1 = change).
    pub own_index_bound: [u32; 2],
    /// Receipt sequence: number of signatures produced.
    pub seq: u64,
    /// REQ-r9: the TPM counter this state is bound to, if any. `None` = R7 behaviour unchanged.
    pub tpm: Option<crate::tpm_attest::TpmAnchor>,
    /// REQ-r12: the operation count — advanced by exactly one at every seal whose state differs from its
    /// parent in anything but the chain view and the TPM's expected value (every op but `HEADERS`), in
    /// the shell's one seal helper (`bump_ops`). `ops ≥ seq` always. The attended override carries the
    /// owner's `ops_seen`; an enclave that remembers fewer operations than the owner saw has been rolled
    /// back (`ARM_OPS_BEHIND`), whether or not a signing happened in between.
    pub ops: u64,
    /// REQ-r20 §3.2: the vouchers that have paid and whose height the chain view had not passed at the last
    /// accepted payment, in the order they paid; at most `voucher::MAX_USED`.
    pub vouchers_used: Vec<crate::voucher::Used>,
    /// REQ-r20 §3.2: one above the highest `not_after` that has left `vouchers_used`. A voucher whose `not_after`
    /// is below it is expired for good: the floor never goes down, whatever happens to the chain view (a reorg,
    /// the owner's re-pin of a frozen chain to a lower checkpoint), and only a voucher the owner signed raises it.
    pub voucher_floor: u32,
}

/// REQ-r12 §2.8: the policy digest from its parts — the one function both the enclave (`State::policy_digest`)
/// and the owner's tool (its record of the policy it believes installed) compute, so the two can never drift.
pub fn policy_digest_parts(
    mandate_hash: &[u8; 32],
    frozen: bool,
    pending: Option<([u8; 32], u32)>,
    pending_owner: Option<([u8; 65], u32)>,
    owner_pk: &[u8; 65],
    recovery_pk: &[u8; 65],
    tpm_bound: bool,
) -> [u8; 32] {
    let mut e = Enc::new();
    e.fixed(mandate_hash)
        .bool(frozen)
        .option(pending.as_ref(), |e, (h, a)| {
            e.fixed(h).u32(*a);
        })
        .option(pending_owner.as_ref(), |e, (pk, a)| {
            e.fixed(pk).u32(*a);
        })
        .fixed(owner_pk)
        .fixed(recovery_pk)
        .bool(tpm_bound);
    crate::domain_digest(POLICY_DIGEST_DOMAIN, &e.finish())
}

impl State {
    /// A fresh state at init. Validates `mandate` itself and refuses an invalid one (RESP-r10-F01,
    /// C-F01-3: "the installed mandate is always validated" is enforced at the write site, not by
    /// caller discipline — `compare` relies on it). The caller has verified `mandate_sig`.
    pub fn new_at_init(
        enclave_id: [u8; 32],
        owner_pk: [u8; 65],
        recovery_pk: [u8; 65],
        mandate: Mandate,
        mandate_sig: [u8; 64],
    ) -> Result<Self, mandate::Invalid> {
        mandate.validate()?;
        let start = mandate.checkpoint.height;
        let mandate_window = mandate.limits.window_blocks;
        let chain = ChainState::from_checkpoint(&mandate.checkpoint);
        Ok(State {
            enclave_id,
            network: mandate.network,
            wallet: mandate.wallet.clone(),
            owner_pk,
            recovery_pk,
            mandate,
            mandate_sig,
            nonce: 0,
            pending: None,
            pending_owner: None,
            frozen: false,
            armed: true,
            chain,
            window: Window::new(start, mandate_window),
            own_index_bound: [0, 0],
            seq: 0,
            tpm: None,
            // 0 here: the shell's INSTALL seal advances it to 1 — the installed blob is operation 1 (REQ-r12 §2.1)
            ops: 0,
            vouchers_used: Vec::new(),
            voucher_floor: 0,
        })
    }

    /// REQ-r12: the one place the operation count moves by `+1` — called by the shell's single seal
    /// helper for every seal but `HEADERS`. Checked: a count at `u64::MAX` refuses the seal (the
    /// shell answers `OVERFLOW`) rather than wrapping or saturating, because a saturated count could
    /// never show a rollback again.
    pub fn bump_ops(&mut self) -> Option<()> {
        self.ops = self.ops.checked_add(1)?;
        Some(())
    }

    /// REQ-r12 §2.8: the digest of the owner-governed policy this state holds — the mandate, the freeze
    /// flag, the pending mandate and rotation, the two keys and whether a TPM is bound (C-R12-2). The
    /// attended override carries the owner's expectation of it and is refused on any difference
    /// (`ARM_POLICY_MISMATCH`); the status attestation carries it so the owner's tool can show the
    /// policy the enclave actually loaded. The chain view and the window are left out on purpose.
    pub fn policy_digest(&self) -> [u8; 32] {
        policy_digest_parts(
            &self.mandate.hash(),
            self.frozen,
            self.pending.as_ref().map(|p| (p.mandate.hash(), p.activation_height)),
            self.pending_owner.as_ref().map(|p| (p.new_owner_pk, p.activation_height)),
            &self.owner_pk,
            &self.recovery_pk,
            self.tpm.is_some(),
        )
    }

    /// REQ-r9 (C-R9-B): the one place the expected counter moves by `+1` — called by the shell's
    /// single seal helper for every blob it seals, never per path. `None` when it cannot advance
    /// (REQ-r17 §6): the seal is refused, as for the operation count — never wrapped, never saturated.
    ///
    /// REQ-r18: with a chain, the same call moves the expected chain value to `chain_child` — the value the index
    /// holds after the one extend this seal authorises. A child for a state without a chain, or none for a state
    /// with one, refuses the seal: the pair moves together or not at all.
    #[must_use]
    pub fn bump_tpm(&mut self, chain_child: Option<[u8; 32]>) -> Option<()> {
        match self.tpm.as_mut() {
            None => chain_child.is_none().then_some(()),
            Some(t) => {
                match (t.chain.as_mut(), chain_child) {
                    (Some(c), Some(v)) => c.value = v,
                    (None, None) => {}
                    _ => return None,
                }
                t.expected = t.expected.checked_add(1)?;
                Some(())
            }
        }
    }

    /// Canonical bytes for sealing.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u16(STATE_VERSION_WINDOW);
        e.fixed(&self.enclave_id);
        e.u8(self.network as u8);
        // wallet is re-derived from the mandate's wallet at decode; it is sealed via the mandate
        // of record at init, so encode it explicitly to make the state self-contained.
        e.fixed(&self.wallet.fingerprint);
        e.u32(self.wallet.account.purpose);
        e.u32(self.wallet.account.coin);
        e.u32(self.wallet.account.account);
        e.list(&self.wallet.script_types, |e, t| {
            e.u8(*t as u8);
        });
        e.fixed(&self.owner_pk);
        e.fixed(&self.recovery_pk);
        e.bytes(&self.mandate.encode());
        e.fixed(&self.mandate_sig);
        e.u64(self.nonce);
        e.option(self.pending.as_ref(), |e, p| {
            e.bytes(&p.mandate.encode()).fixed(&p.sig).u64(p.nonce).u32(p.activation_height);
        });
        e.option(self.pending_owner.as_ref(), |e, p| {
            e.fixed(&p.new_owner_pk).u32(p.activation_height);
        });
        e.bool(self.frozen);
        e.bool(self.armed);
        let rec = |e: &mut Enc, c: &HeaderRec| {
            e.fixed(&c.hash).u32(c.height).u32(c.time).u32(c.bits).fixed(&c.work);
        };
        e.option(self.chain.best.as_ref(), |e, c| rec(e, c));
        e.list(&self.chain.recent, |e, c| rec(e, c));
        e.u32(self.chain.period_start_time);
        e.u32(self.chain.prev_period_start_time);
        e.u32(self.chain.period_bits);
        e.bool(self.chain.frozen);
        let ring = |e: &mut Enc, r: &Vec<u64>| {
            e.list(r, |e, v| {
                e.u64(*v);
            });
        };
        e.u32(self.window.origin);
        e.u32(self.window.head);
        e.u32(self.window.bucket);
        ring(&mut e, &self.window.outflow);
        ring(&mut e, &self.window.unlisted);
        ring(&mut e, &self.window.fees);
        ring(&mut e, &self.window.ret);
        ring(&mut e, &self.window.voucher);
        e.list(&self.window.trusted, |e, (l, v)| {
            e.str(l);
            ring(e, v);
        });
        e.u32(self.own_index_bound[0]);
        e.u32(self.own_index_bound[1]);
        e.u64(self.seq);
        e.option(self.tpm.as_ref(), |e, t| {
            e.fixed(&t.ak_pk).fixed(&t.nv_name).u64(t.expected).option(t.chain.as_ref(), |e, c| {
                e.u32(c.handle).fixed(&c.value);
            });
        });
        e.u64(self.ops);
        e.list(&self.vouchers_used, |e, u| {
            e.fixed(&u.nonce).u32(u.not_after);
        });
        e.u32(self.voucher_floor);
        e.finish()
    }

    /// Strict decode.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let version = d.u16()?;
        if version != STATE_VERSION_WINDOW {
            return Err(DecodeError);
        }
        let enclave_id = d.fixed()?;
        let network = match d.u8()? {
            0 => Network::Mainnet,
            1 => Network::Testnet4,
            2 => Network::Signet,
            3 => Network::Regtest,
            _ => return Err(DecodeError),
        };
        let fingerprint = d.fixed()?;
        let account = mandate::AccountPath { purpose: d.u32()?, coin: d.u32()?, account: d.u32()? };
        let script_types = d.list(mandate::bounds::MAX_SCRIPT_TYPES, |d| match d.u8()? {
            0 => Ok(mandate::ScriptType::P2wpkh),
            _ => Err(DecodeError),
        })?;
        let owner_pk = d.fixed()?;
        let recovery_pk = d.fixed()?;
        let mandate = Mandate::decode(&d.bytes(crate::update::MAX_MANDATE_BYTES)?)?;
        let mandate_sig = d.fixed()?;
        let nonce = d.u64()?;
        let pending = d.option(|d| {
            Ok(Pending {
                mandate: Mandate::decode(&d.bytes(crate::update::MAX_MANDATE_BYTES)?)?,
                sig: d.fixed()?,
                nonce: d.u64()?,
                activation_height: d.u32()?,
            })
        })?;
        let pending_owner = d.option(|d| Ok(PendingOwner { new_owner_pk: d.fixed()?, activation_height: d.u32()? }))?;
        let frozen = d.bool()?;
        let armed = d.bool()?;
        let rec = |d: &mut Dec| -> Result<HeaderRec, DecodeError> {
            Ok(HeaderRec { hash: d.fixed()?, height: d.u32()?, time: d.u32()?, bits: d.u32()?, work: d.fixed()? })
        };
        let best = d.option(rec)?;
        let recent = d.list(MAX_RECENT, rec)?;
        let period_start_time = d.u32()?;
        let prev_period_start_time = d.u32()?;
        let period_bits = d.u32()?;
        let chain_frozen = d.bool()?;
        let origin = d.u32()?;
        let head = d.u32()?;
        let bucket = d.u32()?;
        let ring = |d: &mut Dec| d.list(MAX_BUCKETS, |d| d.u64());
        let outflow = ring(&mut d)?;
        let unlisted = ring(&mut d)?;
        let fees = ring(&mut d)?;
        let ret = ring(&mut d)?;
        let voucher = ring(&mut d)?;
        let trusted = d.list(MAX_TRUSTED_USAGE, |d| Ok((d.str(mandate::bounds::MAX_LABEL)?, ring(d)?)))?;
        // strict shape: one ring length for every ring, the geometry of a real window, the head inside u32
        let n = outflow.len();
        if bucket == 0
            || n < 2
            || unlisted.len() != n
            || fees.len() != n
            || ret.len() != n
            || voucher.len() != n
            || trusted.iter().any(|(_, r)| r.len() != n)
        {
            return Err(DecodeError);
        }
        let window = Window { origin, head, bucket, outflow, unlisted, fees, ret, voucher, trusted };
        let own_index_bound = [d.u32()?, d.u32()?];
        let seq = d.u64()?;
        let anchor = |d: &mut Dec| -> Result<crate::tpm_attest::TpmAnchor, DecodeError> {
            Ok(crate::tpm_attest::TpmAnchor {
                ak_pk: d.fixed()?,
                nv_name: d.fixed()?,
                expected: d.u64()?,
                chain: d.option(|d| Ok(crate::tpm_attest::ChainAnchor { handle: d.u32()?, value: d.fixed()? }))?,
            })
        };
        let (tpm, ops) = (d.option(anchor)?, d.u64()?);
        let vouchers_used =
            d.list(crate::voucher::MAX_USED, |d| Ok(crate::voucher::Used { nonce: d.fixed()?, not_after: d.u32()? }))?;
        let voucher_floor = d.u32()?;
        d.finish()?;
        Ok(State {
            enclave_id,
            network,
            wallet: WalletSpec { fingerprint, account, script_types },
            owner_pk,
            recovery_pk,
            mandate,
            mandate_sig,
            nonce,
            pending,
            pending_owner,
            frozen,
            armed,
            chain: ChainState {
                best,
                recent,
                period_start_time,
                prev_period_start_time,
                period_bits,
                frozen: chain_frozen,
            },
            window,
            own_index_bound,
            seq,
            tpm,
            ops,
            vouchers_used,
            voucher_floor,
        })
    }

    /// Best verified height, or `ChainStale`.
    pub fn best_height(&self) -> Result<u32, Refusal> {
        self.chain.best.map(|c| c.height).ok_or_else(|| Refusal::one(Reason::ChainStale))
    }

    /// Install anything pending whose activation height has passed. Called at the start of every
    /// operation; idempotent.
    pub fn activate_pending(&mut self) {
        let Some(best) = self.chain.best.map(|c| c.height) else { return };
        // REQ-r17 §4 (F4): while the chain is frozen by a deep reorg the pending MANDATE does not activate — the
        // freeze ends only by the owner's signed re-pin (`apply_message`), after a cancel if a mandate is pending.
        // The pending owner rotation below still activates: it does not touch the chain view, and holding it back
        // would hand the re-pin to the key being retired.
        if let Some(p) = self.pending.as_ref().filter(|_| !self.chain.frozen) {
            if best >= p.activation_height {
                let p = p.clone();
                self.mandate = p.mandate;
                self.mandate_sig = p.sig;
                self.pending = None;
                // REQ-r23 C: at the height of the change, not at `best` — an activation is kept only when an
                // operation is, and the usage must count from where the mandate took force
                self.rebucket(p.activation_height);
            }
        }
        if let Some(p) = &self.pending_owner {
            if best >= p.activation_height {
                self.owner_pk = p.new_owner_pk;
                self.pending_owner = None;
            }
        }
    }

    /// REQ-r23 C (issue #164): a mandate was just put in force at height `at`. If its window length gives another
    /// bucket geometry, the usage moves ONCE, here, and is sealed with the change: first the window advances under its
    /// old geometry to `at` (what had left the old window stays gone — it depends on heights only, not on what
    /// happened to be sealed), then what is left goes into one bucket at `at` and counts for one full new window.
    /// Before this the move happened in `roll_window`, on the copy `judge` works on; a refusal threw the copy away
    /// and the next request moved the usage again at a later height, so it never aged.
    fn rebucket(&mut self, at: u32) {
        let len = self.mandate.limits.window_blocks;
        if len == 0 {
            return;
        }
        let (bucket, ring) = window_geometry(len);
        if self.window.bucket != bucket || self.window.ring_len() != ring {
            // never date the usage before the window's own head (an activation that was held back while the head
            // moved on): later is the stricter side
            let at = at.max(self.window.head_height());
            self.window.advance_to(at);
            self.window = self.window.collapsed(at, len);
        }
    }

    /// Bring the window to `best` (REQ-r15): the head advances to `best`'s bucket, zeroing the slots that left the
    /// window. Never moves back. A window whose geometry is not the mandate's is collapsed at `best` first; since
    /// REQ-r23 C `rebucket` does that where the mandate changes, so this branch is met only by a state sealed before
    /// that fix, and stays as the conservative fallback.
    pub fn roll_window(&mut self) {
        let Some(best) = self.chain.best.map(|c| c.height) else { return };
        let len = self.mandate.limits.window_blocks;
        if len == 0 {
            return;
        }
        let (bucket, ring) = window_geometry(len);
        if self.window.bucket != bucket || self.window.ring_len() != ring {
            self.window = self.window.collapsed(best, len);
        }
        self.window.advance_to(best);
    }

    /// Freeze (unauthenticated; fail-closed).
    pub fn freeze(&mut self) {
        self.frozen = true;
    }

    /// Apply an owner / recovery message. `WitnessToken` is not a transition (see `judge`).
    pub fn apply_message(&self, msg: &Message) -> Result<State, Refusal> {
        if msg.enclave_id() != &self.enclave_id {
            return Err(Reason::PolicySig.into());
        }
        let mut s = self.clone();
        s.activate_pending();
        let best = s.best_height()?;
        let next = s.nonce.checked_add(1).ok_or_else(|| Refusal::one(Reason::Overflow))?;
        let check_nonce = |n: u64| if n == next { Ok(()) } else { Err(Refusal::one(Reason::PolicyNonce)) };
        match msg {
            Message::PolicyUpdate { nonce, mandate, .. } => {
                if !msg.verify(&s.owner_pk) {
                    return Err(Reason::PolicySig.into());
                }
                check_nonce(*nonce)?;
                if s.pending.is_some() {
                    return Err(Reason::PolicyPending.into());
                }
                let new = Mandate::decode(mandate).map_err(|_| Refusal::one(Reason::PolicyInvalid))?;
                new.validate().map_err(|_| Refusal::one(Reason::PolicyInvalid))?;
                if new.network != s.network {
                    return Err(Reason::PolicyNetwork.into());
                }
                if new.wallet != s.wallet {
                    return Err(Reason::PolicyWallet.into());
                }
                // REQ-r10-O01: while the chain is frozen by a deep reorg the only policy update that helps
                // is a checkpoint re-pin (below). Anything else is refused: a tightening would be a no-op
                // behind CHAIN_REORG, a loosening would park in `pending` for ever (`best` cannot move
                // while frozen — `apply_headers` refuses every header) and block the re-pin itself behind
                // POLICY_PENDING. Refused before the nonce is consumed.
                if s.chain.frozen && new.checkpoint == s.mandate.checkpoint {
                    return Err(Reason::ChainReorg.into());
                }
                // the checkpoint is the trust root: unchanged, or a header this enclave verified
                // itself with every field as recorded (RESP-r10-F01 leg 2), or — only while the chain
                // is frozen by a deep reorg — a fresh re-pin, which applies at once (C-F01-1)
                if new.checkpoint != s.mandate.checkpoint {
                    if s.chain.frozen {
                        // Frozen re-pin. The deep reorg invalidated the local view, so there is no
                        // header to validate the checkpoint against and the owner's signature is the
                        // root of trust for recovery (THREAT-MODEL.md, V5 ∧ frozen). It applies AT
                        // ONCE, forward or same-height: the block-height timelock cannot run while
                        // `apply_headers` refuses every header, so a re-pin routed through `pending`
                        // would never activate and the signer would stay frozen for good. Checkpoint-
                        // only (C-F01-2): nothing else may change in the same step, so the recovery
                        // path is not a policy-change path.
                        let mut rest = new.clone();
                        rest.checkpoint = s.mandate.checkpoint;
                        if rest != s.mandate {
                            return Err(Reason::PolicyInvalid.into());
                        }
                        s.nonce = next;
                        s.chain = ChainState::from_checkpoint(&new.checkpoint);
                        s.mandate = new;
                        s.mandate_sig = *msg.sig();
                        return Ok(s);
                    }
                    checkpoint_pinned(&s.chain, &new.checkpoint, best)?;
                }
                let change = match mandate::compare(&s.mandate, &new) {
                    Ok(c) => c,
                    Err(mandate::Immutable::Network) => return Err(Reason::PolicyNetwork.into()),
                    Err(mandate::Immutable::Wallet) => return Err(Reason::PolicyWallet.into()),
                };
                s.nonce = next;
                match change {
                    mandate::Change::Tightening => {
                        s.mandate = new;
                        s.mandate_sig = *msg.sig();
                        s.rebucket(best); // REQ-r23 C: the move is part of the change and sealed with it
                    }
                    mandate::Change::Loosening => {
                        let activation_height = best
                            .checked_add(s.mandate.timelock_blocks)
                            .ok_or_else(|| Refusal::one(Reason::Overflow))?;
                        s.pending = Some(Pending { mandate: new, sig: *msg.sig(), nonce: next, activation_height });
                    }
                }
                Ok(s)
            }
            Message::Cancel { nonce, .. } => {
                if !(msg.verify(&s.owner_pk) || msg.verify(&s.recovery_pk)) {
                    return Err(Reason::PolicySig.into());
                }
                check_nonce(*nonce)?;
                s.nonce = next;
                s.pending = None;
                s.pending_owner = None;
                Ok(s)
            }
            Message::Unfreeze { nonce, .. } => {
                if !msg.verify(&s.owner_pk) {
                    return Err(Reason::PolicySig.into());
                }
                check_nonce(*nonce)?;
                s.nonce = next;
                s.frozen = false;
                Ok(s)
            }
            Message::Rearm { nonce, seq, .. } => {
                if !msg.verify(&s.owner_pk) {
                    return Err(Reason::PolicySig.into());
                }
                check_nonce(*nonce)?;
                s.nonce = next;
                s.armed = true;
                if *seq > s.seq {
                    s.seq = *seq;
                }
                Ok(s)
            }
            Message::RotateOwner { nonce, new_owner_pk, .. } => {
                if !msg.verify(&s.owner_pk) {
                    return Err(Reason::PolicySig.into());
                }
                check_nonce(*nonce)?;
                if s.pending_owner.is_some() {
                    return Err(Reason::PolicyPending.into());
                }
                if parse_p256_pubkey(new_owner_pk).is_none() || new_owner_pk == &s.recovery_pk {
                    return Err(Reason::PolicyInvalid.into());
                }
                let activation_height =
                    best.checked_add(s.mandate.timelock_blocks).ok_or_else(|| Refusal::one(Reason::Overflow))?;
                s.nonce = next;
                s.pending_owner = Some(PendingOwner { new_owner_pk: *new_owner_pk, activation_height });
                Ok(s)
            }
            Message::Recover { nonce, new_owner_pk, .. } => {
                if !msg.verify(&s.recovery_pk) {
                    return Err(Reason::PolicySig.into());
                }
                check_nonce(*nonce)?;
                if parse_p256_pubkey(new_owner_pk).is_none() || new_owner_pk == &s.recovery_pk {
                    return Err(Reason::PolicyInvalid.into());
                }
                s.nonce = next;
                s.owner_pk = *new_owner_pk;
                // a recovery voids everything in flight: the old owner key may be the thief's
                s.pending = None;
                s.pending_owner = None;
                Ok(s)
            }
            // Arm is a statement about a process, not about the sealed state alone: only `apply_arm`,
            // which takes this load's challenge as data, may accept it.
            Message::Arm { .. } => Err(Reason::PolicyInvalid.into()),
            Message::Anchor { .. } => Err(Reason::PolicyInvalid.into()),
            Message::WitnessToken { .. } => Err(Reason::PolicyInvalid.into()),
        }
    }

    /// REQ-r12 §2.3: the one comparison behind both `ARM_SEQ_BEHIND` and `ARM_OPS_BEHIND`, in `apply_arm`
    /// and `apply_anchor` alike — four copies drifted before; this is the only one.
    fn behind(seen: u64, have: u64, reason: Reason) -> Result<(), Refusal> {
        if seen > have {
            return Err(reason.into());
        }
        Ok(())
    }

    /// REQ-r12 §2.9 + §2.3: the override's bindings to the owner's record, in the order the auditor gated —
    /// the policy first (the hard gate: the owner's signature commits to the policy they believe is
    /// installed, the enclave compares against what it holds), then the two counts.
    fn check_override_bindings(&self, expected_policy: &[u8; 32], seq_seen: u64, ops_seen: u64) -> Result<(), Refusal> {
        if *expected_policy != self.policy_digest() {
            return Err(Reason::ArmPolicyMismatch.into());
        }
        Self::behind(seq_seen, self.seq, Reason::ArmSeqBehind)?;
        Self::behind(ops_seen, self.ops, Reason::ArmOpsBehind)
    }

    /// The boot-arm transition (REQ-r7). Verified like every owner message — signature, enclave
    /// id, next nonce (consumed) — plus the two checks that bind it to THIS process: the challenge
    /// the enclave drew at this load, handed in by the shell as data (the core holds no volatile
    /// state), and the sequence the owner last saw, which an enclave that was rolled back cannot
    /// reach. Whether the process is then armed is the shell's volatile fact, never sealed.
    pub fn apply_arm(&self, msg: &Message, boot_challenge: &[u8; 32]) -> Result<State, Refusal> {
        let Message::Arm { nonce, boot_challenge: c, seq_seen, ops_seen, expected_policy, .. } = msg else {
            return Err(Reason::PolicyInvalid.into());
        };
        // REQ-r10-F02 (F-2026-11-21-01): a due rotation activates FIRST, so the signature is verified against
        // the owner at the operation — as every `apply_message` arm does — never against a key being retired
        let mut s = self.clone();
        s.activate_pending();
        if msg.enclave_id() != &s.enclave_id || !msg.verify(&s.owner_pk) {
            return Err(Reason::PolicySig.into());
        }
        let next = s.nonce.checked_add(1).ok_or_else(|| Refusal::one(Reason::Overflow))?;
        if *nonce != next {
            return Err(Reason::PolicyNonce.into());
        }
        if c != boot_challenge {
            return Err(Reason::ArmChallenge.into());
        }
        s.check_override_bindings(expected_policy, *seq_seen, *ops_seen)?;
        s.nonce = next;
        Ok(s)
    }

    /// REQ-r9a C1: the TPM identity an `Anchor`'s proof must be verified against. A TPM-bound state
    /// answers with the SEALED key and Name — the identity bound at this wallet's first anchor, inside
    /// the blob the host cannot change — and the message must name the same two values, otherwise
    /// `ANCHOR_TPM_MISMATCH`: the owner builds the Anchor from a host-supplied `tpm-info`, so a host
    /// could hand the owner the identity of a TPM it controls plus a valid proof from that TPM and
    /// re-point the anti-rollback counter to itself. Only an unbound state (the first, binding
    /// anchor) takes the message's identity: trust-on-first-use, the labeled residual.
    pub fn anchor_identity(&self, msg: &Message) -> Result<([u8; 65], [u8; crate::tpm_attest::NV_NAME_LEN]), Refusal> {
        let Message::Anchor { ak_pk, nv_name, chain, .. } = msg else {
            return Err(Reason::PolicyInvalid.into());
        };
        // REQ-r18a §3b: the chain is the wallet's from `INIT` or never. A state with a chain accepts only an
        // `Anchor` that names the same handle (no downgrade to the counter alone); a state without one — unbound
        // or bound to the counter alone — accepts none that names a chain (an `Anchor` cannot start one: the first
        // extend is authorised by `INIT` alone).
        if self.chain_handle() != *chain {
            return Err(Reason::AnchorTpmMismatch.into());
        }
        match self.tpm.as_ref() {
            Some(bound) => {
                if bound.ak_pk != *ak_pk || bound.nv_name != *nv_name {
                    return Err(Reason::AnchorTpmMismatch.into());
                }
                Ok((bound.ak_pk, bound.nv_name))
            }
            None => Ok((*ak_pk, *nv_name)),
        }
    }

    /// REQ-r18: the handle of the chain index this state is bound to, if any.
    pub fn chain_handle(&self) -> Option<u32> {
        self.tpm.as_ref().and_then(|t| t.chain.as_ref()).map(|c| c.handle)
    }

    /// The anchor transition (REQ-r9 §2.5, REQ-r9a): every check of `apply_arm` — owner signature,
    /// enclave id, next nonce (consumed), this load's challenge, the sequence the owner saw — plus the
    /// structural check of the pinned material and the identity rule of `anchor_identity`; then the
    /// state pins the TPM and expects `live_counter` — the value the shell verified in the proof the
    /// host deposited for THIS call (REQ-r9a C3), never the message's static snapshot: between the
    /// owner's `tpm-certify` and this apply the daemon's own persists may have moved the counter. The
    /// owner's attested `counter` is the LOWER BOUND: a live value below it is a lying host or a
    /// replaced TPM (`ANCHOR_COUNTER_BEHIND`). The shell seals the result (which bumps `expected` to
    /// `live_counter + 1`) and arms the load.
    ///
    /// REQ-r18: on a state with a chain the shell also hands in `live_chain`, the chain value it verified in the
    /// same deposit (RESP-r18 c6), and the state expects that value (the seal then moves it by its one extend).
    /// Without it such a state is not anchored (`TPM_REQUIRED`); a chain value for a state without a chain is
    /// refused.
    pub fn apply_anchor(
        &self,
        msg: &Message,
        boot_challenge: &[u8; 32],
        live_counter: u64,
        live_chain: Option<[u8; 32]>,
    ) -> Result<State, Refusal> {
        let Message::Anchor { nonce, boot_challenge: c, counter, seq_seen, ops_seen, expected_policy, .. } = msg else {
            return Err(Reason::PolicyInvalid.into());
        };
        // REQ-r10-F02 (F-2026-11-21-01): a due rotation activates FIRST, so the signature is verified against
        // the owner at the operation — as every `apply_message` arm does — never against a key being retired
        let mut s = self.clone();
        s.activate_pending();
        if msg.enclave_id() != &s.enclave_id || !msg.verify(&s.owner_pk) {
            return Err(Reason::PolicySig.into());
        }
        let next = s.nonce.checked_add(1).ok_or_else(|| Refusal::one(Reason::Overflow))?;
        if *nonce != next {
            return Err(Reason::PolicyNonce.into());
        }
        if c != boot_challenge {
            return Err(Reason::ArmChallenge.into());
        }
        s.check_override_bindings(expected_policy, *seq_seen, *ops_seen)?;
        let (ak_pk, nv_name) = s.anchor_identity(msg)?;
        if live_counter < *counter {
            return Err(Reason::AnchorCounterBehind.into());
        }
        let chain = match (s.chain_handle(), live_chain) {
            (Some(handle), Some(value)) => Some(crate::tpm_attest::ChainAnchor { handle, value }),
            (Some(_), None) => return Err(Reason::TpmRequired.into()),
            (None, Some(_)) => return Err(Reason::PolicyInvalid.into()),
            (None, None) => None,
        };
        let anchor = crate::tpm_attest::TpmAnchor { ak_pk, nv_name, expected: live_counter, chain };
        if !anchor.well_formed() {
            return Err(Reason::PolicyInvalid.into());
        }
        s.nonce = next;
        s.tpm = Some(anchor);
        Ok(s)
    }
}

/// RESP-r10-F01 leg 2: on the unfrozen path a changed checkpoint is accepted only if **every** field
/// is pinned by this enclave's own chain view — validate or refuse, never document-and-trust.
/// `hash`/`height` must be a verified recent header `r` at or below `best`; `time` and `bits` must be
/// `r`'s; `period_start_time`/`period_bits` must be the current period's values, which the enclave
/// knows exactly only while `r` lies in the current retarget period (`apply_headers` keeps the
/// previous period's start time but not its bits exactly on every network) — a header of an earlier
/// period is not re-pinnable while unfrozen. Anything else is `POLICY_INVALID`.
fn checkpoint_pinned(chain: &ChainState, c: &Checkpoint, best: u32) -> Result<(), Refusal> {
    let invalid = || Refusal::one(Reason::PolicyInvalid);
    if c.height > best {
        return Err(invalid());
    }
    let r = chain.recent.iter().find(|r| r.hash == c.hash && r.height == c.height).ok_or_else(invalid)?;
    if c.time != r.time || c.bits != r.bits {
        return Err(invalid());
    }
    let period_start_height = best.saturating_sub(best.checked_rem(crate::headers::INTERVAL).unwrap_or(0));
    if r.height < period_start_height
        || c.period_start_time != chain.period_start_time
        || c.period_bits != chain.period_bits
    {
        return Err(invalid());
    }
    Ok(())
}
