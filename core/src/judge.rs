//! The policy engine (invariants I5–I9): classified transaction + state → verdict, and the
//! state the verdict charges.
//!
//! Order: freshness and liveness gates → structure rules → arithmetic (checked, overflow refuses)
//! → per-transaction caps → per-window caps → commit. A refusal charges nothing, with one
//! deliberate exception: a witness token that reveals a rollback **disarms** the signer, and that
//! change is returned so the enclave seals it.

use alloc::string::String;
use alloc::vec::Vec;

use crate::classify::{Classified, InputClass, OutputClass};
use crate::mandate::PayjoinRule;
use crate::reason::{Reason, Refusal};
use crate::state::State;
use crate::update::Message;

/// What a signature will be a receipt for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Sequence number this signature takes.
    pub seq: u64,
    /// Txid of the unsigned transaction.
    pub txid: [u8; 32],
    /// Net outflow (Σ own in − Σ own out; 0 when receiving).
    pub net_outflow: u64,
    /// Σ unlisted.
    pub unlisted: u64,
    /// REQ-r20: Σ returns.
    pub ret: u64,
    /// REQ-r20: Σ voucher payments.
    pub voucher: u64,
    /// Σ per trusted label.
    pub trusted: Vec<(String, u64)>,
    /// Fee (Σ all in − Σ all out).
    pub fee: u64,
    /// Best height at judgement.
    pub height: u32,
    /// Installed mandate hash.
    pub mandate_hash: [u8; 32],
    /// Pending mandate hash, if any.
    pub pending_hash: Option<[u8; 32]>,
    /// Owner nonce at judgement.
    pub nonce: u64,
    /// REQ-r12: the operation count of the state judged (the shell's seal advances it by one).
    pub ops: u64,
}

/// The verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Sign. `state` is the charged state to seal **before** signing.
    Accept {
        /// Charged state.
        state: State,
        /// Receipt material.
        summary: Summary,
    },
    /// Refuse. `disarm` is `Some` when the refusal itself changed the state (rollback suspected).
    Refuse {
        /// Reasons.
        refusal: Refusal,
        /// State to seal, if the refusal changed it.
        disarm: Option<State>,
    },
}

#[cfg(feature = "hollow-test")]
/// Guard knobs for the hollow-test suite only. Every field defaults to `true`; a test flips one
/// to prove the matching vector goes red. Absent from every non-test build.
#[derive(Clone, Copy, Debug)]
pub struct Guards {
    /// I5/I11: charge the window before signing.
    pub commit_before_sign: bool,
    /// window caps enforced
    pub window_caps: bool,
}

#[cfg(feature = "hollow-test")]
impl Default for Guards {
    fn default() -> Self {
        Guards { commit_before_sign: true, window_caps: true }
    }
}

fn add(a: u64, b: u64) -> Result<u64, Refusal> {
    a.checked_add(b).ok_or_else(|| Refusal::one(Reason::Overflow))
}

/// Judge `c` against `state` with an optional witness token.
pub fn judge(state: &State, c: &Classified, witness: Option<&Message>) -> Verdict {
    #[cfg(feature = "hollow-test")]
    let guards = Guards::default();
    judge_inner(
        state,
        c,
        witness,
        #[cfg(feature = "hollow-test")]
        guards,
    )
}

#[cfg(feature = "hollow-test")]
/// Judge with explicit guard knobs (hollow-test suite only).
pub fn judge_with_guards(state: &State, c: &Classified, witness: Option<&Message>, g: Guards) -> Verdict {
    judge_inner(state, c, witness, g)
}

fn judge_inner(
    state: &State,
    c: &Classified,
    witness: Option<&Message>,
    #[cfg(feature = "hollow-test")] g: Guards,
) -> Verdict {
    let mut s = state.clone();
    s.activate_pending();
    s.roll_window();
    match judge_checks(
        &mut s,
        c,
        witness,
        #[cfg(feature = "hollow-test")]
        g,
    ) {
        Ok(summary) => Verdict::Accept { state: s, summary },
        Err((refusal, disarm)) => Verdict::Refuse { refusal, disarm: if disarm { Some(s) } else { None } },
    }
}

/// The liveness gates: the facts of the sealed state under which nothing is judged and nothing is signed (REQ-r17 §2,
/// F1 of the re-audit of 2026-12-06). JUDGE and SIGN both call it, so a transaction judged before the owner's freeze, a
/// rollback disarm, a deep-reorg freeze or the mandate's expiry is not signed after it. Returns the best header.
///
/// The freshness witness is not part of it: the token is the host's input and the best header moves only when the
/// host feeds headers, so the token JUDGE accepted replays at SIGN unchanged; what the witness check leaves in the
/// state is `armed`, which is here.
pub fn liveness_gate(s: &State) -> Result<crate::state::HeaderRec, Reason> {
    if s.frozen {
        return Err(Reason::Frozen);
    }
    if !s.armed {
        return Err(Reason::FreshnessSeqBehind);
    }
    if s.chain.frozen {
        return Err(Reason::ChainReorg);
    }
    let best = s.chain.best.ok_or(Reason::ChainStale)?;
    if best.height > s.mandate.not_after_height {
        return Err(Reason::MandateExpired);
    }
    Ok(best)
}

fn judge_checks(
    s: &mut State,
    c: &Classified,
    witness: Option<&Message>,
    #[cfg(feature = "hollow-test")] g: Guards,
) -> Result<Summary, (Refusal, bool)> {
    let m = s.mandate.clone();
    let l = m.limits;
    let no = |r: Reason| (Refusal::one(r), false);

    // --- liveness gates (one function, shared with SIGN: REQ-r17 §2) ---
    let best = liveness_gate(s).map_err(no)?;

    // --- freshness witness (R13: two checks, tip and sequence) ---
    if m.freshness.required {
        let Some(tok) = witness else { return Err(no(Reason::FreshnessMissing)) };
        let Message::WitnessToken { enclave_id, tip_hash, tip_height, last_seen_seq, .. } = tok else {
            return Err(no(Reason::FreshnessSig));
        };
        let Some(pk) = &m.freshness.witness_pk else { return Err(no(Reason::FreshnessMissing)) };
        if enclave_id != &s.enclave_id || !tok.verify(pk) {
            return Err(no(Reason::FreshnessSig));
        }
        let lag = best.height.checked_sub(*tip_height).ok_or_else(|| no(Reason::FreshnessTip))?;
        if lag > m.freshness.max_tip_lag {
            return Err(no(Reason::FreshnessTip));
        }
        let known = (best.height == *tip_height && best.hash == *tip_hash)
            || s.chain.recent.iter().any(|h| h.height == *tip_height && h.hash == *tip_hash);
        if !known {
            return Err(no(Reason::FreshnessTip));
        }
        if *last_seen_seq > s.seq {
            // the world has seen receipts this enclave does not remember: rollback suspected
            s.armed = false;
            return Err((Refusal::one(Reason::FreshnessSeqBehind), true));
        }
    }

    // --- structure rules ---
    let mut reasons: Vec<Reason> = Vec::new();
    if c.version != 1 && c.version != 2 {
        reasons.push(Reason::TxVersion);
    }
    if c.rbf && !m.rules.rbf {
        reasons.push(Reason::RbfForbidden);
    }
    let foreign_present = c.inputs.iter().any(|i| matches!(i, InputClass::Foreign { .. }));
    if foreign_present && m.rules.payjoin == PayjoinRule::None {
        reasons.push(Reason::InputForeignForbidden);
    }
    if !c.inputs.iter().any(|i| matches!(i, InputClass::Own { .. })) {
        // nothing to sign: not a refusal class of its own; the host asked for nothing
        reasons.push(Reason::InputNotOwn);
    }

    // --- sums (checked) ---
    let mut own_in = 0u64;
    let mut all_in = 0u64;
    for i in &c.inputs {
        match i {
            InputClass::Own { amount, .. } => {
                own_in = add(own_in, *amount).map_err(|r| (r, false))?;
                all_in = add(all_in, *amount).map_err(|r| (r, false))?;
            }
            InputClass::Foreign { amount } => {
                all_in = add(all_in, *amount).map_err(|r| (r, false))?;
            }
        }
    }
    let mut own_out = 0u64;
    let mut all_out = 0u64;
    let mut unlisted = 0u64;
    let mut unknown_dest = false;
    let mut ret = 0u64;
    let mut ret_present = false;
    let mut voucher = 0u64;
    let mut vouchers: Vec<&crate::voucher::Voucher> = Vec::new();
    let mut trusted: Vec<(String, u64)> = Vec::new();
    let mut new_bound = s.own_index_bound;
    for o in &c.outputs {
        match o {
            OutputClass::Own { path, amount } => {
                own_out = add(own_out, *amount).map_err(|r| (r, false))?;
                all_out = add(all_out, *amount).map_err(|r| (r, false))?;
                let b = &mut new_bound[path.branch as usize];
                let next = path.index.saturating_add(1);
                if next > *b {
                    *b = next;
                }
            }
            OutputClass::Trusted { dest, amount } => {
                all_out = add(all_out, *amount).map_err(|r| (r, false))?;
                // R13 (F-2026-12-02-03): the index comes from the classification of the very mandate judged here
                // (the shell activates the pending mandate before it classifies); out of range is a refusal, never
                // an empty label that would charge nothing
                let label = m
                    .destinations
                    .trusted
                    .get(*dest)
                    .map(|d| d.label.clone())
                    .ok_or_else(|| no(Reason::TrustedIndex))?;
                match trusted.iter_mut().find(|(l, _)| *l == label) {
                    Some((_, v)) => *v = add(*v, *amount).map_err(|r| (r, false))?,
                    None => trusted.push((label, *amount)),
                }
            }
            OutputClass::Unlisted { amount } => {
                all_out = add(all_out, *amount).map_err(|r| (r, false))?;
                unlisted = add(unlisted, *amount).map_err(|r| (r, false))?;
                unknown_dest = true;
            }
            OutputClass::Return { amount, .. } => {
                all_out = add(all_out, *amount).map_err(|r| (r, false))?;
                ret = add(ret, *amount).map_err(|r| (r, false))?;
                ret_present = true;
            }
            OutputClass::Voucher { amount, voucher: v } => {
                all_out = add(all_out, *amount).map_err(|r| (r, false))?;
                voucher = add(voucher, *amount).map_err(|r| (r, false))?;
                vouchers.push(v);
            }
            OutputClass::OpReturn => {}
        }
    }
    // own inputs raise the receive/change bound too (the enclave learns used indices from spends, D-5 of round 1) —
    // but by no more than an own output could: to at most `ownIndexGap` above the bound this state held at entry
    // (REQ-r23 D2, issue #165). A farther input is still spent and moves the bound by one gap, not to its own index,
    // which let a coin of dust at a far address open that region to own outputs. Measured against the entry bound,
    // so several far inputs in one transaction move it by one gap, not by one each.
    for i in &c.inputs {
        if let InputClass::Own { path, .. } = i {
            let held = s.own_index_bound[path.branch as usize];
            let b = &mut new_bound[path.branch as usize];
            let next = path.index.saturating_add(1).min(held.saturating_add(m.limits.own_index_gap));
            if next > *b {
                *b = next;
            }
        }
    }
    if all_out > all_in {
        return Err(no(Reason::PsbtParse));
    }
    let fee = all_in.saturating_sub(all_out);
    let net_outflow = own_in.saturating_sub(own_out);
    let inflow = own_out > own_in;

    if foreign_present && m.rules.payjoin == PayjoinRule::InflowOnly && !inflow && net_outflow > 0 {
        reasons.push(Reason::InputForeignForbidden);
    }

    // --- per-transaction caps ---
    if net_outflow > l.max_per_tx {
        reasons.push(Reason::CapTx);
    }
    if m.version == crate::mandate::MANDATE_VERSION_2 {
        // REQ-r20: version 2 has no class for a script nobody vouched for. The refusal is by the output's
        // presence, not by its amount: zero caps alone would let a zero-value output through.
        if unknown_dest {
            reasons.push(Reason::DestUnknown);
        }
    } else if unlisted > m.destinations.unlisted.max_per_tx {
        reasons.push(Reason::CapUnlistedTx);
    }
    // REQ-r20 §3.4: the return class is judged only when a return is present (a lowered cap never refuses a
    // payment that returns nothing), and then by presence too: a zero cap is "class off", which a zero-value
    // return must not slip under. No `payouts` at all with a return present cannot come from `classify`; refused.
    let ret_caps = m.destinations.payouts.as_ref().map(|p| p.ret);
    if ret_present {
        match ret_caps {
            Some(c) if c.max_per_tx > 0 && ret <= c.max_per_tx => {}
            _ => reasons.push(Reason::CapReturnTx),
        }
    }
    // REQ-r20 §3.2: each voucher is the owner's word for this enclave, in time and not yet used. The key is the
    // one the mandate names for vouchers, else the owner key; the height is the enclave's own best header; the
    // nonce is looked up in the sealed list, and two outputs of one transaction cannot share a voucher.
    //
    // An entry leaves the list when the chain view has passed its height, in any accepted payment, with a voucher
    // or without. The floor is one above the highest height that ever left the list, and a voucher below the floor
    // is expired for good: the chain view can go back (a reorg, the owner's re-pin of a frozen chain), the floor
    // cannot, so a voucher that paid and was dropped is never in time again. Only a voucher the owner signed can
    // raise the floor; a host that pushes the chain view up cannot. The list is bounded where it grows: the payment
    // that would overfill it is refused and not charged, and `MAX_AHEAD` bounds how long an entry can stay.
    let mut floor = s.voucher_floor;
    let mut used: Vec<crate::voucher::Used> = Vec::with_capacity(s.vouchers_used.len());
    for u in &s.vouchers_used {
        if u.not_after < best.height {
            floor = floor.max(u.not_after.saturating_add(1));
        } else {
            used.push(*u);
        }
    }
    if !vouchers.is_empty() {
        let pk = m.destinations.payouts.as_ref().and_then(|p| p.voucher_pk).unwrap_or(s.owner_pk);
        for v in &vouchers {
            if v.enclave_id != s.enclave_id {
                reasons.push(Reason::VoucherEnclave);
            }
            if !v.verify(&pk) {
                reasons.push(Reason::VoucherSig);
            }
            if best.height > v.not_after || v.not_after < floor {
                reasons.push(Reason::VoucherExpired);
            }
            if v.not_after > best.height.saturating_add(crate::voucher::MAX_AHEAD) {
                reasons.push(Reason::VoucherTooFar);
            }
            if used.iter().any(|u| u.nonce == v.nonce) {
                reasons.push(Reason::VoucherUsed);
            } else if used.len() >= crate::voucher::MAX_USED {
                reasons.push(Reason::VoucherListFull);
            } else {
                used.push(crate::voucher::Used { nonce: v.nonce, not_after: v.not_after });
            }
        }
    }
    for (label, v) in &trusted {
        if let Some(d) = m.destinations.trusted.iter().find(|d| &d.label == label) {
            if *v > d.max_per_tx {
                reasons.push(Reason::CapTrustedTx(label.clone()));
            }
        }
    }
    if fee > l.max_fee_abs {
        reasons.push(Reason::FeeAbs);
    }
    // REQ-r17 §5 (F13): the mandate's validation bounds the rate, so the product does not overflow; if it ever
    // did, that is a refusal — a cap is never skipped
    let max_fee = l.max_fee_rate.checked_mul(c.vsize_lower_bound).ok_or_else(|| no(Reason::Overflow))?;
    if fee > max_fee {
        reasons.push(Reason::FeeRate);
    }

    // --- per-window caps ---
    // REQ-r15: each cap is judged against the sum of every slot of the ring (the last `N + 1` buckets) plus the
    // candidate — an overflow of that sum is a refusal (IMPL checkpoint 1)
    let w = &s.window;
    let overflow = || (Refusal::one(Reason::Overflow), false);
    let w_outflow = add(w.outflow_sum().ok_or_else(overflow)?, net_outflow).map_err(|r| (r, false))?;
    let w_unlisted = add(w.unlisted_sum().ok_or_else(overflow)?, unlisted).map_err(|r| (r, false))?;
    let w_fees = add(w.fees_sum().ok_or_else(overflow)?, fee).map_err(|r| (r, false))?;
    let w_ret = add(w.ret_sum().ok_or_else(overflow)?, ret).map_err(|r| (r, false))?;
    let w_voucher = add(w.voucher_sum().ok_or_else(overflow)?, voucher).map_err(|r| (r, false))?;
    #[cfg(feature = "hollow-test")]
    let window_caps = g.window_caps;
    #[cfg(not(feature = "hollow-test"))]
    let window_caps = true;
    if window_caps {
        if w_outflow > l.window_max_outflow {
            reasons.push(Reason::CapWindow);
        }
        // Version 2 has no unlisted class (an output of that kind is refused above as DEST_UNKNOWN). Its zero caps
        // are not a window cap: usage that a version 1 mandate left in the window must not refuse every later
        // payment until the window rolls.
        if m.version != crate::mandate::MANDATE_VERSION_2 && w_unlisted > m.destinations.unlisted.max_per_window {
            reasons.push(Reason::CapUnlistedWindow);
        }
        // By presence, as the per-transaction cap above: a zero window cap is "class off" too, and a zero-value
        // return against an empty counter must not slip under it.
        if ret_present && !matches!(ret_caps, Some(c) if c.max_per_window > 0 && w_ret <= c.max_per_window) {
            reasons.push(Reason::CapReturnWindow);
        }
        // the voucher class, by presence as well: a zero cap is the class off, a zero-value payment included
        let voucher_cap = m.destinations.payouts.as_ref().map(|p| p.voucher_max_per_window).unwrap_or(0);
        let within = voucher_cap > 0 && w_voucher <= voucher_cap;
        if !vouchers.is_empty() && !within {
            reasons.push(Reason::CapVoucherWindow);
        }
        if let Some(cap) = l.max_fee_per_window {
            if w_fees > cap {
                reasons.push(Reason::FeeWindow);
            }
        }
    }
    // per trusted label: the window sum for the check, the head slot for the commit
    let head = w.head_slot();
    let ring = w.ring_len();
    let mut w_trusted = w.trusted.clone();
    for (label, v) in &trusted {
        let d = m.destinations.trusted.iter().find(|d| &d.label == label);
        // REQ-r16 §1 (issue #40): the usage list is bounded where it grows, by the bound the decode enforces — the
        // live length at every push. A label that would be the 65th is refused and not charged: a state the judge
        // returns always decodes. It heals as the usage of labels no longer in the mandate expires.
        if !w_trusted.iter().any(|(l, _)| l == label) {
            if w_trusted.len() >= crate::state::MAX_TRUSTED_USAGE {
                reasons.push(Reason::TrustedUsageFull);
                continue;
            }
            w_trusted.push((label.clone(), alloc::vec![0; ring]));
        }
        let entry = w_trusted.iter_mut().find(|(l, _)| l == label).ok_or_else(overflow)?;
        let slot = entry.1.get_mut(head).ok_or_else(overflow)?;
        *slot = add(*slot, *v).map_err(|r| (r, false))?;
        let total = crate::state::ring_sum(&entry.1).ok_or_else(overflow)?;
        if window_caps {
            if let Some(d) = d {
                if total > d.max_per_window {
                    reasons.push(Reason::CapTrustedWindow(label.clone()));
                }
            }
        }
    }

    if !reasons.is_empty() {
        return Err((Refusal(reasons), false));
    }

    // --- commit ---
    let seq = s.seq.checked_add(1).ok_or_else(|| no(Reason::Overflow))?;
    #[cfg(feature = "hollow-test")]
    let commit = g.commit_before_sign;
    #[cfg(not(feature = "hollow-test"))]
    let commit = true;
    if commit {
        // the candidate goes into the head bucket (the sums above were only for the check)
        let h = s.window.head_slot();
        s.window.outflow[h] = add(s.window.outflow[h], net_outflow).map_err(|r| (r, false))?;
        s.window.unlisted[h] = add(s.window.unlisted[h], unlisted).map_err(|r| (r, false))?;
        s.window.fees[h] = add(s.window.fees[h], fee).map_err(|r| (r, false))?;
        s.window.ret[h] = add(s.window.ret[h], ret).map_err(|r| (r, false))?;
        s.window.voucher[h] = add(s.window.voucher[h], voucher).map_err(|r| (r, false))?;
        s.vouchers_used = used;
        s.voucher_floor = floor;
        s.window.trusted = w_trusted;
        s.own_index_bound = new_bound;
        s.seq = seq;
    }
    Ok(Summary {
        seq,
        ops: s.ops,
        txid: c.txid,
        net_outflow,
        unlisted,
        ret,
        voucher,
        trusted,
        fee,
        height: best.height,
        mandate_hash: m.hash(),
        pending_hash: s.pending.as_ref().map(|p| p.mandate.hash()),
        nonce: s.nonce,
    })
}
