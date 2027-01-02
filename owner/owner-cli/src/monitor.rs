//! The owner's monitor (REQ-r4 / RESP-r4): chain observation first, receipts second, FREEZE as the
//! reflex. Runs on the operator machine with its OWN chain source; `signerd` is untrusted input and
//! a receipt is believed only after its identity signature verifies. Not TCB — which is why its
//! alarm is believable: nothing on the signer host decides what the monitor sees.
//!
//! One pass = one verdict (OK / WARN / ALARM). The only state kept across runs is the verified
//! receipt high-water mark `(session_id, seq)`, written BEFORE the pass's verdict so a restarted
//! monitor cannot forget a seq it has seen (C-R4-5: the journal line per pass is the heartbeat).
//!
//! Two rules from the external review of 2026-11-25: every step after the configuration is soft — a
//! failure is a WARN with a code (`STATE_WRITE`, `CHAIN_SOURCE`, `WITNESS_SKIPPED`, `WITNESS_REFUSED`),
//! never the end of the pass, so the FREEZE reflex and the journal line are reached whatever else failed
//! (#13); and the node source remembers the hashes of the blocks it walked and re-walks from the deepest
//! one that still stands when the chain was reorganised (#14).
//!
//! Issue #124: the status is read only as attested under the wallet record's identity key, and compared with the
//! record the way `status`, `arm` and `anchor` compare it — a pending loosening, a pending rotation, a changed
//! key or mandate that the record did not authorize is an ALARM (`POLICY_DIFFERS`), because a timelock protects
//! only an owner who looks. A status that cannot be read or verified is a WARN, and an ALARM (`STATUS_SILENT`)
//! after `stall_after` passes in a row: a change cannot be seen while the status is silent. The end of the
//! mandate is a WARN before it comes (`MANDATE_ENDING`) and after (`MANDATE_EXPIRED`). Issue #141: a pass whose
//! verdict is ALARM issues no witness token (`WITNESS_WITHHELD`). Issue #172: a build the project has withdrawn
//! for this kind of wallet is a WARN at every pass (`WITHDRAWN_BUILD`).
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use signer_core::update::Message;

use crate::{
    btc_sat, count_findings, hash_of, json_u32, not_armed_text, open_locator, policy_findings, sign_message,
    status_for_monitor, submit_message, to_mandate, MandateJson, Signerd, WalletRecord,
};

#[derive(Clone, Debug)]
pub struct Cfg {
    pub wallet: PathBuf,
    pub mandate: PathBuf,
    pub esplora: String,
    pub interval: u64,
    pub journal: PathBuf,
    pub once: bool,
    pub freeze: bool,
    pub witness_key: Option<String>,
    pub stall_after: u32,
    pub max_tip_lag: Option<u32>,
    pub max_addresses: u32,
    /// Pause between Esplora requests (a public Esplora rate-limits; the owner's own node does not).
    pub esplora_delay_ms: u64,
    /// A full scan of the reachable range every N passes (1 = always); other passes are incremental.
    pub full_every: u64,
    /// The owner's own node (C-R4-3): read-only RPC + cookie. When set, it is the chain source and
    /// `esplora` is ignored.
    pub node_rpc: Option<String>,
    pub node_cookie: Option<PathBuf>,
    /// Spends the owner has looked at and accepted as known losses/known events: they stop
    /// re-alarming (persisted beside the journal). An acknowledgement is a human decision, logged.
    pub acknowledge: Vec<String>,
    /// WARN when the mandate's `notAfterHeight` is this many blocks away or fewer.
    pub mandate_end_warn: u32,
}

/// The persisted high-water mark (C-R4-5 / D-R4-6): written before the verdict.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
struct Hwm {
    session_id: String,
    seq: u64,
    passes: u64,
    stall_passes: u32,
    /// Issue #124: consecutive passes without an attested status.
    #[serde(default)]
    silent_passes: u32,
    /// Issue #187: consecutive passes in which a bound, armed signer's last TPM-gated call was not fresh.
    #[serde(default)]
    stale_passes: u32,
    /// Verified receipt txids seen so far (display order), so a receipt line that vanishes from
    /// the host's log is itself visible as a regression.
    #[serde(default)]
    txids: Vec<String>,
    /// REQ-r20: the transactions whose return or voucher payment has been named in a report ("NEW return…").
    /// Written after the report is printed, so a pass that is stopped half-way repeats the line next time and
    /// never loses it.
    #[serde(default)]
    class_reported: Vec<String>,
}

#[derive(Serialize)]
struct PassLine<'a> {
    ts: u64,
    pass: u64,
    verdict: &'static str,
    codes: Vec<String>,
    tip_height: u32,
    enclave_best: u32,
    hwm_session: &'a str,
    hwm_seq: u64,
    receipts_verified: usize,
    spends_onchain: usize,
    outflow_window_sat: u64,
    scanned_addresses: u32,
    froze: bool,
    notes: Vec<String>,
}

#[derive(Clone, Debug)]
struct Verified {
    session_id: String,
    seq: u64,
    txid: String,
    net_outflow: u64,
    /// REQ-r12: the operation count the signing was judged from (the receipt is the signed channel for it).
    ops: u64,
    /// REQ-r20: what this signing paid as returns and by voucher (zero in a receipt from before version 3).
    ret: u64,
    voucher: u64,
}

/// REQ-r20: what the verified receipts say left as returns and by voucher. A return pays whoever holds the payer's
/// key, so a return the owner did not expect is what to look for: each one that is new in this pass gets a line of
/// its own with its txid (a `seq` cannot be looked up on the chain) and its amount, and one line per class gives the
/// total over the log. A transaction signed twice has two receipts and is counted once.
fn class_notes(receipts: &[Verified], new: &std::collections::HashSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let once: Vec<&Verified> = receipts.iter().filter(|r| seen.insert(r.txid.as_str())).collect();
    for r in once.iter().filter(|r| new.contains(&r.txid)) {
        if r.ret > 0 {
            out.push(format!(
                "NEW return: {} sat went back to the address that paid, in {} (seq {}) — if you did not expect this \
                 refund, look at it: a return pays whoever holds the payer's key",
                r.ret, r.txid, r.seq
            ));
        }
        if r.voucher > 0 {
            out.push(format!("NEW voucher payment: {} sat paid by voucher in {} (seq {})", r.voucher, r.txid, r.seq));
        }
    }
    let total = |f: fn(&Verified) -> u64| -> (usize, u64) {
        let paid: Vec<u64> = once.iter().map(|r| f(r)).filter(|v| *v > 0).collect();
        (paid.len(), paid.iter().fold(0u64, |a, v| a.saturating_add(*v)))
    };
    let (n, sum) = total(|r| r.ret);
    if n > 0 {
        out.push(format!("returns in this log: {sum} sat in {n} transaction(s)"));
    }
    let (n, sum) = total(|r| r.voucher);
    if n > 0 {
        out.push(format!("paid by voucher in this log: {sum} sat in {n} transaction(s)"));
    }
    out
}

/// #172: the record's measurement and kind against the tool's list of withdrawn builds.
fn withdrawn_build(w: &WalletRecord) -> Option<String> {
    let has_chain = w.genesis.as_ref().is_some_and(|g| g.chain.is_some());
    crate::withdrawn::lookup(&w.mrenclave, has_chain)
        .map(|e| format!("{} — move the wallet to a build that is not withdrawn", e.sentence()))
}

/// The end of the mandate against the chain tip: after `notAfterHeight` the enclave refuses every signing
/// (`core/src/judge.rs`), so the owner is told `margin` blocks ahead. `None` without a chain view or far from it.
fn mandate_end(tip_height: u32, not_after_height: u32, margin: u32) -> Option<(&'static str, String)> {
    if tip_height == 0 {
        return None;
    }
    if tip_height > not_after_height {
        return Some((
            "MANDATE_EXPIRED",
            format!("the mandate ended at height {not_after_height} (chain tip {tip_height}): the enclave refuses every signing until you install a mandate with a later notAfterHeight"),
        ));
    }
    let left = not_after_height.saturating_sub(tip_height);
    (left <= margin).then(|| {
        (
            "MANDATE_ENDING",
            format!("the mandate ends at height {not_after_height}, in {left} blocks (about {} hours): after that the enclave refuses every signing; a mandate with a later notAfterHeight is a loosening and waits out the timelock first", left.saturating_div(6)),
        )
    })
}

/// Issue #187 (seen in the fork drill of 2027-01-02): what the pair `boot_armed` true, `tpm_last_fresh` false means.
const TPM_NOT_FRESH_TEXT: &str = "the signer is armed from its last start, but its last call that needed the TPM's proof was refused. Four readings: another copy of the state is running and has moved the TPM (look for a second signer process or container on the server); the state file was replaced by an older one; a state was written and the TPM's update after it failed; or one TPM read failed or gave no proof, which clears at the next block. The daemon's log names the refusal (STATE_STALE, STATE_ROLLBACK, TPM_REQUIRED, TPM_PARSE, TPM_NONCE) and tells them apart. Find out which before any `anchor`: an `anchor` makes the state this signer holds the current one";

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

struct Esplora {
    base: String,
    http: reqwest::blocking::Client,
    delay: std::time::Duration,
}

impl Esplora {
    fn new(base: &str, delay_ms: u64) -> Self {
        Esplora {
            base: base.trim_end_matches('/').to_string(),
            http: reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default(),
            delay: std::time::Duration::from_millis(delay_ms),
        }
    }
    /// One request, throttled; a 429 or a transport error backs off (2, 4, 8, 16, 32 s) before
    /// giving up — a public Esplora throttles bursts, and the monitor must outlive that.
    fn text(&self, path: &str) -> Result<String> {
        let mut backoff = 2u64;
        let mut last = String::new();
        for attempt in 0..6 {
            std::thread::sleep(self.delay);
            match self.http.get(format!("{}{path}", self.base)).send() {
                Ok(r) if r.status().as_u16() == 429 => last = "429".into(),
                Ok(r) => return Ok(r.error_for_status()?.text()?),
                Err(e) => last = e.to_string(),
            }
            if attempt < 5 {
                std::thread::sleep(std::time::Duration::from_secs(backoff));
                backoff = backoff.saturating_mul(2);
            }
        }
        Err(anyhow!("{} gave up after retries: {last}", self.base))
    }
    fn json(&self, path: &str) -> Result<serde_json::Value> {
        Ok(serde_json::from_str(&self.text(path)?)?)
    }
    /// An answer that must be a JSON list. Anything else — an error sent as an object with status 200 by the
    /// explorer or a proxy — is a failed read, never "no history": an empty default would look like a finished
    /// scan without spends.
    fn list(&self, path: &str) -> Result<Vec<serde_json::Value>> {
        match self.json(path)? {
            serde_json::Value::Array(a) => Ok(a),
            _ => Err(anyhow!("{}{path}: the answer is not a list", self.base)),
        }
    }
    fn tip(&self) -> Result<(u32, String)> {
        let h: u32 = self.text("/blocks/tip/height")?.trim().parse()?;
        let hash = self.text("/blocks/tip/hash")?.trim().to_string();
        Ok((h, hash))
    }
    /// Every transaction touching `addr`: one call returns the mempool ones plus the first 25
    /// confirmed; the chain part is paged by 25 until a short page — complete for the address.
    fn address_txs(&self, addr: &str) -> Result<Vec<serde_json::Value>> {
        let mut out: Vec<serde_json::Value> = self.list(&format!("/address/{addr}/txs"))?;
        let mut confirmed_in_page = out.iter().filter(|t| t["status"]["confirmed"].as_bool() == Some(true)).count();
        let mut last = out
            .iter()
            .rev()
            .find(|t| t["status"]["confirmed"].as_bool() == Some(true))
            .and_then(|t| t["txid"].as_str())
            .map(String::from);
        while confirmed_in_page >= 25 {
            let Some(l) = last.clone() else { break };
            let page: Vec<serde_json::Value> = self.list(&format!("/address/{addr}/txs/chain/{l}"))?;
            confirmed_in_page = page.len();
            last = page.last().and_then(|t| t["txid"].as_str()).map(String::from);
            out.extend(page);
        }
        Ok(out)
    }
}

/// Receipts from the (untrusted) host, each believed only after its identity signature verifies.
fn verified_receipts(
    sd: &Signerd,
    w: &WalletRecord,
    codes: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> Result<Vec<Verified>> {
    let lines = sd.get("/v1/receipts")?;
    verify_receipt_lines(&lines, &w.identity_pk, &w.enclave_id, codes, notes)
}

/// #146, for `arm` and `anchor`: the highest `seq` among the receipts the daemon gives that verify under the
/// record's identity. `Ok(None)`: the daemon gave none that verify. The server can keep receipts back, so a low
/// answer proves nothing; a high one does — the enclave signed it.
pub fn max_receipt_seq(sd: &Signerd, w: &WalletRecord) -> Result<Option<u64>> {
    let (mut codes, mut notes) = (Vec::new(), Vec::new());
    Ok(verified_receipts(sd, w, &mut codes, &mut notes)?.iter().map(|r| r.seq).max())
}

/// The pure part: host-supplied receipt lines → the verified subset, with a code per rejected line.
fn verify_receipt_lines(
    lines: &serde_json::Value,
    identity_pk_hex: &str,
    enclave_id_hex: &str,
    codes: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> Result<Vec<Verified>> {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let idpk = <[u8; 33]>::try_from(hex::decode(identity_pk_hex)?.as_slice()).map_err(|_| anyhow!("identity pk"))?;
    let enclave_id =
        <[u8; 32]>::try_from(hex::decode(enclave_id_hex)?.as_slice()).map_err(|_| anyhow!("enclave id"))?;
    let mut out = Vec::new();
    for (i, l) in lines.as_array().cloned().unwrap_or_default().iter().enumerate() {
        let rh = l["receipt_hex"].as_str().unwrap_or("");
        let sh = l["sig_hex"].as_str().unwrap_or("");
        let (Ok(rb), Ok(sb)) = (hex::decode(rh), hex::decode(sh)) else {
            codes.push("RECEIPT_SIG".into());
            notes.push(format!("receipt line {i}: not hex"));
            continue;
        };
        let Ok(r) = signer_core::receipt::Receipt::decode(&rb) else {
            codes.push("RECEIPT_SIG".into());
            notes.push(format!("receipt line {i}: does not decode"));
            continue;
        };
        let Ok(sig) = <[u8; 64]>::try_from(sb.as_slice()) else {
            codes.push("RECEIPT_SIG".into());
            notes.push(format!("receipt line {i}: signature length"));
            continue;
        };
        if r.enclave_id != enclave_id {
            codes.push("RECEIPT_SIG".into());
            notes.push(format!("receipt line {i}: foreign enclave id"));
            continue;
        }
        // The digest is over the bytes that came in, not over a re-encoding: `encode` writes the current version,
        // so a genuine receipt of an earlier version (an earlier wallet's log, or an enclave older than this tool)
        // would be checked against bytes nobody signed and every one of them would raise RECEIPT_SIG.
        let digest = signer_core::domain_digest(signer_core::receipt::DOMAIN, &rb);
        if !signer_core::sign::verify_digest_secp(&secp, &idpk, &digest, &sig) {
            codes.push("RECEIPT_SIG".into());
            notes.push(format!("receipt line {i} (claimed seq {}): identity signature does not verify", l["seq"]));
            continue;
        }
        let mut t = r.txid;
        t.reverse();
        let txid = hex::encode(t);
        // the host's line must describe the receipt it carries; a mismatch is the host lying
        if l["seq"].as_u64() != Some(r.seq) || l["txid"].as_str() != Some(txid.as_str()) {
            codes.push("RECEIPT_SIG".into());
            notes.push(format!(
                "receipt line {i}: line fields disagree with the signed receipt (seq {} txid {txid})",
                r.seq
            ));
            continue;
        }
        out.push(Verified {
            session_id: l["session_id"].as_str().unwrap_or("").to_string(),
            seq: r.seq,
            txid,
            net_outflow: r.net_outflow,
            ops: r.ops,
            ret: r.ret,
            voucher: r.voucher,
        });
    }
    Ok(out)
}

/// `(session_id, seq)` discipline (§3.1, D-R4-4): same seq + same txid = idempotent re-sign;
/// same seq + different txid = fork; a seq below the stored HWM = regression.
fn check_sequence(v: &[Verified], hwm: &Hwm, codes: &mut Vec<String>, notes: &mut Vec<String>) -> (String, u64) {
    let mut by_seq: BTreeMap<u64, HashSet<String>> = BTreeMap::new();
    let mut session_of: HashMap<u64, HashSet<String>> = HashMap::new();
    for r in v {
        by_seq.entry(r.seq).or_default().insert(r.txid.clone());
        session_of.entry(r.seq).or_default().insert(r.session_id.clone());
    }
    for (seq, txids) in &by_seq {
        if txids.len() > 1 {
            codes.push("SEQ_FORK".into());
            notes.push(format!(
                "seq {seq} carries {} different txids: {:?} (sessions {:?})",
                txids.len(),
                txids,
                session_of.get(seq)
            ));
        }
    }
    // REQ-r12: the operation count must rise with seq across the verified receipts (every signing advances both);
    // two receipts at different seqs with the same ops, or a lower ops at a higher seq, are a rolled-back state
    // re-signing — read from the signed receipts, never from the status. Version-1 receipts carry ops = 0 and are
    // skipped.
    let mut by_ops: Vec<(u64, u64)> = v.iter().filter(|r| r.ops > 0).map(|r| (r.seq, r.ops)).collect();
    by_ops.sort_unstable();
    by_ops.dedup();
    for w in by_ops.windows(2) {
        let ((s0, o0), (s1, o1)) = (w[0], w[1]);
        if s1 > s0 && o1 <= o0 {
            codes.push("OPS_REGRESSION".into());
            notes.push(format!(
                "receipt seq {s1} was judged from operation {o1}, seq {s0} from {o0}: the operation count did not rise with the signings — a rolled-back state re-signing (REQ-r12)"
            ));
        }
    }
    let max_seq = by_seq.keys().next_back().copied().unwrap_or(0);
    if max_seq < hwm.seq {
        codes.push("SEQ_REGRESSION".into());
        notes.push(format!(
            "highest verified seq {max_seq} is below the stored high-water mark {} — the receipt log shrank",
            hwm.seq
        ));
    }
    // issue #23: one set of the log's txids, so the check is linear in the two lists
    let in_log: std::collections::HashSet<&str> = v.iter().map(|r| r.txid.as_str()).collect();
    for t in &hwm.txids {
        if !in_log.contains(t.as_str()) {
            codes.push("SEQ_REGRESSION".into());
            notes.push(format!("a previously verified receipt ({t}) is gone from the host's log"));
        }
    }
    // gaps: a withheld receipt; the chain check is what catches its spend
    let mut expected = 1u64;
    for seq in by_seq.keys() {
        if *seq > expected {
            notes.push(format!(
                "receipt gap: seq {} to {} missing (withheld by the host? the chain check covers their spends)",
                expected,
                seq.saturating_sub(1)
            ));
            codes.push("RECEIPT_GAP".into());
        }
        expected = seq.saturating_add(1);
    }
    let last_session = v.iter().filter(|r| r.seq == max_seq).map(|r| r.session_id.clone()).next().unwrap_or_default();
    if !hwm.session_id.is_empty() && last_session != hwm.session_id && max_seq >= hwm.seq {
        notes.push(format!(
            "session changed {} → {} with seq continuity (benign restart)",
            hwm.session_id, last_session
        ));
    }
    (last_session, max_seq)
}

struct Chain {
    spends: Vec<(String, bool, Option<u32>, u64)>, // txid, confirmed, height, net outflow sat
    scanned: u32,
    complete: bool,
    /// The node source found the chain it last walked reorganised (#14).
    rewound: Option<Rewind>,
}

/// What the node source did about a reorganised chain (#14).
#[derive(Clone, Copy, Debug)]
struct Rewind {
    /// the last block the previous pass walked, no longer in the chain
    last_walked: u32,
    /// where the walk resumed
    resumed_from: u32,
    /// no remembered block stood: the walk restarted from `tip − window` with the UTXO set re-read
    restarted: bool,
}

impl Chain {
    /// No chain view this pass: nothing below can be judged (the pass says so and goes on).
    fn none() -> Self {
        Chain { spends: Vec::new(), scanned: 0, complete: false, rewound: None }
    }
}

/// Which addresses have ever had history, so an incremental pass re-reads only those plus the
/// live window after the highest used index per branch; a FULL pass (every `full_every`) reads the
/// whole reachable range — that is where completeness (C-R4-1) is re-established.
#[derive(Serialize, Deserialize, Default)]
struct ScanCache {
    with_history: HashSet<String>,
    highest_used: [u32; 2],
    full_passes: u64,
}

/// Every on-chain spend of the wallet's scripts within the signer's reachable range (C-R4-1):
/// `(hwm_seq + 1) × (ownIndexGap + 1)` per branch, from zero. `full` reads every address of the
/// range; otherwise the addresses with history plus `gap + 1` after the highest used index.
fn scan_chain(
    es: &Esplora,
    w: &WalletRecord,
    gap: u32,
    hwm_seq: u64,
    max_addresses: u32,
    cache: &mut ScanCache,
    full: bool,
) -> Result<Chain> {
    let net = crate::network_of(&w.network)?;
    let range =
        ((hwm_seq.saturating_add(1)).saturating_mul(u64::from(gap).saturating_add(1))).min(u64::from(max_addresses));
    // at most `max_addresses` after the min above, so this cannot fail; the fallback is that same bound
    let range = u32::try_from(range).unwrap_or(max_addresses);
    let mut ours: HashSet<String> = HashSet::new();
    let mut addrs: Vec<(u32, u32, String)> = Vec::new();
    for branch in 0..2u32 {
        for index in 0..range {
            let a = crate::psbt::address(&w.xpub, net, branch, index)?;
            ours.insert(a.clone());
            addrs.push((branch, index, a));
        }
    }
    let mut txs: HashMap<String, serde_json::Value> = HashMap::new();
    let mut read = 0u32;
    for (branch, index, a) in &addrs {
        let live = *index <= cache.highest_used[*branch as usize].saturating_add(gap).saturating_add(1);
        if !(full || cache.with_history.contains(a) || live) {
            continue;
        }
        let list = es.address_txs(a)?;
        read = read.saturating_add(1);
        if !list.is_empty() {
            cache.with_history.insert(a.clone());
            if *index > cache.highest_used[*branch as usize] {
                cache.highest_used[*branch as usize] = *index;
            }
        }
        for t in list {
            if let Some(id) = t["txid"].as_str() {
                txs.entry(id.to_string()).or_insert(t);
            }
        }
    }
    if full {
        cache.full_passes = cache.full_passes.saturating_add(1);
    }
    let mut spends = Vec::new();
    for (id, t) in &txs {
        let mut our_in = 0u64;
        let mut our_out = 0u64;
        for vin in t["vin"].as_array().cloned().unwrap_or_default() {
            if vin["prevout"]["scriptpubkey_address"].as_str().map(|a| ours.contains(a)).unwrap_or(false) {
                our_in = our_in.saturating_add(vin["prevout"]["value"].as_u64().unwrap_or(0));
            }
        }
        for vout in t["vout"].as_array().cloned().unwrap_or_default() {
            if vout["scriptpubkey_address"].as_str().map(|a| ours.contains(a)).unwrap_or(false) {
                our_out = our_out.saturating_add(vout["value"].as_u64().unwrap_or(0));
            }
        }
        if our_in > 0 {
            let confirmed = t["status"]["confirmed"].as_bool().unwrap_or(false);
            // a height that does not fit reads as unconfirmed: it stays in the cap window (fail-closed)
            let height = t["status"]["block_height"].as_u64().and_then(|h| u32::try_from(h).ok());
            spends.push((id.clone(), confirmed, height, our_in.saturating_sub(our_out)));
        }
    }
    spends.sort_by(|a, b| a.2.cmp(&b.2).then(a.0.cmp(&b.0)));
    Ok(Chain { spends, scanned: read, complete: true, rewound: None })
}

/// Read-only RPC to the owner's node with a timeout long enough for `scantxoutset`.
struct NodeRpc {
    url: String,
    auth: String,
    http: reqwest::blocking::Client,
}

impl NodeRpc {
    fn new(url: &str, cookie: &std::path::Path) -> Result<Self> {
        use base64::Engine;
        let c = std::fs::read_to_string(cookie).with_context(|| format!("cookie {}", cookie.display()))?;
        let (u, p) = c.trim().split_once(':').ok_or_else(|| anyhow!("cookie format"))?;
        Ok(NodeRpc {
            url: url.to_string(),
            auth: base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}")),
            http: reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(900)).build()?,
        })
    }
}

/// What the monitor asks of its node: one JSON-RPC call. `NodeRpc` is the owner's node over HTTP; the
/// tests drive `scan_node` with a scripted chain behind the same trait (#14).
trait Rpc {
    fn rpc(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value>;
}

impl Rpc for NodeRpc {
    fn rpc(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        let r = self
            .http
            .post(&self.url)
            .header("Authorization", format!("Basic {}", self.auth))
            .json(&serde_json::json!({ "jsonrpc": "1.0", "id": "monitor", "method": method, "params": params }))
            .send()?;
        let v: serde_json::Value = r.json()?;
        if !v["error"].is_null() {
            return Err(anyhow!("{method}: {}", v["error"]));
        }
        Ok(v["result"].clone())
    }
}

/// What the node source remembers between passes: every output ever seen as ours (so a spend of
/// it is recognised), and the last block fully walked.
#[derive(Serialize, Deserialize, Default)]
struct NodeCache {
    /// outpoint "txid:vout" → (value sat, address)
    outputs: HashMap<String, (u64, String)>,
    last_block: u32,
    /// spends found so far: txid → (confirmed, height, net outflow sat)
    spends: HashMap<String, (bool, Option<u32>, u64)>,
    /// mempool txids already read for incoming outputs (C-R4-7), so a pass reads only new ones
    #[serde(default)]
    mempool_seen: HashSet<String>,
    /// (height, hash) of the blocks walked, oldest first, the last `REMEMBERED_BLOCKS` — so a pass can
    /// tell whether the chain it walked is still the chain (#14). Empty in caches written before this
    /// field existed: such a cache restarts from the UTXO set once.
    #[serde(default)]
    walked: Vec<(u32, String)>,
}

/// How many walked blocks the node cache remembers: two days — a reorg deeper than that is far beyond
/// any mandate's `maxReorg` (the enclave has frozen itself long before) and restarts the walk from the
/// UTXO set.
const REMEMBERED_BLOCKS: usize = 288;

/// The chain below `ancestor` stands, everything above it was reorganised away: forget the hashes above
/// it and resume the walk there. A spend recorded in a block above it may or may not be in the new
/// chain: it keeps its alarm (fail-closed — somebody signed it) but loses its confirmation until the
/// re-walk finds it again; unconfirmed, it still counts in the cap window.
fn rewind(cache: &mut NodeCache, ancestor: u32) {
    cache.walked.retain(|(h, _)| *h <= ancestor);
    cache.last_block = ancestor;
    for (confirmed, height, _) in cache.spends.values_mut() {
        if height.map(|h| h > ancestor).unwrap_or(false) {
            *confirmed = false;
            *height = None;
        }
    }
}

/// The owner's own node as the chain source. Completeness comes from `scantxoutset` over the
/// descriptor range (every unspent output of ours in the whole chain) plus a walk of every block
/// since the last pass (every spend of ours, and every new output), plus `gettxspendingprevout`
/// for the mempool. The first pass walks the last `window` blocks so the cap accounting starts full.
#[allow(clippy::too_many_arguments)]
fn scan_node(
    node: &dyn Rpc,
    w: &WalletRecord,
    gap: u32,
    hwm_seq: u64,
    max_addresses: u32,
    window: u32,
    cache: &mut NodeCache,
    utxo_scan: bool,
    receipt_txids: &[String],
) -> Result<(Chain, (u32, String))> {
    let net = crate::network_of(&w.network)?;
    let range =
        ((hwm_seq.saturating_add(1)).saturating_mul(u64::from(gap).saturating_add(1))).min(u64::from(max_addresses));
    // at most `max_addresses` after the min above, so this cannot fail; the fallback is that same bound
    let range = u32::try_from(range).unwrap_or(max_addresses);
    let mut ours: HashSet<String> = HashSet::new();
    for branch in 0..2u32 {
        for index in 0..range {
            ours.insert(crate::psbt::address(&w.xpub, net, branch, index)?);
        }
    }
    let info = node.rpc("getblockchaininfo", serde_json::json!([]))?;
    let tip = json_u32(&info["blocks"], "node tip height")?;
    let tip_hash = info["bestblockhash"].as_str().unwrap_or("").to_string();
    // 0. is the chain the last pass walked still the chain? (#14) The remembered hashes, newest first,
    //    against the node: the newest that still stands is where the walk resumes. None standing (a
    //    reorg deeper than what is remembered, or a cache from before the hashes were kept): start over
    //    from `tip − window` with the UTXO set re-read, as on a first pass.
    let mut utxo_scan = utxo_scan;
    let mut rewound = None;
    if cache.last_block > 0 {
        let mut ancestor = None;
        for (h, hash) in cache.walked.iter().rev() {
            if *h > tip {
                continue;
            }
            let at = node.rpc("getblockhash", serde_json::json!([h]))?;
            if at.as_str() == Some(hash.as_str()) {
                ancestor = Some(*h);
                break;
            }
        }
        match ancestor {
            Some(a) if a == cache.last_block => {}
            Some(a) => {
                rewound =
                    Some(Rewind { last_walked: cache.last_block, resumed_from: a.saturating_add(1), restarted: false });
                rewind(cache, a);
            }
            None => {
                rewound = Some(Rewind {
                    last_walked: cache.last_block,
                    resumed_from: tip.saturating_sub(window),
                    restarted: true,
                });
                cache.walked.clear();
                cache.last_block = 0;
                utxo_scan = true;
            }
        }
    }
    // 1. every unspent output of ours, from the UTXO set itself (not from any index the host could
    //    lie through) — on the first pass and on every resync pass; the block walk keeps it current
    if utxo_scan {
        let descs = serde_json::json!([
            { "desc": format!("wpkh({}/0/*)", w.xpub), "range": [0, range.saturating_sub(1)] },
            { "desc": format!("wpkh({}/1/*)", w.xpub), "range": [0, range.saturating_sub(1)] }
        ]);
        let scan = node.rpc("scantxoutset", serde_json::json!(["start", descs]))?;
        if scan["success"].as_bool() != Some(true) {
            return Err(anyhow!("scantxoutset did not succeed: {scan}"));
        }
        for u in scan["unspents"].as_array().cloned().unwrap_or_default() {
            let op = format!("{}:{}", u["txid"].as_str().unwrap_or(""), u["vout"].as_u64().unwrap_or(0));
            let sat = btc_sat(&u["amount"])?;
            let spk = u["scriptPubKey"].as_str().unwrap_or("");
            let addr =
                node.rpc("decodescript", serde_json::json!([spk]))?["address"].as_str().unwrap_or("").to_string();
            cache.outputs.entry(op).or_insert((sat, addr));
        }
    }
    // 2. walk the blocks since the last pass (first pass: the last `window` blocks)
    let from = if cache.last_block == 0 { tip.saturating_sub(window) } else { cache.last_block.saturating_add(1) };
    for h in from..=tip {
        let hash = node.rpc("getblockhash", serde_json::json!([h]))?;
        let block = node.rpc("getblock", serde_json::json!([hash, 2]))?;
        for tx in block["tx"].as_array().cloned().unwrap_or_default() {
            note_tx(&tx, &ours, cache, true, Some(h))?;
        }
        cache.walked.push((h, hash.as_str().unwrap_or("").to_string()));
    }
    let excess = cache.walked.len().saturating_sub(REMEMBERED_BLOCKS);
    cache.walked.drain(..excess);
    cache.last_block = tip;
    // 2b. outputs we created that are still unconfirmed (our own change in the mempool): the UTXO
    //     set and the blocks do not know them yet, so a thief spending them would be invisible —
    //     every receipted transaction not yet confirmed is read from the node and its outputs noted
    for t in receipt_txids {
        if cache.spends.get(t).map(|(c, ..)| *c).unwrap_or(false) {
            continue;
        }
        if let Ok(tx) = node.rpc("getrawtransaction", serde_json::json!([t, true])) {
            let confirmed = tx["confirmations"].as_u64().unwrap_or(0) > 0;
            note_tx(&tx, &ours, cache, confirmed, None)?;
        }
    }
    // 2c. incoming outputs still in the mempool (C-R4-7): a third party's unconfirmed payment to
    //     us could be spent by a thief before it confirms; every mempool transaction not read
    //     before is read once and its outputs to our addresses noted (cheap on signet; on mainnet
    //     this is the per-pass cost the operator pays for closing that one-pass window)
    let mempool: Vec<String> = node
        .rpc("getrawmempool", serde_json::json!([]))?
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    let current: HashSet<String> = mempool.iter().cloned().collect();
    cache.mempool_seen.retain(|t| current.contains(t));
    for t in &mempool {
        if cache.mempool_seen.contains(t) {
            continue;
        }
        if let Ok(tx) = node.rpc("getrawtransaction", serde_json::json!([t, true])) {
            note_tx(&tx, &ours, cache, false, None)?;
        }
        cache.mempool_seen.insert(t.clone());
    }
    // 3. the mempool: anything spending an output of ours right now
    let outpoints: Vec<serde_json::Value> = cache
        .outputs
        .keys()
        .filter_map(|op| {
            let (t, v) = op.split_once(':')?;
            Some(serde_json::json!({ "txid": t, "vout": v.parse::<u32>().ok()? }))
        })
        .collect();
    for chunk in outpoints.chunks(100) {
        let r = node.rpc("gettxspendingprevout", serde_json::json!([chunk]))?;
        for e in r.as_array().cloned().unwrap_or_default() {
            if let Some(spender) = e["spendingtxid"].as_str() {
                if !cache.spends.contains_key(spender) {
                    if let Ok(tx) = node.rpc("getrawtransaction", serde_json::json!([spender, true])) {
                        note_tx(&tx, &ours, cache, false, None)?;
                    }
                }
            }
        }
    }
    let mut spends: Vec<(String, bool, Option<u32>, u64)> =
        cache.spends.iter().map(|(t, (c, h, n))| (t.clone(), *c, *h, *n)).collect();
    spends.sort_by(|a, b| a.2.cmp(&b.2).then(a.0.cmp(&b.0)));
    Ok((Chain { spends, scanned: range.saturating_mul(2), complete: true, rewound }, (tip, tip_hash)))
}

/// Record a transaction's effect on us: outputs to our addresses become known outputs; inputs
/// from our known outputs make it a spend with a net outflow.
fn note_tx(
    tx: &serde_json::Value,
    ours: &HashSet<String>,
    cache: &mut NodeCache,
    confirmed: bool,
    height: Option<u32>,
) -> Result<()> {
    let txid = tx["txid"].as_str().unwrap_or("").to_string();
    let mut our_in = 0u64;
    for vin in tx["vin"].as_array().cloned().unwrap_or_default() {
        let (Some(t), Some(v)) = (vin["txid"].as_str(), vin["vout"].as_u64()) else { continue };
        if let Some((sat, _)) = cache.outputs.get(&format!("{t}:{v}")) {
            our_in = our_in.saturating_add(*sat);
        }
    }
    let mut our_out = 0u64;
    for vout in tx["vout"].as_array().cloned().unwrap_or_default() {
        let addr = vout["scriptPubKey"]["address"].as_str().unwrap_or("");
        if ours.contains(addr) {
            let sat = btc_sat(&vout["value"])?;
            our_out = our_out.saturating_add(sat);
            cache
                .outputs
                .entry(format!("{txid}:{}", vout["n"].as_u64().unwrap_or(0)))
                .or_insert((sat, addr.to_string()));
        }
    }
    if our_in > 0 {
        let e = cache.spends.entry(txid).or_insert((confirmed, height, our_in.saturating_sub(our_out)));
        if confirmed {
            *e = (true, height, our_in.saturating_sub(our_out));
        }
    }
    Ok(())
}

fn journal(path: &PathBuf, line: &PassLine) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("journal {}", path.display()))?;
    writeln!(f, "{}", serde_json::to_string(line)?)?;
    Ok(())
}

fn hwm_path(cfg: &Cfg) -> PathBuf {
    let mut p = cfg.journal.clone();
    p.set_extension("hwm.json");
    p
}

/// A step the verdict does not depend on: its failure is a WARN with a code and a note, never the end of
/// the pass — the reflex (section 8) and the journal line must be reached on every pass that read its
/// configuration (#13).
fn soft<T>(
    r: Result<T>,
    code: &str,
    what: &str,
    warn: &mut bool,
    codes: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> Option<T> {
    match r {
        Ok(v) => Some(v),
        Err(e) => {
            *warn = true;
            codes.push(code.into());
            notes.push(format!("{what}: {e:#}"));
            None
        }
    }
}

/// A state file beside the journal, written whole and atomically (tmp + rename, so a crash mid-write
/// never leaves a truncated file — #21); a failure is `STATE_WRITE` (WARN), the pass goes on.
fn save_state<T: Serialize>(path: &PathBuf, v: &T, warn: &mut bool, codes: &mut Vec<String>, notes: &mut Vec<String>) {
    let r = (|| -> Result<()> {
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        std::fs::write(&tmp, serde_json::to_string_pretty(v)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    soft(r, "STATE_WRITE", &format!("writing {}", path.display()), warn, codes, notes);
}

/// A state file beside the journal, read: absent → the default (a first pass); present but unreadable
/// or not parsing → `STATE_FILE_CORRUPT` (WARN), the file moved aside with a timestamp for the owner to
/// look at, and the default for this pass — never a silent reset of the high-water mark or the spend
/// list (#21).
fn load_state<T: serde::de::DeserializeOwned + Default>(
    path: &PathBuf,
    warn: &mut bool,
    codes: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> T {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return T::default(),
        Err(e) => {
            *warn = true;
            codes.push("STATE_FILE_CORRUPT".into());
            notes.push(format!("{}: unreadable ({e}); this pass starts from an empty record", path.display()));
            return T::default();
        }
    };
    match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            *warn = true;
            codes.push("STATE_FILE_CORRUPT".into());
            let aside = PathBuf::from(format!("{}.corrupt-{}", path.display(), now()));
            let moved = match std::fs::rename(path, &aside) {
                Ok(()) => format!("moved to {}", aside.display()),
                Err(e2) => format!("could not be moved aside: {e2}"),
            };
            notes.push(format!(
                "{}: does not parse ({e}); {moved}; this pass starts from an empty record — what it held (a high-water mark, a spend list) is not known this pass",
                path.display()
            ));
            T::default()
        }
    }
}

/// One pass. Returns the verdict code: 0 OK, 1 WARN, 2 ALARM. Only the configuration reads at the top
/// can end the pass early; every later step is soft (#13) — its failure is a WARN with a code — so the
/// reflex and the journal line are reached whatever else failed.
pub fn pass(sd: &Signerd, cfg: &Cfg) -> Result<i32> {
    let w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(&cfg.wallet)?)?;
    let m: MandateJson = serde_json::from_str(&std::fs::read_to_string(&cfg.mandate)?).context("mandate JSON")?;
    let es = Esplora::new(&cfg.esplora, cfg.esplora_delay_ms);
    let mut codes: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut alarm = false;
    let mut warn = false;
    let mut hwm: Hwm = load_state(&hwm_path(cfg), &mut warn, &mut codes, &mut notes);

    // 1. receipts — believed only after the identity signature verifies
    let receipts = match verified_receipts(sd, &w, &mut codes, &mut notes) {
        Ok(v) => v,
        Err(e) => {
            codes.push("SIGNERD_UNREACHABLE".into());
            notes.push(format!("receipts: {e}"));
            Vec::new()
        }
    };
    let (last_session, max_seq) = check_sequence(&receipts, &hwm, &mut codes, &mut notes);
    // R13 (F-2026-12-02-05, the second model's M-1): OPS_REGRESSION — a higher seq carrying a lower operation
    // count, the signature of re-signing from a rolled-back state that R12 put `ops` into the receipt for — is an
    // alarm like the other rollback shapes, not a journal line
    if codes.iter().any(|c| c == "RECEIPT_SIG" || c == "SEQ_FORK" || c == "SEQ_REGRESSION" || c == "OPS_REGRESSION") {
        alarm = true;
    }
    if codes.iter().any(|c| c == "RECEIPT_GAP" || c == "SIGNERD_UNREACHABLE") {
        warn = true;
    }
    // the HWM only ever advances, and it is written BEFORE the verdict
    if max_seq > hwm.seq || (max_seq == hwm.seq && !last_session.is_empty()) {
        hwm.seq = hwm.seq.max(max_seq);
        hwm.session_id = last_session.clone();
    }
    // issue #23: a set beside the list for membership (the list keeps its display order and its JSON shape)
    let mut known: std::collections::HashSet<String> = hwm.txids.iter().cloned().collect();
    for r in &receipts {
        if known.insert(r.txid.clone()) {
            hwm.txids.push(r.txid.clone());
        }
    }
    hwm.passes = hwm.passes.saturating_add(1);
    save_state(&hwm_path(cfg), &hwm, &mut warn, &mut codes, &mut notes);

    // 2. chain — the ground truth, from the owner's source; a source failure is a WARN (the
    //    checks below are skipped for this pass and the heartbeat says so), never a dead monitor
    let range = ((hwm.seq.saturating_add(1)).saturating_mul(u64::from(m.limits.own_index_gap).saturating_add(1)))
        .min(u64::from(cfg.max_addresses));
    let mut cache_path = cfg.journal.clone();
    cache_path.set_extension("cache.json");
    let (chain, (tip_height, tip_hash)) = if let (Some(url), Some(cookie)) = (&cfg.node_rpc, &cfg.node_cookie) {
        let mut cache: NodeCache = load_state(&cache_path, &mut warn, &mut codes, &mut notes);
        let utxo_scan =
            cache.last_block == 0 || cfg.full_every <= 1 || hwm.passes.checked_rem(cfg.full_every.max(1)) == Some(1);
        let receipt_txids: Vec<String> = receipts.iter().map(|r| r.txid.clone()).collect();
        let r = NodeRpc::new(url, cookie).and_then(|node| {
            scan_node(
                &node,
                &w,
                m.limits.own_index_gap,
                hwm.seq,
                cfg.max_addresses,
                m.limits.window.blocks,
                &mut cache,
                utxo_scan,
                &receipt_txids,
            )
        });
        match r {
            Ok((c, tip)) => {
                save_state(&cache_path, &cache, &mut warn, &mut codes, &mut notes);
                if let Some(r) = c.rewound {
                    notes.push(if r.restarted {
                        format!("reorg: block {}, the last one walked, is no longer in the chain and no remembered block stands — restarted from the UTXO set and block {}", r.last_walked, r.resumed_from)
                    } else {
                        format!("reorg: block {}, the last one walked, is no longer in the chain — re-walked from {}", r.last_walked, r.resumed_from)
                    });
                }
                let scanned_utxo = utxo_scan || c.rewound.is_some_and(|r| r.restarted);
                notes.push(format!("chain source: own node {url} ({}blocks to {} + mempool; {} outputs of ours known, {} spends); reachable range {range} per branch", if scanned_utxo { "UTXO set + " } else { "" }, tip.0, cache.outputs.len(), cache.spends.len()));
                (c, tip)
            }
            Err(e) => {
                warn = true;
                codes.push("CHAIN_SOURCE".into());
                notes.push(format!("node scan failed, spend/cap checks skipped this pass: {e}"));
                (Chain::none(), (0, String::new()))
            }
        }
    } else {
        let mut cache: ScanCache = load_state(&cache_path, &mut warn, &mut codes, &mut notes);
        let full =
            cache.full_passes == 0 || cfg.full_every <= 1 || hwm.passes.checked_rem(cfg.full_every.max(1)) == Some(1);
        // the tip first: without it nothing below can be judged — a WARN, not the end of the pass (#13)
        match es.tip() {
            Ok(tip) => {
                let c = match scan_chain(&es, &w, m.limits.own_index_gap, hwm.seq, cfg.max_addresses, &mut cache, full)
                {
                    Ok(c) => c,
                    Err(e) => {
                        warn = true;
                        codes.push("CHAIN_SOURCE".into());
                        notes.push(format!("chain scan failed, spend/cap checks skipped this pass: {e}"));
                        Chain::none()
                    }
                };
                save_state(&cache_path, &cache, &mut warn, &mut codes, &mut notes);
                notes.push(format!(
                    "chain source: Esplora {} — {} ({} addresses read; reachable range {range} per branch)",
                    cfg.esplora,
                    if full { "FULL" } else { "incremental" },
                    c.scanned
                ));
                (c, tip)
            }
            Err(e) => {
                warn = true;
                codes.push("CHAIN_SOURCE".into());
                notes.push(format!(
                    "chain tip unreadable from {}, spend/cap checks skipped this pass: {e:#}",
                    cfg.esplora
                ));
                (Chain::none(), (0, String::new()))
            }
        }
    };
    if tip_height == 0 {
        // no chain view this pass: nothing below can be judged
        warn = true;
    }
    let mut ack_path = cfg.journal.clone();
    ack_path.set_extension("ack.json");
    let mut acked: Vec<String> = load_state(&ack_path, &mut warn, &mut codes, &mut notes);
    for a in &cfg.acknowledge {
        if !acked.contains(a) {
            acked.push(a.clone());
            notes.push(format!("owner acknowledged {a}: it will not re-alarm (recorded in {})", ack_path.display()));
        }
    }
    save_state(&ack_path, &acked, &mut warn, &mut codes, &mut notes);
    // REQ-r20: returns and voucher payments not yet named in a report (recorded as named only after the report
    // is printed, at the end of the pass)
    let new_txids: std::collections::HashSet<String> = receipts
        .iter()
        .filter(|r| (r.ret > 0 || r.voucher > 0) && !hwm.class_reported.contains(&r.txid))
        .map(|r| r.txid.clone())
        .collect();
    notes.extend(class_notes(&receipts, &new_txids));
    let receipted: HashMap<&str, &Verified> = receipts.iter().map(|r| (r.txid.as_str(), r)).collect();
    for (txid, confirmed, height, net) in &chain.spends {
        match receipted.get(txid.as_str()) {
            None if acked.contains(txid) => {
                notes.push(format!("{txid}: spend without receipt, acknowledged by the owner ({net} sat)"));
            }
            None => {
                alarm = true;
                codes.push("SPEND_WITHOUT_RECEIPT".into());
                notes.push(format!("{txid} spends {net} sat of the wallet ({}) and no verified receipt names it. Either the server kept the receipt back or ran more than one copy of the signer, or the seed is out. With the TPM's chain index a freeze stops the signer. Without a TPM, also reset the machine from outside and approve only one start after it (#141). On the TPM counter alone neither is enough (#63), and nothing stops a thief who has the seed. If in doubt, move the coins with the recovery key to a wallet with a new seed", if *confirmed { format!("confirmed at {}", height.unwrap_or(0)) } else { "in the mempool".into() }));
            }
            Some(r) if r.net_outflow != *net => {
                warn = true;
                codes.push("RECEIPT_AMOUNT".into());
                notes.push(format!(
                    "{txid}: the receipt (seq {}) claims net outflow {} sat, the chain shows {net} sat",
                    r.seq, r.net_outflow
                ));
            }
            _ => {}
        }
    }
    if chain.complete {
        for r in &receipts {
            if !chain.spends.iter().any(|(t, ..)| t == &r.txid) {
                notes.push(format!("receipt seq {} ({}) not seen on-chain yet (not broadcast?)", r.seq, r.txid));
            }
        }
    }
    // 3. cap accounting from the chain, independently of the enclave
    let window_from = tip_height.saturating_sub(m.limits.window.blocks.saturating_sub(1));
    let outflow: u64 = chain
        .spends
        .iter()
        .filter(|(_, c, h, _)| !*c || h.map(|h| h >= window_from).unwrap_or(true))
        .map(|(_, _, _, n)| *n)
        .fold(0u64, |a, b| a.saturating_add(b));
    if outflow > m.limits.window.max_outflow {
        alarm = true;
        codes.push("CAP_EXCEEDED".into());
        notes.push(format!(
            "chain outflow in the last {} blocks = {outflow} sat > mandate maxOutflow {}",
            m.limits.window.blocks, m.limits.window.max_outflow
        ));
    }

    // 4. the status — read only as attested under the record's identity key (#124): the feed, the enclave's own
    //    freeze state, and the policy against the owner's record
    let mut enclave_best = 0u32;
    match sd.get("/v1/status").and_then(|st| status_for_monitor(sd, &w, st)) {
        Ok(st) => {
            hwm.silent_passes = 0;
            enclave_best = match json_u32(&st["best_height"], "status best_height") {
                Ok(v) => v,
                Err(e) => {
                    // an absurd height reads as 0: a stall, not a healthy feed
                    warn = true;
                    codes.push("STATUS_INVALID".into());
                    notes.push(e.to_string());
                    0
                }
            };
            let lag_limit = cfg.max_tip_lag.unwrap_or(m.freshness.max_tip_lag);
            let lag = tip_height.saturating_sub(enclave_best);
            if st["installed"].as_bool() == Some(true) && lag > lag_limit {
                hwm.stall_passes = hwm.stall_passes.saturating_add(1);
                codes.push("FEED_STALL".into());
                notes.push(format!("enclave best {enclave_best} is {lag} blocks behind the chain tip {tip_height} (limit {lag_limit}); {} consecutive passes", hwm.stall_passes));
                if hwm.stall_passes >= cfg.stall_after {
                    alarm = true;
                } else {
                    warn = true;
                }
            } else {
                hwm.stall_passes = 0;
            }
            if st["chain_frozen"].as_bool() == Some(true) {
                alarm = true;
                codes.push("CHAIN_REORG".into());
                notes.push("the enclave froze itself on a fork deeper than maxReorg; the owner must re-pin".into());
            }
            if st["frozen"].as_bool() == Some(true) {
                notes.push("signer is frozen".into());
            }
            // the record as it is NOW, not as the pass read it before the receipts and the chain scan, which take
            // minutes: a change the owner signed meanwhile is in the file (the tool records it before it sends it),
            // and judged against the older copy it would be an alarm and a freeze (review of #143, point 1)
            let reread: Option<WalletRecord> = match std::fs::read_to_string(&cfg.wallet)
                .map_err(anyhow::Error::from)
                .and_then(|s| Ok(serde_json::from_str(&s)?))
            {
                Ok(r) => Some(r),
                Err(e) => {
                    warn = true;
                    codes.push("STATE_FILE_CORRUPT".into());
                    notes.push(format!("the wallet record could not be read again after the status ({e:#}); compared with the copy from the start of the pass"));
                    None
                }
            };
            let w_now = reread.as_ref().unwrap_or(&w);
            // the counts first, as arm and anchor begin: a lower one is a signer restarted on an older state
            // (against the record from BEFORE the status: a newer status another command recorded meanwhile would
            // make this one look behind)
            for d in count_findings(&w, &st) {
                alarm = true;
                codes.push("COUNTS_BEHIND".into());
                notes.push(format!("the enclave attests {d} — the signature of a rollback: do not approve a start (`arm`, `anchor`) before you know why; FAQ, \"Before I re-arm or re-anchor…\""));
            }
            // two numbers signed by the same enclave (#146): a receipt carries the count of signings it was made at,
            // the status the count now. The enclave's state is written before its receipt leaves, and this pass read
            // the receipts before the status, so an honest signer never attests less than a receipt it has issued:
            // a lower status is a signer running from an older state, whatever the record remembers
            if let Some(now) = st["seq"].as_u64() {
                if now < max_seq {
                    alarm = true;
                    codes.push("STATUS_BEHIND_RECEIPT".into());
                    notes.push(format!("the enclave attests seq {now}, and a receipt it signed carries seq {max_seq}: {} signings are missing from the state it runs on — a rollback: do not approve a start (`arm`, `anchor`) before you know why; FAQ, \"Before I re-arm or re-anchor…\"", max_seq.saturating_sub(now)));
                }
            }
            // a signer that waits for the owner's approval of this start signs nothing
            if st["initialised"].as_bool() == Some(true) && st["boot_armed"].as_bool() == Some(false) {
                warn = true;
                codes.push("NOT_ARMED".into());
                notes.push(not_armed_text(&st).into());
            }
            // #187: bound and armed, and the last call that needed the TPM's proof was refused. The refusal is per
            // call, so `boot_armed` stays true from the earlier start. Between two blocks nothing asks the enclave
            // for a proof (the daemon's feed returns before any call while the node's tip is not above the enclave's
            // best), so the flag keeps the verdict of one call and passes alone measure time. A pass counts only when
            // a block is waiting — the enclave's best is below the tip this monitor read itself — because then the
            // feed has asked since and was refused again. `stall_after` such passes in a row are an alarm; anything
            // less, and every pass without a tip of the monitor's own, is a warning.
            if st["tpm_bound"].as_bool() == Some(true)
                && st["boot_armed"].as_bool() == Some(true)
                && st["tpm_last_fresh"].as_bool() == Some(false)
            {
                codes.push("TPM_NOT_FRESH".into());
                if enclave_best < tip_height {
                    hwm.stale_passes = hwm.stale_passes.saturating_add(1);
                    notes.push(format!(
                        "{TPM_NOT_FRESH_TEXT}; the enclave's best {enclave_best} is below the chain tip {tip_height}, so the feed has asked since and was refused: {} consecutive passes",
                        hwm.stale_passes
                    ));
                } else {
                    notes.push(format!(
                        "{TPM_NOT_FRESH_TEXT}; no block is waiting (enclave best {enclave_best}, chain tip {tip_height}), so nothing has asked the enclave again: a warning until one does"
                    ));
                }
                if hwm.stale_passes >= cfg.stall_after {
                    alarm = true;
                } else {
                    warn = true;
                }
            } else {
                hwm.stale_passes = 0;
            }
            // the mandate file this monitor judges by (caps, the end of the mandate) against the one in force
            match (to_mandate(&m), st["mandate_hash"].as_str()) {
                (Ok(file), Some(attested)) if st["installed"].as_bool() == Some(true) => {
                    let file_hash = hex::encode(file.hash());
                    if !file_hash.eq_ignore_ascii_case(attested) {
                        warn = true;
                        codes.push("MANDATE_FILE_DIFFERS".into());
                        notes.push(format!("{} is mandate {}…, the enclave has {}… installed: the caps and the end of the mandate in this report are the FILE's — give the monitor the mandate that is in force", cfg.mandate.display(), &file_hash[..16], &attested[..attested.len().min(16)]));
                    }
                }
                (Err(e), _) => {
                    warn = true;
                    codes.push("MANDATE_FILE_DIFFERS".into());
                    notes.push(format!(
                        "{} does not build into a mandate ({e:#}): it cannot be compared with the installed one",
                        cfg.mandate.display()
                    ));
                }
                _ => {}
            }
            // #124: a change the record did not authorize — seen here, inside the timelock, not at the next arm
            match policy_findings(w_now, &w, &st) {
                Ok(found) => {
                    for d in found {
                        alarm = true;
                        codes.push("POLICY_DIFFERS".into());
                        notes.push(format!("{d} — not in your record {}. If it is yours: it was signed without this record — read the status once with the record you signed it with, and give the monitor that record. If it is not: someone holds a key of yours; `cancel` stops a PENDING change only until they hand it in again, `recover` with the recovery key replaces the owner key and voids what is pending; a mandate already in force stays until you sign yours again — FAQ, POLICY_DIFFERS", cfg.wallet.display()));
                    }
                }
                Err(e) => {
                    warn = true;
                    codes.push("STATE_FILE_CORRUPT".into());
                    notes.push(format!("the wallet record could not be compared with the status: {e:#}"));
                }
            }
            // what is pending, in every pass's report (the owner's own change too: its height is worth seeing)
            let away = |at: u64| {
                if tip_height == 0 {
                    String::new()
                } else {
                    format!(" ({} blocks from the chain tip {tip_height})", at.saturating_sub(u64::from(tip_height)))
                }
            };
            if let Some((h, at)) =
                st["pending"].as_array().and_then(|a| Some((a.first()?.as_str()?, a.get(1)?.as_u64()?)))
            {
                notes.push(format!(
                    "a loosening is pending: mandate {}… activates at height {at}{}",
                    &h[..h.len().min(16)],
                    away(at)
                ));
            }
            if let Some(at) = st["pending_owner"].as_u64() {
                notes.push(format!("an owner-key rotation is pending: activates at height {at}{}", away(at)));
            }
        }
        Err(e) => {
            let text = format!("{e:#}");
            warn = true;
            codes.push(
                if text.contains("STATUS_UNATTESTED") || text.contains("STATUS_DIGEST_MISMATCH") {
                    "STATUS_UNATTESTED"
                } else {
                    "SIGNERD_UNREACHABLE"
                }
                .into(),
            );
            hwm.silent_passes = hwm.silent_passes.saturating_add(1);
            notes.push(format!("status: {text}; {} consecutive passes without an attested status", hwm.silent_passes));
            if hwm.silent_passes >= cfg.stall_after {
                alarm = true;
                codes.push("STATUS_SILENT".into());
                notes.push(format!("no attested status for {} passes in a row: a pending loosening or rotation cannot be seen while the status is silent, and the timelock runs meanwhile — look at the server", hwm.silent_passes));
            }
        }
    }
    save_state(&hwm_path(cfg), &hwm, &mut warn, &mut codes, &mut notes);

    // 5. the end of the mandate, against the monitor's own chain view
    if let Some((code, note)) = mandate_end(tip_height, m.validity.not_after_height, cfg.mandate_end_warn) {
        warn = true;
        codes.push(code.into());
        notes.push(note);
    }

    // 5b. #172: a build the project has withdrawn is named at every pass
    if let Some(note) = withdrawn_build(&w) {
        warn = true;
        codes.push("WITHDRAWN_BUILD".into());
        notes.push(note);
    }

    // 6. freshness witness, from the monitor's own view (D-R4-5)
    if m.freshness.required {
        match &cfg.witness_key {
            Some(_) if alarm => {
                // #141: a token says "the owner's monitor saw nothing wrong up to this tip"; this pass did
                codes.push("WITNESS_WITHHELD".into());
                notes.push("this pass is an ALARM: no witness token issued — with freshness required the enclave stops signing once the last token is more than maxTipLag blocks behind its tip".into());
            }
            Some(_) if tip_height == 0 || !chain.complete => {
                // no chain view this pass, or a tip without the scan of our addresses (an explorer that failed in
                // the middle): a token would say "nothing wrong up to this tip" about spends this pass never read
                warn = true;
                codes.push("WITNESS_SKIPPED".into());
                notes.push(if tip_height == 0 {
                    "no chain view this pass: no witness token issued".to_string()
                } else {
                    "the chain scan did not complete this pass: no witness token issued (the next complete pass issues one)".to_string()
                });
            }
            Some(k) => {
                let built = (|| -> Result<Message> {
                    let key = open_locator(k)?;
                    let enclave_id = <[u8; 32]>::try_from(hex::decode(&w.enclave_id)?.as_slice())
                        .map_err(|_| anyhow!("enclave id"))?;
                    let mut msg = Message::WitnessToken {
                        enclave_id,
                        tip_hash: hash_of(&tip_hash)?,
                        tip_height,
                        last_seen_seq: hwm.seq,
                        issued: now(),
                        sig: [0; 64],
                    };
                    sign_message(&key, &mut msg)?;
                    Ok(msg)
                })();
                match built.and_then(|msg| submit_message(sd, &msg)) {
                    Ok(()) => notes.push(format!("witness token issued: tip {tip_height}, last_seen_seq {}", hwm.seq)),
                    Err(e) => {
                        warn = true;
                        codes.push("WITNESS_REFUSED".into());
                        notes.push(format!("witness token not issued: {e:#}"));
                    }
                }
            }
            None => {
                warn = true;
                codes.push("WITNESS_KEY_MISSING".into());
                notes.push("the mandate requires freshness but no --witness-key was given: signing will starve".into());
            }
        }
    }

    // 8. the reflex
    let mut froze = false;
    if alarm && cfg.freeze {
        match sd.post("/v1/freeze", serde_json::json!({})) {
            Ok(_) => {
                froze = true;
                notes.push(
                    "FREEZE sent (unsigned, tightening); un-freezing needs the owner's key after a human looks".into(),
                );
            }
            Err(e) => notes.push(format!(
                "FREEZE failed: {e} — the signer host may be gone; the enclave is not signing for you either way"
            )),
        }
    }
    let verdict = if alarm {
        "ALARM"
    } else if warn {
        "WARN"
    } else {
        "OK"
    };
    codes.sort();
    codes.dedup();
    let line = PassLine {
        ts: now(),
        pass: hwm.passes,
        verdict,
        codes: codes.clone(),
        tip_height,
        enclave_best,
        hwm_session: &hwm.session_id,
        hwm_seq: hwm.seq,
        receipts_verified: receipts.len(),
        spends_onchain: chain.spends.len(),
        outflow_window_sat: outflow,
        scanned_addresses: chain.scanned,
        froze,
        notes: notes.clone(),
    };
    println!(
        "{verdict} pass {} tip {tip_height} enclave {enclave_best} hwm {}:{} receipts {} spends {} outflow {} sat{}",
        hwm.passes,
        hwm.session_id,
        hwm.seq,
        receipts.len(),
        chain.spends.len(),
        outflow,
        if froze { " — FROZE" } else { "" }
    );
    for c in &codes {
        println!("  {c}");
    }
    for n in &notes {
        println!("  - {n}");
    }
    // the heartbeat; when it cannot be written the verdict above has still been printed and returned
    if let Err(e) = journal(&cfg.journal, &line) {
        eprintln!("journal line not written: {e:#}");
    }
    // the "NEW return / NEW voucher payment" lines are out: only now are their transactions recorded as named
    if !new_txids.is_empty() {
        let mut named: Vec<String> = new_txids.into_iter().collect();
        named.sort();
        hwm.class_reported.extend(named);
        save_state(&hwm_path(cfg), &hwm, &mut warn, &mut codes, &mut notes);
    }
    Ok(if alarm {
        2
    } else if warn {
        1
    } else {
        0
    })
}

pub fn run(sd: &Signerd, cfg: &Cfg) -> Result<i32> {
    if cfg.once {
        return pass(sd, cfg);
    }
    loop {
        match pass(sd, cfg) {
            Ok(2) => println!("ALARM latched; still watching"),
            Ok(_) => {}
            Err(e) => println!("pass failed: {e}"),
        }
        std::thread::sleep(std::time::Duration::from_secs(cfg.interval.max(10)));
    }
}

#[cfg(test)]
mod tests {
    //! The receipt discipline on synthetic receipts signed by a throwaway identity key: no network,
    //! no signer — the monitor's judgement is a pure function of the lines it is handed.
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};

    fn identity() -> (SecretKey, String, String) {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x5a; 32]).unwrap();
        let pk = sk.public_key(&secp).serialize();
        (sk, hex::encode(pk), hex::encode(signer_core::sha256(&pk)))
    }

    fn receipt_line(
        sk: &SecretKey,
        enclave_id_hex: &str,
        session: &str,
        seq: u64,
        txid_byte: u8,
        net: u64,
        tamper: bool,
    ) -> serde_json::Value {
        receipt_line_ops(sk, enclave_id_hex, session, seq, txid_byte, net, tamper, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn receipt_line_ops(
        sk: &SecretKey,
        enclave_id_hex: &str,
        session: &str,
        seq: u64,
        txid_byte: u8,
        net: u64,
        tamper: bool,
        ops: u64,
    ) -> serde_json::Value {
        let secp = Secp256k1::new();
        let mut txid = [0u8; 32];
        txid[0] = txid_byte;
        let r = signer_core::receipt::Receipt {
            enclave_id: <[u8; 32]>::try_from(hex::decode(enclave_id_hex).unwrap().as_slice()).unwrap(),
            seq,
            txid,
            net_outflow: net,
            unlisted: net,
            trusted: Vec::new(),
            fee: 100,
            height: 1000,
            mandate_hash: [7u8; 32],
            pending_hash: None,
            nonce: 0,
            ops,
            ret: 0,
            voucher: 0,
        };
        let mut bytes = r.encode();
        let sig = signer_core::sign::sign_digest_secp(&secp, sk, &r.digest());
        if tamper {
            bytes[20] ^= 1;
        }
        let mut disp = txid;
        disp.reverse();
        serde_json::json!({ "ts": 0, "session_id": session, "seq": seq, "txid": hex::encode(disp), "receipt_hex": hex::encode(bytes), "sig_hex": hex::encode(sig) })
    }

    /// A genuine receipt of an earlier version verifies: the signature is over the bytes the enclave wrote, and a
    /// version-1 receipt (before REQ-r12, no trailing `ops`) re-encodes as the current version, which nobody signed.
    /// Before the fix every such line raised RECEIPT_SIG, an ALARM, and the monitor froze an honest wallet.
    #[test]
    fn a_genuine_receipt_of_an_earlier_version_verifies() {
        let (sk, pk, eid) = identity();
        let secp = Secp256k1::new();
        let current = receipt_line(&sk, &eid, "s1", 1, 1, 5000, false);
        let bytes = hex::decode(current["receipt_hex"].as_str().unwrap()).unwrap();
        // the same receipt as its version-1 bytes: the version number, and none of what came later (`ops`, then the
        // sums of returns and of voucher payments: three trailing u64)
        let mut v1 = signer_core::receipt::RECEIPT_VERSION_1.to_le_bytes().to_vec();
        v1.extend_from_slice(&bytes[2..bytes.len().checked_sub(24).unwrap()]);
        assert!(signer_core::receipt::Receipt::decode(&v1).is_ok());
        // and as its version-2 bytes (what the enclave deployed on 2026-12-15 and the R19 build write): with `ops`,
        // without the two sums. This is the case the fix is for: a new owner-cli beside an older enclave.
        let mut v2 = signer_core::receipt::RECEIPT_VERSION_2.to_le_bytes().to_vec();
        v2.extend_from_slice(&bytes[2..bytes.len().checked_sub(16).unwrap()]);
        assert!(signer_core::receipt::Receipt::decode(&v2).is_ok());
        let sig2 = signer_core::sign::sign_digest_secp(
            &secp,
            &sk,
            &signer_core::domain_digest(signer_core::receipt::DOMAIN, &v2),
        );
        let mut line = current.clone();
        line["receipt_hex"] = serde_json::json!(hex::encode(&v2));
        line["sig_hex"] = serde_json::json!(hex::encode(sig2));
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        let v = verify_receipt_lines(&serde_json::json!([line]), &pk, &eid, &mut codes, &mut notes).unwrap();
        assert!(codes.is_empty(), "version 2: {codes:?} {notes:?}");
        assert_eq!(v.len(), 1);
        let sig = signer_core::sign::sign_digest_secp(
            &secp,
            &sk,
            &signer_core::domain_digest(signer_core::receipt::DOMAIN, &v1),
        );
        let mut line = current.clone();
        line["receipt_hex"] = serde_json::json!(hex::encode(&v1));
        line["sig_hex"] = serde_json::json!(hex::encode(sig));
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        let v = verify_receipt_lines(&serde_json::json!([line]), &pk, &eid, &mut codes, &mut notes).unwrap();
        assert!(codes.is_empty(), "{codes:?} {notes:?}");
        assert_eq!(v.len(), 1);
        // and a signature over the re-encoding, which is what the old check accepted, is not the enclave's
        let r = signer_core::receipt::Receipt::decode(&v1).unwrap();
        let wrong = signer_core::sign::sign_digest_secp(&secp, &sk, &r.digest());
        let mut line = current;
        line["receipt_hex"] = serde_json::json!(hex::encode(&v1));
        line["sig_hex"] = serde_json::json!(hex::encode(wrong));
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        verify_receipt_lines(&serde_json::json!([line]), &pk, &eid, &mut codes, &mut notes).unwrap();
        assert_eq!(codes, vec!["RECEIPT_SIG".to_string()]);
    }

    /// REQ-r20: the report names each new return and voucher payment with its txid, gives the totals, counts a
    /// transaction signed twice once, and says nothing when nothing left by these classes.
    #[test]
    fn the_report_names_new_returns_and_vouchers_and_counts_a_transaction_once() {
        let v = |seq: u64, tx: u8, ret: u64, voucher: u64| Verified {
            session_id: "s".into(),
            seq,
            txid: format!("{tx:064x}"),
            net_outflow: 1,
            ops: seq,
            ret,
            voucher,
        };
        let none = std::collections::HashSet::new();
        assert!(class_notes(&[v(1, 1, 0, 0), v(2, 2, 0, 0)], &none).is_empty());
        // seq 2 and 3 are one transaction signed twice; seq 4 is the new return; seq 5 a new voucher payment
        let log = [v(1, 1, 0, 0), v(2, 2, 700, 0), v(3, 2, 700, 0), v(4, 4, 300, 0), v(5, 5, 0, 5_000)];
        let new: std::collections::HashSet<String> = [format!("{:064x}", 4), format!("{:064x}", 5)].into();
        let notes = class_notes(&log, &new);
        assert_eq!(notes.len(), 4, "{notes:?}");
        assert!(notes[0]
            .starts_with(&format!("NEW return: 300 sat went back to the address that paid, in {:064x} (seq 4)", 4)));
        assert!(notes[1].starts_with(&format!("NEW voucher payment: 5000 sat paid by voucher in {:064x} (seq 5)", 5)));
        assert_eq!(notes[2], "returns in this log: 1000 sat in 2 transaction(s)");
        assert_eq!(notes[3], "paid by voucher in this log: 5000 sat in 1 transaction(s)");
        // nothing new: the totals only
        assert_eq!(class_notes(&log, &none).len(), 2);
    }

    #[test]
    fn genuine_receipts_verify_and_sequence() {
        let (sk, pk, eid) = identity();
        let lines = serde_json::json!([
            receipt_line(&sk, &eid, "s1", 1, 1, 5000, false),
            receipt_line(&sk, &eid, "s1", 2, 2, 2000, false),
            receipt_line(&sk, &eid, "s2", 3, 3, 1000, false)
        ]);
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        let v = verify_receipt_lines(&lines, &pk, &eid, &mut codes, &mut notes).unwrap();
        assert_eq!(v.len(), 3);
        assert!(codes.is_empty(), "{codes:?}");
        let hwm = Hwm { session_id: "s1".into(), seq: 2, ..Default::default() };
        let (last, max) = check_sequence(&v, &hwm, &mut codes, &mut notes);
        assert_eq!((last.as_str(), max), ("s2", 3));
        assert!(codes.is_empty(), "{codes:?}");
        assert!(notes.iter().any(|n| n.contains("benign restart")), "{notes:?}");
    }

    #[test]
    fn tampered_receipt_is_refused_by_name() {
        let (sk, pk, eid) = identity();
        let lines = serde_json::json!([receipt_line(&sk, &eid, "s1", 1, 1, 5000, true)]);
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        let v = verify_receipt_lines(&lines, &pk, &eid, &mut codes, &mut notes).unwrap();
        assert!(v.is_empty());
        assert_eq!(codes, vec!["RECEIPT_SIG".to_string()], "{notes:?}");
    }

    #[test]
    fn host_line_disagreeing_with_its_receipt_is_refused() {
        let (sk, pk, eid) = identity();
        let mut l = receipt_line(&sk, &eid, "s1", 1, 1, 5000, false);
        l["seq"] = serde_json::json!(9);
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        let v = verify_receipt_lines(&serde_json::json!([l]), &pk, &eid, &mut codes, &mut notes).unwrap();
        assert!(v.is_empty());
        assert_eq!(codes, vec!["RECEIPT_SIG".to_string()], "{notes:?}");
    }

    #[test]
    fn same_seq_different_txid_is_a_fork_but_same_txid_is_idempotent() {
        let (sk, pk, eid) = identity();
        // idempotent re-sign: same seq, same txid, twice
        let lines = serde_json::json!([
            receipt_line(&sk, &eid, "s1", 1, 1, 5000, false),
            receipt_line(&sk, &eid, "s1", 1, 1, 5000, false)
        ]);
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        let v = verify_receipt_lines(&lines, &pk, &eid, &mut codes, &mut notes).unwrap();
        check_sequence(&v, &Hwm::default(), &mut codes, &mut notes);
        assert!(codes.is_empty(), "{codes:?}");
        // the fork: same seq, different txid, across sessions
        let lines = serde_json::json!([
            receipt_line(&sk, &eid, "s1", 1, 1, 5000, false),
            receipt_line(&sk, &eid, "s2", 1, 9, 5000, false)
        ]);
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        let v = verify_receipt_lines(&lines, &pk, &eid, &mut codes, &mut notes).unwrap();
        check_sequence(&v, &Hwm::default(), &mut codes, &mut notes);
        assert!(codes.contains(&"SEQ_FORK".to_string()), "{codes:?} {notes:?}");
    }

    #[test]
    fn a_shrunk_log_is_a_regression() {
        let (sk, pk, eid) = identity();
        let lines = serde_json::json!([receipt_line(&sk, &eid, "s1", 1, 1, 5000, false)]);
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        let v = verify_receipt_lines(&lines, &pk, &eid, &mut codes, &mut notes).unwrap();
        let hwm = Hwm { session_id: "s1".into(), seq: 3, txids: vec!["dead".into()], ..Default::default() };
        check_sequence(&v, &hwm, &mut codes, &mut notes);
        assert!(codes.iter().filter(|c| *c == "SEQ_REGRESSION").count() >= 1, "{codes:?}");
    }

    #[test]
    fn a_foreign_enclave_receipt_is_refused() {
        let (sk, pk, eid) = identity();
        let other = hex::encode([3u8; 32]);
        let lines = serde_json::json!([receipt_line(&sk, &other, "s1", 1, 1, 5000, false)]);
        let (mut codes, mut notes) = (Vec::new(), Vec::new());
        let v = verify_receipt_lines(&lines, &pk, &eid, &mut codes, &mut notes).unwrap();
        assert!(v.is_empty());
        assert_eq!(codes, vec!["RECEIPT_SIG".to_string()], "{notes:?}");
    }

    // ---- the two reproducers of the external review of 2026-11-25 (#13, #14): red on `main` @ 2ff937e

    use std::sync::{Arc, Mutex};

    /// A throwaway regtest master key (seed of 0x42 bytes) — labeled: never funded, never a wallet.
    fn throwaway_xpub() -> String {
        let secp = Secp256k1::new();
        let xprv = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Regtest, &[0x42u8; 32]).unwrap();
        bitcoin::bip32::Xpub::from_priv(&secp, &xprv).to_string()
    }

    fn wallet_json(xpub: &str, identity_pk_hex: &str, enclave_id_hex: &str) -> serde_json::Value {
        serde_json::json!({
            "network": "regtest", "xpub": xpub, "fingerprint": "00000000", "identity_pk": identity_pk_hex,
            "enclave_id": enclave_id_hex, "card_hex": "", "card_sig_hex": "", "mrenclave": "", "tier": "T0-test",
            "recovery_blob_hex": "", "owner_pk": "", "recovery_pk": ""
        })
    }

    fn mandate_json() -> &'static str {
        r#"{ "version": 1, "network": "regtest",
  "wallet": { "fingerprint": "00000000", "account": "84'/1'/0'", "scriptTypes": ["p2wpkh"] },
  "destinations": { "trusted": [], "unlisted": { "maxPerTx": 1000000, "maxPerWindow": 5000000 } },
  "limits": { "maxPerTx": 100000000, "window": { "blocks": 144, "maxOutflow": 500000000 }, "maxFeeAbs": 100000, "maxFeeRate": 100, "maxInputs": 64, "maxOutputs": 32, "ownIndexGap": 2, "maxReorg": 6 },
  "rules": { "sighash": "ALL", "payjoin": "none", "opReturn": "none", "rbf": true },
  "freshness": { "required": false, "maxTipLag": 6 },
  "validity": { "notAfterHeight": 100000 }, "timelockBlocks": 144 }"#
    }

    /// A scratch directory of this test alone, removed by the test by its own path.
    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tee-signer-owner-cli-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A loopback stand-in for `signerd` (and, on every other path, for a failing Esplora): answers
    /// `/v1/receipts` with the given lines, `/v1/status` with a bare installed status, `/v1/freeze` with
    /// `{}`, and 404 to anything else. Every request is recorded as "METHOD path".
    fn fake_signerd(receipts: serde_json::Value) -> (String, Arc<Mutex<Vec<String>>>) {
        fake_signerd_status(receipts, serde_json::json!({ "installed": true, "best_height": 0 }))
    }

    /// The same stand-in with the `/v1/status` answer given by the test.
    fn fake_signerd_status(
        receipts: serde_json::Value,
        status: serde_json::Value,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        fake_signerd_full(receipts, status, None, Box::new(|| {}))
    }

    /// The stand-in with a chain tip to give as the explorer (every address without history) and a hook run when
    /// the receipts are asked for — the start of a pass, minutes before the status is read in a real one.
    fn fake_signerd_full(
        receipts: serde_json::Value,
        status: serde_json::Value,
        tip: Option<u32>,
        on_receipts: Box<dyn Fn() + Send>,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        fake_signerd_chain(receipts, status, tip, None, on_receipts)
    }

    /// The same, with an explorer that gives its tip and then answers every address with the given status line and
    /// body when `address_answer` is set (a failure, or an error dressed as a success).
    fn fake_signerd_chain(
        receipts: serde_json::Value,
        status: serde_json::Value,
        tip: Option<u32>,
        address_answer: Option<(&'static str, &'static str)>,
        on_receipts: Box<dyn Fn() + Send>,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut rd = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                if rd.read_line(&mut line).is_err() {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    if rd.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                if len > 0 {
                    let _ = rd.read_exact(&mut body);
                }
                seen.lock().unwrap().push(format!("{method} {path}"));
                let (status, body) = match (method.as_str(), path.as_str()) {
                    ("GET", "/v1/receipts") => {
                        on_receipts();
                        ("200 OK", receipts.to_string())
                    }
                    ("GET", "/v1/status") => ("200 OK", status.to_string()),
                    ("POST", "/v1/freeze") => ("200 OK", "{}".to_string()),
                    ("POST", "/v1/message") => ("200 OK", "{}".to_string()),
                    ("GET", "/blocks/tip/height") if tip.is_some() => ("200 OK", tip.unwrap_or(0).to_string()),
                    ("GET", "/blocks/tip/hash") if tip.is_some() => ("200 OK", "11".repeat(32)),
                    ("GET", p) if tip.is_some() && address_answer.is_some() && p.starts_with("/address/") => {
                        let (s, b) = address_answer.unwrap_or(("502 Bad Gateway", ""));
                        (s, b.to_string())
                    }
                    ("GET", p) if tip.is_some() && p.starts_with("/address/") => ("200 OK", "[]".to_string()),
                    _ => ("404 Not Found", "{\"error\":\"no such path\"}".to_string()),
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.flush();
            }
        });
        (url, calls)
    }

    #[test]
    fn the_reflex_fires_when_the_chain_source_is_down() {
        // #13: the receipts raise an alarm (RECEIPT_SIG) while the Esplora tip cannot be read (the fake
        // answers 404 to every path that is not signerd's). The pass must still reach its verdict, send
        // FREEZE once and write its journal line — on `main` @ 2ff937e it returns Err("chain tip") instead.
        let (sk, pk, eid) = identity();
        let (url, calls) = fake_signerd(serde_json::json!([receipt_line(&sk, &eid, "s1", 1, 1, 5000, true)]));
        let dir = scratch("reflex");
        std::fs::write(dir.join("wallet.json"), wallet_json(&throwaway_xpub(), &pk, &eid).to_string()).unwrap();
        std::fs::write(dir.join("mandate.json"), mandate_json()).unwrap();
        let cfg = Cfg {
            wallet: dir.join("wallet.json"),
            mandate: dir.join("mandate.json"),
            esplora: url.clone(),
            interval: 0,
            journal: dir.join("monitor.jsonl"),
            once: true,
            freeze: true,
            witness_key: None,
            stall_after: 3,
            max_tip_lag: None,
            max_addresses: 4,
            esplora_delay_ms: 0,
            full_every: 1,
            node_rpc: None,
            node_cookie: None,
            acknowledge: Vec::new(),
            mandate_end_warn: 1008,
        };
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        let code = pass(&sd, &cfg).expect("the pass reaches its verdict although the chain source is down");
        assert_eq!(code, 2, "ALARM");
        let freezes = calls.lock().unwrap().iter().filter(|c| *c == "POST /v1/freeze").count();
        assert_eq!(freezes, 1, "{:?}", calls.lock().unwrap());
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert!(j.contains("\"verdict\":\"ALARM\"") && j.contains("RECEIPT_SIG") && j.contains("CHAIN_SOURCE"), "{j}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- issue #124 (the monitor compares the attested status with the owner's record) and #141 (no token on an
    //      ALARM pass)

    const INSTALLED: [u8; 32] = [7u8; 32];
    const LOOSER: [u8; 32] = [0xcc; 32];

    /// The daemon's answer carrying an attested status of an installed wallet, with or without a pending loosening.
    fn status_json(pending: Option<([u8; 32], u32)>) -> serde_json::Value {
        use crate::reaudit_r13 as r13;
        let (sk, _, _) = r13::identity();
        let mut r = r13::attested(INSTALLED, false, 1, 0, 1, true);
        r.pending = pending;
        r.policy_digest = signer_core::state::policy_digest_parts(
            &r.mandate_hash,
            false,
            r.pending,
            None,
            &r13::OWNER,
            &r13::RECOVERY,
            false,
        );
        r.attest_sig = signer_core::sign::sign_digest_secp(&Secp256k1::new(), &sk, &r.attest_digest());
        r13::daemon_json(&r, "", false)
    }

    /// A scratch directory holding the record of the wallet `status_json` attests (its policy: the installed
    /// mandate, and the loosenings this record's owner signed) and a mandate file; the configuration of one pass.
    fn monitored(name: &str, url: &str, authorized: &[[u8; 32]], freshness: bool) -> (PathBuf, Cfg) {
        use crate::reaudit_r13 as r13;
        let (_, pk, pk_hex) = r13::identity();
        let mut w = wallet_json(&throwaway_xpub(), &pk_hex, &hex::encode(signer_core::sha256(&pk)));
        w["owner_pk"] = hex::encode(r13::OWNER).into();
        w["recovery_pk"] = hex::encode(r13::RECOVERY).into();
        w["policy"] = serde_json::json!({
            "mandate_hash": hex::encode(INSTALLED), "frozen": false, "tpm_bound": false, "digest": "",
            "authorized_mandates": authorized.iter().map(hex::encode).collect::<Vec<_>>()
        });
        let dir = scratch(name);
        std::fs::write(dir.join("wallet.json"), w.to_string()).unwrap();
        let mandate = if freshness {
            mandate_json().replace("\"required\": false", "\"required\": true")
        } else {
            mandate_json().to_string()
        };
        std::fs::write(dir.join("mandate.json"), mandate).unwrap();
        let cfg = Cfg {
            wallet: dir.join("wallet.json"),
            mandate: dir.join("mandate.json"),
            esplora: url.to_string(),
            interval: 0,
            journal: dir.join("monitor.jsonl"),
            once: true,
            freeze: true,
            witness_key: None,
            stall_after: 3,
            max_tip_lag: None,
            max_addresses: 4,
            esplora_delay_ms: 0,
            full_every: 1,
            node_rpc: None,
            node_cookie: None,
            acknowledge: Vec::new(),
            mandate_end_warn: 1008,
        };
        (dir, cfg)
    }

    fn count(calls: &Arc<Mutex<Vec<String>>>, what: &str) -> usize {
        calls.lock().unwrap().iter().filter(|c| *c == what).count()
    }

    /// Issue #124, red before the fix: the enclave attests a pending loosening the owner's record did not sign.
    /// The monitor read the height and three flags and said nothing; now the pass is an ALARM with a code of its
    /// own and the FREEZE goes out — inside the timelock.
    #[test]
    fn a_pending_loosening_the_record_did_not_sign_is_an_alarm() {
        let (url, calls) = fake_signerd_status(serde_json::json!([]), status_json(Some((LOOSER, 500))));
        let (dir, cfg) = monitored("policy-differs", &url, &[], false);
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        let code = pass(&sd, &cfg).unwrap();
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert_eq!(code, 2, "{j}");
        assert!(j.contains("POLICY_DIFFERS") && j.contains("a loosening you did not sign"), "{j}");
        assert_eq!(count(&calls, "POST /v1/freeze"), 1, "{:?}", calls.lock().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The other side: the same pending loosening, signed with this record — no alarm, no freeze; the pass names
    /// it and its height (the verdict is WARN only because this test has no chain source).
    #[test]
    fn the_owners_own_pending_loosening_is_named_not_alarmed() {
        let (url, calls) = fake_signerd_status(serde_json::json!([]), status_json(Some((LOOSER, 500))));
        let (dir, cfg) = monitored("policy-own", &url, &[LOOSER], false);
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        let code = pass(&sd, &cfg).unwrap();
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert_eq!(code, 1, "{j}");
        assert!(
            !j.contains("POLICY_DIFFERS") && j.contains("a loosening is pending") && j.contains("height 500"),
            "{j}"
        );
        assert_eq!(count(&calls, "POST /v1/freeze"), 0);
        // and with nothing pending: nothing said about the policy at all
        let (url, _) = fake_signerd_status(serde_json::json!([]), status_json(None));
        let (dir2, cfg) = monitored("policy-quiet", &url, &[], false);
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        assert_eq!(pass(&sd, &cfg).unwrap(), 1);
        let j = std::fs::read_to_string(dir2.join("monitor.jsonl")).unwrap();
        assert!(!j.contains("POLICY_DIFFERS") && !j.contains("pending") && !j.contains("STATUS_"), "{j}");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// A status without the enclave's attestation is not read: a WARN, and an ALARM once it has been silent for
    /// `stall_after` passes in a row — hiding the status must not be a way to let a timelock run out unseen.
    #[test]
    fn a_status_that_stays_unattested_becomes_an_alarm() {
        let (url, calls) = fake_signerd(serde_json::json!([]));
        let (dir, cfg) = monitored("status-silent", &url, &[], false);
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        assert_eq!(pass(&sd, &cfg).unwrap(), 1);
        assert_eq!(pass(&sd, &cfg).unwrap(), 1);
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert!(j.contains("STATUS_UNATTESTED") && !j.contains("STATUS_SILENT"), "{j}");
        assert_eq!(count(&calls, "POST /v1/freeze"), 0);
        assert_eq!(pass(&sd, &cfg).unwrap(), 2);
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert!(j.contains("STATUS_SILENT"), "{j}");
        assert_eq!(count(&calls, "POST /v1/freeze"), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #141: a pass whose verdict is ALARM issues no witness token. The witness key is not even opened (the
    /// locator names no file), and nothing but the FREEZE is posted.
    /// #141, and point 5 of the review of #143: with a chain tip in view the token step is reached. The pass without
    /// the alarm goes on to open the witness key (here a file that is not there: `WITNESS_REFUSED`); the pass with
    /// the alarm does not get that far. Before the fix both would have opened the key. (No token is signed in
    /// either: a key file's passphrase comes from the process environment, which tests of one binary share.)
    #[test]
    fn an_alarm_pass_issues_no_witness_token() {
        let run = |name: &str, pending: Option<([u8; 32], u32)>| {
            let (url, calls) =
                fake_signerd_full(serde_json::json!([]), status_json(pending), Some(120), Box::new(|| {}));
            let (dir, mut cfg) = monitored(name, &url, &[], true);
            cfg.witness_key = Some(dir.join("no-such-key").display().to_string());
            let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
            let code = pass(&sd, &cfg).unwrap();
            let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            (code, j, count(&calls, "POST /v1/message"))
        };
        let (code, j, sent) = run("witness-withheld", Some((LOOSER, 500)));
        assert_eq!(code, 2, "{j}");
        assert!(
            j.contains("WITNESS_WITHHELD") && !j.contains("WITNESS_REFUSED") && !j.contains("WITNESS_SKIPPED"),
            "{j}"
        );
        assert_eq!(sent, 0);
        // the twin without the pending change: the same pass reaches the key
        let (code, j, _) = run("witness-reached", None);
        assert_eq!(code, 1, "{j}");
        assert!(
            j.contains("WITNESS_REFUSED") && !j.contains("WITNESS_WITHHELD") && !j.contains("WITNESS_SKIPPED"),
            "{j}"
        );
    }

    /// #172: the monitor names a withdrawn build from the record alone, and says nothing about another build.
    #[test]
    fn a_record_of_a_withdrawn_build_is_named_and_another_is_not() {
        let rec = |mr: &str| -> WalletRecord {
            let mut j = wallet_json(&throwaway_xpub(), &"02".repeat(33), &"00".repeat(32));
            j["mrenclave"] = serde_json::json!(mr);
            serde_json::from_value(j).unwrap()
        };
        let note = withdrawn_build(&rec("4f3722033b6dc934bfa966e5ebd3cf62be6bae3c212f9ed698f1bc3ef26e6aef")).unwrap();
        assert!(note.contains("was withdrawn on 2026-12-30 for every wallet") && note.contains("#63"), "{note}");
        assert!(note.contains("list of withdrawn builds is of "), "{note}");
        assert_eq!(withdrawn_build(&rec("21c11dca98c2c47cf974fce5df2bb9546207647cb85b0aecb8b4982da2afe068")), None);
        assert_eq!(withdrawn_build(&rec("")), None, "a T0 record carries no measurement");
        // the build of 2026-12-27 is withdrawn for a wallet without the chain index only: the record's kind decides
        let r20 = "c5329419be872709e64a37f71b12134eec3170265b08fc5946733838f003dfe2";
        let born = |chain: bool| -> WalletRecord {
            let mut j = wallet_json(&throwaway_xpub(), &"02".repeat(33), &"00".repeat(32));
            j["mrenclave"] = serde_json::json!(r20);
            j["genesis"] = serde_json::json!({ "ak_pk": "", "nv_name": "", "counter_at_init": 1, "owner_read": 1 });
            if chain {
                j["genesis"]["chain"] =
                    serde_json::json!({ "handle": "0x01800202", "k_pk": "", "birth_value": "", "name": "" });
            }
            serde_json::from_value(j).unwrap()
        };
        let note = withdrawn_build(&rec(r20)).unwrap();
        assert!(note.contains("for wallets without the chain index") && note.contains("#171"), "{note}");
        assert!(withdrawn_build(&born(false)).is_some(), "a wallet on the counter alone is named");
        assert_eq!(withdrawn_build(&born(true)), None, "a wallet born with the chain index hears nothing");
    }

    /// Review of #142: an explorer that gives its tip and then fails on the addresses leaves a pass with a tip and
    /// no spends to judge. That pass is only a WARN, and it must not issue a token: the token would vouch for a tip
    /// whose spends were never read. The twin with a working explorer reaches the key. The same for an explorer or
    /// a proxy that sends its error as a JSON object with status 200 (review of #148): not a list, so not a history.
    #[test]
    fn a_pass_whose_chain_scan_failed_issues_no_witness_token() {
        let run = |name: &str, answer: Option<(&'static str, &'static str)>| {
            let (url, calls) =
                fake_signerd_chain(serde_json::json!([]), status_json(None), Some(120), answer, Box::new(|| {}));
            let (dir, mut cfg) = monitored(name, &url, &[], true);
            cfg.witness_key = Some(dir.join("no-such-key").display().to_string());
            let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
            let code = pass(&sd, &cfg).unwrap();
            let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            (code, j, count(&calls, "POST /v1/message"))
        };
        for (name, answer) in [
            ("witness-scan-failed", ("502 Bad Gateway", "bad gateway")),
            ("witness-scan-error-as-200", ("200 OK", "{\"error\":\"rate limited\"}")),
        ] {
            let (code, j, sent) = run(name, Some(answer));
            assert_eq!(code, 1, "{j}");
            assert!(
                j.contains("CHAIN_SOURCE") && j.contains("WITNESS_SKIPPED") && !j.contains("WITNESS_REFUSED"),
                "{name}: {j}"
            );
            assert_eq!(sent, 0);
        }
        let (_, j, _) = run("witness-scan-ok", None);
        assert!(j.contains("WITNESS_REFUSED") && !j.contains("WITNESS_SKIPPED") && !j.contains("CHAIN_SOURCE"), "{j}");
    }

    /// Review of #143, point 1: the owner signs a loosening WHILE a pass runs — after the pass read the record, and
    /// before it reads the status. The tool records the change before it sends it, so the record on disk knows it;
    /// the pass compares with the record as it is when the status arrives, and names the change instead of alarming.
    #[test]
    fn a_change_the_owner_signs_during_a_pass_is_not_an_alarm() {
        let dir_slot: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
        let slot = dir_slot.clone();
        let hook = move || {
            let Some(rec) = slot.lock().unwrap().clone() else { return };
            let mut w: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&rec).unwrap()).unwrap();
            w["policy"]["authorized_mandates"] = serde_json::json!([hex::encode(LOOSER)]);
            std::fs::write(&rec, w.to_string()).unwrap();
        };
        let (url, calls) =
            fake_signerd_full(serde_json::json!([]), status_json(Some((LOOSER, 500))), None, Box::new(hook));
        let (dir, cfg) = monitored("signed-during-pass", &url, &[], false);
        *dir_slot.lock().unwrap() = Some(dir.join("wallet.json"));
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        let code = pass(&sd, &cfg).unwrap();
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert!(code != 2 && !j.contains("POLICY_DIFFERS") && j.contains("a loosening is pending"), "{code}: {j}");
        assert_eq!(count(&calls, "POST /v1/freeze"), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review of #143, point 2: counts below the record's are an alarm; a signer that waits for `arm` is said.
    #[test]
    fn lower_counts_are_an_alarm_and_an_unarmed_signer_is_said() {
        use crate::reaudit_r13 as r13;
        let (sk, _, _) = r13::identity();
        let mut r = r13::attested(INSTALLED, false, 1, 0, 1, true);
        r.boot_armed = false;
        r.policy_digest = signer_core::state::policy_digest_parts(
            &r.mandate_hash,
            false,
            None,
            None,
            &r13::OWNER,
            &r13::RECOVERY,
            false,
        );
        r.attest_sig = signer_core::sign::sign_digest_secp(&Secp256k1::new(), &sk, &r.attest_digest());
        let (url, calls) = fake_signerd_status(serde_json::json!([]), r13::daemon_json(&r, "", false));
        let (dir, cfg) = monitored("counts-behind", &url, &[], false);
        // the record has seen more operations than the enclave now attests (ops 1)
        let rec = dir.join("wallet.json");
        let mut w: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&rec).unwrap()).unwrap();
        w["last_seen_ops"] = 4.into();
        std::fs::write(&rec, w.to_string()).unwrap();
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        assert_eq!(pass(&sd, &cfg).unwrap(), 2);
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert!(j.contains("COUNTS_BEHIND") && j.contains("ops 1 < 4") && j.contains("NOT_ARMED"), "{j}");
        assert!(!j.contains("POLICY_DIFFERS"), "{j}");
        assert_eq!(count(&calls, "POST /v1/freeze"), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #187: a bound, armed signer whose last TPM-gated call was not fresh (another copy moved the index, an older
    /// state file, a failed TPM write, one failed read) is said at the first pass. It is an alarm only when it stays
    /// while a block is waiting (the enclave's best below the monitor's own tip): passes between two blocks measure
    /// time, not a repeated refusal, and stay a warning. A fresh pass starts the count again; an unbound wallet or
    /// an unarmed signer does not raise it.
    #[test]
    fn an_armed_signer_whose_tpm_proof_is_not_fresh_is_said_and_then_an_alarm() {
        use crate::reaudit_r13 as r13;
        let (sk, _, _) = r13::identity();
        let status = |bound: bool, armed: bool, fresh: bool| {
            let mut r = r13::attested(INSTALLED, false, 1, 0, 1, true);
            r.tpm_bound = bound;
            r.boot_armed = armed;
            r.tpm_last_fresh = fresh;
            r.policy_digest = signer_core::state::policy_digest_parts(
                &r.mandate_hash,
                false,
                None,
                None,
                &r13::OWNER,
                &r13::RECOVERY,
                bound,
            );
            r.attest_sig = signer_core::sign::sign_digest_secp(&Secp256k1::new(), &sk, &r.attest_digest());
            r13::daemon_json(&r, "", false)
        };
        const BEST: u32 = 120; // the fixture's attested best height
                               // one monitor (one journal, one high-water mark) over a sequence of (bound, armed, fresh, the explorer's tip)
        let run = |name: &str, seq: &[(bool, bool, bool, u32)]| -> (Vec<i32>, String) {
            let (dir, mut cfg) = monitored(name, "http://unused", &[], false);
            let rec = dir.join("wallet.json");
            let mut w: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&rec).unwrap()).unwrap();
            w["policy"]["tpm_bound"] = seq[0].0.into();
            std::fs::write(&rec, w.to_string()).unwrap();
            let mut exits = Vec::new();
            for (bound, armed, fresh, tip) in seq {
                let (url, _) = fake_signerd_full(
                    serde_json::json!([]),
                    status(*bound, *armed, *fresh),
                    Some(*tip),
                    Box::new(|| {}),
                );
                cfg.esplora = url.clone();
                let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
                exits.push(pass(&sd, &cfg).unwrap());
            }
            let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            (exits, j)
        };
        let behind = BEST.checked_add(1).unwrap();
        // stays while a block is waiting: warning, warning, alarm (stall_after = 3) — the fork drill's picture
        let (codes, j) = run(
            "tpm-not-fresh",
            &[(true, true, false, behind), (true, true, false, behind), (true, true, false, behind)],
        );
        assert_eq!(codes, vec![1, 1, 2], "{j}");
        assert_eq!(j.matches("\"TPM_NOT_FRESH\"").count(), 3, "{j}");
        assert!(j.contains("another copy of the state is running") && j.contains("3 consecutive passes"), "{j}");
        // the other side: no block between the passes (best equal to the tip) — however many, a warning
        let (codes, j) = run("tpm-not-fresh-no-block", &[(true, true, false, BEST); 5]);
        assert_eq!(codes, vec![1; 5], "{j}");
        assert_eq!(j.matches("\"TPM_NOT_FRESH\"").count(), 5, "{j}");
        assert!(j.contains("no block is waiting") && !j.contains("consecutive passes"), "{j}");
        // quiet passes do not count towards the alarm: three of them, then a block — the first counted pass
        let (codes, j) = run(
            "tpm-not-fresh-then-block",
            &[
                (true, true, false, BEST),
                (true, true, false, BEST),
                (true, true, false, BEST),
                (true, true, false, behind),
            ],
        );
        assert_eq!(codes, vec![1, 1, 1, 1], "{j}");
        assert!(j.lines().nth(3).unwrap().contains("refused: 1 consecutive passes"), "{j}");
        // a fresh pass between starts the count again
        let (codes, j) = run(
            "tpm-not-fresh-reset",
            &[
                (true, true, false, behind),
                (true, true, false, behind),
                (true, true, true, behind),
                (true, true, false, behind),
            ],
        );
        // (the fixture's pass warns for reasons of its own, so the exit stays 1: the journal's lines are what is read)
        assert_eq!(codes, vec![1, 1, 1, 1], "{j}");
        let lines: Vec<&str> = j.lines().collect();
        assert!(!lines[2].contains("TPM_NOT_FRESH"), "{j}");
        assert!(lines[3].contains("TPM_NOT_FRESH") && lines[3].contains("refused: 1 consecutive passes"), "{j}");
        // no TPM binding, or a signer that is not armed (its own finding): not this one
        let (_, j) = run("tpm-not-fresh-unbound", &[(false, true, false, behind)]);
        assert!(!j.contains("TPM_NOT_FRESH"), "{j}");
        let (_, j) = run("tpm-not-fresh-unarmed", &[(true, false, false, behind)]);
        assert!(!j.contains("TPM_NOT_FRESH") && j.contains("NOT_ARMED"), "{j}");
    }

    /// #146: the status attests fewer signings than a receipt the same enclave signed. The record holds no counts
    /// here, so `COUNTS_BEHIND` is silent: the two signed numbers alone show the older state. The twin, with the
    /// status at the receipt's count, raises nothing.
    #[test]
    fn a_status_below_a_verified_receipt_is_an_alarm() {
        use crate::reaudit_r13 as r13;
        let (sk, pk, _) = r13::identity();
        let eid = hex::encode(signer_core::sha256(&pk));
        for (status_seq, behind) in [(1u64, true), (3, false)] {
            let r = r13::attested(INSTALLED, false, 3, status_seq, 1, true);
            let receipts = serde_json::json!([receipt_line(&sk, &eid, "s1", 3, 1, 5000, false)]);
            let (url, calls) = fake_signerd_status(receipts, r13::daemon_json(&r, "", false));
            let (dir, cfg) = monitored(if behind { "status-behind" } else { "status-level" }, &url, &[], false);
            let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
            let code = pass(&sd, &cfg).unwrap();
            let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
            assert_eq!(j.contains("STATUS_BEHIND_RECEIPT"), behind, "{j}");
            assert!(!j.contains("COUNTS_BEHIND"), "{j}");
            if behind {
                assert_eq!(code, 2, "{j}");
                assert!(j.contains("attests seq 1") && j.contains("carries seq 3"), "{j}");
                assert_eq!(count(&calls, "POST /v1/freeze"), 1);
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Second review of #143, point 5: another command of the owner records a NEWER status while the pass runs.
    /// The record on disk then holds higher counts than the status the pass has in hand; the counts are compared
    /// with the record as read at the start of the pass, so this is not a rollback.
    #[test]
    fn a_newer_status_recorded_during_a_pass_is_not_a_rollback() {
        let slot: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
        let s2 = slot.clone();
        let hook = move || {
            let Some(rec) = s2.lock().unwrap().clone() else { return };
            let mut w: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&rec).unwrap()).unwrap();
            w["last_seen_ops"] = 4.into();
            std::fs::write(&rec, w.to_string()).unwrap();
        };
        let (url, calls) = fake_signerd_full(serde_json::json!([]), status_json(None), None, Box::new(hook));
        let (dir, cfg) = monitored("newer-status", &url, &[], false);
        *slot.lock().unwrap() = Some(dir.join("wallet.json"));
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        let code = pass(&sd, &cfg).unwrap();
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert!(code != 2 && !j.contains("COUNTS_BEHIND"), "{code}: {j}");
        assert_eq!(count(&calls, "POST /v1/freeze"), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review of #143, point 3: the mandate FILE is what the caps and the end are judged by; when it is not the
    /// mandate in force, the pass says so. (The fixture's status attests `INSTALLED`, not the file's hash.)
    #[test]
    fn a_mandate_file_that_is_not_the_installed_mandate_is_said() {
        let (url, _) = fake_signerd_status(serde_json::json!([]), status_json(None));
        let (dir, cfg) = monitored("mandate-file", &url, &[], false);
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        assert_eq!(pass(&sd, &cfg).unwrap(), 1);
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert!(j.contains("MANDATE_FILE_DIFFERS") && !j.contains("POLICY_DIFFERS"), "{j}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_end_of_the_mandate_is_said_before_it_comes() {
        assert_eq!(mandate_end(0, 100_000, 1008), None, "no chain view: nothing to say");
        assert_eq!(mandate_end(98_991, 100_000, 1008), None, "1009 blocks left");
        assert_eq!(mandate_end(98_992, 100_000, 1008).unwrap().0, "MANDATE_ENDING", "1008 blocks left");
        assert_eq!(mandate_end(100_000, 100_000, 1008).unwrap().0, "MANDATE_ENDING", "the last block it holds in");
        assert_eq!(mandate_end(100_001, 100_000, 1008).unwrap().0, "MANDATE_EXPIRED");
        assert_eq!(mandate_end(99_999, 100_000, 0), None, "margin 0: only the end itself is said");
    }

    /// F-2026-12-02-05 (Medium, the second model's M-1) — INVERTED by the R13 fix. Before it, `OPS_REGRESSION` was
    /// journaled but in neither the alarm nor the warn set, so two genuinely signed receipts whose higher `seq`
    /// carries a lower `ops` — the signature of re-signing from a rolled-back state that R12 added `ops` to the
    /// receipt for — ended in WARN with no FREEZE. Now: verdict ALARM, exit 2, exactly one FREEZE, the journal line.
    #[test]
    fn finding_2026_12_02_05_ops_regression_is_an_alarm() {
        let (sk, pk, eid) = identity();
        let (url, calls) = fake_signerd(serde_json::json!([
            receipt_line_ops(&sk, &eid, "s1", 1, 1, 5000, false, 10),
            receipt_line_ops(&sk, &eid, "s1", 2, 2, 2000, false, 9)
        ]));
        let dir = scratch("finding-05");
        std::fs::write(dir.join("wallet.json"), wallet_json(&throwaway_xpub(), &pk, &eid).to_string()).unwrap();
        std::fs::write(dir.join("mandate.json"), mandate_json()).unwrap();
        let cfg = Cfg {
            wallet: dir.join("wallet.json"),
            mandate: dir.join("mandate.json"),
            esplora: url.clone(),
            interval: 0,
            journal: dir.join("monitor.jsonl"),
            once: true,
            freeze: true,
            witness_key: None,
            stall_after: 3,
            max_tip_lag: None,
            max_addresses: 4,
            esplora_delay_ms: 0,
            full_every: 1,
            node_rpc: None,
            node_cookie: None,
            acknowledge: Vec::new(),
            mandate_end_warn: 1008,
        };
        let sd = Signerd { url, token: "t".into(), record: None, offline: None, out: None };
        let code = pass(&sd, &cfg).expect("the pass reaches its verdict");
        let j = std::fs::read_to_string(dir.join("monitor.jsonl")).unwrap();
        assert!(j.contains("OPS_REGRESSION") && j.contains("\"verdict\":\"ALARM\""), "journaled as an ALARM: {j}");
        assert_eq!(code, 2, "the verdict is ALARM (exit 2)");
        let freezes = calls.lock().unwrap().iter().filter(|c| *c == "POST /v1/freeze").count();
        assert_eq!(freezes, 1, "exactly one FREEZE is sent: {:?}", calls.lock().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A scripted node: the chain as (height, hash, transactions), replaceable mid-test.
    struct FakeNode {
        chain: Mutex<Vec<(u32, String, Vec<serde_json::Value>)>>,
    }

    fn tx(txid: &str, vin: &[(&str, u32)], vout: &[(&str, f64)]) -> serde_json::Value {
        serde_json::json!({
            "txid": txid,
            "vin": vin.iter().map(|(t, v)| serde_json::json!({ "txid": t, "vout": v })).collect::<Vec<_>>(),
            "vout": vout.iter().enumerate().map(|(n, (a, btc))| serde_json::json!({ "n": n, "value": btc, "scriptPubKey": { "address": a } })).collect::<Vec<_>>(),
        })
    }

    impl Rpc for FakeNode {
        fn rpc(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
            let chain = self.chain.lock().unwrap();
            let (tip_h, tip_hash, _) = chain.last().cloned().ok_or_else(|| anyhow!("empty chain"))?;
            Ok(match method {
                "getblockchaininfo" => serde_json::json!({ "blocks": tip_h, "bestblockhash": tip_hash }),
                "getblockhash" => {
                    let h = params[0].as_u64().unwrap_or(u64::MAX);
                    serde_json::json!(chain
                        .iter()
                        .find(|b| u64::from(b.0) == h)
                        .map(|b| b.1.clone())
                        .ok_or_else(|| anyhow!("Block height out of range"))?)
                }
                "getblock" => {
                    let hash = params[0].as_str().unwrap_or("");
                    let b = chain.iter().find(|b| b.1 == hash).ok_or_else(|| anyhow!("Block not found"))?;
                    serde_json::json!({ "hash": b.1, "height": b.0, "tx": b.2 })
                }
                "scantxoutset" => {
                    let all: Vec<&serde_json::Value> = chain.iter().flat_map(|b| b.2.iter()).collect();
                    let mut unspents = Vec::new();
                    for t in &all {
                        for o in t["vout"].as_array().unwrap() {
                            let (txid, n) = (t["txid"].as_str().unwrap(), o["n"].as_u64().unwrap());
                            let spent = all.iter().any(|u| {
                                u["vin"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .any(|i| i["txid"] == txid && i["vout"].as_u64() == Some(n))
                            });
                            if !spent {
                                unspents.push(serde_json::json!({ "txid": txid, "vout": n, "amount": o["value"], "scriptPubKey": o["scriptPubKey"]["address"] }));
                            }
                        }
                    }
                    serde_json::json!({ "success": true, "unspents": unspents })
                }
                "getrawtransaction" => {
                    let id = params[0].as_str().unwrap_or("");
                    let (h, t) = chain
                        .iter()
                        .flat_map(|b| b.2.iter().map(move |t| (b.0, t)))
                        .find(|(_, t)| t["txid"] == id)
                        .ok_or_else(|| anyhow!("No such mempool or blockchain transaction"))?;
                    let mut t = t.clone();
                    t["confirmations"] = serde_json::json!(tip_h.saturating_sub(h).saturating_add(1));
                    t
                }
                "getrawmempool" | "gettxspendingprevout" => serde_json::json!([]),
                "decodescript" => serde_json::json!({ "address": params[0] }),
                m => return Err(anyhow!("unexpected rpc {m}")),
            })
        }
    }

    #[test]
    fn a_spend_confirmed_only_in_the_winning_fork_is_found() {
        // #14: pass 1 walks blocks 96..=101 (block 100 funds us); then block 101 is replaced by one that
        // spends our output to a stranger, a transaction that was never in our node's mempool between the
        // passes. Pass 2 must see the spend — on `main` @ 2ff937e it resumes at 102 and sees nothing.
        let xpub = throwaway_xpub();
        let w: WalletRecord =
            serde_json::from_value(wallet_json(&xpub, &hex::encode([2u8; 33]), &hex::encode([1u8; 32]))).unwrap();
        let ours = crate::psbt::address(&xpub, signer_core::mandate::Network::Regtest, 0, 0).unwrap();
        let (ftx, stx) = ("aa".repeat(32), "bb".repeat(32));
        let funding = tx(&ftx, &[("00".repeat(32).as_str(), 0)], &[(ours.as_str(), 1.0)]);
        let mut blocks: Vec<(u32, String, Vec<serde_json::Value>)> =
            (96..=99).map(|h| (h, format!("h{h}"), vec![])).collect();
        blocks.push((100, "h100".into(), vec![funding]));
        blocks.push((101, "h101".into(), vec![]));
        let node = FakeNode { chain: Mutex::new(blocks) };
        let mut cache = NodeCache::default();
        let (c1, tip1) = scan_node(&node, &w, 2, 0, 10, 5, &mut cache, true, &[]).unwrap();
        assert!(c1.spends.is_empty(), "{:?}", c1.spends);
        assert_eq!(tip1.0, 101);
        assert!(cache.outputs.contains_key(&format!("{ftx}:0")), "the funding output is known");
        // the reorg: a different block 101, carrying the spend
        let spend = tx(&stx, &[(ftx.as_str(), 0)], &[("bcrt1qstranger", 0.9999)]);
        {
            let mut ch = node.chain.lock().unwrap();
            ch.pop();
            ch.push((101, "h101b".into(), vec![spend]));
        }
        let (c2, tip2) = scan_node(&node, &w, 2, 0, 10, 5, &mut cache, false, &[]).unwrap();
        assert_eq!(tip2, (101, "h101b".to_string()));
        let found = c2.spends.iter().find(|(t, ..)| *t == stx);
        let (_, confirmed, height, net) =
            found.unwrap_or_else(|| panic!("the spend in the replacement block must be seen: {:?}", c2.spends));
        assert_eq!((*confirmed, *height, *net), (true, Some(101), 100_000_000));
    }

    #[test]
    fn an_orphaned_spend_keeps_its_alarm_without_its_confirmation() {
        // #14, the other direction: a spend seen in block 101 whose block is then orphaned (replaced by
        // an empty one) stays a spend — somebody signed it — but unconfirmed until a re-walk finds it again.
        let xpub = throwaway_xpub();
        let w: WalletRecord =
            serde_json::from_value(wallet_json(&xpub, &hex::encode([2u8; 33]), &hex::encode([1u8; 32]))).unwrap();
        let ours = crate::psbt::address(&xpub, signer_core::mandate::Network::Regtest, 0, 0).unwrap();
        let (ftx, stx) = ("aa".repeat(32), "bb".repeat(32));
        let funding = tx(&ftx, &[("00".repeat(32).as_str(), 0)], &[(ours.as_str(), 1.0)]);
        let spend = tx(&stx, &[(ftx.as_str(), 0)], &[("bcrt1qstranger", 0.9999)]);
        let mut blocks: Vec<(u32, String, Vec<serde_json::Value>)> =
            (96..=99).map(|h| (h, format!("h{h}"), vec![])).collect();
        blocks.push((100, "h100".into(), vec![funding]));
        blocks.push((101, "h101".into(), vec![spend]));
        let node = FakeNode { chain: Mutex::new(blocks) };
        let mut cache = NodeCache::default();
        let (c1, _) = scan_node(&node, &w, 2, 0, 10, 5, &mut cache, true, &[]).unwrap();
        assert_eq!(c1.spends.iter().find(|(t, ..)| *t == stx).map(|s| (s.1, s.2)), Some((true, Some(101))));
        {
            let mut ch = node.chain.lock().unwrap();
            ch.pop();
            ch.push((101, "h101b".into(), vec![]));
        }
        let (c2, _) = scan_node(&node, &w, 2, 0, 10, 5, &mut cache, false, &[]).unwrap();
        let s = c2.spends.iter().find(|(t, ..)| *t == stx).expect("the spend keeps its alarm");
        assert_eq!((s.1, s.2, s.3), (false, None, 100_000_000), "{:?}", c2.spends);
        let r = c2.rewound.expect("the reorg is reported");
        assert_eq!((r.last_walked, r.resumed_from, r.restarted), (101, 101, false));
        assert_eq!(cache.walked.last(), Some(&(101, "h101b".to_string())));
        assert_eq!(cache.last_block, 101);
    }

    #[test]
    fn a_cache_without_remembered_hashes_restarts_from_the_utxo_set() {
        // #14: a cache written before the hashes were kept (last_block set, nothing walked on record)
        // cannot tell whether its chain stands: the pass re-reads the UTXO set and walks the last
        // `window` blocks once, then remembers.
        let xpub = throwaway_xpub();
        let w: WalletRecord =
            serde_json::from_value(wallet_json(&xpub, &hex::encode([2u8; 33]), &hex::encode([1u8; 32]))).unwrap();
        let ours = crate::psbt::address(&xpub, signer_core::mandate::Network::Regtest, 0, 0).unwrap();
        let ftx = "aa".repeat(32);
        let funding = tx(&ftx, &[("00".repeat(32).as_str(), 0)], &[(ours.as_str(), 1.0)]);
        let mut blocks: Vec<(u32, String, Vec<serde_json::Value>)> =
            (96..=99).map(|h| (h, format!("h{h}"), vec![])).collect();
        blocks.push((100, "h100".into(), vec![funding]));
        blocks.push((101, "h101".into(), vec![]));
        let node = FakeNode { chain: Mutex::new(blocks) };
        let mut cache = NodeCache { last_block: 101, ..Default::default() };
        let (c, _) = scan_node(&node, &w, 2, 0, 10, 5, &mut cache, false, &[]).unwrap();
        let r = c.rewound.expect("the restart is reported");
        assert_eq!((r.last_walked, r.resumed_from, r.restarted), (101, 96, true));
        assert!(cache.outputs.contains_key(&format!("{ftx}:0")), "the UTXO set was re-read");
        assert_eq!(cache.walked.len(), 6, "{:?}", cache.walked);
        assert_eq!(cache.last_block, 101);
    }

    #[test]
    fn a_truncated_state_file_is_loud_and_moved_aside() {
        // #21: a crash mid-write (or a disk fault) leaves a file that does not parse; the pass says so,
        // keeps the evidence and starts from an empty record — never a silent reset
        let dir = scratch("statefile");
        let path = dir.join("monitor.hwm.json");
        std::fs::write(&path, "{\"session_id\": \"s1\", \"seq\": 5, ").unwrap();
        let (mut warn, mut codes, mut notes) = (false, Vec::new(), Vec::new());
        let hwm: Hwm = load_state(&path, &mut warn, &mut codes, &mut notes);
        assert_eq!(hwm.seq, 0);
        assert!(warn);
        assert_eq!(codes, vec!["STATE_FILE_CORRUPT".to_string()]);
        assert!(!path.exists(), "the corrupt file is moved aside");
        let aside: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(aside.len(), 1, "{notes:?}");
        // absent is the default, quietly
        let (mut warn, mut codes, mut notes) = (false, Vec::new(), Vec::new());
        let hwm: Hwm = load_state(&path, &mut warn, &mut codes, &mut notes);
        assert_eq!((hwm.seq, warn, codes.len()), (0, false, 0));
        // written atomically: no .tmp left behind, and what was written parses
        save_state(&path, &Hwm { seq: 9, ..Default::default() }, &mut warn, &mut codes, &mut notes);
        assert!(!warn, "{notes:?}");
        assert!(!PathBuf::from(format!("{}.tmp", path.display())).exists());
        let back: Hwm = load_state(&path, &mut warn, &mut codes, &mut notes);
        assert_eq!(back.seq, 9);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
