//! signerd — the untrusted host daemon (`docs/DESIGN.md §1`, `docs/ENCLAVE.md`).
//!
//! Transport and storage only: it loads the enclave, keeps the sealed blob on disk (atomic
//! write, fsync, rename), serializes every ecall behind one mutex, serves the HTTP API the BTCPay
//! plugin and `owner-cli` use, feeds block headers from a bitcoind, and appends receipts to a
//! log. It cannot authorise anything: every decision is the enclave's, on bytes it verifies.
//!
//! Two-phase signing is honoured here as the enclave demands it: `JUDGE` → persist the charged
//! blob → `SIGN`. A crash between the two leaves a charged budget and no signature.
//!
//! `signerd replay` and `signerd smoke` drive the same enclave (real or simulated) through the
//! vector suite and the full init→install→headers→judge→sign flow; on the SGX box that is the
//! hardware run of R2.

mod enclave;
mod replay;
mod tpm;
mod tpm_chain;
#[cfg(feature = "tss")]
mod tpm_tss;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use axum::extract::{Query, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use signer_core::proto::{self, op, Response};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use crate::enclave::Enclave;

#[derive(Parser, Debug, Clone)]
#[command(name = "signerd", about = "tee-signer host daemon")]
struct Args {
    /// Path to enclave.signed.so (sgx feature).
    #[arg(long, env = "SIGNERD_ENCLAVE", global = true)]
    enclave: Option<String>,
    /// Launch the enclave in debug mode. Off by default (#22): the production path (T2) never sets it and
    /// `owner-cli attest` refuses a DEBUG quote before any measurement is believed; T1 hardware (SGX1
    /// without FLC) runs debug enclaves only and its compose fragment sets `SIGNERD_ENCLAVE_DEBUG=true`.
    #[arg(long, env = "SIGNERD_ENCLAVE_DEBUG", default_value_t = false, global = true)]
    enclave_debug: bool,
    /// Path to `dcap-quote-helper` (T2 only): `GET /v1/quote` is 501 without it.
    #[arg(long, env = "SIGNERD_QUOTE_HELPER", global = true)]
    quote_helper: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug, Clone)]
enum Cmd {
    /// R8 (no tunnel): write the running daemon's status to a file the owner carries away.
    Status {
        #[arg(long, env = "SIGNERD_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7390")]
        url: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// R8 (no tunnel): hand a signed owner message file (hex, written by `owner-cli … --out`) to the
    /// daemon; the enclave's answer goes to a file. A `PolicyUpdate` at nonce 0 is the install.
    Submit {
        #[arg(long, env = "SIGNERD_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7390")]
        url: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// R8 (no tunnel): initialise the enclave wallet with the owner's two PUBLIC keys; the response
    /// (identity card, recovery blob, xpub) goes to a file the owner carries to their machine.
    Init {
        #[arg(long, env = "SIGNERD_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7390")]
        url: String,
        /// mainnet | testnet4 | signet | regtest
        #[arg(long)]
        network: String,
        /// The owner's PUBLIC key, hex — or a file holding it (`owner-cli pubkey … > owner.pub`, carried here).
        #[arg(long, conflicts_with = "owner_pk_file")]
        owner_pk: Option<String>,
        #[arg(long)]
        owner_pk_file: Option<PathBuf>,
        /// The recovery PUBLIC key, hex — or a file holding it.
        #[arg(long, conflicts_with = "recovery_pk_file")]
        recovery_pk: Option<String>,
        #[arg(long)]
        recovery_pk_file: Option<PathBuf>,
        /// R14: the `tpm-info` file of the TPM the wallet is born bound to (the owner verified it; the enclave proves
        /// it against the live TPM at INIT). Without it the wallet is born unbound (T1).
        #[arg(long)]
        tpm_info_file: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// R14 part B: the platform's certified attestation key (Azure vTPM: the AK at 0x81000003, its certificate in NV
    /// 0x01C101D0) certifies OUR attestation key over the owner's nonce; writes the evidence `owner-cli tpm-verify-ak`
    /// checks. Read-only on the TPM apart from the signature it asks for. `SIGNERD_TPM_AUTH` authorizes our key.
    #[cfg(feature = "tss")]
    TpmCertifyAk {
        #[arg(long, default_value = tpm_tss::DEFAULT_TCTI)]
        tcti: String,
        /// Our attestation key's persistent handle (the daemon's `ak=`).
        #[arg(long, value_parser = parse_tpm_handle)]
        ak_handle: u32,
        /// Our counter index (the daemon's `nv=`; recorded in the spec, not read here).
        #[arg(long, value_parser = parse_tpm_handle)]
        nv_index: u32,
        #[arg(long, value_parser = parse_tpm_handle, default_value = "0x81000003")]
        platform_ak: u32,
        #[arg(long, value_parser = parse_tpm_handle, default_value = "0x01C101D0")]
        platform_ak_cert_nv: u32,
        /// The owner's 32-byte hex nonce, or a file holding it.
        #[arg(long, conflicts_with = "nonce_file")]
        nonce: Option<String>,
        #[arg(long)]
        nonce_file: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// R8 (no tunnel): write the installed mandate (and the pending one) to a file for `owner-cli policy-show --installed-file`.
    Policy {
        #[arg(long, env = "SIGNERD_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7390")]
        url: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// R8 (no tunnel): freeze signing right here on the server (no signature needed); only the owner's
    /// signed `unfreeze` lifts it.
    Freeze {
        #[arg(long, env = "SIGNERD_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7390")]
        url: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// R8 (no tunnel, T2): fetch a DCAP quote for the owner's nonce into a file for `owner-cli attest --replay`.
    Quote {
        #[arg(long, env = "SIGNERD_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7390")]
        url: String,
        /// 32 bytes hex, chosen by the owner on their machine — or a file holding it, carried here.
        #[arg(long, conflicts_with = "nonce_file")]
        nonce: Option<String>,
        #[arg(long)]
        nonce_file: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// REQ-r9 (no tunnel): the TPM transport's key, index Name and counter, for the owner's anchoring.
    TpmInfo {
        #[arg(long, env = "SIGNERD_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7390")]
        url: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// REQ-r9 (no tunnel): an attested counter read — `TPM2_NV_Certify` over the owner's nonce — for the
    /// owner's `anchor` (C-R9-D: the counter value comes from this proof, never from the status file).
    TpmCertify {
        #[arg(long, env = "SIGNERD_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7390")]
        url: String,
        /// 32 bytes hex, chosen by the owner on their machine — or a file holding it, carried here.
        #[arg(long, conflicts_with = "nonce_file")]
        nonce: Option<String>,
        #[arg(long)]
        nonce_file: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// REQ-r9 (`--features tss`, run ON the TPM's machine, once): create the attestation key and the
    /// counter index at EXPLICIT handles. Refuses an occupied handle or index (C-R9-E: never
    /// evicts, never reuses another project's objects). `SIGNERD_TPM_AUTH` (optional) becomes the
    /// authValue of both — set it on a shared TPM.
    #[cfg(feature = "tss")]
    TpmSetup {
        /// TCTI, e.g. `device:/dev/tpmrm0` (the default).
        #[arg(long, default_value = tpm_tss::DEFAULT_TCTI)]
        tcti: String,
        /// Persistent handle for the attestation key, hex: `0x81......` — mandatory, must be free.
        #[arg(long, value_parser = parse_tpm_handle)]
        ak_handle: u32,
        /// NV index for the counter, hex: `0x01......` — mandatory, must be free.
        #[arg(long, value_parser = parse_tpm_handle)]
        nv_index: u32,
        /// REQ-r18: the NV index the chain will live at, hex: `0x01......` — must be free. Nothing is created
        /// there now (the daemon defines it at init, from the enclave's key); it is checked and goes into the
        /// `SIGNERD_TPM` line this command prints.
        #[arg(long, value_parser = parse_tpm_handle)]
        chain_index: Option<u32>,
        /// Plain (non-hybrid) counter: every increment writes NV. Default is a hybrid
        /// (`TPMA_NV_ORDERLY`) index, the design's allocation default (RESP-r9 Q1); a virtual TPM has
        /// no flash to save and may prefer `--no-orderly` (no forward jump after a hard reset).
        #[arg(long)]
        no_orderly: bool,
        /// Where to write the key, the index Name and the counter (the same JSON as `tpm-info`).
        #[arg(long)]
        out: PathBuf,
    },
    /// REQ-r9 (`--features tss`): remove EXACTLY the two objects `tpm-setup` recorded in its `--out`
    /// file — the key's public point and the index Name must match what sits at the named handles,
    /// and both must match `tpm-setup`'s templates (someone else's key or index is refused). Any
    /// state anchored to them becomes STATE_STALE until the owner anchors again.
    #[cfg(feature = "tss")]
    TpmTeardown {
        #[arg(long, default_value = tpm_tss::DEFAULT_TCTI)]
        tcti: String,
        /// The attestation key to remove. Required, except with `--chain-only`, where it is not accepted.
        #[arg(long, value_parser = parse_tpm_handle, required_unless_present = "chain_only", conflicts_with = "chain_only")]
        ak_handle: Option<u32>,
        /// The counter index to remove. Required, except with `--chain-only`, where it is not accepted.
        #[arg(long, value_parser = parse_tpm_handle, required_unless_present = "chain_only", conflicts_with = "chain_only")]
        nv_index: Option<u32>,
        /// REQ-r18: also remove the chain index at this handle. It is removed only if `--setup-file` is a
        /// `tpm-info` taken after init that records its Name. A wallet whose chain index is removed does not open
        /// on this server again (recovery from the seed).
        #[arg(long, value_parser = parse_tpm_handle)]
        chain_index: Option<u32>,
        /// Issue #75: remove the chain index named by `--chain-index` and nothing else. The attestation key and
        /// the counter stay: every later wallet on this server is born on them.
        #[arg(long, requires = "chain_index")]
        chain_only: bool,
        /// The file `tpm-setup --out` wrote (or a later `tpm-info` of the same objects).
        #[arg(long)]
        setup_file: PathBuf,
    },
    /// Serve the API (the daemon).
    Run {
        /// Directory for the sealed blob, the receipt log and the token.
        #[arg(long, env = "SIGNERD_STATE_DIR")]
        state_dir: PathBuf,
        /// Listen address.
        #[arg(long, env = "SIGNERD_LISTEN", default_value = "127.0.0.1:7390")]
        listen: String,
        /// bitcoind JSON-RPC URL for the header feed (e.g. http://127.0.0.1:10810).
        #[arg(long, env = "SIGNERD_BITCOIND_RPC")]
        bitcoind_rpc: Option<String>,
        /// bitcoind cookie file (read-only access is enough).
        #[arg(long, env = "SIGNERD_BITCOIND_COOKIE")]
        bitcoind_cookie: Option<PathBuf>,
        /// Header feed interval, seconds.
        #[arg(long, env = "SIGNERD_HEADERS_INTERVAL", default_value_t = 30)]
        headers_interval: u64,
    },
    /// Replay vectors/r1/*.json through the enclave (needs a test-init build).
    Replay {
        /// Directory of vector JSON files.
        #[arg(long)]
        vectors: PathBuf,
    },
    /// The full flow through the enclave with a known seed (needs a test-init build).
    Smoke,
}

#[allow(clippy::needless_return, unreachable_code)]
fn load_enclave(args: &Args) -> Result<Box<dyn Enclave>> {
    #[cfg(feature = "sgx")]
    {
        let path = args.enclave.clone().ok_or_else(|| anyhow!("--enclave is required with the sgx feature"))?;
        return Ok(Box::new(enclave::sgx::Sgx::load(&path, args.enclave_debug)?));
    }
    #[cfg(all(feature = "nosgx", not(feature = "sgx")))]
    {
        let _ = &args.enclave;
        let _ = args.enclave_debug;
        return Ok(Box::new(enclave::InProcess));
    }
    #[cfg(not(any(feature = "sgx", feature = "nosgx")))]
    {
        compile_error!("build signerd with --features sgx or --features nosgx");
    }
}

struct Daemon {
    enclave: Box<dyn Enclave>,
    state_dir: PathBuf,
    sealed: Option<Vec<u8>>,
    token: String,
    last_witness: Option<Vec<u8>>,
    bitcoind: Option<Bitcoind>,
    quote_helper: Option<PathBuf>,
    /// REQ-r9: the TPM counter transport (`SIGNERD_TPM`), None = no counter in front of the enclave.
    tpm: Option<Box<dyn tpm::TpmTransport>>,
    /// #16: the last persist failure, cleared by the next success; while it stands the daemon is
    /// unhealthy (`/healthz` 503) and `/v1/status` names it.
    persist_error: Option<String>,
}

type Shared = Arc<Mutex<Daemon>>;

impl Daemon {
    fn sealed_path(&self) -> PathBuf {
        self.state_dir.join("state.sealed")
    }
    fn receipts_path(&self) -> PathBuf {
        self.state_dir.join("receipts.jsonl")
    }

    /// Atomic persist: tmp → fsync → rename → fsync dir. Nothing reads a half-written blob.
    /// The blob to disk, then to memory. A failure is remembered until the next success (#16): the
    /// enclave may have moved (a disarm, a freeze) and the host could not keep it — that is not a
    /// log line, it is a 503.
    fn persist(&mut self, sealed: Vec<u8>) -> Result<()> {
        match self.persist_inner(sealed) {
            Ok(()) => {
                self.persist_error = None;
                Ok(())
            }
            Err(e) => {
                self.persist_error = Some(format!("{e:#}"));
                Err(e)
            }
        }
    }

    /// The owner's rule (2026-11-25, on the auditor's question in RESP-ext1 PR C): while a persist
    /// failure stands the daemon does not sign. A freeze or disarm the host could not keep would
    /// otherwise be undone by the next signature over the old blob — and the REQ-r9 counter cannot
    /// catch that (the increment never happened). Reads, owner messages, the feed and the freeze stay
    /// served: each of them can succeed in persisting and so clear the failure.
    fn signing_blocked(&self) -> Option<axum::response::Response> {
        self.persist_error.as_ref().map(|e| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("signing refused: the last state change could not be persisted ({e}) — fix the state directory; the next successful state write clears this"),
                vec!["PERSIST_FAILED".into()],
            )
        })
    }

    /// `/healthz`: `ok`, or 503 naming the persist failure that stands (#16).
    fn health(&self) -> (StatusCode, String) {
        match &self.persist_error {
            None => (StatusCode::OK, "ok".to_string()),
            Some(e) => (StatusCode::SERVICE_UNAVAILABLE, format!("persist failed: {e}")),
        }
    }

    fn persist_inner(&mut self, sealed: Vec<u8>) -> Result<()> {
        let path = self.sealed_path();
        let tmp = self.state_dir.join("state.sealed.tmp");
        {
            use std::io::Write;
            let mut f = open_0600(&tmp, false)?;
            f.write_all(&sealed)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        let dir = std::fs::File::open(&self.state_dir)?;
        dir.sync_all()?;
        let sealed_now = sealed.clone();
        self.sealed = Some(sealed);
        // REQ-r9: every persisted blob expects the counter one higher — increment after the blob is
        // durable (seal → persist → increment). A failure here leaves blob = N+1, counter = N: the
        // next call is STATE_STALE until the owner anchors — a pause, never a loss.
        if let Some(t) = self.tpm.as_mut() {
            // REQ-r18: a state with a chain was sealed with ONE authorisation — the extend that takes the index
            // to the value this blob expects. Blob durable → extend → increment. The authorisation is taken from
            // the enclave once and lives in this process only: a stop between the write and the extend leaves the
            // blob one step ahead of the index, STATE_STALE until the owner anchors — a pause, never a loss.
            if t.chain_handle().is_some() {
                let r = self.enclave.call(op::CHAIN_AUTH, &[])?;
                if r.ok {
                    let auth = proto::ChainAuth::decode(&r.payload).map_err(|_| anyhow!("chain authorisation"))?;
                    if let Err(e) = t.chain_extend(&auth) {
                        error!("tpm chain extend failed after persist: {e}");
                        return Err(anyhow!("the state was written but the TPM chain index could not be extended ({e:#}): the enclave refuses STATE_STALE until the owner anchors (owner-cli anchor)"));
                    }
                    tracing::debug!("tpm chain index extended");
                } else {
                    // no authorisation is waiting. Right for a state without a chain; for a state WITH one the
                    // extend this blob expects can no longer happen — said now, as the failed persist it is, and
                    // before the counter moves (the status is the enclave's own reading of the blob just written)
                    let chained = self
                        .enclave
                        .call(op::STATUS, &sealed_now)
                        .ok()
                        .filter(|r| r.ok)
                        .and_then(|r| proto::StatusResponse::decode(&r.payload).ok())
                        .is_some_and(|st| st.tpm_chain.is_some());
                    if chained {
                        error!(
                            "the state written expects a chain extend and the enclave holds no authorisation for it"
                        );
                        return Err(anyhow!("the state was written but the enclave holds no authorisation for the TPM chain index's extend (taken already, or lost with a restart): the enclave refuses STATE_STALE until the owner anchors (owner-cli anchor)"));
                    }
                }
            }
            // F6 (re-audit of 2026-12-06): this is a failed persist, not a log line — the caller gets the error,
            // `/healthz` is 503 and signing is refused until a state write succeeds, which here is the owner's anchor
            match t.increment() {
                Ok(c) => tracing::debug!(counter = c, "tpm counter incremented"),
                Err(e) => {
                    error!("tpm increment failed after persist: {e}");
                    return Err(anyhow!("the state was written but the TPM counter could not be incremented ({e:#}): the enclave refuses STATE_STALE until the owner anchors (owner-cli anchor)"));
                }
            }
        }
        Ok(())
    }

    fn call(&mut self, op_code: u32, input: &[u8]) -> Result<Response> {
        self.enclave.call(op_code, input)
    }

    /// REQ-r9: a blob-reading call that changes state or signs. With a TPM transport configured the
    /// host first asks the enclave for a nonce, has the TPM certify the counter over it, deposits the
    /// proof, then makes the call; the enclave verifies the proof against the blob it is handed.
    /// Without a transport it is a plain call (an unanchored state needs no proof; an anchored one
    /// then refuses TPM_REQUIRED, which is the honest answer).
    fn call_fresh(&mut self, op_code: u32, input: &[u8]) -> Result<Response> {
        if let Some(t) = self.tpm.as_mut() {
            // REQ-r18: the call may seal, and a seal of a state with a chain signs one extend for one policy
            // session — so a session is started and its nonce deposited before every such call (the enclave keeps
            // it for that one call).
            if t.chain_handle().is_some() {
                let session = t.chain_session()?;
                let r = self.enclave.call(op::CHAIN_NONCE, &session)?;
                if !r.ok {
                    return Ok(r);
                }
            }
            let r = self.enclave.call(op::TPM_NONCE, &[])?;
            if !r.ok {
                return Ok(r);
            }
            let nonce = <[u8; 32]>::try_from(r.payload.as_slice()).map_err(|_| anyhow!("tpm nonce length"))?;
            let proof = t.certify(&nonce)?;
            let r = self.enclave.call(op::TPM_PROOF, &proof.encode())?;
            if !r.ok {
                return Ok(r);
            }
        }
        self.enclave.call(op_code, input)
    }

    fn sealed(&self) -> Result<Vec<u8>> {
        self.sealed.clone().ok_or_else(|| anyhow!("not initialised: POST /v1/init first"))
    }

    /// The decoded status and, beside it, the enclave's encoded response as returned — the attested bytes the
    /// owner's tool decodes and verifies itself (R13, F-2026-12-02-04); this daemon only relays them.
    fn status(&mut self) -> Result<(proto::StatusResponse, Vec<u8>)> {
        let sealed = self.sealed()?;
        let r = self.call(op::STATUS, &sealed)?;
        if !r.ok {
            return Err(anyhow!("status: {:?}", r.reasons));
        }
        let st = proto::StatusResponse::decode(&r.payload).map_err(|_| anyhow!("status response"))?;
        Ok((st, r.payload))
    }

    fn append_receipt(&self, rec: &ReceiptLine) -> Result<()> {
        use std::io::Write;
        let mut f = open_0600(&self.receipts_path(), true)?;
        writeln!(f, "{}", serde_json::to_string(rec)?)?;
        f.sync_all()?;
        Ok(())
    }
}

fn open_0600(path: &Path, append: bool) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.create(true).mode(0o600);
    if append {
        o.append(true);
    } else {
        o.write(true).truncate(true);
    }
    Ok(o.open(path)?)
}

#[derive(Serialize, Deserialize)]
struct ReceiptLine {
    ts: u64,
    session_id: String,
    seq: u64,
    txid: String,
    receipt_hex: String,
    sig_hex: String,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------------------------------------------------------------- bitcoind header feed

struct Bitcoind {
    url: String,
    auth: String,
    /// The cookie file, re-read every feed round: bitcoind rotates it at each restart (the T2
    /// node's switch to pruning left the daemon with a stale cookie and a silently stalled feed).
    cookie: Option<PathBuf>,
    http: reqwest::Client,
}

fn auth_from_cookie(cookie: &Path) -> Result<String> {
    let c = std::fs::read_to_string(cookie).with_context(|| format!("reading cookie {}", cookie.display()))?;
    let (user, pass) = c.trim().split_once(':').ok_or_else(|| anyhow!("cookie format"))?;
    use base64::Engine;
    Ok(base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")))
}

/// One feed round may not outlive this: every RPC has its own timeout (`http_client`), this is the
/// outer net, and a round that makes no progress is logged instead of parked (#17).
const FEED_ROUND_DEADLINE: Duration = Duration::from_secs(600);

/// The quote helper's whole exchange — target_info out, report in, quote out — under one deadline (#17).
const QUOTE_HELPER_DEADLINE: Duration = Duration::from_secs(60);

/// The bitcoind RPC client with deadlines: a node that hangs (IBD, a deadlock, a half-open connection)
/// fails the round with an error the feed logs, instead of parking the feed forever (#17).
fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder().connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(30)).build()?)
}

impl Bitcoind {
    fn new(url: &str, cookie: &Path) -> Result<Self> {
        let auth = auth_from_cookie(cookie)?;
        Ok(Bitcoind { url: url.to_string(), auth, cookie: Some(cookie.to_path_buf()), http: http_client()? })
    }
    /// Pick up a rotated cookie; a missing or malformed file keeps the last value (and the RPC
    /// then fails loudly instead of the feed dying here).
    fn refresh_auth(&mut self) {
        if let Some(p) = &self.cookie {
            if let Ok(a) = auth_from_cookie(p) {
                self.auth = a;
            }
        }
    }
    async fn rpc(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        let body = serde_json::json!({"jsonrpc": "1.0", "id": "signerd", "method": method, "params": params});
        let r = self
            .http
            .post(&self.url)
            .header("Authorization", format!("Basic {}", self.auth))
            .json(&body)
            .send()
            .await?
            .json::<serde_json::Value>()
            .await?;
        if !r["error"].is_null() {
            return Err(anyhow!("rpc {method}: {}", r["error"]));
        }
        Ok(r["result"].clone())
    }
    async fn tip_height(&self) -> Result<u32> {
        let v = self.rpc("getblockchaininfo", serde_json::json!([])).await?;
        json_height(&v["headers"], "getblockchaininfo headers")
    }
    async fn header_hex(&self, height: u32) -> Result<String> {
        let h = self.rpc("getblockhash", serde_json::json!([height])).await?;
        let hash = h.as_str().ok_or_else(|| anyhow!("getblockhash"))?;
        let r = self.rpc("getblockheader", serde_json::json!([hash, false])).await?;
        Ok(r.as_str().ok_or_else(|| anyhow!("getblockheader"))?.to_string())
    }
}

/// One feed round: headers from the enclave's best + 1 to the node's tip, in batches; on a
/// fork at the enclave's best, the sibling chain is probed from the shallowest fork point. The
/// enclave decides; a feed that lies or lags can only stall it. Only the read-only RPC subset is
/// used (`getblockchaininfo`, `getblockhash`, `getblockheader`) — owner decision D5.
/// How far below the enclave's best the fork probe walks; the enclave keeps at most
/// maxReorg + 12 recent headers, so deeper probes cannot attach anyway.
const FORK_PROBE_DEPTH: u32 = 32;

/// A height from bitcoind's JSON that must fit the enclave's u32: missing or out of range is an error,
/// never 0 and never a truncated value (rule 9; #18).
fn json_height(v: &serde_json::Value, what: &str) -> Result<u32> {
    v.as_u64().and_then(|h| u32::try_from(h).ok()).ok_or_else(|| anyhow!("{what}: not a u32 height: {v}"))
}

/// A capacity hint for the `to − from + 1` serialized headers (80 bytes each) of one HEADERS call. A hint
/// only, and the callers bound the range; saturating keeps it a hint.
fn headers_capacity(from: u32, to: u32) -> usize {
    usize::try_from(to.saturating_sub(from).saturating_add(1)).unwrap_or(0).saturating_mul(80)
}

async fn feed_once(shared: &Shared) -> Result<u32> {
    let (best_height, best_hash, url, auth, http) = {
        let mut d = shared.lock().await;
        let Some(b) = d.bitcoind.as_mut() else { return Ok(0) };
        b.refresh_auth();
        let (url, auth, http) = (b.url.clone(), b.auth.clone(), b.http.clone());
        let (st, _) = d.status()?;
        if !st.installed {
            return Ok(0); // keys only: nothing to feed until a mandate pins the checkpoint
        }
        (st.best_height, st.best_hash, url, auth, http)
    };
    let bd = Bitcoind { url, auth, cookie: None, http };
    let tip = bd.tip_height().await?;
    if tip <= best_height {
        return Ok(0);
    }
    let node_best = bd.rpc("getblockhash", serde_json::json!([best_height])).await?;
    let same = node_best.as_str().map(|h| h == display_hash(best_hash)).unwrap_or(false);
    let mut total = 0u32;
    let mut from = if same {
        best_height.saturating_add(1)
    } else {
        // The node disagrees at the enclave's best: a fork. The enclave knows only the headers
        // from its checkpoint to its best, and the host does not know which; so probe from the
        // shallowest fork point down — the node's headers [best−k ..= best+1] for k = 0, 1, … —
        // until the enclave accepts. Each refused probe changes nothing; a fork deeper than the
        // mandate's maxReorg makes the enclave freeze itself, which is kept, not retried.
        let probe_top = best_height.saturating_add(1);
        let mut resume = None;
        for k in 0..=FORK_PROBE_DEPTH {
            let start = best_height.saturating_sub(k).max(1);
            let mut bytes = Vec::with_capacity(headers_capacity(start, probe_top));
            for h in start..=probe_top {
                bytes.extend_from_slice(&hex::decode(bd.header_hex(h).await?)?);
            }
            let mut d = shared.lock().await;
            let sealed = d.sealed()?;
            let r = d.call_fresh(op::HEADERS, &proto::SealedWith { sealed, data: bytes, extra: None }.encode())?;
            let hr = proto::HeadersResponse::decode(&r.payload).ok();
            // accepted fork, or a chain freeze: both are state. R17: a batch that changed nothing comes back with no
            // blob (or with no payload at all when refused) — nothing to persist, no counter increment for a probe
            if let Some(hr) = hr.as_ref().filter(|h| !h.sealed.is_empty()) {
                d.persist(hr.sealed.clone())?;
            }
            if r.ok {
                let accepted = hr.map(|h| h.accepted).unwrap_or(0);
                total = total.saturating_add(accepted);
                warn!(
                    fork_depth = k.saturating_add(1),
                    accepted, "header feed: the node forked from the enclave's best; fork accepted"
                );
                resume = Some(probe_top.saturating_add(1));
                break;
            }
            if r.reasons.iter().any(|x| x == "HEADER_INVALID") && start > 1 {
                continue; // the probe attached below what the enclave knows, or not at all: deeper
            }
            return Err(anyhow!("headers refused at fork probe depth {}: {:?}", k.saturating_add(1), r.reasons));
        }
        match resume {
            Some(f) => f,
            None => {
                return Err(anyhow!(
                    "fork below the enclave's known headers (checkpoint..best): the owner must re-pin the checkpoint"
                ))
            }
        }
    };
    while from <= tip {
        let to = from.saturating_add(1999).min(tip);
        let mut bytes = Vec::with_capacity(headers_capacity(from, to));
        for h in from..=to {
            bytes.extend_from_slice(&hex::decode(bd.header_hex(h).await?)?);
        }
        let mut d = shared.lock().await;
        let sealed = d.sealed()?;
        let r = d.call_fresh(op::HEADERS, &proto::SealedWith { sealed, data: bytes, extra: None }.encode())?;
        if r.ok {
            let hr = proto::HeadersResponse::decode(&r.payload).map_err(|_| anyhow!("headers response"))?;
            if !hr.sealed.is_empty() {
                d.persist(hr.sealed)?; // R17: no blob when the batch changed nothing
            }
            total = total.saturating_add(hr.accepted);
            info!(accepted = hr.accepted, best = hr.best_height, "headers");
        } else {
            if let Ok(hr) = proto::HeadersResponse::decode(&r.payload) {
                if !hr.sealed.is_empty() {
                    d.persist(hr.sealed)?; // a chain freeze is a state change the host must keep
                }
            }
            return Err(anyhow!("headers refused: {:?}", r.reasons));
        }
        from = match to.checked_add(1) {
            Some(f) => f,
            None => break, // no chain has a height above u32::MAX
        };
    }
    Ok(total)
}

// ---------------------------------------------------------------- HTTP API

#[derive(Serialize)]
struct ErrorBody {
    error: String,
    reasons: Vec<String>,
    /// REQ-r9a C6: the sanctioned next step for the first reason that has one (host-side text).
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
}

fn err(status: StatusCode, msg: impl Into<String>, reasons: Vec<String>) -> axum::response::Response {
    let hint = reasons.iter().find_map(|r| signer_core::reason::hint_for_code(r));
    (status, Json(ErrorBody { error: msg.into(), reasons, hint })).into_response()
}

/// R8: one server-side owner step — file in, file out. The daemon's token is read from its state
/// directory (this runs on the server, as the same user); the answer is written verbatim as JSON
/// with the HTTP status, so a refusal travels to the owner's machine exactly as the enclave said it.
enum OwnerStep {
    Status,
    Submit(PathBuf),
    Init { network: String, owner_pk: String, recovery_pk: String, genesis: Option<(String, String)> },
    Quote(String),
    Freeze,
    Policy,
    TpmInfo,
    TpmCertify(String),
}

/// The attestation key and the counter index's Name from a `tpm-info` file, for `init --tpm-info-file`. The file is
/// the one `signerd tpm-info --out` writes — the daemon's answer under `"response"` — or the bare answer itself.
/// (Until 2026-12-06 only the bare form was read, so `init` refused the file its own `tpm-info` had written; found by
/// the first born-bound migration.) Host-relayed either way: the enclave proves both against the live TPM at INIT.
fn genesis_from_tpm_info(text: &str) -> Result<(String, String)> {
    let v: serde_json::Value = serde_json::from_str(text).context("tpm-info file: not JSON")?;
    let v = v.get("response").unwrap_or(&v);
    let get = |k: &str| v[k].as_str().map(str::to_string).ok_or_else(|| anyhow!("tpm-info file: {k}"));
    Ok((get("ak_pk_hex")?, get("nv_name_hex")?))
}

/// A value given directly, or read (trimmed) from a carried file.
/// `0x81000200` → a TPM handle (hex with `0x` only — a handle is never a decimal).
#[cfg(feature = "tss")]
fn parse_tpm_handle(s: &str) -> Result<u32, String> {
    tpm_tss::parse_handle(s, "handle").map_err(|e| e.to_string())
}

fn value_or_file(value: &Option<String>, file: &Option<PathBuf>, what: &str) -> Result<String> {
    match (value, file) {
        (Some(v), _) => Ok(v.trim().to_string()),
        (None, Some(f)) => {
            Ok(std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?.trim().to_string())
        }
        (None, None) => anyhow::bail!("{what}"),
    }
}

async fn owner_step(state_dir: &Path, url: &str, out: &Path, step: OwnerStep) -> Result<()> {
    let token = std::fs::read_to_string(state_dir.join("token"))
        .with_context(|| format!("reading {}/token (is the daemon initialised here?)", state_dir.display()))?;
    let token = token.trim().to_string();
    let http = reqwest::Client::new();
    let base = url.trim_end_matches('/');
    let resp = match step {
        OwnerStep::Status => http.get(format!("{base}/v1/status")).bearer_auth(&token).send().await?,
        OwnerStep::Freeze => http.post(format!("{base}/v1/freeze")).bearer_auth(&token).send().await?,
        OwnerStep::Policy => http.get(format!("{base}/v1/policy")).bearer_auth(&token).send().await?,
        OwnerStep::Quote(nonce) => {
            http.get(format!("{base}/v1/quote")).query(&[("nonce", nonce)]).bearer_auth(&token).send().await?
        }
        OwnerStep::TpmInfo => http.get(format!("{base}/v1/tpm/info")).bearer_auth(&token).send().await?,
        OwnerStep::TpmCertify(nonce) => {
            http.get(format!("{base}/v1/tpm/certify")).query(&[("nonce", nonce)]).bearer_auth(&token).send().await?
        }
        OwnerStep::Init { network, owner_pk, recovery_pk, genesis } => {
            let net: u8 = match network.as_str() {
                "mainnet" => 0,
                "testnet4" => 1,
                "signet" => 2,
                "regtest" => 3,
                other => anyhow::bail!("network {other:?}: mainnet | testnet4 | signet | regtest"),
            };
            http.post(format!("{base}/v1/init"))
                .bearer_auth(&token)
                .json(&{
                    let mut b =
                        serde_json::json!({"network": net, "owner_pk_hex": owner_pk, "recovery_pk_hex": recovery_pk});
                    if let Some((ak, nv)) = genesis {
                        b["genesis_ak_pk_hex"] = ak.into();
                        b["genesis_nv_name_hex"] = nv.into();
                    }
                    b
                })
                .send()
                .await?
        }
        OwnerStep::Submit(file) => {
            let hex_text = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            let bytes = hex::decode(hex_text.trim()).context("the message file is not hex")?;
            let msg = signer_core::update::Message::decode(&bytes)
                .map_err(|_| anyhow::anyhow!("the file does not decode as an owner message"))?;
            match &msg {
                signer_core::update::Message::PolicyUpdate { nonce: 0, mandate, sig, .. } => {
                    http.post(format!("{base}/v1/install"))
                        .bearer_auth(&token)
                        .json(&serde_json::json!({"mandate_hex": hex::encode(mandate), "sig_hex": hex::encode(sig)}))
                        .send()
                        .await?
                }
                _ => {
                    http.post(format!("{base}/v1/message"))
                        .bearer_auth(&token)
                        .json(&serde_json::json!({"message_hex": hex_text.trim()}))
                        .send()
                        .await?
                }
            }
        }
    };
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
    let record = serde_json::json!({"http_status": status.as_u16(), "ok": status.is_success(), "response": body});
    std::fs::write(out, serde_json::to_string_pretty(&record)?)?;
    println!("{} -> {}", if status.is_success() { "ok" } else { "REFUSED" }, out.display());
    if !status.is_success() {
        // REQ-r9a C6: the operator reads the next step next to the code, not only in the docs
        if let Some(reasons) = body.get("reasons").and_then(|v| v.as_array()) {
            for code in reasons.iter().filter_map(|r| r.as_str()) {
                if let Some(h) = signer_core::reason::hint_for_code(code) {
                    println!("  {code}: {h}");
                }
            }
        }
        std::process::exit(1);
    }
    Ok(())
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| token_matches(t, token))
        .unwrap_or(false)
}

/// The bearer token compared in constant time (#23): the length is the one thing the timing may tell.
fn token_matches(given: &str, token: &str) -> bool {
    use subtle::ConstantTimeEq;
    given.len() == token.len() && bool::from(given.as_bytes().ct_eq(token.as_bytes()))
}

#[derive(Serialize)]
struct StatusJson {
    enclave: &'static str,
    initialised: bool,
    installed: bool,
    tier: String,
    mrenclave: String,
    session_id: String,
    network: u8,
    xpub: String,
    fingerprint: String,
    identity_pk: String,
    nonce: u64,
    seq: u64,
    frozen: bool,
    armed: bool,
    chain_frozen: bool,
    best_height: u32,
    best_hash: String,
    window_start: u32,
    window_outflow: u64,
    window_unlisted: u64,
    window_fees: u64,
    mandate_hash: String,
    pending: Option<(String, u32)>,
    pending_owner: Option<u32>,
    clock_label: String,
    boot_armed: bool,
    boot_challenge: String,
    auto_arm: bool,
    /// REQ-r9: the state pins a TPM counter.
    tpm_bound: bool,
    /// REQ-r9: the counter value the blob expects — read without a proof, possibly stale (§2.6).
    tpm_expected: u64,
    /// REQ-r18: the chain index the state is bound to and the value it expects there (absent: the counter alone).
    #[serde(skip_serializing_if = "Option::is_none")]
    tpm_chain: Option<serde_json::Value>,
    /// REQ-r9: the last proof verified in this enclave load was fresh.
    tpm_last_fresh: bool,
    /// REQ-r12: the operation count of the loaded blob (every sealing op but the header feed advances it).
    ops: u64,
    /// REQ-r12 §2.8: the loaded blob's policy digest (mandate, freeze, pending items, keys, TPM binding), hex.
    policy_digest: String,
    /// REQ-r12 §2.8: the enclave's identity-key signature over the status attestation, hex (also inside
    /// `attested_hex`; kept for humans and scripts).
    attest_sig: String,
    /// R13 (F-2026-12-02-04): the enclave's encoded `StatusResponse` exactly as returned, hex. The owner's tool
    /// decodes THIS, verifies the signature under the record's identity key, and reads nothing else from this
    /// JSON: every other field here is a human convenience the tool never trusts.
    attested_hex: String,
    /// REQ-r9: the host's transport (`SIGNERD_TPM`), if any.
    tpm_transport: Option<String>,
    /// #16: the persist failure that stands, if any (`/healthz` answers 503 meanwhile).
    persist_error: Option<String>,
}

fn display_hash(mut h: [u8; 32]) -> String {
    h.reverse();
    hex::encode(h)
}

async fn h_status(AxState(s): AxState<Shared>, headers: HeaderMap) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    if d.sealed.is_none() {
        return Json(
            serde_json::json!({"enclave": d.enclave.kind(), "initialised": false, "persist_error": d.persist_error}),
        )
        .into_response();
    }
    match d.status() {
        Ok((st, raw)) => Json(StatusJson {
            enclave: d.enclave.kind(),
            initialised: true,
            installed: st.installed,
            tier: st.tier,
            mrenclave: hex::encode(st.mrenclave),
            session_id: hex::encode(st.session_id),
            network: st.network,
            xpub: bitcoin::bip32::Xpub::decode(&st.xpub).map(|x| x.to_string()).unwrap_or_default(),
            fingerprint: hex::encode(st.fingerprint),
            identity_pk: hex::encode(st.identity_pk),
            nonce: st.nonce,
            seq: st.seq,
            frozen: st.frozen,
            armed: st.armed,
            chain_frozen: st.chain_frozen,
            best_height: st.best_height,
            best_hash: display_hash(st.best_hash),
            window_start: st.window_start,
            window_outflow: st.window_outflow,
            window_unlisted: st.window_unlisted,
            window_fees: st.window_fees,
            mandate_hash: hex::encode(st.mandate_hash),
            pending: st.pending.map(|(h, a)| (hex::encode(h), a)),
            pending_owner: st.pending_owner,
            clock_label: st.clock_label,
            boot_armed: st.boot_armed,
            boot_challenge: hex::encode(st.boot_challenge),
            auto_arm: st.auto_arm,
            tpm_bound: st.tpm_bound,
            tpm_expected: st.tpm_expected,
            tpm_chain: st
                .tpm_chain
                .map(|(h, v)| serde_json::json!({ "handle": format!("0x{h:08x}"), "value": hex::encode(v) })),
            tpm_last_fresh: st.tpm_last_fresh,
            ops: st.ops,
            policy_digest: hex::encode(st.policy_digest),
            attest_sig: hex::encode(st.attest_sig),
            attested_hex: hex::encode(raw),
            tpm_transport: d.tpm.as_ref().map(|t| t.describe()),
            persist_error: d.persist_error.clone(),
        })
        .into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]),
    }
}

#[derive(Deserialize)]
struct InitJson {
    network: u8,
    owner_pk_hex: String,
    recovery_pk_hex: String,
    /// R14: the TPM the wallet is born bound to — the attestation key and the counter index Name the owner verified
    /// (from `tpm-info`). Both or neither; relayed to the enclave, which proves them against the live TPM.
    #[serde(default)]
    genesis_ak_pk_hex: Option<String>,
    #[serde(default)]
    genesis_nv_name_hex: Option<String>,
}

#[derive(Serialize)]
struct InitOut {
    xpub: String,
    fingerprint: String,
    identity_pk: String,
    card_hex: String,
    card_sig_hex: String,
    recovery_blob_hex: String,
}

fn fixed<const N: usize>(hex_s: &str) -> Result<[u8; N]> {
    let v = hex::decode(hex_s)?;
    <[u8; N]>::try_from(v.as_slice()).map_err(|_| anyhow!("expected {N} bytes"))
}

async fn h_init(
    AxState(s): AxState<Shared>,
    headers: HeaderMap,
    Json(req): Json<InitJson>,
) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    if d.sealed.is_some() || d.sealed_path().exists() {
        return err(StatusCode::CONFLICT, "already initialised; refuse to overwrite a wallet", vec![]);
    }
    let (owner_pk, recovery_pk) = match (fixed::<65>(&req.owner_pk_hex), fixed::<65>(&req.recovery_pk_hex)) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return err(StatusCode::BAD_REQUEST, "keys must be 65-byte SEC1 hex", vec![]),
    };
    let genesis = match (&req.genesis_ak_pk_hex, &req.genesis_nv_name_hex) {
        (None, None) => None,
        (Some(a), Some(n)) => match (fixed::<65>(a), fixed::<34>(n)) {
            // REQ-r18: a transport with a chain index gives the wallet a chain from birth; one without leaves it on
            // the counter alone, which the owner's tool takes only as the owner's stated choice
            (Ok(ak_pk), Ok(nv_name)) => {
                Some(proto::GenesisId { ak_pk, nv_name, chain: d.tpm.as_ref().and_then(|t| t.chain_handle()) })
            }
            _ => return err(StatusCode::BAD_REQUEST, "genesis: a 65-byte AK and a 34-byte Name, hex", vec![]),
        },
        _ => return err(StatusCode::BAD_REQUEST, "genesis: both the AK and the Name, or neither", vec![]),
    };
    if genesis.is_some() && d.tpm.is_none() {
        return err(StatusCode::BAD_REQUEST, "genesis anchor given but no TPM transport (SIGNERD_TPM unset)", vec![]);
    }
    // REQ-r18: a wallet with a chain is born on a free chain handle. An index already there belongs to an earlier
    // wallet of this server (its policy names that wallet's key): a new INIT is another wallet and needs another
    // handle — nothing is ever undefined for it.
    if genesis.as_ref().is_some_and(|g| g.chain.is_some()) {
        match d.tpm.as_mut().map(|t| t.info()) {
            Some(Ok(i)) if i.chain_name_hex.is_none() => {}
            Some(Ok(_)) => {
                return err(
                    StatusCode::CONFLICT,
                    "the chain index named in SIGNERD_TPM is already defined: it is an earlier wallet's; a new wallet needs a free handle",
                    vec![],
                )
            }
            Some(Err(e)) => return err(StatusCode::INTERNAL_SERVER_ERROR, format!("tpm info: {e:#}"), vec![]),
            None => {}
        }
    }
    // R14: INIT with a genesis anchor is proven like every Fresh op (nonce → certify → deposit → call); without one
    // the call is plain. Persisting the keys-only blob increments the counter as for every write.
    let init_req = proto::InitRequest { network: req.network, owner_pk, recovery_pk, genesis: genesis.clone() };
    let r = if genesis.is_some() {
        d.call_fresh(op::INIT, &init_req.encode())
    } else {
        d.call(op::INIT, &init_req.encode())
    };
    let r = match r {
        Ok(r) => r,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]),
    };
    if !r.ok {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "init refused", r.reasons);
    }
    let Ok(ir) = proto::InitResponse::decode(&r.payload) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "init decode", vec![]);
    };
    // REQ-r18: a wallet born with a chain names the key of its index on its card. The index is defined now — its
    // policy is that key — and the persist below spends INIT's one authorisation on its first extend.
    if let Some((k_pk, _)) = proto::IdentityCard::decode(&ir.card).ok().and_then(|c| c.chain_birth) {
        let defined = match d.tpm.as_mut() {
            Some(t) => t.chain_define(&k_pk),
            None => Err(anyhow!("no TPM transport")),
        };
        if let Err(e) = defined {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the chain index could not be defined ({e:#}); nothing was written — free the handle and run init again"),
                vec![],
            );
        }
    }
    if let Err(e) = d.persist(ir.sealed.clone()) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("persist: {e}"), vec![]);
    }
    Json(InitOut {
        xpub: bitcoin::bip32::Xpub::decode(&ir.xpub).map(|x| x.to_string()).unwrap_or_default(),
        fingerprint: hex::encode(ir.fingerprint),
        identity_pk: hex::encode(ir.identity_pk),
        card_hex: hex::encode(&ir.card),
        card_sig_hex: hex::encode(ir.card_sig),
        recovery_blob_hex: hex::encode(&ir.recovery_blob),
    })
    .into_response()
}

#[derive(Deserialize)]
struct InstallJson {
    mandate_hex: String,
    sig_hex: String,
}

async fn h_install(
    AxState(s): AxState<Shared>,
    headers: HeaderMap,
    Json(req): Json<InstallJson>,
) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    let Ok(sealed) = d.sealed() else { return err(StatusCode::CONFLICT, "not initialised", vec![]) };
    let (mandate, sig) = match (hex::decode(&req.mandate_hex), hex::decode(&req.sig_hex)) {
        (Ok(m), Ok(s)) => (m, s),
        _ => return err(StatusCode::BAD_REQUEST, "hex", vec![]),
    };
    let r = match d.call_fresh(op::INSTALL, &proto::SealedWith { sealed, data: mandate, extra: Some(sig) }.encode()) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]),
    };
    if !r.ok {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "install refused", r.reasons);
    }
    let Ok(sr) = proto::SealedResponse::decode(&r.payload) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "decode", vec![]);
    };
    if let Err(e) = d.persist(sr.sealed) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("persist: {e}"), vec![]);
    }
    Json(serde_json::json!({"installed": true})).into_response()
}

async fn h_policy(AxState(s): AxState<Shared>, headers: HeaderMap) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    let Ok(sealed) = d.sealed() else { return err(StatusCode::CONFLICT, "not initialised", vec![]) };
    match d.call(op::POLICY, &sealed) {
        Ok(r) if r.ok => match proto::PolicyResponse::decode(&r.payload) {
            Ok(p) => Json(serde_json::json!({
                "mandate_hex": hex::encode(&p.mandate),
                "sig_hex": hex::encode(p.sig),
                "nonce": p.nonce,
                "pending": p.pending.map(|(m, s, n, a)| serde_json::json!({"mandate_hex": hex::encode(m), "sig_hex": hex::encode(s), "nonce": n, "activation_height": a})),
            }))
            .into_response(),
            Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "decode", vec![]),
        },
        Ok(r) => err(StatusCode::CONFLICT, "policy refused", r.reasons),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]),
    }
}

#[derive(Deserialize)]
struct MessageJson {
    message_hex: String,
}

async fn h_message(
    AxState(s): AxState<Shared>,
    headers: HeaderMap,
    Json(req): Json<MessageJson>,
) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    let Ok(sealed) = d.sealed() else { return err(StatusCode::CONFLICT, "not initialised", vec![]) };
    let Ok(msg) = hex::decode(&req.message_hex) else { return err(StatusCode::BAD_REQUEST, "hex", vec![]) };
    // a witness token is cached for the next sign, not applied
    if let Ok(signer_core::update::Message::WitnessToken { .. }) = signer_core::update::Message::decode(&msg) {
        d.last_witness = Some(msg);
        return Json(serde_json::json!({"witness": "cached"})).into_response();
    }
    let r = match d.call_fresh(op::APPLY_MESSAGE, &proto::SealedWith { sealed, data: msg, extra: None }.encode()) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]),
    };
    if !r.ok {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "message refused", r.reasons);
    }
    let Ok(sr) = proto::SealedResponse::decode(&r.payload) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "decode", vec![]);
    };
    if let Err(e) = d.persist(sr.sealed) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("persist: {e}"), vec![]);
    }
    Json(serde_json::json!({"applied": true})).into_response()
}

async fn h_freeze(AxState(s): AxState<Shared>, headers: HeaderMap) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    let Ok(sealed) = d.sealed() else { return err(StatusCode::CONFLICT, "not initialised", vec![]) };
    let r = match d.call_fresh(op::FREEZE, &sealed) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]),
    };
    if !r.ok {
        // REQ-r9: a freeze is a state change too — a stale or unproven blob is refused by name
        return err(StatusCode::UNPROCESSABLE_ENTITY, "freeze refused", r.reasons);
    }
    let Ok(sr) = proto::SealedResponse::decode(&r.payload) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "decode", vec![]);
    };
    if let Err(e) = d.persist(sr.sealed) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("persist: {e}"), vec![]);
    }
    Json(serde_json::json!({"frozen": true})).into_response()
}

#[derive(Deserialize)]
struct QuoteQuery {
    /// 32 bytes hex, generated by the verifier (REQ-r5 §3/§4: anti-replay).
    nonce: String,
}

#[derive(Serialize)]
struct QuoteJson {
    /// `IdentityCard::encode()` as the enclave recomputed it for this report.
    card_hex: String,
    nonce: String,
    /// `sgx_report_t` the enclave produced for the quoting enclave (for the record; the quote is what verifies).
    report_hex: String,
    /// The DCAP ECDSA quote.
    quote_hex: String,
    quoted_via: &'static str,
    tier: String,
    mrenclave: String,
}

/// `GET /v1/quote?nonce=<hex32>` (T2): one helper process does the whole DCAP flow around one
/// `REPORT` ecall — target_info out, report in, quote out — because the quoting library cannot
/// share a process with the loaded enclave and loses its attestation key between processes.
/// Untrusted plumbing: the verifier (owner-cli attest) decides, and only from the quote.
async fn h_quote(
    AxState(s): AxState<Shared>,
    headers: HeaderMap,
    Query(q): Query<QuoteQuery>,
) -> axum::response::Response {
    use signer_core::proto::quote;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // the daemon's mutex only for what needs it: the token and the configuration here, the one REPORT
    // ecall below — never across the helper's pipes (RESP-ext1 PR C, the condition)
    let helper = {
        let d = s.lock().await;
        if !authorized(&headers, &d.token) {
            return err(StatusCode::UNAUTHORIZED, "token", vec![]);
        }
        let Some(helper) = d.quote_helper.clone() else {
            return err(StatusCode::NOT_IMPLEMENTED, "no quote helper configured (T1 cannot attest)", vec![]);
        };
        if d.sealed.is_none() {
            return err(StatusCode::CONFLICT, "not initialised", vec![]);
        }
        helper
    };
    let nonce = match hex::decode(&q.nonce) {
        Ok(n) if n.len() == quote::NONCE_LEN => n,
        _ => return err(StatusCode::BAD_REQUEST, "nonce: 32 bytes hex", vec![]),
    };
    // #17: the helper is another process, read through async pipes under ONE deadline, and it dies
    // with its handle (kill_on_drop). The daemon's mutex is taken only around the REPORT ecall, the
    // helper's reads and writes stay outside it — a stuck helper never holds the mutex, so /v1/freeze
    // and every other endpoint stay reachable while this call waits out its deadline
    let mut child = match tokio::process::Command::new(&helper)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, format!("quote helper: {e}"), vec![]),
    };
    let mut stdout = child.stdout.take().expect("piped");
    let mut stdin = child.stdin.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    let work = async {
        let mut target = [0u8; quote::TARGET_INFO_LEN];
        stdout
            .read_exact(&mut target)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("quote helper target_info: {e}"), vec![]))?;
        let mut data = target.to_vec();
        data.extend_from_slice(&nonce);
        let r = {
            // the one moment under the mutex: the blob as it is NOW (not as it was when the helper
            // started) and the REPORT ecall over it
            let mut d = s.lock().await;
            let sealed = d.sealed().map_err(|e| err(StatusCode::CONFLICT, e.to_string(), vec![]))?;
            d.call(op::REPORT, &proto::SealedWith { sealed, data, extra: None }.encode())
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]))?
        };
        if !r.ok {
            return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "report refused", r.reasons));
        }
        let rr = proto::ReportResponse::decode(&r.payload)
            .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "report decode", vec![]))?;
        let written = async {
            stdin.write_all(&rr.report).await?;
            stdin.flush().await
        }
        .await;
        if let Err(e) = written {
            return Err(err(StatusCode::INTERNAL_SERVER_ERROR, format!("quote helper report: {e}"), vec![]));
        }
        drop(stdin);
        let mut len = [0u8; 4];
        if let Err(e) = stdout.read_exact(&mut len).await {
            let mut es = String::new();
            let _ = stderr.read_to_string(&mut es).await;
            return Err(err(
                StatusCode::BAD_GATEWAY,
                format!("quote helper quote: {e}; helper said: {}", es.trim()),
                vec![],
            ));
        }
        let n = u32::from_le_bytes(len) as usize;
        if n == 0 || n > 1 << 20 {
            return Err(err(StatusCode::BAD_GATEWAY, format!("quote helper: bad quote size {n}"), vec![]));
        }
        let mut quote_bytes = vec![0u8; n];
        stdout
            .read_exact(&mut quote_bytes)
            .await
            .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("quote helper quote body: {e}"), vec![]))?;
        Ok::<_, axum::response::Response>((rr, quote_bytes))
    };
    let (rr, quote_bytes) = match tokio::time::timeout(QUOTE_HELPER_DEADLINE, work).await {
        Ok(Ok(v)) => v,
        Ok(Err(resp)) => return resp,
        Err(_) => {
            return err(
                StatusCode::GATEWAY_TIMEOUT,
                format!("quote helper: no quote within {} s", QUOTE_HELPER_DEADLINE.as_secs()),
                vec![],
            )
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    Json(QuoteJson {
        card_hex: hex::encode(rr.card.encode()),
        nonce: q.nonce,
        report_hex: hex::encode(rr.report),
        quote_hex: hex::encode(quote_bytes),
        quoted_via: "dcap-quote-helper (libsgx_dcap_ql) through the node's aesmd",
        tier: rr.card.tier,
        mrenclave: hex::encode(rr.card.mrenclave),
    })
    .into_response()
}

#[derive(Deserialize)]
struct SignJson {
    /// base64 (BTCPay's native form) or hex
    psbt: String,
    witness_hex: Option<String>,
}

#[derive(Serialize)]
struct SignOut {
    psbt: String,
    receipt_hex: String,
    receipt_sig_hex: String,
    session_id: String,
    seq: u64,
    txid: String,
}

fn psbt_bytes(s: &str) -> Result<Vec<u8>> {
    if let Ok(b) = hex::decode(s) {
        if bitcoin::Psbt::deserialize(&b).is_ok() {
            return Ok(b);
        }
    }
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD.decode(s)?;
    bitcoin::Psbt::deserialize(&b).map_err(|e| anyhow!("psbt: {e}"))?;
    Ok(b)
}

async fn h_sign(
    AxState(s): AxState<Shared>,
    headers: HeaderMap,
    Json(req): Json<SignJson>,
) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    if let Some(refused) = d.signing_blocked() {
        return refused;
    }
    let Ok(sealed) = d.sealed() else { return err(StatusCode::CONFLICT, "not initialised", vec![]) };
    let Ok(psbt) = psbt_bytes(&req.psbt) else {
        return err(StatusCode::BAD_REQUEST, "psbt: not base64/hex or not a PSBT", vec![]);
    };
    let witness = match &req.witness_hex {
        Some(h) => match hex::decode(h) {
            Ok(b) => Some(b),
            Err(_) => return err(StatusCode::BAD_REQUEST, "witness hex", vec![]),
        },
        None => d.last_witness.clone(),
    };
    // phase 1: judge
    let r = match d.call_fresh(op::JUDGE, &proto::SealedWith { sealed, data: psbt.clone(), extra: witness }.encode()) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]),
    };
    if !r.ok {
        if !r.payload.is_empty() {
            // the refusal changed the state (disarm): persist it
            if let Ok(sr) = proto::SealedResponse::decode(&r.payload) {
                if let Err(e) = d.persist(sr.sealed) {
                    // #16: the enclave disarmed and the host could not keep it — the same 500 as a
                    // headers persist failure, the reasons kept; /healthz is 503 until a persist succeeds
                    error!("persist after disarm: {e:#}");
                    return err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("refused, and the disarmed state could not be persisted: {e:#}"),
                        r.reasons,
                    );
                }
            }
        }
        return err(StatusCode::UNPROCESSABLE_ENTITY, "refused", r.reasons);
    }
    let Ok(jr) = proto::JudgeResponse::decode(&r.payload) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "judge decode", vec![]);
    };
    // persist the CHARGED blob before asking for a signature (two-phase)
    if let Err(e) = d.persist(jr.sealed.clone()) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("persist charged state: {e} — budget may be charged, no signature issued"),
            vec![],
        );
    }
    // phase 2: sign
    let r = match d.call_fresh(op::SIGN, &proto::SealedWith { sealed: jr.sealed, data: psbt, extra: None }.encode()) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]),
    };
    if !r.ok {
        return err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "sign refused after a successful judge (persisted charge stands)",
            r.reasons,
        );
    }
    let Ok(sr) = proto::SignResponse::decode(&r.payload) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "sign decode", vec![]);
    };
    let (seq, txid) = signer_core::receipt::Receipt::decode(&sr.receipt)
        .map(|r| (r.seq, display_hash(r.txid)))
        .unwrap_or((0, String::new()));
    let line = ReceiptLine {
        ts: now(),
        session_id: hex::encode(sr.session_id),
        seq,
        txid: txid.clone(),
        receipt_hex: hex::encode(&sr.receipt),
        sig_hex: hex::encode(sr.receipt_sig),
    };
    if let Err(e) = d.append_receipt(&line) {
        warn!("receipt log: {e}");
    }
    use base64::Engine;
    Json(SignOut {
        psbt: base64::engine::general_purpose::STANDARD.encode(&sr.psbt),
        receipt_hex: line.receipt_hex,
        receipt_sig_hex: line.sig_hex,
        session_id: line.session_id,
        seq,
        txid,
    })
    .into_response()
}

#[derive(Deserialize)]
struct HeadersJson {
    headers_hex: Vec<String>,
}

async fn h_headers(
    AxState(s): AxState<Shared>,
    headers: HeaderMap,
    Json(req): Json<HeadersJson>,
) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    let Ok(sealed) = d.sealed() else { return err(StatusCode::CONFLICT, "not initialised", vec![]) };
    let mut bytes = Vec::new();
    for h in &req.headers_hex {
        match hex::decode(h) {
            Ok(b) if b.len() == 80 => bytes.extend_from_slice(&b),
            _ => return err(StatusCode::BAD_REQUEST, "each header is 80 bytes hex", vec![]),
        }
    }
    let r = match d.call_fresh(op::HEADERS, &proto::SealedWith { sealed, data: bytes, extra: None }.encode()) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), vec![]),
    };
    let payload = proto::HeadersResponse::decode(&r.payload).ok();
    // R17: a blob comes back only when the chain view changed (headers adopted, or a freeze)
    if let Some(hr) = payload.as_ref().filter(|h| !h.sealed.is_empty()) {
        if let Err(e) = d.persist(hr.sealed.clone()) {
            return err(StatusCode::INTERNAL_SERVER_ERROR, format!("persist: {e}"), vec![]);
        }
    }
    if !r.ok {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "headers refused", r.reasons);
    }
    match payload {
        Some(hr) => Json(serde_json::json!({"accepted": hr.accepted, "best_height": hr.best_height})).into_response(),
        None => err(StatusCode::INTERNAL_SERVER_ERROR, "decode", vec![]),
    }
}

async fn h_receipts(AxState(s): AxState<Shared>, headers: HeaderMap) -> axum::response::Response {
    let d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    // issue #23: the file is read OUTSIDE the daemon mutex (a long log no longer stalls signing), and a line that does not
    // parse is counted, logged and reported in `X-Receipts-Unparsed` instead of vanishing silently. The whole log is still
    // returned: the owner's monitor compares every txid it has seen, so a truncated answer would read as vanished receipts.
    let path = d.receipts_path();
    drop(d);
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let (lines, unparsed) = parse_receipt_lines(&text);
    if unparsed > 0 {
        warn!("receipts.jsonl: {unparsed} line(s) do not parse; reported in X-Receipts-Unparsed");
    }
    let mut resp = Json(lines).into_response();
    resp.headers_mut().insert("x-receipts-unparsed", axum::http::HeaderValue::from(unparsed));
    resp
}

/// The receipt log's lines that parse, and the count of those that do not (blank lines are neither).
fn parse_receipt_lines(text: &str) -> (Vec<serde_json::Value>, u64) {
    let mut out = Vec::new();
    let mut unparsed: u64 = 0;
    for l in text.lines().filter(|l| !l.trim().is_empty()) {
        match serde_json::from_str(l) {
            Ok(v) => out.push(v),
            Err(_) => unparsed = unparsed.saturating_add(1),
        }
    }
    (out, unparsed)
}

/// `GET /v1/tpm/info`: the transport's view (unauthenticated read of the TPM; the owner anchors from `certify`).
async fn h_tpm_info(AxState(s): AxState<Shared>, headers: HeaderMap) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    let Some(t) = d.tpm.as_mut() else {
        return err(StatusCode::NOT_IMPLEMENTED, "no TPM transport (SIGNERD_TPM unset)", vec![]);
    };
    match t.info() {
        Ok(i) => Json(i).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("tpm: {e}"), vec![]),
    }
}

#[derive(Deserialize)]
struct TpmCertifyQuery {
    /// 32 bytes hex chosen by the owner (their anti-replay for the anchoring read).
    nonce: String,
}

/// `GET /v1/tpm/certify?nonce=<hex32>`: `TPM2_NV_Certify` over the owner's nonce, as a file-able JSON.
async fn h_tpm_certify(
    AxState(s): AxState<Shared>,
    headers: HeaderMap,
    Query(q): Query<TpmCertifyQuery>,
) -> axum::response::Response {
    let mut d = s.lock().await;
    if !authorized(&headers, &d.token) {
        return err(StatusCode::UNAUTHORIZED, "token", vec![]);
    }
    let Ok(nonce) = fixed::<32>(&q.nonce) else { return err(StatusCode::BAD_REQUEST, "nonce: 32 bytes hex", vec![]) };
    let Some(t) = d.tpm.as_mut() else {
        return err(StatusCode::NOT_IMPLEMENTED, "no TPM transport (SIGNERD_TPM unset)", vec![]);
    };
    match t.certify(&nonce) {
        Ok(p) => Json(serde_json::json!({
            "nonce": q.nonce,
            "attest_hex": hex::encode(&p.attest),
            "sig_hex": hex::encode(p.sig),
            "transport": t.describe(),
        }))
        .into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("tpm: {e}"), vec![]),
    }
}

async fn h_health(AxState(s): AxState<Shared>) -> (StatusCode, String) {
    s.lock().await.health()
}

// ---------------------------------------------------------------- main

/// A fresh P-256 signing key from the system's random source: 32 random bytes, taken again in the (2⁻³²) case
/// that they are not a valid scalar. Written out here because `p256` 0.14 draws keys through a `rand_core`
/// generation that this crate's `rand` does not implement; the bytes are the same either way.
fn random_p256_key() -> p256::ecdsa::SigningKey {
    use rand::RngCore;
    loop {
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(b.as_mut());
        if let Ok(k) = p256::ecdsa::SigningKey::from_slice(b.as_ref()) {
            return k;
        }
    }
}

// One runtime thread: every ecall comes from the same OS thread, the mutex serializes them, and
// the enclave's single unbound TCS is never contended.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();
    let args = Args::parse();
    // R8: the file commands talk to the running daemon on this machine; no enclave is loaded here
    match &args.cmd {
        Cmd::Status { state_dir, url, out } => return owner_step(state_dir, url, out, OwnerStep::Status).await,
        Cmd::Submit { state_dir, url, file, out } => {
            return owner_step(state_dir, url, out, OwnerStep::Submit(file.clone())).await
        }
        Cmd::Init {
            state_dir,
            url,
            network,
            owner_pk,
            owner_pk_file,
            recovery_pk,
            recovery_pk_file,
            tpm_info_file,
            out,
        } => {
            let owner_pk = value_or_file(owner_pk, owner_pk_file, "--owner-pk or --owner-pk-file")?;
            let recovery_pk = value_or_file(recovery_pk, recovery_pk_file, "--recovery-pk or --recovery-pk-file")?;
            let genesis = match tpm_info_file {
                Some(f) => Some(genesis_from_tpm_info(&std::fs::read_to_string(f)?)?),
                None => None,
            };
            return owner_step(
                state_dir,
                url,
                out,
                OwnerStep::Init { network: network.clone(), owner_pk, recovery_pk, genesis },
            )
            .await;
        }
        Cmd::Quote { state_dir, url, nonce, nonce_file, out } => {
            let nonce = value_or_file(nonce, nonce_file, "--nonce or --nonce-file")?;
            return owner_step(state_dir, url, out, OwnerStep::Quote(nonce)).await;
        }
        Cmd::Freeze { state_dir, url, out } => return owner_step(state_dir, url, out, OwnerStep::Freeze).await,
        Cmd::TpmInfo { state_dir, url, out } => return owner_step(state_dir, url, out, OwnerStep::TpmInfo).await,
        Cmd::TpmCertify { state_dir, url, nonce, nonce_file, out } => {
            let nonce = value_or_file(nonce, nonce_file, "--nonce or --nonce-file")?;
            return owner_step(state_dir, url, out, OwnerStep::TpmCertify(nonce)).await;
        }
        Cmd::Policy { state_dir, url, out } => return owner_step(state_dir, url, out, OwnerStep::Policy).await,
        #[cfg(feature = "tss")]
        Cmd::TpmCertifyAk { tcti, ak_handle, nv_index, platform_ak, platform_ak_cert_nv, nonce, nonce_file, out } => {
            let n = value_or_file(nonce, nonce_file, "--nonce or --nonce-file")?;
            let n = <[u8; 32]>::try_from(hex::decode(&n)?.as_slice()).map_err(|_| anyhow!("nonce: 32 bytes hex"))?;
            let spec = tpm_tss::TssSpec { tcti: tcti.clone(), ak: *ak_handle, nv: *nv_index, chain: None };
            spec.check_ranges()?;
            let ev = tpm_tss::certify_ak(&spec, *platform_ak, *platform_ak_cert_nv, &n)?;
            std::fs::write(out, serde_json::to_string_pretty(&ev)?)?;
            eprintln!("written {}: carry it to your machine for `owner-cli tpm-verify-ak`", out.display());
            return Ok(());
        }
        #[cfg(feature = "tss")]
        Cmd::TpmSetup { tcti, ak_handle, nv_index, chain_index, no_orderly, out } => {
            let spec = tpm_tss::TssSpec { tcti: tcti.clone(), ak: *ak_handle, nv: *nv_index, chain: *chain_index };
            let info = tpm_tss::setup(&spec, !*no_orderly)?;
            std::fs::write(out, serde_json::to_string_pretty(&info)?)?;
            eprintln!(
                "created: attestation key 0x{ak_handle:08x}, counter 0x{nv_index:08x} ({}); run the daemon with SIGNERD_TPM={}",
                if *no_orderly { "plain" } else { "hybrid/orderly" },
                spec.describe()
            );
            return Ok(());
        }
        #[cfg(feature = "tss")]
        Cmd::TpmTeardown { tcti, ak_handle, nv_index, chain_index, chain_only, setup_file } => {
            // clap holds the two forms apart: `--chain-only` needs `--chain-index` and refuses the other two
            // handles; without it both are required. Anything else is refused here, nothing touched.
            let lines = match (*chain_only, *chain_index, *ak_handle, *nv_index) {
                (true, Some(chain), None, None) => tpm_tss::teardown_chain(tcti, chain, setup_file)?,
                (false, chain, Some(ak), Some(nv)) => {
                    tpm_tss::teardown(&tpm_tss::TssSpec { tcti: tcti.clone(), ak, nv, chain }, setup_file)?
                }
                _ => {
                    return Err(anyhow!(
                        "tpm-teardown: either --ak-handle and --nv-index, or --chain-only with --chain-index"
                    ))
                }
            };
            for line in lines {
                println!("{line}");
            }
            return Ok(());
        }
        _ => {}
    }
    let mut enclave = load_enclave(&args)?;

    match args.cmd.clone() {
        Cmd::Replay { vectors } => {
            let report = replay::replay_vectors(enclave.as_mut(), &vectors)?;
            println!("{report}");
            return Ok(());
        }
        Cmd::Smoke => {
            replay::smoke(enclave.as_mut())?;
            println!("smoke: OK ({})", enclave.kind());
            return Ok(());
        }
        Cmd::Run { .. } => {}
        _ => unreachable!("the file commands returned above"),
    }
    let Cmd::Run { state_dir, listen, bitcoind_rpc, bitcoind_cookie, headers_interval } = args.cmd else {
        unreachable!()
    };
    std::fs::create_dir_all(&state_dir)?;

    let token_path = state_dir.join("token");
    let token = match std::fs::read_to_string(&token_path) {
        Ok(t) => t.trim().to_string(),
        Err(_) => {
            use rand::RngCore;
            let mut b = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut b);
            let t = hex::encode(b);
            use std::io::Write;
            let mut f = open_0600(&token_path, false)?;
            writeln!(f, "{t}")?;
            info!("bearer token written to {}", token_path.display());
            t
        }
    };
    let sealed = std::fs::read(state_dir.join("state.sealed")).ok();
    let bitcoind = match (&bitcoind_rpc, &bitcoind_cookie) {
        (Some(u), Some(c)) => Some(Bitcoind::new(u, c)?),
        _ => None,
    };
    info!(enclave = enclave.kind(), initialised = sealed.is_some(), feed = bitcoind.is_some(), "signerd starting");
    let tpm_transport = tpm::from_env()?;
    if let Some(t) = tpm_transport.as_ref() {
        info!(transport = t.describe(), "tpm counter transport configured (REQ-r9)");
    }
    let daemon = Daemon {
        enclave,
        state_dir,
        sealed,
        token,
        last_witness: None,
        bitcoind,
        quote_helper: args.quote_helper.clone(),
        tpm: tpm_transport,
        persist_error: None,
    };
    let shared: Shared = Arc::new(Mutex::new(daemon));

    if bitcoind_rpc.is_some() {
        let s2 = shared.clone();
        let every = Duration::from_secs(headers_interval.max(5));
        tokio::spawn(async move {
            loop {
                // #17: one round under the outer deadline (every RPC has its own); a round without an
                // answer is logged, and the next one resumes from where the enclave is
                match tokio::time::timeout(FEED_ROUND_DEADLINE, feed_once(&s2)).await {
                    Ok(Ok(n)) if n > 0 => info!(n, "headers fed"),
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => warn!("header feed: {e:#}"),
                    Err(_) => warn!(
                        "header feed: no answer within {} s — bitcoind hung? retried next round",
                        FEED_ROUND_DEADLINE.as_secs()
                    ),
                }
                tokio::time::sleep(every).await;
            }
        });
    }

    let app = Router::new()
        .route("/healthz", get(h_health))
        .route("/v1/status", get(h_status))
        .route("/v1/init", post(h_init))
        .route("/v1/install", post(h_install))
        .route("/v1/policy", get(h_policy))
        .route("/v1/message", post(h_message))
        .route("/v1/freeze", post(h_freeze))
        .route("/v1/sign", post(h_sign))
        .route("/v1/headers", post(h_headers))
        .route("/v1/receipts", get(h_receipts))
        .route("/v1/quote", get(h_quote))
        .route("/v1/tpm/info", get(h_tpm_info))
        .route("/v1/tpm/certify", get(h_tpm_certify))
        .with_state(shared);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    info!(listen = %listen, "serving");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod rule9_tests {
    //! The SafeMath helpers (rule 9; #18): a height that does not fit is refused by name, never truncated.
    use super::*;

    /// issue #23: an unparseable receipt line is counted, not dropped silently; blank lines are neither.
    #[test]
    fn receipt_lines_count_what_does_not_parse() {
        let (v, bad) = parse_receipt_lines("{\"seq\":1}\n\nnot json\n{\"seq\":2}\n{truncated");
        assert_eq!(v.len(), 2);
        assert_eq!(bad, 2);
        assert_eq!(parse_receipt_lines(""), (vec![], 0));
    }

    #[test]
    fn json_height_refuses_what_does_not_fit() {
        assert_eq!(json_height(&serde_json::json!(850_000), "h").unwrap(), 850_000);
        assert_eq!(json_height(&serde_json::json!(u32::MAX), "h").unwrap(), u32::MAX);
        assert!(json_height(&serde_json::json!(u64::from(u32::MAX) + 1), "h").is_err());
        assert!(json_height(&serde_json::json!(u64::MAX), "h").is_err());
        assert!(json_height(&serde_json::json!(-1), "h").is_err());
        assert!(json_height(&serde_json::json!("850000"), "h").is_err());
        assert!(json_height(&serde_json::Value::Null, "h").is_err());
    }

    #[test]
    fn headers_capacity_is_a_bounded_hint() {
        assert_eq!(headers_capacity(5, 5), 80);
        assert_eq!(headers_capacity(1, 2000), 2000 * 80);
        assert_eq!(headers_capacity(10, 5), 80);
        let _ = headers_capacity(0, u32::MAX);
    }
}

#[cfg(all(test, feature = "nosgx"))]
mod persist_tests {
    //! #16: a persist failure is remembered, not logged away — the daemon is 503 until a persist succeeds.
    use super::*;

    fn daemon(state_dir: PathBuf) -> Daemon {
        Daemon {
            enclave: Box::new(enclave::InProcess),
            state_dir,
            sealed: None,
            token: String::new(),
            last_witness: None,
            bitcoind: None,
            quote_helper: None,
            tpm: None,
            persist_error: None,
        }
    }

    #[test]
    fn a_persist_failure_stands_until_the_next_success() {
        let scratch = std::env::temp_dir().join(format!("tee-signer-signerd-test-{}-persist", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        // a "state dir" under a regular file: every write fails, whoever runs the test
        std::fs::write(scratch.join("notadir"), b"").unwrap();
        let mut d = daemon(scratch.join("notadir").join("state"));
        assert!(d.persist(vec![1, 2, 3]).is_err());
        assert!(d.persist_error.is_some(), "the failure is remembered");
        assert_eq!(d.health().0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(d.sealed.is_none(), "memory never runs ahead of the disk");
        d.state_dir = scratch.join("state");
        std::fs::create_dir_all(&d.state_dir).unwrap();
        d.persist(vec![1, 2, 3]).unwrap();
        assert!(d.persist_error.is_none(), "cleared by the success");
        assert_eq!(d.health(), (StatusCode::OK, "ok".to_string()));
        assert_eq!(std::fs::read(d.sealed_path()).unwrap(), vec![1, 2, 3]);
        assert_eq!(d.sealed, Some(vec![1, 2, 3]));
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn signing_is_refused_while_a_persist_failure_stands() {
        // the owner's rule (2026-11-25): a freeze or disarm the host could not keep must not be undone by
        // the next signature over the old blob. The cycle is driven through persist() itself: a failing
        // state dir blocks, the first successful write unblocks — no flag is flipped by hand.
        let scratch = std::env::temp_dir().join(format!("tee-signer-signerd-test-{}-blocked", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::write(scratch.join("notadir"), b"").unwrap();
        let mut d = daemon(scratch.join("notadir").join("state"));
        assert!(d.signing_blocked().is_none(), "healthy: nothing blocks");
        assert!(d.persist(vec![7]).is_err(), "the state dir is a regular file");
        let r = d.signing_blocked().expect("a standing persist failure refuses signing");
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(d.signing_blocked().is_some(), "still blocked: nothing has been written since");
        // the operator repairs the state dir; the next state write (a block fed, an owner message, a
        // freeze — any of the paths that stay served) succeeds and clears the block by itself
        d.state_dir = scratch.join("state");
        std::fs::create_dir_all(&d.state_dir).unwrap();
        d.persist(vec![7]).unwrap();
        assert!(d.signing_blocked().is_none(), "cleared by the first successful persist");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The re-audit of 2026-12-06, F6 (reproducer before the fix): the counter's increment failing after the blob
    /// was written left blob = N+1 against counter = N — every later call is STATE_STALE until the owner anchors —
    /// while the persist returned success and `/healthz` stayed green.
    struct StuckCounter;
    impl tpm::TpmTransport for StuckCounter {
        fn describe(&self) -> String {
            "test: a counter that cannot be incremented".into()
        }
        fn info(&mut self) -> Result<tpm::TpmInfo> {
            Err(anyhow!("not used"))
        }
        fn certify(&mut self, _: &[u8; 32]) -> Result<signer_core::proto::TpmProof> {
            Err(anyhow!("not used"))
        }
        fn increment(&mut self) -> Result<u64> {
            Err(anyhow!("the TPM did not answer"))
        }
    }

    #[test]
    fn reaudit_1206_f6_a_counter_that_fell_behind_is_a_failed_persist() {
        let scratch = std::env::temp_dir().join(format!("tee-signer-signerd-test-{}-f6", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let mut d = daemon(scratch.clone());
        d.tpm = Some(Box::new(StuckCounter));
        assert!(d.persist(vec![1, 2, 3]).is_err(), "the state is one ahead of its counter: not a success");
        assert_eq!(d.health().0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(d.signing_blocked().is_some());
        assert!(d.persist_error.as_deref().unwrap_or("").contains("anchor"), "the message names the way out");
        // the blob itself is durable and in memory: the enclave moved, and the host kept that
        assert_eq!(std::fs::read(d.sealed_path()).unwrap(), vec![1, 2, 3]);
        assert_eq!(d.sealed, Some(vec![1, 2, 3]));
        let _ = std::fs::remove_dir_all(&scratch);
    }
}

#[cfg(all(test, feature = "nosgx"))]
mod chain_tests {
    //! REQ-r18 (issue #63), the host's half: the index is defined at `INIT` from the key the card names, the first
    //! extend is spent by the persist of the keys-only blob, and a write that the extend did not follow is a failed
    //! persist. The in-process enclave is one per test binary: these tests take turns.
    use super::*;
    use std::sync::Mutex;

    static ENCLAVE: Mutex<()> = Mutex::new(());

    fn pk(sk: &p256::ecdsa::SigningKey) -> [u8; 65] {
        let mut pk = [0u8; 65];
        pk.copy_from_slice(sk.verifying_key().to_sec1_point(false).as_bytes());
        pk
    }

    /// A daemon over a new software TPM file, and the response of an `INIT` born with a chain — nothing persisted,
    /// the index not yet defined.
    fn init(tag: &str) -> (Daemon, PathBuf, proto::InitResponse) {
        let (d, scratch, ir, _) = init_owned(tag);
        (d, scratch, ir)
    }

    fn init_owned(tag: &str) -> (Daemon, PathBuf, proto::InitResponse, p256::ecdsa::SigningKey) {
        let scratch = std::env::temp_dir().join(format!("tee-signer-signerd-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let tpm_file = scratch.join("tpm.json");
        let t = tpm::SoftwareTpm::open(&tpm_file).unwrap();
        init_on(Box::new(t), scratch)
    }

    fn init_on(
        mut t: Box<dyn tpm::TpmTransport>,
        scratch: PathBuf,
    ) -> (Daemon, PathBuf, proto::InitResponse, p256::ecdsa::SigningKey) {
        let info = t.info().unwrap();
        let mut d = Daemon {
            enclave: Box::new(enclave::InProcess),
            state_dir: scratch.clone(),
            sealed: None,
            token: String::new(),
            last_witness: None,
            bitcoind: None,
            quote_helper: None,
            tpm: Some(t),
            persist_error: None,
        };
        let genesis = proto::GenesisId {
            ak_pk: fixed::<65>(&info.ak_pk_hex).unwrap(),
            nv_name: fixed::<34>(&info.nv_name_hex).unwrap(),
            chain: info.chain_handle,
        };
        assert!(genesis.chain.is_some(), "the transport names a chain index");
        let (owner, recovery) = (crate::random_p256_key(), crate::random_p256_key());
        let req =
            proto::InitRequest { network: 3, owner_pk: pk(&owner), recovery_pk: pk(&recovery), genesis: Some(genesis) };
        let r = d.call_fresh(op::INIT, &req.encode()).unwrap();
        assert!(r.ok, "{:?}", r.reasons);
        (d, scratch, proto::InitResponse::decode(&r.payload).unwrap(), owner)
    }

    fn tpm_file(scratch: &Path) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(scratch.join("tpm.json")).unwrap()).unwrap()
    }

    #[test]
    fn init_defines_the_index_and_the_first_persist_extends_it_to_the_birth_value() {
        let _g = ENCLAVE.lock().unwrap_or_else(|e| e.into_inner());
        let (mut d, scratch, ir) = init("chain-birth");
        let (k_pk, v0) = proto::IdentityCard::decode(&ir.card).unwrap().chain_birth.expect("the card names the chain");
        d.tpm.as_mut().unwrap().chain_define(&k_pk).unwrap();
        assert!(tpm_file(&scratch)["chain_value_hex"].is_null(), "defined, unwritten");
        d.persist(ir.sealed.clone()).unwrap();
        let f = tpm_file(&scratch);
        assert_eq!(f["chain_value_hex"], hex::encode(v0), "the index stands at the value the card names");
        assert_eq!(f["counter"], 1, "and the counter at birth + 1");
        assert!(d.health().0 == StatusCode::OK);
        // the handle is never taken over
        let e = d.tpm.as_mut().unwrap().chain_define(&k_pk).unwrap_err().to_string();
        assert!(e.contains("REFUSED"), "{e}");
        // the authorisation was taken once: nothing is left to extend with — and a write of a state with a chain
        // that finds none is a failed persist, said before the counter moves (the co-author's review of #67)
        assert!(!d.call(op::CHAIN_AUTH, &[]).unwrap().ok);
        let e = d.persist(ir.sealed.clone()).unwrap_err().to_string();
        assert!(e.contains("no authorisation") && e.contains("anchor"), "{e}");
        assert_eq!(d.health().0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(tpm_file(&scratch)["counter"], 1, "the counter is not moved past a missing extend");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The stop between the write and the extend, as the daemon sees it: the session the enclave signed for is
    /// gone (here: replaced by a newer one), so the TPM refuses the extend. The blob is on disk one step ahead of
    /// the index — a failed persist, 503, signing refused — and the counter is not moved past it.
    #[test]
    fn a_write_the_extend_did_not_follow_is_a_failed_persist() {
        let _g = ENCLAVE.lock().unwrap_or_else(|e| e.into_inner());
        let (mut d, scratch, ir) = init("chain-stop");
        let (k_pk, _) = proto::IdentityCard::decode(&ir.card).unwrap().chain_birth.unwrap();
        d.tpm.as_mut().unwrap().chain_define(&k_pk).unwrap();
        d.tpm.as_mut().unwrap().chain_session().unwrap();
        let e = d.persist(ir.sealed.clone()).unwrap_err().to_string();
        assert!(e.contains("chain index could not be extended") && e.contains("anchor"), "{e}");
        assert_eq!(d.health().0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(d.signing_blocked().is_some());
        let f = tpm_file(&scratch);
        assert!(f["chain_value_hex"].is_null() && f["counter"] == 0, "neither object moved: {f}");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// Removes what a real-TPM test created, whatever happens in between: by a record read back from the TPM.
    #[cfg(feature = "tss")]
    struct Teardown(tpm_tss::TssSpec, PathBuf);
    #[cfg(feature = "tss")]
    impl Drop for Teardown {
        fn drop(&mut self) {
            let record = self.1.join("tpm-info-after.json");
            let info = tpm_tss::TssTpm::open(self.0.clone()).and_then(|mut t| tpm::TpmTransport::info(&mut t));
            match info.map(|i| std::fs::write(&record, serde_json::to_string(&i).unwrap())) {
                Ok(_) => match tpm_tss::teardown(&self.0, &record) {
                    Ok(lines) => eprintln!("teardown: {lines:?}"),
                    Err(e) => eprintln!("TEARDOWN FAILED — remove by hand ({}): {e:#}", self.0.describe()),
                },
                Err(e) => eprintln!("TEARDOWN FAILED — remove by hand ({}): {e:#}", self.0.describe()),
            }
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    /// The three handles of a real-TPM test from the environment, a scratch directory, `tpm-setup` done, and the
    /// guard that undoes it.
    #[cfg(feature = "tss")]
    fn real_tpm(tag: &str) -> (tpm_tss::TssSpec, PathBuf, Teardown) {
        let h = |v: &str| tpm_tss::parse_handle(&std::env::var(v).unwrap_or_else(|_| panic!("set {v}")), v).unwrap();
        let spec = tpm_tss::TssSpec {
            tcti: std::env::var("TSS_TEST_TCTI").unwrap_or_else(|_| tpm_tss::DEFAULT_TCTI.into()),
            ak: h("TSS_TEST_AK"),
            nv: h("TSS_TEST_NV"),
            chain: Some(h("TSS_TEST_CHAIN")),
        };
        let scratch = std::env::temp_dir().join(format!("tee-signer-signerd-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        tpm_tss::setup(&spec, false).expect("tpm-setup (are the handles free?)");
        let guard = Teardown(spec.clone(), scratch.clone());
        (spec, scratch, guard)
    }

    /// The tests' mandate over a mined regtest checkpoint (as in the dispatcher's tests).
    #[cfg(feature = "tss")]
    fn regtest_mandate(fp: [u8; 4]) -> signer_core::mandate::Mandate {
        use bitcoin::hashes::Hash;
        use signer_core::mandate::*;
        let limit = bitcoin::params::Params::REGTEST.max_attainable_target;
        let mut cp = bitcoin::block::Header {
            version: bitcoin::block::Version::TWO,
            prev_blockhash: bitcoin::BlockHash::all_zeros(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time: 1_000_000,
            bits: bitcoin::pow::CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        while cp.validate_pow(limit).is_err() {
            cp.nonce = cp.nonce.checked_add(1).expect("a regtest header is mined within the nonce space");
        }
        Mandate {
            version: MANDATE_VERSION,
            network: Network::Regtest,
            wallet: WalletSpec {
                fingerprint: fp,
                account: AccountPath { purpose: 84, coin: 1, account: 0 },
                script_types: vec![ScriptType::P2wpkh],
            },
            destinations: Destinations {
                trusted: vec![],
                unlisted: ClassCaps { max_per_tx: 1_000_000, max_per_window: 5_000_000 },
                payouts: None,
            },
            limits: Limits {
                max_per_tx: 100_000_000,
                window_blocks: 144,
                window_max_outflow: 500_000_000,
                max_fee_abs: 100_000,
                max_fee_rate: 100,
                max_fee_per_window: None,
                max_inputs: 64,
                max_outputs: 32,
                own_index_gap: 100,
                max_reorg: 6,
            },
            rules: Rules {
                sighash: SighashRule::All,
                payjoin: PayjoinRule::None,
                op_return: OpReturnRule::None,
                rbf: true,
            },
            checkpoint: Checkpoint {
                hash: cp.block_hash().to_byte_array(),
                height: 100,
                time: cp.time,
                bits: 0x207f_ffff,
                period_start_time: cp.time,
                period_bits: 0x207f_ffff,
            },
            freshness: Freshness { required: false, witness_pk: None, max_tip_lag: 6 },
            not_after_height: 10_000,
            timelock_blocks: 144,
        }
    }

    /// Issue #63 on a REAL TPM, through the `tss` transport and the daemon's own calls (run as the test below).
    /// Three loads of the enclave each make a child of the SAME parent — each with its own connection to the TPM,
    /// its own policy session, its own authorisation, all three kept alive, as root would. Before the fix all
    /// three opened after one increment. Now: with the counter moved and no extend, none opens; after root spends
    /// ONE authorisation, exactly that child opens; spending the others moves the index to values no blob expects.
    #[cfg(feature = "tss")]
    #[test]
    #[ignore = "needs a real TPM and three free handles"]
    fn real_tpm_of_three_siblings_one_opens() {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use signer_core::update::Message;
        let _g = ENCLAVE.lock().unwrap_or_else(|e| e.into_inner());
        let (spec, scratch, _teardown) = real_tpm("real-tpm-siblings");
        let open = || -> Box<dyn tpm::TpmTransport> { Box::new(tpm_tss::TssTpm::open(spec.clone()).unwrap()) };

        // a wallet born with a chain, the mandate installed: the parent
        d_reset();
        let (mut d, _, ir, owner) = init_on(open(), scratch.clone());
        let (k_pk, _) = proto::IdentityCard::decode(&ir.card).unwrap().chain_birth.unwrap();
        d.tpm.as_mut().unwrap().chain_define(&k_pk).unwrap();
        d.persist(ir.sealed.clone()).unwrap();
        let mandate = regtest_mandate(ir.fingerprint).encode();
        let mut m = Message::PolicyUpdate {
            enclave_id: signer_core::sha256(&ir.identity_pk),
            nonce: 0,
            mandate: mandate.clone(),
            sig: [0; 64],
        };
        let sig: p256::ecdsa::Signature = owner.sign_prehash(&m.digest()).unwrap();
        if let Message::PolicyUpdate { sig: s, .. } = &mut m {
            s.copy_from_slice(&sig.to_bytes());
        }
        let install = proto::SealedWith { sealed: ir.sealed.clone(), data: mandate, extra: Some(m.sig().to_vec()) };
        let r = d.call_fresh(op::INSTALL, &install.encode()).unwrap();
        assert!(r.ok, "install: {:?}", r.reasons);
        let parent = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
        d.persist(parent.clone()).unwrap();
        let born = d.tpm.as_mut().unwrap().info().unwrap();

        // three children of the same parent, a restart of the enclave between them; nothing applied to the TPM
        let mut children = Vec::new();
        for i in 0..3 {
            d_reset();
            d.tpm = Some(open());
            let r = d.call_fresh(op::FREEZE, &parent).unwrap();
            assert!(r.ok, "child {i} of the same parent (harmless by itself): {:?}", r.reasons);
            let child = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
            let auth = proto::ChainAuth::decode(&d.call(op::CHAIN_AUTH, &[]).unwrap().payload).unwrap();
            children.push((child, d.tpm.take().unwrap(), auth));
        }
        // which of the three open now? (a probe connection of its own: the kept sessions are not disturbed)
        let opening = |d: &mut Daemon, children: &[(Vec<u8>, Box<dyn tpm::TpmTransport>, proto::ChainAuth)]| {
            let mut opened = Vec::new();
            for (i, (child, _, _)) in children.iter().enumerate() {
                d_reset();
                d.tpm = Some(open());
                let r = d.call_fresh(op::FREEZE, child).unwrap();
                if r.ok {
                    opened.push(i);
                } else {
                    assert_eq!(r.reasons, vec!["STATE_STALE"], "child {i}");
                }
            }
            opened
        };

        // a withheld extend: root moves the counter alone — the whole of the attack on the counter-only binding
        let mut probe = open();
        assert_eq!(probe.increment().unwrap(), born.counter.checked_add(1).unwrap());
        assert!(opening(&mut d, &children).is_empty(), "the counter alone opens no child");

        // root spends child 1's authorisation: that child opens, and no other
        let (_, t1, a1) = &mut children[1];
        t1.chain_extend(a1).expect("the TPM takes a live authorisation of the enclave");
        assert_eq!(opening(&mut d, &children), vec![1], "exactly one of the three children opens");

        // root spends the two it still holds: the TPM takes each, and each lands where no blob expects
        for i in [0usize, 2] {
            let (_, t, a) = &mut children[i];
            t.chain_extend(a).expect("a live authorisation is accepted");
            assert!(opening(&mut d, &children).is_empty(), "after child {i}'s authorisation nothing opens");
        }
        // replaying the spent authorisations in new sessions moves nothing
        for (_, t, a) in children.iter_mut() {
            t.chain_session().unwrap();
            assert!(t.chain_extend(a).is_err(), "a spent authorisation names a dead session");
        }
        assert!(opening(&mut d, &children).is_empty());
    }

    /// A new load of the in-process enclave (the test build's reset of the session marks).
    #[cfg(feature = "tss")]
    fn d_reset() {
        assert!(enclave::Enclave::call(&mut enclave::InProcess, op::TEST_RESET_SESSION, &[]).unwrap().ok);
    }

    /// The same on a REAL TPM through the `tss` transport — run on purpose, on a machine whose TPM has the three
    /// handles free: `TSS_TEST_AK=0x81…… TSS_TEST_NV=0x01…… TSS_TEST_CHAIN=0x01…… cargo test --features nosgx,tss
    /// -- --ignored real_tpm`. Creates its own key, counter and chain index and removes exactly those.
    /// What it shows that the model cannot: a TPM accepts the enclave's signature — so the Names, the policy and
    /// the command hash the enclave computes are the TPM's own — only in the session it was made for, once.
    #[cfg(feature = "tss")]
    #[test]
    #[ignore = "needs a real TPM and three free handles"]
    fn real_tpm_the_enclaves_authorisation_is_what_the_tpm_checks() {
        let _g = ENCLAVE.lock().unwrap_or_else(|e| e.into_inner());
        let (spec, scratch, _teardown) = real_tpm("real-tpm");

        let t = tpm_tss::TssTpm::open(spec.clone()).unwrap();
        let (mut d, _, ir, _) = init_on(Box::new(t), scratch.clone());
        let (k_pk, v0) = proto::IdentityCard::decode(&ir.card).unwrap().chain_birth.expect("the card names the chain");
        let tpm = |d: &mut Daemon| -> tpm::TpmInfo { d.tpm.as_mut().unwrap().info().unwrap() };
        let before = tpm(&mut d);
        assert!(before.chain_name_hex.is_none(), "nothing at the chain handle before INIT's define");
        d.tpm.as_mut().unwrap().chain_define(&k_pk).unwrap();
        let policy = tpm_chain::policy_signed_digest(&tpm_chain::key_name(&k_pk).unwrap());
        let handle = spec.chain.unwrap();
        assert_eq!(
            tpm(&mut d).chain_name_hex.unwrap(),
            hex::encode(tpm_chain::chain_name(handle, &policy, false)),
            "the unwritten Name the TPM reports is the one computed"
        );
        let e = d.tpm.as_mut().unwrap().chain_define(&k_pk).unwrap_err().to_string();
        assert!(e.contains("REFUSED"), "an occupied handle is never taken over: {e}");
        // the unwritten index gives no attestation
        assert!(d.tpm.as_mut().unwrap().certify(&[7u8; 32]).unwrap().chain.is_none());

        // the daemon's own path: blob durable → the TPM checks K's signature and extends → increment
        d.persist(ir.sealed.clone()).expect("the TPM accepted the enclave's first authorisation");
        let after = tpm(&mut d);
        assert_eq!(after.chain_name_hex.unwrap(), hex::encode(tpm_chain::chain_name(handle, &policy, true)));
        assert_eq!(after.counter, before.counter.checked_add(1).unwrap());
        // both attestations in one proof, and the chain's is of the card's birth value — verified as the enclave does
        let nonce = [9u8; 32];
        let proof = d.tpm.as_mut().unwrap().certify(&nonce).unwrap();
        let (counter, value) = signer_core::tpm_chain::certified_pair(
            &proof,
            &fixed::<65>(&after.ak_pk_hex).unwrap(),
            &fixed::<34>(&after.nv_name_hex).unwrap(),
            Some((handle, &policy)),
            &nonce,
        )
        .expect("the pair verifies");
        assert_eq!((counter, value), (after.counter, Some(v0)), "the index stands at the card's birth value");

        // another wallet's first authorisation (another K, taken from an INIT over a software TPM) is refused by
        // this index in a live session of this TPM, and moves nothing
        let (mut other, other_scratch, _) = init("real-tpm-other");
        let foreign = proto::ChainAuth::decode(&other.call(op::CHAIN_AUTH, &[]).unwrap().payload).unwrap();
        assert_ne!(foreign.k_pk, k_pk);
        let _ = std::fs::remove_dir_all(&other_scratch);
        d.tpm.as_mut().unwrap().chain_session().unwrap();
        let e = d.tpm.as_mut().unwrap().chain_extend(&foreign).unwrap_err().to_string();
        assert!(e.contains("PolicySigned") || e.contains("NV_Extend"), "the TPM refuses: {e}");
        let proof = d.tpm.as_mut().unwrap().certify(&nonce).unwrap();
        let (counter, value) = signer_core::tpm_chain::certified_pair(
            &proof,
            &fixed::<65>(&after.ak_pk_hex).unwrap(),
            &fixed::<34>(&after.nv_name_hex).unwrap(),
            Some((handle, &policy)),
            &nonce,
        )
        .unwrap();
        assert_eq!(counter, after.counter);
        assert_eq!(value, Some(v0), "and the index is where it was");
    }

    /// The other stop: no index at the handle (never defined, or deleted by root). Same outcome.
    #[test]
    fn a_missing_index_is_a_failed_persist() {
        let _g = ENCLAVE.lock().unwrap_or_else(|e| e.into_inner());
        let (mut d, scratch, ir) = init("chain-missing");
        let e = d.persist(ir.sealed.clone()).unwrap_err().to_string();
        assert!(e.contains("chain index could not be extended"), "{e}");
        assert_eq!(tpm_file(&scratch)["counter"], 0);
        let _ = std::fs::remove_dir_all(&scratch);
    }
}

#[cfg(test)]
mod tpm_info_file_tests {
    //! `init --tpm-info-file` reads the file `tpm-info --out` writes (the answer under "response") and the bare answer.
    use super::*;

    #[test]
    fn the_file_tpm_info_writes_and_the_bare_answer_both_parse() {
        let bare = r#"{"ak_pk_hex":"04aa","counter":7,"nv_name_hex":"000bbb","nv_public_hex":"01","transport":"t"}"#;
        let wrapped = format!(r#"{{"http_status":200,"ok":true,"response":{bare}}}"#);
        let want = ("04aa".to_string(), "000bbb".to_string());
        assert_eq!(genesis_from_tpm_info(bare).unwrap(), want);
        assert_eq!(genesis_from_tpm_info(&wrapped).unwrap(), want);
    }

    #[test]
    fn a_missing_field_is_refused_by_name_in_either_form() {
        let e = genesis_from_tpm_info(r#"{"response":{"ak_pk_hex":"04aa"}}"#).unwrap_err().to_string();
        assert!(e.contains("nv_name_hex"), "{e}");
        let e = genesis_from_tpm_info(r#"{"nv_name_hex":"000bbb"}"#).unwrap_err().to_string();
        assert!(e.contains("ak_pk_hex"), "{e}");
        assert!(genesis_from_tpm_info("not json").is_err());
    }
}

#[cfg(test)]
mod token_tests {
    //! #23: the bearer token check, constant time, and what it accepts.
    use super::*;

    fn with(h: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert("authorization", h.parse().unwrap());
        m
    }

    #[test]
    fn the_bearer_token_must_match_exactly() {
        assert!(authorized(&with("Bearer abc123"), "abc123"));
        assert!(!authorized(&with("Bearer abc124"), "abc123"), "same length, one byte off");
        assert!(!authorized(&with("Bearer abc12"), "abc123"), "a prefix");
        assert!(!authorized(&with("Bearer abc1234"), "abc123"), "an extension");
        assert!(!authorized(&with("Basic abc123"), "abc123"), "another scheme");
        assert!(!authorized(&with("abc123"), "abc123"), "no scheme");
        assert!(!authorized(&HeaderMap::new(), "abc123"), "no header");
        assert!(!token_matches("", "x") && !token_matches("x", ""));
    }
}
