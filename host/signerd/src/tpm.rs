//! REQ-r9 — the host's side of the TPM counter: a transport that can `certify` the pinned NV
//! counter over the enclave's nonce and `increment` it after every persisted blob. Untrusted
//! plumbing by design: a lying transport can only make the enclave refuse (`STATE_STALE`,
//! `TPM_SIG`, …), never accept a stale state. Three transports: `software` (the T0 bench — a key
//! and a counter in a file, with switches to lie for the negative vectors), `remote` (the dev
//! bench — the owner's laptop TPM behind a two-operation agent reached over a reverse ssh tunnel),
//! and `tss` (a local TPM through libtss2 — `tpm_tss.rs`, build feature `tss`). Configured by
//! `SIGNERD_TPM`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use serde::{Deserialize, Serialize};
use signer_core::proto::TpmProof;
use signer_core::tpm_attest::{build_nv_attest, NV_NAME_LEN};

/// What the owner needs to anchor: the attestation key, the index Name, the live counter.
/// L-03 (the re-audit of 2026-12-02): a TPM2B's `size` is a value the TPM — or whatever answers as one — chose;
/// it is checked against the buffer before any slice, never trusted to fit. The host is outside the TCB, but a
/// panic here is a daemon down, and the check costs nothing.
pub fn tpm2b_bytes<'a>(buf: &'a [u8], size: u16, what: &str) -> Result<&'a [u8]> {
    buf.get(..usize::from(size))
        .ok_or_else(|| anyhow!("{what}: TPM2B size {size} exceeds its {}-byte buffer — refused, not sliced", buf.len()))
}

#[cfg(test)]
mod tpm2b_tests {
    use super::tpm2b_bytes;

    #[test]
    fn an_oversized_size_field_is_an_error_not_a_panic() {
        let buf = [7u8; 32];
        assert_eq!(tpm2b_bytes(&buf, 32, "x").unwrap().len(), 32);
        assert_eq!(tpm2b_bytes(&buf, 0, "x").unwrap().len(), 0);
        let e = tpm2b_bytes(&buf, 33, "ECC x").unwrap_err().to_string();
        assert!(e.contains("ECC x") && e.contains("33") && e.contains("32"), "{e}");
        assert!(tpm2b_bytes(&buf, u16::MAX, "x").is_err());
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TpmInfo {
    pub ak_pk_hex: String,
    pub nv_name_hex: String,
    /// The counter index's marshalled `TPMS_NV_PUBLIC` (issue #39): the owner's tool checks that the Name above names
    /// a counter. Empty in a file written before this field existed; the owner's tool refuses such a file.
    #[serde(default)]
    pub nv_public_hex: String,
    pub counter: u64,
    pub transport: String,
    /// REQ-r18: the handle of the chain index this transport is configured with (absent: the counter alone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_handle: Option<u32>,
    /// The chain index's Name as the transport reads it; absent while the index is not defined (before `INIT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_name_hex: Option<String>,
}

/// The two operations the enclave's freshness needs, plus a read for the owner's anchoring.
pub trait TpmTransport: Send {
    /// A label for logs and status.
    fn describe(&self) -> String;
    /// The key, the Name and the counter as the transport sees them (an unauthenticated read;
    /// the owner anchors from an attested `certify`, C-R9-D).
    fn info(&mut self) -> Result<TpmInfo>;
    /// `TPM2_NV_Certify` over the pinned index with `nonce` as qualifying data.
    fn certify(&mut self, nonce: &[u8; 32]) -> Result<TpmProof>;
    /// `TPM2_NV_Increment`; returns the new value when the transport knows it.
    fn increment(&mut self) -> Result<u64>;

    // REQ-r18 (issue #63): the chain index. A transport without one answers `None` here and is never asked the rest;
    // the state is then bound to the counter alone, which the owner's tool accepts only as the owner's stated choice.

    /// The handle of the chain index this transport is configured with. The index itself exists only after `INIT`:
    /// its policy names a key the enclave derives from the wallet's seed.
    fn chain_handle(&self) -> Option<u32> {
        None
    }
    /// `TPM2_StartAuthSession` (policy, SHA-256): the session's nonceTPM. A session this transport started before
    /// and did not spend is dropped: the daemon holds one at a time.
    fn chain_session(&mut self) -> Result<[u8; 32]> {
        Err(anyhow!("this TPM transport has no chain index"))
    }
    /// `TPM2_NV_DefineSpace` of the chain index with the policy `PolicySigned(k_pk)`. Refuses an occupied handle.
    fn chain_define(&mut self, _k_pk: &[u8; 65]) -> Result<()> {
        Err(anyhow!("this TPM transport has no chain index"))
    }
    /// `TPM2_PolicySigned` + `TPM2_NV_Extend` in the session of the last `chain_session`.
    fn chain_extend(&mut self, _auth: &signer_core::proto::ChainAuth) -> Result<()> {
        Err(anyhow!("this TPM transport has no chain index"))
    }
}

/// `SIGNERD_TPM=software:<file>` | `remote:<http://host:port>` | `tss:<tcti>?ak=0x…&nv=0x…` | unset.
pub fn from_env() -> Result<Option<Box<dyn TpmTransport>>> {
    let Ok(spec) = std::env::var("SIGNERD_TPM") else { return Ok(None) };
    let spec = spec.trim();
    if spec.is_empty() || spec == "none" {
        return Ok(None);
    }
    if let Some(path) = spec.strip_prefix("software:") {
        return Ok(Some(Box::new(SoftwareTpm::open(Path::new(path))?)));
    }
    if let Some(url) = spec.strip_prefix("remote:") {
        return Ok(Some(Box::new(RemoteTpm::new(url)?)));
    }
    if let Some(rest) = spec.strip_prefix("tss:") {
        #[cfg(feature = "tss")]
        {
            let spec = crate::tpm_tss::TssSpec::parse(rest)?;
            return Ok(Some(Box::new(crate::tpm_tss::TssTpm::open(spec)?)));
        }
        #[cfg(not(feature = "tss"))]
        {
            let _ = rest;
            return Err(anyhow!("SIGNERD_TPM=tss:… needs a signerd built with `--features tss`"));
        }
    }
    Err(anyhow!("SIGNERD_TPM: use software:<file>, remote:<url> or tss:<tcti>?ak=0x…&nv=0x…"))
}

// ---------------------------------------------------------------------------------------------
// software stand-in (T0)

#[derive(Serialize, Deserialize)]
struct SoftFile {
    sk_hex: String,
    name_hex: String,
    /// The synthetic index's public area, whose Name `name_hex` is (absent in a file older than issue #39).
    #[serde(default)]
    nv_public_hex: String,
    counter: u64,
    /// REQ-r18: the handle the chain index is (to be) defined at. Absent in a file older than the chain: such a
    /// file stays a counter alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_handle: Option<u32>,
    /// The chain index once defined: its policy and, once written, its value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_policy_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_value_hex: Option<String>,
}

/// The handle a new software TPM file names for its chain index (any NV handle does: nothing real is behind it).
const SOFTWARE_CHAIN_HANDLE: u32 = 0x0180_0001;

/// A P-256 key, a counter and (REQ-r18) a chain index in a file. `SIGNERD_TPM_LIE=stale|nonce|sig|index|parse|chain`
/// makes it lie in one specific way (`chain`: about the chain index's value) — the negative vectors of `scripts/e2e-local.sh`.
pub struct SoftwareTpm {
    path: PathBuf,
    sk: p256::ecdsa::SigningKey,
    name: [u8; NV_NAME_LEN],
    nv_public: Vec<u8>,
    counter: u64,
    lie: Option<String>,
    chain_handle: Option<u32>,
    chain: Option<crate::tpm_chain::ChainIndex>,
    /// The one live policy session: its nonceTPM. In memory only, as in a TPM that lost power.
    session: Option<[u8; 32]>,
}

/// A counter index's `TPMS_NV_PUBLIC` as a TPM marshals it: SHA-256 nameAlg, `TPM_NT_COUNTER` with AUTHREAD,
/// AUTHWRITE, NO_DA and WRITTEN, the given policy digest, 8 bytes. The software TPM's stand-in for a real index.
fn software_nv_public(policy: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0x0180_0000u32.to_be_bytes());
    v.extend_from_slice(&0x000Bu16.to_be_bytes());
    v.extend_from_slice(&0x2204_0014u32.to_be_bytes());
    v.extend_from_slice(&32u16.to_be_bytes());
    v.extend_from_slice(policy);
    v.extend_from_slice(&8u16.to_be_bytes());
    v
}

impl SoftwareTpm {
    pub fn open(path: &Path) -> Result<Self> {
        let lie = std::env::var("SIGNERD_TPM_LIE").ok().filter(|s| !s.is_empty());
        if path.exists() {
            let f: SoftFile = serde_json::from_str(&std::fs::read_to_string(path)?).context("software tpm file")?;
            let sk_bytes = hex::decode(&f.sk_hex)?;
            let sk = p256::ecdsa::SigningKey::from_slice(&sk_bytes).map_err(|_| anyhow!("software tpm key"))?;
            let name_v = hex::decode(&f.name_hex)?;
            let name = <[u8; NV_NAME_LEN]>::try_from(name_v.as_slice()).map_err(|_| anyhow!("software tpm name"))?;
            let nv_public = hex::decode(&f.nv_public_hex)?;
            let chain = match (f.chain_handle, f.chain_policy_hex.as_deref()) {
                (Some(h), Some(p)) => {
                    let policy = <[u8; 32]>::try_from(hex::decode(p)?.as_slice())
                        .map_err(|_| anyhow!("software tpm chain policy"))?;
                    let value = match f.chain_value_hex.as_deref() {
                        Some(v) => Some(
                            <[u8; 32]>::try_from(hex::decode(v)?.as_slice())
                                .map_err(|_| anyhow!("software tpm chain value"))?,
                        ),
                        None => None,
                    };
                    Some(crate::tpm_chain::ChainIndex::restore(h, policy, value))
                }
                _ => None,
            };
            return Ok(SoftwareTpm {
                path: path.to_path_buf(),
                sk,
                name,
                nv_public,
                counter: f.counter,
                lie,
                chain_handle: f.chain_handle,
                chain,
                session: None,
            });
        }
        use rand::RngCore;
        use sha2::Digest;
        let sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        // a fresh index per file: the randomness sits in the policy digest, the Name is the public area's hash
        let mut policy = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut policy);
        let nv_public = software_nv_public(&policy);
        let mut name = [0u8; NV_NAME_LEN];
        name[0] = 0x00;
        name[1] = 0x0B;
        name[2..].copy_from_slice(&sha2::Sha256::digest(&nv_public));
        // `SIGNERD_TPM_SOFTWARE_CHAIN=none`: a new file without a chain index — the counter-only binding, for the
        // tests of that tier
        let chain_handle = match std::env::var("SIGNERD_TPM_SOFTWARE_CHAIN").as_deref() {
            Ok("none") => None,
            _ => Some(SOFTWARE_CHAIN_HANDLE),
        };
        let t = SoftwareTpm {
            path: path.to_path_buf(),
            sk,
            name,
            nv_public,
            counter: 0,
            lie,
            chain_handle,
            chain: None,
            session: None,
        };
        t.save()?;
        Ok(t)
    }
    fn save(&self) -> Result<()> {
        let f = SoftFile {
            sk_hex: hex::encode(self.sk.to_bytes()),
            name_hex: hex::encode(self.name),
            nv_public_hex: hex::encode(&self.nv_public),
            counter: self.counter,
            chain_handle: self.chain_handle,
            chain_policy_hex: self.chain.as_ref().map(|c| hex::encode(c.policy())),
            chain_value_hex: self.chain.as_ref().and_then(|c| c.value()).map(hex::encode),
        };
        let tmp = self.path.with_extension("tmp");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut o = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            o.write_all(serde_json::to_string_pretty(&f)?.as_bytes())?;
            o.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
    fn ak_pk(&self) -> [u8; 65] {
        let mut pk = [0u8; 65];
        pk.copy_from_slice(self.sk.verifying_key().to_encoded_point(false).as_bytes());
        pk
    }
    fn sign(sk: &p256::ecdsa::SigningKey, attest: &[u8]) -> [u8; 64] {
        let d = signer_core::sha256(attest);
        let sig: p256::ecdsa::Signature = sk.sign_prehash(&d).expect("sign");
        let sig = sig.normalize_s().unwrap_or(sig);
        let mut s = [0u8; 64];
        s.copy_from_slice(&sig.to_bytes());
        s
    }
}

impl TpmTransport for SoftwareTpm {
    fn describe(&self) -> String {
        format!(
            "software:{}{}",
            self.path.display(),
            self.lie.as_ref().map(|l| format!(" (LYING: {l})")).unwrap_or_default()
        )
    }
    fn info(&mut self) -> Result<TpmInfo> {
        Ok(TpmInfo {
            ak_pk_hex: hex::encode(self.ak_pk()),
            nv_name_hex: hex::encode(self.name),
            nv_public_hex: hex::encode(&self.nv_public),
            counter: self.counter,
            transport: self.describe(),
            chain_handle: self.chain_handle,
            chain_name_hex: self.chain.as_ref().map(|c| hex::encode(c.name())),
        })
    }
    fn chain_handle(&self) -> Option<u32> {
        self.chain_handle
    }
    fn chain_session(&mut self) -> Result<[u8; 32]> {
        use rand::RngCore;
        if self.chain_handle.is_none() {
            return Err(anyhow!("this software TPM file has no chain index"));
        }
        let mut nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        self.session = Some(nonce);
        Ok(nonce)
    }
    fn chain_define(&mut self, k_pk: &[u8; 65]) -> Result<()> {
        let handle = self.chain_handle.ok_or_else(|| anyhow!("this software TPM file has no chain index"))?;
        if self.chain.is_some() {
            return Err(anyhow!(
                "REFUSED: the chain index 0x{handle:08x} is already defined — never undefined for you"
            ));
        }
        let policy = crate::tpm_chain::policy_signed_digest(&crate::tpm_chain::key_name(k_pk)?);
        self.chain = Some(crate::tpm_chain::ChainIndex::define(handle, policy));
        self.save()
    }
    fn chain_extend(&mut self, auth: &signer_core::proto::ChainAuth) -> Result<()> {
        let nonce = self.session.ok_or_else(|| anyhow!("no policy session (TPM_RC_VALUE)"))?;
        let chain = self.chain.as_mut().ok_or_else(|| anyhow!("the chain index is not defined (TPM_RC_HANDLE)"))?;
        chain.extend_in(&nonce, &auth.k_pk, &auth.sig, &auth.r)?;
        self.session = None;
        self.save()
    }
    fn certify(&mut self, nonce: &[u8; 32]) -> Result<TpmProof> {
        let signer_name = [0u8; NV_NAME_LEN];
        // the chain's attestation rides in the same deposit, over the same nonce — when the index is written (an
        // unwritten one cannot be attested: TPM_RC_NV_UNINITIALIZED)
        let chain = self.chain.as_ref().and_then(|c| c.value().map(|v| (c.name(), v))).map(|(name, mut v)| {
            if self.lie.as_deref() == Some("chain") {
                v[0] ^= 0xFF;
            }
            let attest = signer_core::tpm_attest::build_nv_attest_bytes(&signer_name, nonce, &name, &v);
            let sig = Self::sign(&self.sk, &attest);
            (attest, sig)
        });
        let (mut n, mut name, mut counter, mut sk) = (*nonce, self.name, self.counter, self.sk.clone());
        match self.lie.as_deref() {
            Some("stale") => counter = counter.saturating_sub(1),
            Some("nonce") => n[0] ^= 0xFF,
            Some("index") => name[5] ^= 0xFF,
            Some("sig") => sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng()),
            Some("parse") => {
                let attest = build_nv_attest(&signer_name, &n, &name, counter);
                let sig = Self::sign(&sk, &attest);
                return Ok(TpmProof { attest: attest[..attest.len().saturating_sub(3)].to_vec(), sig, chain });
            }
            _ => {}
        }
        let attest = build_nv_attest(&signer_name, &n, &name, counter);
        let sig = Self::sign(&sk, &attest);
        Ok(TpmProof { attest, sig, chain })
    }
    fn increment(&mut self) -> Result<u64> {
        self.counter = self.counter.checked_add(1).ok_or_else(|| anyhow!("counter exhausted"))?;
        self.save()?;
        Ok(self.counter)
    }
}

// ---------------------------------------------------------------------------------------------
// remote agent (dev bench: the owner's laptop TPM behind `tee-tpm-agent`, reached over a tunnel)

/// A minimal HTTP/1.1 client over `std::net` (no async, no extra crate): the agent speaks three
/// routes — `GET /info`, `POST /certify` `{"nonce_hex"}`, `POST /increment`.
pub struct RemoteTpm {
    host: String,
    port: u16,
    base_path: String,
    /// #17: the whole exchange — connect, write, read to the end — must finish within this; the
    /// transport runs under the daemon's mutex inside every Fresh op.
    deadline: Duration,
}

/// The most a remote agent may answer: a certify is a few hundred bytes, an info a few lines (#17).
const REMOTE_MAX_RESPONSE: usize = 1 << 20;

#[derive(Deserialize)]
struct CertifyOut {
    attest_hex: String,
    sig_hex: String,
}

#[derive(Deserialize)]
struct IncrementOut {
    counter: u64,
}

impl RemoteTpm {
    pub fn new(url: &str) -> Result<Self> {
        let rest =
            url.strip_prefix("http://").ok_or_else(|| anyhow!("remote tpm: http:// only (loopback or a tunnel)"))?;
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_end_matches('/').to_string()),
            None => (rest, String::new()),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().context("remote tpm port")?),
            None => (hostport.to_string(), 80),
        };
        Ok(RemoteTpm { host, port, base_path: path, deadline: Duration::from_secs(20) })
    }
    fn request(&self, method: &str, path: &str, body: Option<&str>) -> Result<String> {
        use std::net::ToSocketAddrs;
        let started = std::time::Instant::now();
        let addr = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .context("remote tpm: resolve")?
            .next()
            .ok_or_else(|| anyhow!("remote tpm: no address for {}", self.host))?;
        let mut s = TcpStream::connect_timeout(&addr, self.deadline.min(Duration::from_secs(5)))
            .context("remote tpm: connect")?;
        s.set_write_timeout(Some(self.deadline))?;
        let body = body.unwrap_or("");
        let req = format!(
            "{method} {}{path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.base_path,
            self.host,
            body.len()
        );
        s.write_all(req.as_bytes())?;
        // the answer under the one deadline for the whole read, capped in size: an agent that dribbles a
        // byte every few seconds, or never closes, cannot hold the daemon (#17)
        let mut resp = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let left = self.deadline.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(anyhow!("remote tpm: no complete answer within {} s", self.deadline.as_secs()));
            }
            s.set_read_timeout(Some(left))?;
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    resp.extend_from_slice(&buf[..n]);
                    if resp.len() > REMOTE_MAX_RESPONSE {
                        return Err(anyhow!("remote tpm: answer above {REMOTE_MAX_RESPONSE} bytes"));
                    }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    return Err(anyhow!("remote tpm: no complete answer within {} s", self.deadline.as_secs()));
                }
                Err(e) => return Err(e).context("remote tpm: read"),
            }
        }
        let text = String::from_utf8_lossy(&resp);
        let (head, b) = text.split_once("\r\n\r\n").ok_or_else(|| anyhow!("remote tpm: malformed response"))?;
        let status = head.lines().next().unwrap_or("");
        if !status.contains(" 200") {
            return Err(anyhow!("remote tpm: {status}: {}", b.trim()));
        }
        Ok(b.to_string())
    }
}

impl TpmTransport for RemoteTpm {
    fn describe(&self) -> String {
        format!("remote:http://{}:{}{}", self.host, self.port, self.base_path)
    }
    fn info(&mut self) -> Result<TpmInfo> {
        let b = self.request("GET", "/info", None)?;
        let mut i: TpmInfo = serde_json::from_str(&b).context("remote tpm: info json")?;
        i.transport = self.describe();
        Ok(i)
    }
    fn certify(&mut self, nonce: &[u8; 32]) -> Result<TpmProof> {
        let b = self.request("POST", "/certify", Some(&format!("{{\"nonce_hex\":\"{}\"}}", hex::encode(nonce))))?;
        let o: CertifyOut = serde_json::from_str(&b).context("remote tpm: certify json")?;
        let sig_v = hex::decode(&o.sig_hex)?;
        let sig = <[u8; 64]>::try_from(sig_v.as_slice()).map_err(|_| anyhow!("remote tpm: sig length"))?;
        Ok(TpmProof { attest: hex::decode(&o.attest_hex)?, sig, chain: None })
    }
    fn increment(&mut self) -> Result<u64> {
        let b = self.request("POST", "/increment", Some("{}"))?;
        let o: IncrementOut = serde_json::from_str(&b).context("remote tpm: increment json")?;
        Ok(o.counter)
    }
}

#[cfg(test)]
mod remote_tests {
    //! #17: the remote transport under a deadline and a size cap, against loopback agents that misbehave.
    use super::*;
    use std::io::{BufRead, BufReader};

    /// One connection: the request's header block is read, then `answer` owns the socket.
    fn agent(answer: impl FnOnce(TcpStream) + Send + 'static) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut rd = BufReader::new(s.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if rd.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            answer(s);
        });
        url
    }

    fn remote(url: &str, deadline: Duration) -> RemoteTpm {
        let mut r = RemoteTpm::new(url).unwrap();
        r.deadline = deadline;
        r
    }

    #[test]
    fn a_prompt_answer_is_read() {
        let url = agent(|mut s| {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"counter\":7}");
        });
        assert_eq!(remote(&url, Duration::from_secs(5)).request("GET", "/info", None).unwrap(), "{\"counter\":7}");
    }

    #[test]
    fn a_dribbling_agent_is_cut_at_the_deadline() {
        let url = agent(|mut s| {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n");
            // a byte every 100 ms, forever: each read succeeds, the answer never completes
            while s.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let started = std::time::Instant::now();
        let e = remote(&url, Duration::from_secs(1)).request("POST", "/certify", Some("{}")).unwrap_err();
        assert!(e.to_string().contains("within 1 s"), "{e:#}");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn an_oversized_answer_is_refused() {
        let url = agent(|mut s| {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            let chunk = vec![b'x'; 1 << 16];
            for _ in 0..40 {
                if s.write_all(&chunk).is_err() {
                    break;
                }
            }
        });
        let e = remote(&url, Duration::from_secs(10)).request("GET", "/info", None).unwrap_err();
        assert!(e.to_string().contains("above"), "{e:#}");
    }
}
