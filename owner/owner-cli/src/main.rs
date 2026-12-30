//! owner-cli — the owner's side (`docs/DESIGN.md §6–7`). Runs on the owner's machine, never on
//! the BTCPay box. Holds or reaches the owner key, builds mandates from JSON into the canonical
//! bytes the enclave signs over, shows the diff against what is installed, signs, submits; runs
//! init and verifies the identity card and the recovery blob offline.
//!
//! Key backends in this build: an encrypted keyfile (scrypt N=2^18 + AES-256-GCM; the permitted
//! floor, owner decision D3), a TPM 2.0 persistent key (`tpm:<handle>`, REQ-r6 scenario 1) and a
//! YubiKey 5 PIV slot (`piv:<slot>[@<serial>]`, REQ-r6 scenario 2), the last two through TPM_sign's
//! `hw-signer`. The trait boundary is the same for all: a 32-byte digest in, low-s `(r, s)` out;
//! the enclave never learns which backend signed.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{anyhow, bail, Context, Result};
use bitcoin::bip32::Xpub;
use clap::{Parser, Subcommand};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use serde::{Deserialize, Serialize};
use signer_core::mandate::*;
use signer_core::proto::IdentityCard;
use signer_core::update::Message;
use zeroize::Zeroize;

mod monitor;
mod piv_attest;
mod psbt;
mod tpm_provenance;
mod withdrawn;

// ---------------------------------------------------------------- keys

#[derive(Serialize, Deserialize)]
struct KeyFile {
    version: u8,
    kdf: String,
    log_n: u8,
    r: u32,
    p: u32,
    salt_hex: String,
    nonce_hex: String,
    ct_hex: String,
    pubkey_hex: String,
    role: String,
    /// Owner-written reminder of WHERE the passphrase is kept (never what it is) — shown before the
    /// prompt. Optional; absent in files written before 2026-11-12.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

/// A hint may say where the passphrase is kept, never what it is: it must be non-empty, short, and must
/// not contain the passphrase (either direction, case-insensitive). The format of the passphrase is
/// not checkable here — the FAQ says why "4 digits" or "like the PIN" is a bad hint.
fn check_hint(hint: &str, pass: &str) -> Result<String> {
    let h = hint.trim();
    if h.is_empty() {
        bail!("empty hint");
    }
    if h.chars().count() > 200 {
        bail!("hint too long (200 characters max)");
    }
    let (hl, pl) = (h.to_lowercase(), pass.to_lowercase());
    if hl.contains(&pl) || pl.contains(&hl) {
        bail!("REFUSED: the hint contains the passphrase (or the passphrase contains the hint) — a hint says WHERE the passphrase is kept, never what it is");
    }
    Ok(h.to_string())
}

/// The owner's PIN hint from the wallet record (set with `key-hint --pin --set …`), shown before a
/// YubiKey PIN prompt. Set once at start-up when `--wallet-record` is given.
static PIN_HINT: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn passphrase(prompt: &str, confirm: bool) -> Result<String> {
    let a = match std::env::var("OWNER_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => {
            let a = rpassword::prompt_password(format!("{prompt}: "))?;
            if confirm {
                let b = rpassword::prompt_password("again: ")?;
                if a != b {
                    bail!("passphrases differ");
                }
            }
            a
        }
    };
    passphrase_floor(a, confirm)
}

/// Owner's rule (2026-11-10): a floor of 4 characters, not 8 — a passphrase the owner forgets or
/// sticks to the monitor protects nothing. A floor, not advice: a keyfile on removable media faces offline
/// guessing, and the FAQ asks for a long passphrase there (#134). Checked when a passphrase is SET (`setting`), not when it is used —
/// from the prompt and from `OWNER_PASSPHRASE` alike (#20: an empty variable in a script is not a
/// passphrase).
fn passphrase_floor(a: String, setting: bool) -> Result<String> {
    if setting && a.chars().count() < 4 {
        bail!("passphrase too short (4+)");
    }
    Ok(a)
}

/// Every HTTP client of the tool, with deadlines: a dead peer (the daemon behind a fallen tunnel, an
/// explorer, the node) is an error within half a minute, not a hung command (#23).
fn http() -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(30))
        .build()?)
}

/// An activity indicator for steps that take seconds (scrypt, Intel collateral, the explorer): a
/// spinner line on stderr while the work runs, cleared when it ends; a single plain line when stderr is
/// not a terminal (logs). Owner's ask, 2026-11-12: "a black screen is not a status".
struct Busy {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    width: usize,
}

fn busy(msg: &str) -> Busy {
    use std::io::{IsTerminal, Write};
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let width = msg.chars().count().saturating_add(4);
    if !std::io::stderr().is_terminal() {
        eprintln!("… {msg}");
        return Busy { stop, handle: None, width: 0 };
    }
    let (s2, m) = (stop.clone(), msg.to_string());
    let handle = std::thread::spawn(move || {
        let frames = ['|', '/', '-', '\\'];
        let mut i = 0usize;
        while !s2.load(std::sync::atomic::Ordering::Relaxed) {
            eprint!("\r{} {m} ", frames[i % 4]);
            let _ = std::io::stderr().flush();
            i = i.wrapping_add(1); // the spinner's frame counter: wraps by design
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    });
    Busy { stop, handle: Some(handle), width }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
            eprint!("\r{:width$}\r", "", width = self.width);
        }
    }
}

fn kdf(pass: &str, salt: &[u8], log_n: u8, r: u32, p: u32) -> Result<[u8; 32]> {
    let params = scrypt::Params::new(log_n, r, p, 32).map_err(|e| anyhow!("scrypt params: {e}"))?;
    let mut key = [0u8; 32];
    let _b = busy("deriving the key from the passphrase (scrypt N=2^18 — up to half a minute)");
    scrypt::scrypt(pass.as_bytes(), salt, &params, &mut key).map_err(|e| anyhow!("scrypt: {e}"))?;
    Ok(key)
}

fn keygen(path: &Path, role: &str, hint: Option<&str>) -> Result<[u8; 65]> {
    if path.exists() {
        bail!("{} exists; refusing to overwrite a key", path.display());
    }
    let sk = random_p256_key();
    let pass = passphrase(&format!("passphrase for the {role} key"), true)?;
    // The hint is written at creation, because the owner will not remember it either (owner, 2026-11-12):
    // without --hint, ask for it when a human is at the terminal (Enter = none). Non-interactive runs
    // (tests, OWNER_PASSPHRASE set) are not asked.
    let asked;
    let hint = match hint {
        Some(h) => Some(h),
        None if std::env::var("OWNER_PASSPHRASE").is_err() && std::io::IsTerminal::is_terminal(&std::io::stdin()) => {
            eprint!("hint for this key — where the passphrase is kept; stored in the key file and shown before every prompt (Enter = none): ");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            asked = line.trim().to_string();
            if asked.is_empty() {
                None
            } else {
                Some(asked.as_str())
            }
        }
        None => None,
    };
    let hint = hint.map(|h| check_hint(h, &pass)).transpose()?;
    write_keyfile(path, &sk, role, &pass, hint)
}

/// Encrypt a P-256 key under `pass` and write it as a NEW keyfile (never over an existing one): a fresh salt and
/// nonce, scrypt N = 2^18, AES-256-GCM. The body of `keygen`, and of `key-passphrase`.
fn write_keyfile(
    path: &Path,
    sk: &p256::ecdsa::SigningKey,
    role: &str,
    pass: &str,
    hint: Option<String>,
) -> Result<[u8; 65]> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use rand::RngCore;
    let pk = sk.verifying_key().to_sec1_point(false);
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let (log_n, r, p) = (18u8, 8u32, 1u32);
    let mut key = kdf(pass, &salt, log_n, r, p)?;
    let cipher = Aes256Gcm::new((&key).into());
    let mut scalar = sk.to_bytes();
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), scalar.as_slice()).map_err(|_| anyhow!("gcm"))?;
    scalar.zeroize();
    key.zeroize();
    let kf = KeyFile {
        version: 1,
        kdf: "scrypt".into(),
        log_n,
        r,
        p,
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        ct_hex: hex::encode(ct),
        pubkey_hex: hex::encode(pk.as_bytes()),
        role: role.into(),
        hint,
    };
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(path)?;
    // from here the file is ours: a write that stops half way (a full drive) must not leave an unusable file
    // behind that the next run with the same path would refuse to overwrite
    if let Err(e) =
        serde_json::to_writer_pretty(&f, &kf).map_err(anyhow::Error::from).and_then(|()| sync_file_and_dir(&f, path))
    {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e.context(format!("writing {} failed; the partial file was removed", path.display())));
    }
    let mut out = [0u8; 65];
    out.copy_from_slice(pk.as_bytes());
    Ok(out)
}

/// A keyfile lives on removable media that get pulled out: flush the file and its directory entry to the device
/// before anything says "done" (as `signerd` does for its sealed state). A read-back straight after a write can be
/// answered from memory, so it proves nothing about the drive without this.
fn sync_file_and_dir(f: &std::fs::File, path: &Path) -> Result<()> {
    f.sync_all()?;
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// The wallet record is read, changed and written whole, and since the monitor reads the status with it on every
/// pass, by more than one process (review of #143, point 4). This lock — on `<record>.lock`, beside it — is held
/// from the read to the write, so that one process does not write back what it read before the other's change.
fn lock_record(path: &Path) -> Result<std::fs::File> {
    let mut p = path.as_os_str().to_owned();
    p.push(".lock");
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&p)?;
    f.lock()?;
    Ok(f)
}

/// The record is never rewritten in place: it holds the recovery blob, and a write cut short by a full disk or a
/// stopped machine would leave it empty. A new file beside it, synced, then renamed over it.
fn write_record(path: &Path, w: &WalletRecord) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    // a record reached through a symbolic link: the file behind the link is the one replaced, not the link
    let path = &std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut t = path.as_os_str().to_owned();
    t.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(t);
    let done = (|| -> Result<()> {
        // owner-only, whatever the mode of the file it replaces: the record shows the wallet's addresses
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(serde_json::to_string_pretty(w)?.as_bytes())?;
        sync_file_and_dir(&f, &tmp)?;
        std::fs::rename(&tmp, path)?;
        sync_file_and_dir(&std::fs::File::open(path)?, path)
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// `key-passphrase` (issue #135): the SAME key in a NEW file under a NEW passphrase. The old file is opened with
/// the old passphrase and is not touched; the new file must not exist; the new passphrase may be
/// the old one (the owner's decision, 2026-12-27: a fresh file under the same passphrase is his to make); the new file is then opened with the new passphrase and its public key compared with the old file's. The old
/// hint is not carried over: it says where the OLD passphrase is kept. Old copies still open with the old
/// passphrase — the caller says so.
fn rekey_keyfile(old: &Path, old_pass: &str, new: &Path, new_pass: &str, hint: Option<&str>) -> Result<[u8; 65]> {
    if new.exists() {
        bail!("{} exists; refusing to overwrite a key", new.display());
    }
    let kf: KeyFile = serde_json::from_str(&std::fs::read_to_string(old)?)?;
    let new_pass = passphrase_floor(new_pass.to_string(), true)?;
    let hint = hint.map(|h| check_hint(h, &new_pass)).transpose()?;
    let opened = open_key_with(old, old_pass)?;
    let Signer::File(sk) = &opened.signer else { bail!("not a keyfile") };
    let pk = write_keyfile(new, sk, &kf.role, &new_pass, hint)?;
    // the check: the new file opens with the new passphrase and holds the same key. On ANY failure the new file
    // goes (it was created by this run), so a second run with the same --out is not refused over a bad file.
    let same = (|| -> Result<bool> {
        let check = open_key_with(new, &new_pass)?;
        Ok(check.pk == opened.pk && pk == opened.pk && pubkey_of(new)? == pubkey_of(old)?)
    })();
    if !matches!(same, Ok(true)) {
        let _ = std::fs::remove_file(new);
        bail!("check failed: the new file does not open as the same key; it was removed, the old file is untouched");
    }
    Ok(pk)
}

/// Where a P-256 owner/recovery/witness key lives. The enclave never learns which: the message
/// digest and the 64-byte signature are the same either way (REQ-r6 §2).
enum Signer {
    /// Encrypted keyfile (scrypt + AES-256-GCM), decrypted into memory for one command.
    File(p256::ecdsa::SigningKey),
    /// TPM 2.0 persistent key: the scalar never exists outside the TPM; `sign_digest` runs inside it.
    Tpm(hw_signer::tpm::TpmSigner),
    /// YubiKey 5 PIV slot: the key was generated on the device (`ykman piv keys generate`, PIN
    /// ALWAYS + touch ALWAYS); every signature is a PIN and a touch on the key (C-R6-3).
    Piv(hw_signer::yubikey_piv::YubiKeyPivSigner),
}

struct OpenKey {
    signer: Signer,
    pk: [u8; 65],
}

impl OpenKey {
    /// ECDSA over a 32-byte digest, low-s, `r ‖ s`.
    fn sign_digest(&self, d: &[u8; 32]) -> Result<[u8; 64]> {
        let mut out = [0u8; 64];
        match &self.signer {
            Signer::File(sk) => {
                let sig: p256::ecdsa::Signature = sk.sign_prehash(d)?;
                let sig = sig.normalize_s();
                out.copy_from_slice(&sig.to_bytes());
            }
            Signer::Tpm(t) => out = hw_sign(t, d, "TPM")?,
            Signer::Piv(y) => out = hw_sign(y, d, "YubiKey")?,
        }
        Ok(out)
    }
    /// The raw scalar — only a keyfile has one (the recovery key's ECDH); a hardware key refuses.
    fn scalar(&self) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        match &self.signer {
            Signer::File(sk) => {
                let mut b = zeroize::Zeroizing::new([0u8; 32]);
                b.copy_from_slice(&sk.to_bytes());
                Ok(b)
            }
            Signer::Tpm(_) | Signer::Piv(_) => bail!("this key lives in hardware; the recovery key must be an (offline) keyfile because opening the recovery blob needs ECDH"),
        }
    }
}

/// One signature on a hardware backend: low-s normalised by `hw-signer` (the same function for the
/// TPM and the YubiKey), then `r ‖ s` — the format the enclave verifies, whatever signed.
fn hw_sign(s: &impl hw_signer::HardwareSigner, d: &[u8; 32], what: &str) -> Result<[u8; 64]> {
    let sig = hw_signer::normalize_low_s(s.sign_digest(d).map_err(|e| anyhow!("{what} sign: {e}"))?);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&sig.r);
    out[32..].copy_from_slice(&sig.s);
    Ok(out)
}

/// `tpm:0x81000100` → the persistent handle; anything else is a keyfile path.
fn tpm_handle(locator: &str) -> Option<Result<u32>> {
    let h = locator.strip_prefix("tpm:")?;
    Some(u32::from_str_radix(h.trim_start_matches("0x"), 16).map_err(|_| anyhow!("TPM handle: hex like 0x81000100")))
}

/// `piv:9a` or `piv:9a@12345678` → the PIV slot and, when given, the YubiKey's serial number.
fn piv_locator(locator: &str) -> Option<Result<(hw_signer::yubikey_piv::PivSlot, Option<u32>)>> {
    let rest = locator.strip_prefix("piv:")?;
    let (slot, serial) = match rest.split_once('@') {
        Some((s, n)) => (s, Some(n)),
        None => (rest, None),
    };
    Some((|| {
        let slot: hw_signer::yubikey_piv::PivSlot =
            slot.parse().map_err(|e| anyhow!("PIV slot {slot:?}: {e} (9a, 9c, 9d, 9e or 82..95)"))?;
        let serial = serial
            .map(|n| n.parse::<u32>().map_err(|_| anyhow!("YubiKey serial {n:?}: decimal, as `ykman info` prints it")))
            .transpose()?;
        Ok((slot, serial))
    })())
}

/// Open an owner-role key in a YubiKey PIV slot. Refuses any slot whose metadata does not say
/// PIN ALWAYS and touch ALWAYS: an owner signature is a PIN and a touch on the key, every time;
/// a CACHED touch would let malware on this machine piggyback on one touch. With `for_signing`
/// the PIN is prompted at the first signature (never stored, never taken from the environment);
/// without, the key can show its public key and nothing else.
fn open_piv(
    slot: hw_signer::yubikey_piv::PivSlot,
    serial: Option<u32>,
    for_signing: bool,
) -> Result<hw_signer::yubikey_piv::YubiKeyPivSigner> {
    use hw_signer::yubikey_piv::{slot_name, YubiKeyPivSigner};
    let y = YubiKeyPivSigner::open(serial, slot)
        .map_err(|e| anyhow!("YubiKey open piv:{}: {e} (is pcscd running? is the key plugged in?)", slot_name(slot)))?;
    let name = format!("piv:{}@{}", slot_name(slot), y.serial());
    owner_slot_policy_ok(&name, y.pin_policy(), y.touch_policy())?;
    let y = y.with_touch_notice(move || eprintln!("touch the YubiKey to sign ({name})…"));
    if !for_signing {
        return Ok(y);
    }
    let prompt = format!("PIN for the YubiKey PIV slot {} (serial {})", slot_name(slot), y.serial());
    Ok(y.with_pin_provider(move || piv_pin(&prompt).map_err(|e| hw_signer::SignerError::Key(format!("PIN: {e}")))))
}

/// The owner role accepts exactly PIN ALWAYS + touch ALWAYS (the auditor's ship-condition on C-R6-3):
/// `Once` would let one PIN cover a whole card session, `Cached` lets one touch cover 15 s of
/// signatures, `Never` removes the human from the loop. `Default` is refused too: what it means
/// depends on the slot, and an owner key is generated with explicit policies.
fn owner_slot_policy_ok(
    name: &str,
    pin: hw_signer::yubikey_piv::PivPinPolicy,
    touch: hw_signer::yubikey_piv::PivTouchPolicy,
) -> Result<()> {
    use hw_signer::yubikey_piv::{PivPinPolicy, PivTouchPolicy};
    if matches!(pin, PivPinPolicy::Always) && matches!(touch, PivTouchPolicy::Always) {
        return Ok(());
    }
    bail!(
        "REFUSED: {name} has PIN policy {pin:?} and touch policy {touch:?}; an owner key must be PIN ALWAYS + touch ALWAYS \
         (`ykman piv keys generate -a ECCP256 --pin-policy ALWAYS --touch-policy ALWAYS <slot>`; C-R6-3)"
    )
}

/// The PIV PIN, typed at the signature. Unlike `passphrase()` it is never read from the
/// environment and has no local length rule (the applet's is 6–8 characters); it lives only in
/// the backend's zeroized memory for this one command (C-R6-3).
fn piv_pin(prompt: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    if let Some(h) = PIN_HINT.get() {
        eprintln!("hint for the PIN: {h}");
    }
    let pin = zeroize::Zeroizing::new(rpassword::prompt_password(format!("{prompt}: "))?);
    if pin.is_empty() {
        bail!("empty PIN");
    }
    Ok(zeroize::Zeroizing::new(pin.as_bytes().to_vec()))
}

/// Open a key by locator: a keyfile path, `tpm:<handle>` (the authValue is the passphrase typed
/// at use, as with a keyfile; it is never stored) or `piv:<slot>[@<serial>]` (PIN typed at the
/// signature, touch on the key).
fn open_locator(locator: &str) -> Result<OpenKey> {
    if let Some(h) = tpm_handle(locator) {
        let handle = h?;
        let pass = passphrase(&format!("authValue for the TPM key at {locator}"), false)?;
        let t = hw_signer::tpm::TpmSigner::open_persistent_protected(handle, pass.as_bytes())
            .map_err(|e| anyhow!("TPM open {locator}: {e}"))?;
        let pk = tpm_pk(&t)?;
        return Ok(OpenKey { signer: Signer::Tpm(t), pk });
    }
    if let Some(p) = piv_locator(locator) {
        let (slot, serial) = p?;
        let y = open_piv(slot, serial, true)?;
        let pk = hw_pk(&y, "YubiKey")?;
        return Ok(OpenKey { signer: Signer::Piv(y), pk });
    }
    open_key(Path::new(locator))
}

fn tpm_pk(t: &hw_signer::tpm::TpmSigner) -> Result<[u8; 65]> {
    hw_pk(t, "TPM")
}

/// The backend's P-256 point as the uncompressed 65-byte key every owner-cli command prints and sends.
fn hw_pk(s: &impl hw_signer::HardwareSigner, what: &str) -> Result<[u8; 65]> {
    let p = s.public_key().map_err(|e| anyhow!("{what} public key: {e}"))?;
    let mut pk = [0u8; 65];
    pk[0] = 4;
    pk[1..33].copy_from_slice(&p.x);
    pk[33..].copy_from_slice(&p.y);
    Ok(pk)
}

/// The slot's attestation certificate and the device's f9 certificate, both DER. No PIN.
fn piv_certs(y: &hw_signer::yubikey_piv::YubiKeyPivSigner) -> Result<(Vec<u8>, Vec<u8>)> {
    use der::Encode as _;
    let slot_der = y.attestation().map_err(|e| anyhow!("slot attestation: {e}"))?;
    let mut yk = yubikey::YubiKey::open_by_serial(yubikey::Serial(y.serial()))
        .map_err(|e| anyhow!("YubiKey {}: {e}", y.serial()))?;
    let c = yubikey::certificate::Certificate::read(&mut yk, hw_signer::yubikey_piv::PivSlot::Attestation)
        .map_err(|e| anyhow!("read f9 certificate: {e}"))?;
    Ok((slot_der, c.cert.to_der()?))
}

/// The public key a locator names, for SETTING the owner (`init`, `rotate-owner`, `recover`).
/// This is the one place a raw hex key is NOT accepted, so that a PIV slot cannot become the
/// owner without its attestation (the auditor's hardening on C-R6-3): slot metadata can say
/// ALWAYS/ALWAYS for an imported key too; only a verified attestation proves the key was
/// generated on the device. `piv:` runs `owner_slot_policy_ok` and `piv_attest::verify` and
/// refuses on any failure; `tpm:` reads the persistent key; a path reads the keyfile's public key.
fn owner_pk_of_locator(locator: &str) -> Result<([u8; 65], String)> {
    if let Some(h) = tpm_handle(locator) {
        let t = hw_signer::tpm::TpmSigner::open_persistent(h?).map_err(|e| anyhow!("TPM open {locator}: {e}"))?;
        return Ok((tpm_pk(&t)?, locator.to_string()));
    }
    if let Some(p) = piv_locator(locator) {
        let (slot, serial) = p?;
        let y = open_piv(slot, serial, false)?;
        let pk = hw_pk(&y, "YubiKey")?;
        let (slot_der, f9_der) = piv_certs(&y)?;
        let a = piv_attest::verify(&slot_der, &f9_der, y.serial(), &pk)
            .map_err(|e| anyhow!("{locator} cannot become the owner: {e}"))?;
        eprintln!(
            "ATTESTED: {locator} generated on YubiKey {} (firmware {}), PIN {} / touch {}, chain to {}",
            a.serial,
            a.firmware,
            a.pin_policy,
            a.touch_policy,
            a.chain.last().cloned().unwrap_or_default()
        );
        return Ok((
            pk,
            format!("piv:{}@{} (attested, firmware {})", hw_signer::yubikey_piv::slot_name(slot), a.serial, a.firmware),
        ));
    }
    Ok((pubkey_of(Path::new(locator))?, locator.to_string()))
}

/// Is `handle` already a persistent object in this TPM? (C-R6-2: `keygen` never evicts another
/// project's key — the same co-tenancy rule as on the SGX nodes.)
fn tpm_handle_in_use(handle: u32) -> Result<bool> {
    use std::str::FromStr as _;
    use tss_esapi::constants::CapabilityType;
    use tss_esapi::structures::CapabilityData;
    use tss_esapi::tcti_ldr::TctiNameConf;
    let tcti = TctiNameConf::from_environment_variable()
        .or_else(|_| TctiNameConf::from_str("device:/dev/tpmrm0"))
        .map_err(|e| anyhow!("TPM TCTI: {e}"))?;
    let mut ctx = tss_esapi::Context::new(tcti).map_err(|e| anyhow!("TPM context: {e}"))?;
    let mut from = 0x8100_0000u32;
    loop {
        let (data, more) =
            ctx.get_capability(CapabilityType::Handles, from, 64).map_err(|e| anyhow!("TPM capability: {e}"))?;
        let CapabilityData::Handles(list) = data else { return Ok(false) };
        let handles: Vec<u32> = list.into_inner().into_iter().map(u32::from).collect();
        if handles.contains(&handle) {
            return Ok(true);
        }
        match (more, handles.last()) {
            (true, Some(last)) if *last < 0x81FF_FFFF => from = last.saturating_add(1),
            _ => return Ok(false),
        }
    }
}

/// Create a P-256 key inside the TPM under the SRK, protected by an authValue, and persist it.
/// Refuses an occupied handle before anything is created (C-R6-2).
fn keygen_tpm(handle: u32, role: &str) -> Result<[u8; 65]> {
    if !(0x8100_0000..=0x81FF_FFFF).contains(&handle) {
        bail!("TPM handle 0x{handle:08x} is not in the persistent range 0x81000000–0x81FFFFFF");
    }
    if tpm_handle_in_use(handle)? {
        bail!("REFUSED: TPM persistent handle 0x{handle:08x} is already in use by another key; never evicted — pick a free one with --handle (tpm2_getcap handles-persistent)");
    }
    let pass =
        passphrase(&format!("authValue for the {role} key in the TPM (typed at every use, never stored)"), true)?;
    let mut t = hw_signer::tpm::TpmSigner::create_protected_under(hw_signer::tpm::DEFAULT_PARENT, pass.as_bytes())
        .map_err(|e| anyhow!("TPM create: {e}"))?;
    t.persist(handle)
        .map_err(|e| anyhow!("TPM persist at 0x{handle:08x}: {e} (handle in use? pick another with --handle)"))?;
    tpm_pk(&t)
}

impl Drop for OpenKey {
    fn drop(&mut self) {
        // SigningKey zeroizes on drop (p256's own Drop; nothing to do here)
    }
}

/// The keyfile's KDF parameters, bounded both ways (#19): below N = 2^18 the file is weaker than the
/// tool writes; above `log_n` 20, `r` 8 or `p` 4 the derivation would ask for more than 1 GiB — an
/// allocation failure is an abort, not an error — so a crafted file is refused before scrypt sees it.
/// `keygen` writes (18, 8, 1).
fn check_keyfile_params(kf: &KeyFile) -> Result<()> {
    if kf.version != 1 || kf.kdf != "scrypt" || kf.log_n < 18 {
        bail!("keyfile: unsupported or below the required strength (scrypt N ≥ 2^18)");
    }
    if kf.log_n > 20 || kf.r == 0 || kf.r > 8 || kf.p == 0 || kf.p > 4 {
        bail!(
            "keyfile: scrypt parameters out of range (log_n {} r {} p {}; accepted: log_n 18–20, r 1–8, p 1–4)",
            kf.log_n,
            kf.r,
            kf.p
        );
    }
    Ok(())
}

fn open_key(path: &Path) -> Result<OpenKey> {
    let kf: KeyFile = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    check_keyfile_params(&kf)?;
    if let (Some(h), Err(_)) = (kf.hint.as_deref(), std::env::var("OWNER_PASSPHRASE")) {
        eprintln!("hint for the {} key: {h}", kf.role);
    }
    let pass = passphrase(&format!("passphrase for the {} key", kf.role), false)?;
    open_key_with(path, &pass)
}

/// Decrypt a keyfile with a given passphrase (the body of `open_key`, also used by `key-hint --set`).
fn open_key_with(path: &Path, pass: &str) -> Result<OpenKey> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    let kf: KeyFile = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    check_keyfile_params(&kf)?;
    let mut key = kdf(pass, &hex::decode(&kf.salt_hex)?, kf.log_n, kf.r, kf.p)?;
    let cipher = Aes256Gcm::new((&key).into());
    let pt = cipher
        .decrypt(Nonce::from_slice(&hex::decode(&kf.nonce_hex)?), hex::decode(&kf.ct_hex)?.as_slice())
        .map_err(|_| anyhow!("wrong passphrase or corrupted keyfile"))?;
    key.zeroize();
    let sk = p256::ecdsa::SigningKey::from_slice(&pt).map_err(|_| anyhow!("scalar"))?;
    let pk_bytes = sk.verifying_key().to_sec1_point(false);
    let mut pk = [0u8; 65];
    pk.copy_from_slice(pk_bytes.as_bytes());
    if hex::encode(pk) != kf.pubkey_hex {
        bail!("keyfile public key does not match its secret");
    }
    Ok(OpenKey { signer: Signer::File(sk), pk })
}

fn pubkey_of(path: &Path) -> Result<[u8; 65]> {
    let kf: KeyFile = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let v = hex::decode(&kf.pubkey_hex)?;
    <[u8; 65]>::try_from(v.as_slice()).map_err(|_| anyhow!("pubkey length"))
}

fn sign_message(key: &OpenKey, msg: &mut Message) -> Result<()> {
    let d = msg.digest();
    let s = key.sign_digest(&d)?;
    match msg {
        Message::PolicyUpdate { sig, .. }
        | Message::Cancel { sig, .. }
        | Message::Unfreeze { sig, .. }
        | Message::Rearm { sig, .. }
        | Message::RotateOwner { sig, .. }
        | Message::Recover { sig, .. }
        | Message::Arm { sig, .. }
        | Message::Anchor { sig, .. }
        | Message::WitnessToken { sig, .. } => *sig = s,
    }
    Ok(())
}

// ---------------------------------------------------------------- mandate JSON

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MandateJson {
    version: u16,
    network: String,
    wallet: WalletJson,
    destinations: DestinationsJson,
    limits: LimitsJson,
    rules: RulesJson,
    #[serde(default)]
    chain: Option<ChainJson>,
    freshness: FreshnessJson,
    validity: ValidityJson,
    timelock_blocks: u32,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WalletJson {
    fingerprint: String,
    account: String,
    script_types: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DestinationsJson {
    trusted: Vec<TrustedJson>,
    /// Version 1: the allowance to any address. Version 2: absent, or 0/0 (the class does not exist there).
    #[serde(default)]
    unlisted: CapsJson,
    /// Version 2 (REQ-r20): a received coin may go back to the script that paid it, within these caps. Absent =
    /// the class is off.
    #[serde(default, rename = "return", skip_serializing_if = "Option::is_none")]
    ret: Option<CapsJson>,
    /// Version 2 (REQ-r20): the sum the owner's vouchers may release in a window. Absent = the class is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    voucher: Option<VoucherCapJson>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct VoucherCapJson {
    max_per_window: u64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TrustedJson {
    label: String,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    descriptor: Option<String>,
    #[serde(default)]
    gap: Option<u32>,
    max_per_tx: u64,
    max_per_window: u64,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CapsJson {
    max_per_tx: u64,
    max_per_window: u64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LimitsJson {
    max_per_tx: u64,
    window: WindowJson,
    max_fee_abs: u64,
    max_fee_rate: u64,
    #[serde(default)]
    max_fee_per_window: Option<u64>,
    max_inputs: u32,
    max_outputs: u32,
    own_index_gap: u32,
    max_reorg: u32,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WindowJson {
    blocks: u32,
    max_outflow: u64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RulesJson {
    sighash: String,
    payjoin: String,
    op_return: String,
    rbf: bool,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ChainJson {
    checkpoint: CheckpointJson,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CheckpointJson {
    hash: String,
    height: u32,
    time: u32,
    bits: String,
    period_start_time: u32,
    period_bits: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FreshnessJson {
    required: bool,
    #[serde(default)]
    witness_pub_key: Option<String>,
    max_tip_lag: u32,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ValidityJson {
    not_after_height: u32,
}

fn network_of(s: &str) -> Result<Network> {
    Ok(match s {
        "mainnet" => Network::Mainnet,
        "testnet4" => Network::Testnet4,
        "signet" => Network::Signet,
        "regtest" => Network::Regtest,
        _ => bail!("network: {s}"),
    })
}

fn bits_of(s: &str) -> Result<u32> {
    Ok(u32::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

/// A JSON number that must fit a u32 (a height, a block time): missing, negative, fractional or above
/// `u32::MAX` is refused by name — never silently 0, never truncated (rule 9; #18).
fn json_u32(v: &serde_json::Value, what: &str) -> Result<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| anyhow!("{what}: not a u32: {v}"))
}

/// A JSON number that must be a u64 (the daemon's nonce): missing, negative or fractional is refused by
/// name — never read as 0 (the auditor's observation on PR B of REQ-ext1).
fn json_u64(v: &serde_json::Value, what: &str) -> Result<u64> {
    v.as_u64().ok_or_else(|| anyhow!("{what}: not a u64: {v}"))
}

/// A bitcoind amount in BTC (a JSON float) to satoshi through `Amount::from_btc` — the rounding the node
/// itself uses; a malformed or negative amount is an error, never 0 (rule 9).
fn btc_sat(v: &serde_json::Value) -> Result<u64> {
    let btc = v.as_f64().ok_or_else(|| anyhow!("amount: not a number: {v}"))?;
    Ok(bitcoin::Amount::from_btc(btc).map_err(|e| anyhow!("amount {btc}: {e}"))?.to_sat())
}

/// Whether a collateral URL names Intel's PCS (C-R5-2). The quote chain is verified to the pinned Intel root
/// whatever served the collateral; this check is about where the tool is willing to ask. Issue #23: the host
/// must END where Intel's does — the origin alone or the origin followed by a path — so a lookalike
/// (`…intel.com.example.net`) or a userinfo form (`…intel.com@example.net`) is refused.
fn pccs_is_intel_pcs(pccs: &str) -> bool {
    match pccs.strip_prefix("https://api.trustedservices.intel.com") {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// A counter from the (untrusted) status for DISPLAY: the number, or the words that it is absent — never 0
/// (issue #23; the anchor's own counter comes from the attested proof, C-R9-D).
fn counter_shown(v: &serde_json::Value) -> String {
    v.as_u64().map_or_else(|| "a value the status does not report".to_string(), |n| n.to_string())
}

/// The mandate's next nonce from the one the (untrusted) daemon reports: `+ 1`, refused at the end of
/// the range instead of wrapping to 0.
fn next_nonce(current: u64) -> Result<u64> {
    current.checked_add(1).ok_or_else(|| anyhow!("nonce {current} cannot advance: the nonce space is exhausted"))
}

/// The first height of the 2016-block retarget period `height` is in. `height % 2016 ≤ height`, so the
/// subtraction cannot underflow; the saturating form says so to the linter (rule 9).
fn period_start(height: u32) -> u32 {
    height.saturating_sub(height % 2016)
}

fn hash_of(s: &str) -> Result<[u8; 32]> {
    // display order (as RPC prints) → internal order
    let mut v = hex::decode(s)?;
    if v.len() != 32 {
        bail!("hash length");
    }
    v.reverse();
    Ok(<[u8; 32]>::try_from(v.as_slice()).unwrap())
}

/// What `address` says on stderr about the branch asked for: nothing for the change branch, a warning for the
/// receive branch (a coin there can be returned to the script that paid it, within the mandate's return caps).
fn address_branch_note(branch: u32) -> Option<&'static str> {
    match branch {
        1 => None,
        0 => Some(
            "!! receive branch: a coin paid to this address can go back to the address that paid it, within the \
             mandate's return caps. For your own money use the change branch (--branch 1, the default): if the wallet \
             you pay from has its key on the server, root could take such a coin back as a \"return\".",
        ),
        _ => Some(
            "!! the signer treats only branches 0 and 1 as the wallet's own: it will not spend a coin on this branch.",
        ),
    }
}

/// `wpkh([fp/84h/1h/0h]tpub.../<0;1>/*)` or `wpkh(tpub.../0/*)` → (xpub bytes, branches)
fn parse_descriptor(d: &str) -> Result<([u8; 78], Vec<u32>)> {
    let inner = d
        .strip_prefix("wpkh(")
        .and_then(|x| x.strip_suffix(')'))
        .ok_or_else(|| anyhow!("v1 accepts wpkh(KEY/branch/*) descriptors only"))?;
    let inner = inner.split_once('#').map(|(a, _)| a).unwrap_or(inner);
    let key_part = if let Some(rest) = inner.strip_prefix('[') {
        rest.split_once(']').map(|(_, k)| k).ok_or_else(|| anyhow!("origin"))?
    } else {
        inner
    };
    let (xpub_s, path) = key_part.split_once('/').ok_or_else(|| anyhow!("descriptor needs /branch/*"))?;
    let xpub = Xpub::from_str(xpub_s).map_err(|e| anyhow!("xpub: {e}"))?;
    let branches: Vec<u32> = match path {
        "0/*" => vec![0],
        "1/*" => vec![1],
        "<0;1>/*" | "<1;0>/*" => vec![0, 1],
        other => bail!("descriptor path {other}: v1 accepts /0/*, /1/* or /<0;1>/*"),
    };
    Ok((xpub.encode(), branches))
}

/// The version 2 classes of a mandate JSON (REQ-r20). An absent `return` or `voucher` is the class switched off —
/// nothing is on unless the owner wrote it. Vouchers are signed by the owner key only: this tool writes no other
/// voucher key into a mandate.
fn payouts_of(j: &MandateJson) -> Result<Option<Payouts>> {
    let d = &j.destinations;
    if j.version != MANDATE_VERSION_2 {
        if d.ret.is_some() || d.voucher.is_some() {
            bail!("destinations.return and destinations.voucher need a version 2 mandate (\"version\": 2)");
        }
        return Ok(None);
    }
    if d.unlisted.max_per_tx != 0 || d.unlisted.max_per_window != 0 {
        bail!(
            "a version 2 mandate has no `unlisted` allowance: remove destinations.unlisted (or set it to 0/0) — \
             payments to addresses you did not list go by `return` or by a voucher you sign"
        );
    }
    Ok(Some(Payouts {
        ret: d.ret.as_ref().map_or(ClassCaps { max_per_tx: 0, max_per_window: 0 }, |c| ClassCaps {
            max_per_tx: c.max_per_tx,
            max_per_window: c.max_per_window,
        }),
        voucher_max_per_window: d.voucher.as_ref().map_or(0, |v| v.max_per_window),
        voucher_pk: None,
    }))
}

/// What the owner must read before signing a mandate that lets money leave to addresses not on the list
/// (REQ-r20 §3.3 and the addendum of 2026-12-22): one line per class that is on, in the order of how much it
/// gives away. Printed at `policy-build`, `policy-show` and `policy-sign`.
fn payout_lines(m: &Mandate) -> Vec<String> {
    let mut v = Vec::new();
    let u = &m.destinations.unlisted;
    if u.max_per_window > 0 && u.max_per_tx > 0 {
        v.push(format!(
            "!! unlisted: a compromised server can take up to {} sat per window ({} per transaction) to ANY address. \
             This is an allowance, not a protection. A version 2 mandate has none: it pays unknown addresses only as \
             a return or by a voucher you sign.",
            u.max_per_window, u.max_per_tx
        ));
    }
    // the fee is the other payment to nobody the owner named (RESP-r20, the addendum on §7): say what it can burn
    match m.limits.max_fee_per_window {
        Some(cap) => v.push(format!(
            "fees: a compromised server can burn up to {cap} sat per window in fees (to whoever mines, not to an \
             address it names)."
        )),
        None => v.push(format!(
            "!! fees: no cap per window (limits.maxFeePerWindow is not set) — a compromised server can burn up to \
             the whole window budget, {} sat per window, in fees.",
            m.limits.window_max_outflow
        )),
    }
    if let Some(p) = &m.destinations.payouts {
        if p.ret.max_per_window > 0 && p.ret.max_per_tx > 0 {
            v.push(format!(
                "!! return: a compromised server can make the wallet send back up to {} sat per window ({} per \
                 transaction). Each coin goes only to the address that paid it, so a customer's money goes back to \
                 the customer — but a coin YOU sent to a receive address from a wallet whose key is on the server \
                 goes back to that key. Keep your own money on the change branch (`owner-cli address`): a coin there \
                 is never returned.",
                p.ret.max_per_window, p.ret.max_per_tx
            ));
        } else {
            v.push("return: off (no coin goes back to its payer without a voucher)".to_string());
        }
        if p.voucher_max_per_window > 0 {
            v.push(format!(
                "voucher: up to {} sat per window, each payment only to an address and up to an amount you signed \
                 (`owner-cli voucher`). \"Used\" means the enclave SIGNED the payment, not that it confirmed: if the \
                 server reports a failure, look for the transaction before you sign a second voucher — both would pay.",
                p.voucher_max_per_window
            ));
            if p.voucher_pk.is_none() {
                v.push(format!(
                    "!! voucher: with this class on, your OWNER KEY pays. Whoever holds it and can reach the signer \
                     takes up to {} sat per window to any address, at once: a voucher does not wait the timelock and \
                     the recovery key cannot cancel it. If that thief is also root on the server, the cap does not \
                     hold: each restart of the signer on an old copy of its state, re-armed by an `anchor` the \
                     owner key signs, gives the cap again, up to the whole balance. With the class off, a stolen \
                     owner key can only submit a change that waits the timelock; that wait is counted in blocks the \
                     signer has seen, and a thief who is also root, or a signer that stood still that long, cuts it to \
                     nothing. If the owner key is stolen, what holds is `owner-cli recover` with the recovery key \
                     (at once; it voids what is pending) — a freeze does not: the owner key unfreezes.",
                    p.voucher_max_per_window
                ));
            }
        } else {
            v.push("voucher: off".to_string());
        }
        if let Some(pk) = &p.voucher_pk {
            v.push(format!(
                "!! vouchers are signed by ANOTHER key than the owner key: {} — whoever holds it releases the voucher cap",
                hex::encode(pk)
            ));
        }
    }
    v
}

/// The unsigned voucher for the wallet's enclave: the address must be on the wallet's network and its script must
/// fit a voucher; the amount is not zero.
fn voucher_for(
    w: &WalletRecord,
    to: &str,
    max_amount: u64,
    not_after: u32,
    nonce: [u8; signer_core::voucher::NONCE_LEN],
) -> Result<signer_core::voucher::Voucher> {
    let net = network_of(&w.network)?;
    let addr =
        bitcoin::Address::from_str(to)?.require_network(net.to_bitcoin()).map_err(|e| anyhow!("address {to}: {e}"))?;
    let script = addr.script_pubkey().to_bytes();
    if script.is_empty() || script.len() > signer_core::voucher::MAX_SCRIPT {
        bail!(
            "that address's script is {} bytes; a voucher carries at most {}",
            script.len(),
            signer_core::voucher::MAX_SCRIPT
        );
    }
    if max_amount == 0 {
        bail!("--max-amount 0: a voucher that pays nothing");
    }
    let enclave_id = <[u8; 32]>::try_from(hex::decode(&w.enclave_id)?.as_slice())
        .map_err(|_| anyhow!("the wallet record's enclave_id is not 32 bytes of hex"))?;
    Ok(signer_core::voucher::Voucher { enclave_id, script, max_amount, not_after, nonce, sig: [0; 64] })
}

/// A voucher is signed only by the key the wallet record names as the owner key.
fn voucher_key_is_the_records(pk: &[u8; 65], w: &WalletRecord) -> Result<()> {
    let ours = hex::encode(pk);
    if ours != w.owner_pk.to_lowercase() {
        bail!(
            "this key ({}…) is not the wallet record's owner key ({}): the enclave would refuse the voucher \
             (VOUCHER_SIG) — nothing is signed",
            &ours[..16],
            if w.owner_pk.is_empty() {
                "the record names none".to_string()
            } else {
                format!("{}…", w.owner_pk.get(..16).unwrap_or(&w.owner_pk))
            }
        );
    }
    Ok(())
}

/// The enclave's two height rules for a voucher (`core/src/judge.rs`: `VOUCHER_EXPIRED`, `VOUCHER_TOO_FAR`), applied
/// to the height a carried status shows, before the owner spends a PIN and a touch on a voucher that cannot pay.
fn voucher_height_fits(not_after: u32, best: u32) -> Result<()> {
    if best > not_after {
        bail!("VOUCHER_EXPIRED: --not-after {not_after} is below the signer's chain height {best} — the enclave would refuse the voucher; nothing is signed");
    }
    let top = best.saturating_add(signer_core::voucher::MAX_AHEAD);
    if not_after > top {
        bail!("VOUCHER_TOO_FAR: --not-after {not_after} is more than {} blocks above the signer's chain height {best} (the highest it accepts now is {top}); nothing is signed", signer_core::voucher::MAX_AHEAD);
    }
    Ok(())
}

/// The signer's chain height for the voucher check, from a carried status — only as the enclave attests it under
/// the identity key of the wallet record the voucher is signed for (review of #147: a height nobody signed would
/// let the server pick which end heights the tool refuses and which it lets through).
fn voucher_best_height(sd: &Signerd, w: &WalletRecord) -> Result<Option<u32>> {
    let st = status_for_monitor(sd, w, sd.get("/v1/status")?)?;
    Ok(st["best_height"].as_u64().and_then(|h| u32::try_from(h).ok()))
}

fn print_payout_lines(m: &Mandate) {
    for l in payout_lines(m) {
        println!("{l}");
    }
}

fn to_mandate(j: &MandateJson) -> Result<Mandate> {
    let network = network_of(&j.network)?;
    let bnet = network.to_bitcoin();
    let fp = hex::decode(&j.wallet.fingerprint)?;
    let fingerprint = <[u8; 4]>::try_from(fp.as_slice()).map_err(|_| anyhow!("fingerprint is 4 bytes hex"))?;
    let acc: Vec<u32> = j
        .wallet
        .account
        .split('/')
        .map(|p| p.trim_end_matches(['\'', 'h']).parse::<u32>().map_err(|e| anyhow!("account path: {e}")))
        .collect::<Result<_>>()?;
    if acc.len() != 3 {
        bail!("account path is purpose'/coin'/account'");
    }
    let script_types = j
        .wallet
        .script_types
        .iter()
        .map(|s| match s.as_str() {
            "p2wpkh" => Ok(ScriptType::P2wpkh),
            o => Err(anyhow!("scriptType {o}")),
        })
        .collect::<Result<_>>()?;
    let mut trusted = Vec::new();
    for t in &j.destinations.trusted {
        let matcher = match (&t.address, &t.descriptor) {
            (Some(a), None) => {
                let addr =
                    bitcoin::Address::from_str(a)?.require_network(bnet).map_err(|e| anyhow!("address {a}: {e}"))?;
                Matcher::Address { script_pubkey: addr.script_pubkey().to_bytes() }
            }
            (None, Some(d)) => {
                let (xpub, branches) = parse_descriptor(d)?;
                Matcher::Descriptor { xpub, branches, gap: t.gap.unwrap_or(20) }
            }
            _ => bail!("trusted '{}': exactly one of address / descriptor", t.label),
        };
        trusted.push(TrustedDest {
            label: t.label.clone(),
            matcher,
            max_per_tx: t.max_per_tx,
            max_per_window: t.max_per_window,
        });
    }
    let checkpoint = match &j.chain {
        Some(c) => Checkpoint {
            hash: hash_of(&c.checkpoint.hash)?,
            height: c.checkpoint.height,
            time: c.checkpoint.time,
            bits: bits_of(&c.checkpoint.bits)?,
            period_start_time: c.checkpoint.period_start_time,
            period_bits: bits_of(&c.checkpoint.period_bits)?,
        },
        None => bail!("chain.checkpoint missing: run `policy build --node-rpc …` to fill it from a node"),
    };
    let witness_pk = match &j.freshness.witness_pub_key {
        Some(h) => {
            Some(<[u8; 65]>::try_from(hex::decode(h)?.as_slice()).map_err(|_| anyhow!("witness key is 65 bytes hex"))?)
        }
        None => None,
    };
    let m = Mandate {
        version: j.version,
        network,
        wallet: WalletSpec {
            fingerprint,
            account: AccountPath { purpose: acc[0], coin: acc[1], account: acc[2] },
            script_types,
        },
        destinations: Destinations {
            trusted,
            unlisted: ClassCaps {
                max_per_tx: j.destinations.unlisted.max_per_tx,
                max_per_window: j.destinations.unlisted.max_per_window,
            },
            payouts: payouts_of(j)?,
        },
        limits: Limits {
            max_per_tx: j.limits.max_per_tx,
            window_blocks: j.limits.window.blocks,
            window_max_outflow: j.limits.window.max_outflow,
            max_fee_abs: j.limits.max_fee_abs,
            max_fee_rate: j.limits.max_fee_rate,
            max_fee_per_window: j.limits.max_fee_per_window,
            max_inputs: j.limits.max_inputs,
            max_outputs: j.limits.max_outputs,
            own_index_gap: j.limits.own_index_gap,
            max_reorg: j.limits.max_reorg,
        },
        rules: Rules {
            sighash: match j.rules.sighash.as_str() {
                "ALL" => SighashRule::All,
                o => bail!("sighash {o}"),
            },
            payjoin: match j.rules.payjoin.as_str() {
                "none" => PayjoinRule::None,
                "inflow-only" => PayjoinRule::InflowOnly,
                "outflow-allowed" => PayjoinRule::OutflowAllowed,
                o => bail!("payjoin {o}"),
            },
            op_return: match j.rules.op_return.as_str() {
                "none" => OpReturnRule::None,
                "zero-value" => OpReturnRule::ZeroValue,
                o => bail!("opReturn {o}"),
            },
            rbf: j.rules.rbf,
        },
        checkpoint,
        freshness: Freshness { required: j.freshness.required, witness_pk, max_tip_lag: j.freshness.max_tip_lag },
        not_after_height: j.validity.not_after_height,
        timelock_blocks: j.timelock_blocks,
    };
    m.validate().map_err(|e| anyhow!("mandate invalid: {e:?}"))?;
    Ok(m)
}

/// Human view of a canonical mandate, for `policy show` / `diff`.
fn describe(m: &Mandate) -> Vec<(String, String)> {
    let mut v = vec![
        // issue #23: the format version and the script types are shown too — what the owner signs is what they see
        ("version".into(), m.version.to_string()),
        ("network".into(), format!("{:?}", m.network)),
        ("wallet.fingerprint".into(), hex::encode(m.wallet.fingerprint)),
        ("wallet.scriptTypes".into(), format!("{:?}", m.wallet.script_types)),
        (
            "wallet.account".into(),
            format!("{}'/{}'/{}'", m.wallet.account.purpose, m.wallet.account.coin, m.wallet.account.account),
        ),
    ];
    for t in &m.destinations.trusted {
        let how = match &t.matcher {
            Matcher::Address { script_pubkey } => format!(
                "address {}",
                bitcoin::Address::from_script(bitcoin::Script::from_bytes(script_pubkey), m.network.to_bitcoin())
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| hex::encode(script_pubkey))
            ),
            Matcher::Descriptor { xpub, branches, gap } => format!(
                "descriptor {} branches {:?} gap {}",
                Xpub::decode(xpub).map(|x| x.to_string()).unwrap_or_default(),
                branches,
                gap
            ),
        };
        v.push((
            format!("trusted[{}]", t.label),
            format!("{how}; maxPerTx {} maxPerWindow {}", t.max_per_tx, t.max_per_window),
        ));
    }
    v.push((
        "trusted.scanCost".into(),
        match scan_cost(m) {
            None => "none (no descriptor entries)".into(),
            Some(c) => format!(
                "{} key derivations per classification ({}% of the enclave's cap of {}); a signing classifies twice",
                c.derivations,
                c.percent_of_cap(),
                c.cap
            ),
        },
    ));
    let l = &m.limits;
    v.extend([
        ("unlisted.maxPerTx".into(), m.destinations.unlisted.max_per_tx.to_string()),
        ("unlisted.maxPerWindow".into(), m.destinations.unlisted.max_per_window.to_string()),
    ]);
    if let Some(p) = &m.destinations.payouts {
        v.extend([
            ("return.maxPerTx".into(), p.ret.max_per_tx.to_string()),
            ("return.maxPerWindow".into(), p.ret.max_per_window.to_string()),
            ("voucher.maxPerWindow".into(), p.voucher_max_per_window.to_string()),
            ("voucher.key".into(), p.voucher_pk.map(hex::encode).unwrap_or_else(|| "the owner key".into())),
        ]);
    }
    v.extend([
        ("limits.maxPerTx".into(), l.max_per_tx.to_string()),
        ("limits.window".into(), format!("{} blocks, maxOutflow {}", l.window_blocks, l.window_max_outflow)),
        ("limits.maxFeeAbs".into(), l.max_fee_abs.to_string()),
        ("limits.maxFeeRate".into(), format!("{} sat/vB (lower-bound vsize)", l.max_fee_rate)),
        ("limits.maxFeePerWindow".into(), l.max_fee_per_window.map(|x| x.to_string()).unwrap_or_else(|| "none".into())),
        ("limits.maxInputs/maxOutputs".into(), format!("{}/{}", l.max_inputs, l.max_outputs)),
        ("limits.ownIndexGap".into(), l.own_index_gap.to_string()),
        ("limits.maxReorg".into(), l.max_reorg.to_string()),
        (
            "rules".into(),
            format!(
                "sighash {:?}, payjoin {:?}, opReturn {:?}, rbf {}",
                m.rules.sighash, m.rules.payjoin, m.rules.op_return, m.rules.rbf
            ),
        ),
        ("chain.checkpoint".into(), {
            let mut h = m.checkpoint.hash;
            h.reverse();
            format!(
                "{} @ {} (time {}, bits {:08x}, period start {} bits {:08x})",
                hex::encode(h),
                m.checkpoint.height,
                m.checkpoint.time,
                m.checkpoint.bits,
                m.checkpoint.period_start_time,
                m.checkpoint.period_bits
            )
        }),
        (
            "freshness".into(),
            format!(
                "required {}, maxTipLag {}, witness {}",
                m.freshness.required,
                m.freshness.max_tip_lag,
                m.freshness.witness_pk.map(hex::encode).unwrap_or_else(|| "none".into())
            ),
        ),
        ("validity.notAfterHeight".into(), m.not_after_height.to_string()),
        ("timelockBlocks".into(), m.timelock_blocks.to_string()),
        ("hash".into(), hex::encode(m.hash())),
    ]);
    v
}

/// C-R11-6: what the trusted list costs the enclave at every classification. Each `descriptor` entry
/// is `branches × gap` key derivations (REQ-r11 D: derived once per scan, compared against every
/// unmatched output); the enclave refuses past `DERIVATION_CAP` (`POLICY_TOO_EXPENSIVE`), and a
/// signing classifies twice — judge, then sign. Measured on the project's T2 node (Azure DCsv3,
/// 2026-11-25, `deploy/README.md`): at the cap a signing took 12.2 s with 2 outputs and 18.1 s with
/// 500, and the daemon answered nothing else meanwhile. `None` when the list has no descriptor entry
/// (an `address` entry costs nothing).
struct ScanCost {
    descriptor_entries: usize,
    derivations: u64,
    cap: u64,
}

fn scan_cost(m: &Mandate) -> Option<ScanCost> {
    let mut derivations: u64 = 0;
    let mut descriptor_entries: usize = 0;
    for t in &m.destinations.trusted {
        if let Matcher::Descriptor { branches, gap, .. } = &t.matcher {
            // a cost figure that only grows: saturation is the loudest warning, the fail-closed way round (rule 9)
            descriptor_entries = descriptor_entries.saturating_add(1);
            let per_entry = u64::try_from(branches.len()).unwrap_or(u64::MAX).saturating_mul(u64::from(*gap));
            derivations = derivations.saturating_add(per_entry);
        }
    }
    (descriptor_entries > 0).then_some(ScanCost {
        descriptor_entries,
        derivations,
        cap: u64::from(signer_core::wallet::DERIVATION_CAP),
    })
}

impl ScanCost {
    /// Whole percent of the cap, rounded down.
    fn percent_of_cap(&self) -> u64 {
        self.derivations.saturating_mul(100).checked_div(self.cap).unwrap_or(u64::MAX)
    }
    /// Tenths of a second per SIGNING, linear from the measured 12.2 s at the cap (two scans, 2 outputs).
    fn tenths_per_signing(&self) -> u64 {
        self.derivations.saturating_mul(122).checked_div(self.cap).unwrap_or(u64::MAX)
    }
    /// The loud lines printed at `policy-build`, `policy-show` and `policy-sign` (C-R11-6: fail-loud at
    /// install, not buried in a FAQ).
    fn lines(&self) -> Vec<String> {
        let t = self.tenths_per_signing();
        let est = if t < 1 {
            "under 0.1 s".to_string()
        } else {
            format!("about {}.{} s", t.checked_div(10).unwrap_or(u64::MAX), t.checked_rem(10).unwrap_or(0))
        };
        vec![
            format!(
                "!! trusted-list scan cost: {} descriptor entr{} = {} key derivations per classification ({}% of the enclave's cap of {}); a signing classifies TWICE (judge, then sign)",
                self.descriptor_entries,
                if self.descriptor_entries == 1 { "y" } else { "ies" },
                self.derivations,
                self.percent_of_cap(),
                self.cap
            ),
            format!(
                "!! {est} per signing on the project's T2 hardware (linear from the 2026-11-25 measurement: 12.2 s at the cap with 2 outputs, 18.1 s with 500 outputs) — while a signing runs the daemon answers nothing else, status included"
            ),
            "!! an `address` entry costs nothing; size `gap` and the list to what you need (docs/POLICY.md §3, FAQ \"How long does a signature take\")".to_string(),
        ]
    }
}

/// Print the C-R11-6 notice when the mandate carries descriptor entries; silent otherwise.
fn print_scan_cost(m: &Mandate) {
    if let Some(c) = scan_cost(m) {
        for l in c.lines() {
            println!("{l}");
        }
    }
}

// ---------------------------------------------------------------- node RPC (read-only subset)

struct Node {
    url: String,
    auth: String,
}

impl Node {
    fn new(url: &str, cookie: &Path) -> Result<Self> {
        let c = std::fs::read_to_string(cookie)?;
        let (u, p) = c.trim().split_once(':').ok_or_else(|| anyhow!("cookie"))?;
        use base64::Engine;
        Ok(Node { url: url.into(), auth: base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}")) })
    }
    fn rpc(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        let r: serde_json::Value = http()?
            .post(&self.url)
            .header("Authorization", format!("Basic {}", self.auth))
            .json(&serde_json::json!({"jsonrpc":"1.0","id":"owner-cli","method":method,"params":params}))
            .send()?
            .json()?;
        if !r["error"].is_null() {
            bail!("rpc {method}: {}", r["error"]);
        }
        Ok(r["result"].clone())
    }
    fn header(&self, height: u32) -> Result<serde_json::Value> {
        let h = self.rpc("getblockhash", serde_json::json!([height]))?;
        self.rpc("getblockheader", serde_json::json!([h.as_str().unwrap_or(""), true]))
    }
    fn checkpoint(&self, height: u32) -> Result<CheckpointJson> {
        let h = self.header(height)?;
        let p = self.header(period_start(height))?;
        Ok(CheckpointJson {
            hash: h["hash"].as_str().unwrap_or("").into(),
            height,
            time: json_u32(&h["time"], "block time")?,
            bits: h["bits"].as_str().unwrap_or("").into(),
            period_start_time: json_u32(&p["time"], "period start time")?,
            period_bits: p["bits"].as_str().unwrap_or("").into(),
        })
    }
}

// ---------------------------------------------------------------- signerd client

struct Signerd {
    url: String,
    token: String,
    /// The owner's wallet record on THIS machine (C-R7-5): every status read raises its
    /// `last_seen_seq`, so `arm` can tell a rolled-back enclave from the one the owner last saw.
    record: Option<PathBuf>,
    /// R8: a status file instead of the live daemon; `get("/v1/status")` returns it, nothing else is reachable.
    offline: Option<serde_json::Value>,
    /// R8: write signed messages here instead of posting them.
    out: Option<PathBuf>,
}

impl Signerd {
    fn get(&self, path: &str) -> Result<serde_json::Value> {
        let mut v: serde_json::Value = match &self.offline {
            Some(st) if path == "/v1/status" => st.clone(),
            Some(_) => bail!("no tunnel: {path} is not in the status file; this step needs the live daemon's answer carried as a file"),
            None => {
                let r = http()?.get(format!("{}{path}", self.url)).bearer_auth(&self.token).send()?;
                let status = r.status();
                let v: serde_json::Value = r.json()?;
                if !status.is_success() {
                    bail!("signerd {path}: {status} {v}");
                }
                v
            }
        };
        if path == "/v1/status" {
            match &self.record {
                Some(rec) => {
                    // REQ-r12 §2.8, R13 (F-2026-12-02-04): nothing from a status is shown, recorded or compared
                    // before the enclave's identity-key attestation over it verifies — and what is shown, recorded
                    // and compared is ONLY what was decoded from the attested bytes the daemon relayed; the JSON
                    // fields beside them are root's prose and are not read from here on
                    let w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(rec)?)
                        .with_context(|| format!("reading {}", rec.display()))?;
                    let attested = verify_status_attestation(&v, &w.identity_pk)?;
                    if let Err(e) = note_status(rec, &attested) {
                        eprintln!("warning: could not update the record {}: {e}", rec.display());
                    }
                    v = attested;
                }
                None => {
                    if v["initialised"].as_bool() == Some(true) {
                        eprintln!("UNVERIFIED STATUS: no --wallet-record given, so the enclave's attestation over this status cannot be checked — do not act on it");
                    }
                }
            }
            if v["auto_arm"].as_bool() == Some(true) {
                eprintln!("AUTO_ARM: this enclave was built WITHOUT the pause after a restart — rollback protection OFF; the loss bound against root is the hot-wallet float (REQ-r7 §2.6)");
            }
        }
        Ok(v)
    }
    fn post(&self, path: &str, body: serde_json::Value) -> Result<serde_json::Value> {
        if self.offline.is_some() {
            bail!("no tunnel: nothing is sent from this machine; use --out <file> and carry the file to the server ({path})");
        }
        let r = http()?.post(format!("{}{path}", self.url)).bearer_auth(&self.token).json(&body).send()?;
        let status = r.status();
        let v: serde_json::Value = r.json()?;
        if !status.is_success() {
            bail!("signerd {path}: {status} {v}");
        }
        Ok(v)
    }
    fn enclave_id(&self) -> Result<[u8; 32]> {
        let st = self.get("/v1/status")?;
        let pk = hex::decode(
            st["identity_pk"].as_str().ok_or_else(|| anyhow!("status has no identity_pk (not initialised?)"))?,
        )?;
        Ok(signer_core::sha256(&pk))
    }
    fn nonce(&self) -> Result<u64> {
        json_u64(&self.get("/v1/status")?["nonce"], "status nonce")
    }
    /// The nonce the next owner message must carry: the daemon's `+ 1`, refused at the end of the range.
    fn next_nonce(&self) -> Result<u64> {
        let n = next_nonce(self.nonce()?)?;
        // issue #23: the daemon's count is untrusted; the owner sees the nonce the message will carry (the enclave
        // refuses any other, so a lying daemon can only make the message fail, never move a different one)
        eprintln!("owner message nonce {n} (the daemon's current {} + 1)", n.saturating_sub(1));
        Ok(n)
    }
}

// ---------------------------------------------------------------- wallet record

#[derive(Serialize, Deserialize, Clone, Debug)]
struct AttestRecord {
    at_unix: u64,
    tier: String,
    tcb_status: String,
    advisory_ids: Vec<String>,
    accepted_exceptions: Vec<String>,
    collateral_source: String,
    verifier: String,
    quote_sha256: String,
}

/// Raise the record's three counts (`last_seen_seq`, `last_seen_ops`, `last_seen_nonce`) to an ATTESTED status's
/// — never lowered here (`arm`/`anchor --i-have-investigated` is the one place they are reset, logged in the
/// record) — and reconcile the expected policy in the safe directions only (REQ-r12 §2.4). The differences it
/// does not accept are reported again by `arm`/`anchor`, which refuse to build over them.
fn note_status(path: &Path, st: &serde_json::Value) -> Result<()> {
    let _lock = lock_record(path)?;
    let mut w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let before = serde_json::to_string(&w)?;
    // R13 (F-2026-12-02-04): an attested status that says "no mandate installed" against a record that holds a
    // policy or has seen operations is an alarm, not a reason to touch the record — a keys-only blob is loaded
    // where an installed wallet lived (a re-INSTALL lineage, F-2026-12-02-02, or a state file from before the
    // install). Before R13 the daemon's `initialised:false` skipped the signature and raised the counts.
    if st["installed"].as_bool() != Some(true) {
        if w.policy.is_some() || w.last_seen_ops.unwrap_or(0) > 0 || w.last_seen_seq.unwrap_or(0) > 0 {
            eprintln!(
                "ALARM: the enclave attests NO installed mandate (a keys-only state) while your record holds {} and counts (ops {}, seq {}) — a wallet re-initialised or re-installed without you, or a state file from before the install; nothing in the record is updated; do not arm or anchor; tell the auditor",
                if w.policy.is_some() { "a policy" } else { "no policy" },
                w.last_seen_ops.unwrap_or(0),
                w.last_seen_seq.unwrap_or(0)
            );
        }
        return Ok(());
    }
    if let Some(seq) = st["seq"].as_u64() {
        if seq > w.last_seen_seq.unwrap_or(0) {
            w.last_seen_seq = Some(seq);
        }
    }
    if let Some(ops) = st["ops"].as_u64() {
        if ops > w.last_seen_ops.unwrap_or(0) {
            w.last_seen_ops = Some(ops);
        }
    }
    if let Some(n) = st["nonce"].as_u64() {
        if n > w.last_seen_nonce.unwrap_or(0) {
            w.last_seen_nonce = Some(n);
        }
    }
    // REQ-r18: the chain as last seen. A finding is said and the record keeps what it held (arm/anchor refuse
    // over it); otherwise the record follows the status, unless a count went down (that is `override_check`'s).
    if let Some(now) = chain_seen(st) {
        match chain_finding(w.last_seen_chain.as_ref(), &now) {
            Some(f) => eprintln!("ALARM (not accepted; arm/anchor will refuse): {f}"),
            None => {
                let behind = now.seq < w.last_seen_seq.unwrap_or(0)
                    || now.ops < w.last_seen_ops.unwrap_or(0)
                    || now.nonce < w.last_seen_nonce.unwrap_or(0);
                if !behind {
                    w.last_seen_chain = Some(now);
                }
            }
        }
    }
    // what the record could not accept is said at every read (arm/anchor refuse over it; `status` only tells)
    for d in reconcile_policy(&mut w, st) {
        eprintln!("POLICY DIFFERS (not accepted; arm/anchor will refuse): {d}");
    }
    if serde_json::to_string(&w)? != before {
        write_record(path, &w)?;
    }
    Ok(())
}

/// REQ-r12 §2.4: record an owner operation this tool just signed, so the attested status that shows its effect
/// reconciles as the owner's act and not as a revert. No record given → nothing to authorize (the owner is told).
/// The policy record this tool starts when it first authorizes a change (the install's mandate): a wallet born bound
/// to a TPM at `init` (R14) is TPM-bound from its first state — the record says so, or its first status would read
/// as a binding this record never made (found by `scripts/e2e-tss-local.sh` against a real TPM, 2026-12-03).
fn new_policy_record(born_bound: bool) -> PolicyRecord {
    PolicyRecord { tpm_bound: born_bound, ..PolicyRecord::default() }
}

fn authorize(cli: &Cli, f: impl FnOnce(&mut PolicyRecord)) -> Result<()> {
    let Some(path) = cli.wallet_record.as_ref() else {
        eprintln!("note: no --wallet-record given — this operation is not recorded as yours; the next arm/anchor will show it as a policy difference to accept");
        return Ok(());
    };
    let _lock = lock_record(path)?;
    let mut w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let born_bound = w.genesis.is_some();
    let p = w.policy.get_or_insert_with(|| new_policy_record(born_bound));
    f(p);
    write_record(path, &w)?;
    Ok(())
}

/// The counts of an attested status against the record as it was read BEFORE that status, and against the receipts
/// read before it: what `arm`, `anchor` and `unfreeze` refuse over. Returns the three counts and one line for every
/// way in which the enclave remembers less than the owner has seen.
fn count_regressions(
    w: &WalletRecord,
    st: &serde_json::Value,
    receipt_seq: Option<u64>,
) -> Result<(u64, u64, u64, Vec<String>)> {
    let seq = json_u64(&st["seq"], "status seq")?;
    let ops = json_u64(&st["ops"], "status ops")?;
    let nonce = json_u64(&st["nonce"], "status nonce")?;
    let (last_seq, last_ops, last_nonce) =
        (w.last_seen_seq.unwrap_or(0), w.last_seen_ops.unwrap_or(0), w.last_seen_nonce.unwrap_or(0));
    println!("enclave remembers seq {seq}, ops {ops}, nonce {nonce}; you last saw seq {last_seq}, ops {last_ops}, nonce {last_nonce}");
    let mut regressions = Vec::new();
    if seq < last_seq {
        regressions.push(format!("seq {seq} < {last_seq} ({} signings undone)", last_seq.saturating_sub(seq)));
    }
    if ops < last_ops {
        regressions.push(format!(
            "ops {ops} < {last_ops} ({} operations undone — a tightening, a freeze or a signing)",
            last_ops.saturating_sub(ops)
        ));
    }
    if nonce < last_nonce {
        regressions
            .push(format!("nonce {nonce} < {last_nonce} ({} owner messages undone)", last_nonce.saturating_sub(nonce)));
    }
    // #146: a receipt carries the state's seq after its signing, so a status read AFTER the receipts (the order of
    // `arm` and `anchor`, and of the monitor) can never attest less than a receipt the enclave signed. This needs nothing from the record: a restored old `wallet.json` sees it too.
    if let Some(r) = receipt_seq.filter(|r| seq < *r) {
        regressions.push(format!(
            "seq {seq} < {r}, the seq of a receipt this enclave signed ({} signings undone; STATUS_BEHIND_RECEIPT)",
            r.saturating_sub(seq)
        ));
    }
    // REQ-r18 (RESP-r18 c5): a second child of the same parent, or a state from before unseen writes
    if let Some(f) = chain_seen(st).as_ref().and_then(|now| chain_finding(w.last_seen_chain.as_ref(), now)) {
        regressions.push(f);
    }
    Ok((seq, ops, nonce, regressions))
}

/// REQ-r12 §2.4(a–c): the one check behind `arm` and `anchor`. `w` is the record as read BEFORE the status
/// (so the counts compare against what the owner saw, not against what `get` just raised). Refuses a regression
/// of any of the three counts unless `--i-have-investigated`; prints the policy differences the record did not
/// accept and refuses to build over them unless `--accept-policy <attested digest>` names exactly the enclave's;
/// returns the bindings the signed message carries.
struct OverrideBindings {
    seq_seen: u64,
    ops_seen: u64,
    expected_policy: [u8; 32],
}

/// What `arm` and `anchor` compare the status with besides the record: the signer's own receipts (#146). With a
/// live connection they are read and verified; without a tunnel, or when the read fails, the tool says that the
/// comparison was not made — it never passes in silence.
fn receipt_seq_for_override(sd: &Signerd, w: &WalletRecord) -> Option<u64> {
    if sd.offline.is_some() {
        println!("receipts: NOT compared (no tunnel: this run has only the status file). The monitor makes this comparison (STATUS_BEHIND_RECEIPT).");
        return None;
    }
    match monitor::max_receipt_seq(sd, w) {
        Ok(Some(r)) => {
            println!("receipts: the highest seq among the signer's verified receipts is {r}");
            Some(r)
        }
        Ok(None) => {
            println!(
                "receipts: the server gave no receipt that verifies, so there is nothing to compare the status with"
            );
            None
        }
        Err(e) => {
            println!("receipts: NOT compared (could not be read: {e:#})");
            None
        }
    }
}

fn override_check(
    w: &mut WalletRecord,
    rec_path: &Path,
    st: &serde_json::Value,
    investigated: bool,
    accept_policy: &Option<String>,
    what: &str,
    receipt_seq: Option<u64>,
) -> Result<OverrideBindings> {
    let (seq, ops, nonce, regressions) = count_regressions(w, st, receipt_seq)?;
    let chain_now = chain_seen(st);
    // What the message binds: the attested counts the owner has just been shown. The enclave reads them as a floor —
    // it refuses a blob that remembers less (`check_override_bindings`) — so the floor is what the owner saw in THIS
    // session, never an older record: with the record's counts here, a blob rolled back to anywhere between the
    // record and the status would have been armed. The comparison above stays on the record (a passive status read
    // must not hide a rollback); when the owner accepts a rollback below, these are the lower counts they accepted.
    let (seq_seen, ops_seen) = (seq, ops);
    if !regressions.is_empty() {
        eprintln!("ROLLBACK SIGNATURE: {}. The enclave remembers less than you last saw, or less than a receipt it signed: a rolled-back state. Do not {what} before you know why.", regressions.join("; "));
        if !investigated {
            bail!("REFUSED to {what} over a rollback signature; after investigating, repeat with --i-have-investigated (logged in the record)");
        }
        let line = format!("{} {what} with --i-have-investigated over: {}", now_utc(), regressions.join("; "));
        eprintln!("ACCEPTED BY THE OWNER and logged: {line}");
        w.rollback_acceptances.get_or_insert_with(Vec::new).push(line);
        w.last_seen_seq = Some(seq);
        w.last_seen_ops = Some(ops);
        w.last_seen_nonce = Some(nonce);
        if chain_now.is_some() {
            w.last_seen_chain = chain_now;
        }
    }
    // F2 (re-audit of 2026-12-06): `w` was read before the status, whose read raised the counts on disk; this
    // function writes `w` back, so it raises them here too — never lower than an attested status has shown. The
    // comparison above still uses what the owner saw BEFORE.
    w.last_seen_seq = Some(seq.max(w.last_seen_seq.unwrap_or(0)));
    w.last_seen_ops = Some(ops.max(w.last_seen_ops.unwrap_or(0)));
    w.last_seen_nonce = Some(nonce.max(w.last_seen_nonce.unwrap_or(0)));
    // the policy: what the record expects against what the enclave attests it holds
    let diffs = reconcile_policy(w, st);
    let attested_digest = st["policy_digest"].as_str().unwrap_or("").to_string();
    let expected_hex = match (&diffs[..], accept_policy) {
        ([], _) => {
            let Some(p) = w.policy.as_ref() else {
                bail!("the record holds no policy to bind: read an attested status after the install first")
            };
            println!("policy: the enclave holds what you installed (mandate {}…, frozen {}, pending {}, tpm_bound {}; digest {}…)", &p.mandate_hash[..p.mandate_hash.len().min(16)], p.frozen, p.pending.is_some(), p.tpm_bound, &p.digest[..p.digest.len().min(16)]);
            p.digest.clone()
        }
        (ds, None) => {
            for d in ds {
                eprintln!("POLICY DIFFERS: {d}");
            }
            bail!(
                "REFUSED to {what}: the policy the enclave holds is not the one your record expects (see the lines above). If, after investigating, the enclave's policy is the one you want, repeat with --accept-policy {attested_digest} --i-have-investigated; both digests are logged"
            );
        }
        (ds, Some(acc)) => {
            for d in ds {
                eprintln!("POLICY DIFFERS: {d}");
            }
            if !investigated {
                bail!("--accept-policy needs --i-have-investigated: accepting the enclave's policy over your record is an owner decision that is logged");
            }
            if acc.trim().to_lowercase() != attested_digest {
                bail!("--accept-policy {acc} is not the digest the enclave attests ({attested_digest}); type the attested one, or none");
            }
            let line = format!(
                "{} {what}: accepted the enclave's policy digest {attested_digest} over the record's {} ({})",
                now_utc(),
                w.policy.as_ref().map(|p| p.digest.clone()).unwrap_or_default(),
                ds.join(" | ")
            );
            eprintln!("ACCEPTED BY THE OWNER and logged: {line}");
            w.rollback_acceptances.get_or_insert_with(Vec::new).push(line);
            w.policy = Some(WalletRecord_policy_fresh(
                st["mandate_hash"].as_str().unwrap_or(""),
                st["frozen"].as_bool().unwrap_or(false),
                st["pending"]
                    .as_array()
                    .and_then(|a| Some((a.first()?.as_str()?.to_string(), u32::try_from(a.get(1)?.as_u64()?).ok()?))),
                st["pending_owner"].as_u64().and_then(|h| u32::try_from(h).ok()),
                st["tpm_bound"].as_bool().unwrap_or(false),
                &attested_digest,
            ));
            attested_digest.clone()
        }
    };
    write_record(rec_path, w)?;
    let expected_policy: [u8; 32] = hex::decode(&expected_hex)
        .ok()
        .and_then(|v| v.as_slice().try_into().ok())
        .ok_or_else(|| anyhow!("the record's policy digest is not 32 bytes hex"))?;
    Ok(OverrideBindings { seq_seen, ops_seen, expected_policy })
}

/// A value given directly, or read (trimmed) from a carried file.
fn value_or_file(value: &Option<String>, file: &Option<PathBuf>, what: &str) -> Result<String> {
    match (value, file) {
        (Some(v), _) => Ok(v.trim().to_string()),
        (None, Some(f)) => {
            Ok(std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?.trim().to_string())
        }
        (None, None) => bail!("{what}"),
    }
}

/// `T2-release/AUTO_ARM` → `T2-release`: the tier the hardware gives, without the build flag.
fn tier_base(tier: &str) -> &str {
    tier.split('/').next().unwrap_or(tier)
}

/// The enclave says it was built with the pause compiled out (REQ-r7 §2.6): own MRENCLAVE, never
/// ceremony-signed, labeled in every attestation (C-R7-7).
fn is_auto_arm(tier: &str) -> bool {
    tier.split('/').any(|p| p == "AUTO_ARM")
}

fn now_utc() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{t}")
}

#[derive(Serialize, Deserialize)]
struct WalletRecord {
    network: String,
    xpub: String,
    fingerprint: String,
    identity_pk: String,
    enclave_id: String,
    card_hex: String,
    card_sig_hex: String,
    /// T2: MRSIGNER pinned at the first `attest --pin` (hex). Labeled: a dev key until the ceremony (C-R5-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mrsigner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_key_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    isv_prod_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    isv_svn: Option<u16>,
    /// T2: the last successful attestation (what was checked, when, with which exceptions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attested: Option<AttestRecord>,
    /// What this record rests on: "attested" (C-R5-6: `init` ran the verifier before writing it) or a
    /// TOFU label naming why no attestation exists (T1/T0 hardware).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trust_label: Option<String>,
    mrenclave: String,
    tier: String,
    recovery_blob_hex: String,
    owner_pk: String,
    recovery_pk: String,
    /// REQ-r7 (C-R7-5): the highest receipt sequence this machine has seen from the enclave. Lives
    /// here, on the owner's machine, never on the server; `arm` refuses when the enclave remembers less.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_seen_seq: Option<u64>,
    /// Every time the owner armed over a sequence regression with `--i-have-investigated`: an
    /// owner-attested acceptance of a rollback, kept on record (unix time, enclave seq, last seen).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rollback_acceptances: Option<Vec<String>>,
    /// Owner-written reminder of WHERE the YubiKey PIN is kept (never what it is), shown before a PIN prompt
    /// when this record is given (`key-hint --pin --set …`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_pin_hint: Option<String>,
    /// REQ-r12: the highest operation count this machine has seen (every sealing op but the header feed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_seen_ops: Option<u64>,
    /// REQ-r12: the highest owner-message nonce this machine has seen (defence in depth; not load-bearing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_seen_nonce: Option<u64>,
    /// REQ-r12 §2.4: the policy this owner believes installed — maintained from this tool's own signed operations
    /// and from safe-direction observations of ATTESTED statuses only; its `digest` is what `arm`/`anchor` bind
    /// into the signed override (`ARM_POLICY_MISMATCH` in the enclave on any difference).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<PolicyRecord>,
    /// R14 (C-R13-4): the TPM this wallet was born bound to at `init` — the identity this tool sent and the enclave's
    /// card named, the counter the enclave certified, and the owner's own attested read before it. A born-bound
    /// wallet is TPM-bound from its first status: `tpm_bound: false` is then a revert, never a first observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    genesis: Option<GenesisRecord>,
    /// REQ-r18 (issue #63): the last attested state of a wallet with a chain as this machine saw it — the three
    /// counts, the counter it expects and the chain value it expects. Two states with the same counts and the same
    /// counter expectation and different chain values are two children of one parent: `arm`/`anchor` refuse the
    /// second without `--i-have-investigated`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_seen_chain: Option<ChainSeen>,
    /// REQ-r18: the owner asked, in writing, for a binding to the TPM counter ALONE (`--counter-only` at `init` or
    /// at the first `anchor`): when, and at which command. Absent: never asked — `anchor` then refuses a state
    /// without a chain until it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    counter_only_chosen: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct ChainSeen {
    seq: u64,
    ops: u64,
    nonce: u64,
    expected: u64,
    value: String,
}

/// REQ-r18: the chain a wallet was born with, as its attested card names it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct ChainRecord {
    /// The NV handle of the chain index, `0x01……`.
    handle: String,
    /// The enclave's key the index's policy names (SEC1, hex).
    k_pk: String,
    /// The value the index holds after its first extend.
    birth_value: String,
    /// The index's Name once written, computed here from the handle and the key: what `signerd tpm-info` shows
    /// as `chain_name_hex` for THIS wallet's index.
    name: String,
}

/// What an attested status says of the chain: (counts, counter expectation, chain value). `None` for a state
/// without a chain.
fn chain_seen(st: &serde_json::Value) -> Option<ChainSeen> {
    Some(ChainSeen {
        seq: st["seq"].as_u64()?,
        ops: st["ops"].as_u64()?,
        nonce: st["nonce"].as_u64()?,
        expected: st["tpm_expected"].as_u64()?,
        value: st["tpm_chain"]["value"].as_str()?.to_string(),
    })
}

/// REQ-r18 (RESP-r18 c5): compare an attested status with the last one this machine saw. At the same three
/// counts a later state expects a higher counter (the header feed seals without raising a count); the same
/// counter expectation with another chain value is a second child of the same parent, and a lower one is a state
/// from before writes the counts do not show. Either is returned as a finding; `None` when there is nothing to say.
fn chain_finding(last: Option<&ChainSeen>, now: &ChainSeen) -> Option<String> {
    let last = last?;
    if (last.seq, last.ops, last.nonce) != (now.seq, now.ops, now.nonce) {
        return None;
    }
    if now.expected == last.expected && now.value != last.value {
        return Some(format!(
            "SIBLING STATE: the same counts and the same counter expectation ({}) as the state you last saw, and another chain value ({}… against {}…) — a second child of the same parent (issue #63)",
            now.expected,
            &now.value[..now.value.len().min(12)],
            &last.value[..last.value.len().min(12)]
        ));
    }
    if now.expected < last.expected {
        return Some(format!(
            "counter expectation {} < {} at the same counts ({} state writes undone that the counts do not show — header feeds, or a child of an earlier state)",
            now.expected,
            last.expected,
            last.expected.saturating_sub(now.expected)
        ));
    }
    None
}

/// R14: the genesis anchor as the owner's record holds it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct GenesisRecord {
    ak_pk: String,
    nv_name: String,
    counter_at_init: u64,
    owner_read: u64,
    /// part B: `verified: root <sha256>, <time>` or `none`.
    #[serde(default)]
    provenance: String,
    /// REQ-r18: the chain the wallet was born with. Absent: bound to the counter alone — the owner's stated
    /// choice (`init --counter-only`), or a wallet from before the chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain: Option<ChainRecord>,
}

/// REQ-r12 §2.4: the owner's expected policy and the changes this tool has authorized but not yet observed.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
struct PolicyRecord {
    mandate_hash: String,
    frozen: bool,
    /// (mandate hash, activation height) of the pending loosening, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<(String, u32)>,
    /// (new owner key hex if this tool knows it, activation height) of the pending rotation, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_owner: Option<(Option<String>, u32)>,
    tpm_bound: bool,
    /// The enclave's `policy_digest` for this policy, hex — taken from an attested status the record agreed with,
    /// or from an explicit `--accept-policy`.
    digest: String,
    /// Mandate hashes this tool signed (`policy-sign`) and has not yet seen installed or activated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    authorized_mandates: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    authorized_unfreeze: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    authorized_cancel: bool,
    /// The new owner key this tool rotated or recovered to, until the enclave shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorized_owner_pk: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    authorized_anchor: bool,
}

/// REQ-r12 §2.4: reconcile the record's expected policy with an ATTESTED status. Accepts only the safe
/// directions — a freeze (`frozen` false → true), and changes this tool itself authorized (a mandate it signed, an
/// unfreeze, a cancel, a rotation or recovery to a key it named, an anchor); returns every other difference with
/// its direction spelled out, which `arm`/`anchor` print and refuse to build over without `--accept-policy`.
fn reconcile_policy(w: &mut WalletRecord, st: &serde_json::Value) -> Vec<String> {
    if st["installed"].as_bool() != Some(true) {
        return Vec::new();
    }
    let obs_mandate = st["mandate_hash"].as_str().unwrap_or("").to_string();
    let obs_frozen = st["frozen"].as_bool().unwrap_or(false);
    let obs_pending = st["pending"]
        .as_array()
        .and_then(|a| Some((a.first()?.as_str()?.to_string(), u32::try_from(a.get(1)?.as_u64()?).ok()?)));
    let obs_pending_owner = st["pending_owner"].as_u64().and_then(|h| u32::try_from(h).ok());
    let obs_tpm = st["tpm_bound"].as_bool().unwrap_or(false);
    let obs_digest = st["policy_digest"].as_str().unwrap_or("").to_string();
    let obs_owner = st["owner_pk"].as_str().unwrap_or("").to_lowercase();
    let obs_recovery = st["recovery_pk"].as_str().unwrap_or("").to_lowercase();
    let mut diffs = Vec::new();
    // R13 (F-2026-12-02-01/04): the keys are in the attested status. The recovery key never changes for a wallet's
    // life; a difference is a substitution, whatever else agrees. (The owner key is compared below, where the
    // rotation this tool authorized is known.)
    if !obs_recovery.is_empty() && obs_recovery != w.recovery_pk.to_lowercase() {
        diffs.push(format!(
            "recovery key: the enclave holds {}…, the key attested at init was {}… — a SUBSTITUTED recovery key; never legitimate",
            &obs_recovery[..obs_recovery.len().min(16)],
            &w.recovery_pk[..w.recovery_pk.len().min(16)]
        ));
    }
    // an accepted change of a compared field in this pass: the digest is expected to move with it, and the
    // "invisible field" check below is only for a digest that moved while every compared field stood still
    let mut visible_change = false;
    let Some(p) = w.policy.as_mut() else {
        // the first observation: the install this tool signed, or nothing this record knows about
        let fresh = WalletRecord_policy_fresh(
            &obs_mandate,
            obs_frozen,
            obs_pending.clone(),
            obs_pending_owner,
            obs_tpm,
            &obs_digest,
        );
        if !diffs.is_empty() {
            return diffs; // a substituted key is never adopted as the first observation
        }
        // R14: a born-bound wallet's first policy is TPM-bound; any other wallet's is not
        let born_bound = w.genesis.is_some();
        if born_bound && !obs_tpm {
            diffs.push("tpm_bound: this wallet was born bound to a TPM at init, the enclave holds NO binding — a REVERT of the anti-rollback counter (R14)".to_string());
            return diffs;
        }
        if !obs_frozen && obs_pending.is_none() && obs_pending_owner.is_none() && obs_tpm == born_bound {
            // a record from before R12, or a wallet whose install this tool did not record: adopt the enclave's first
            // policy only when nothing has happened yet that a revert could hide behind (no freeze, nothing pending, no
            // TPM binding) — from here on every change needs this tool's authorization or the owner's explicit accept
            w.policy = Some(fresh);
            return Vec::new();
        }
        diffs.push(format!(
            "no policy on record; the enclave holds mandate {}… frozen {obs_frozen} pending {:?} tpm_bound {obs_tpm} (digest {}…) — accept it with --accept-policy only if it is yours",
            &obs_mandate[..obs_mandate.len().min(16)],
            obs_pending.as_ref().map(|(h, a)| (h[..h.len().min(16)].to_string(), *a)),
            &obs_digest[..obs_digest.len().min(16)]
        ));
        return diffs;
    };
    // the mandate
    if p.mandate_hash != obs_mandate {
        if let Some(i) = p.authorized_mandates.iter().position(|h| *h == obs_mandate) {
            p.authorized_mandates.remove(i);
            if p.pending.as_ref().is_some_and(|(h, _)| *h == obs_mandate) {
                p.pending = None; // the owner's own loosening activated (C-R12-3)
            }
            p.mandate_hash = obs_mandate.clone();
            visible_change = true;
        } else {
            diffs.push(format!(
                "mandate: you installed {}…, the enclave holds {}… — a REVERT or a substitution",
                &p.mandate_hash[..p.mandate_hash.len().min(16)],
                &obs_mandate[..obs_mandate.len().min(16)]
            ));
        }
    }
    // the freeze flag: a freeze is fail-closed and accepted from observation; an unfreeze only if this tool signed it
    if p.frozen != obs_frozen {
        if obs_frozen {
            p.frozen = true;
            visible_change = true;
        } else if p.authorized_unfreeze {
            p.frozen = false;
            p.authorized_unfreeze = false;
            visible_change = true;
        } else {
            diffs.push("frozen: you froze the signer (true), the enclave is NOT frozen — a REVERT of your freeze (the emergency stop)".to_string());
        }
    }
    // the pending loosening
    match (p.pending.clone(), obs_pending.clone()) {
        (None, Some((h, a))) => {
            if p.authorized_mandates.contains(&h) {
                p.pending = Some((h, a)); // the loosening this tool signed went pending; stays authorized until it activates
                visible_change = true;
            } else {
                diffs.push(format!(
                    "pending: a loosening you did not sign ({}…) is pending at height {a}",
                    &h[..h.len().min(16)]
                ));
            }
        }
        (Some((h, _)), None) => {
            if p.mandate_hash == h {
                // activated into the mandate above
                visible_change = true;
            } else if p.authorized_cancel {
                p.pending = None;
                p.authorized_cancel = false;
                p.authorized_mandates.retain(|x| *x != h);
                visible_change = true;
            } else {
                diffs.push(format!(
                    "pending: your loosening {}… VANISHED — neither activated nor cancelled by you; a REVERT",
                    &h[..h.len().min(16)]
                ));
            }
        }
        (Some(x), Some(y)) if x != y => diffs.push(format!(
            "pending: the record has {:?}, the enclave {:?}",
            (x.0[..x.0.len().min(16)].to_string(), x.1),
            (y.0[..y.0.len().min(16)].to_string(), y.1)
        )),
        _ => {}
    }
    // the pending rotation (the status shows its height only)
    match (p.pending_owner.clone(), obs_pending_owner) {
        (None, Some(a)) => {
            if let Some(pk) = p.authorized_owner_pk.clone() {
                p.pending_owner = Some((Some(pk), a));
                visible_change = true;
            } else {
                diffs.push(format!("pending owner: a rotation you did not sign is pending at height {a}"));
            }
        }
        (Some((pk, _)), None) => {
            if let Some(newpk) = pk.clone().or(p.authorized_owner_pk.clone()) {
                // activated: the owner key is now the one this tool rotated to
                w.owner_pk = newpk;
                p.pending_owner = None;
                p.authorized_owner_pk = None;
                visible_change = true;
            } else if p.authorized_cancel {
                p.pending_owner = None;
                p.authorized_cancel = false;
                visible_change = true;
            } else {
                diffs.push("pending owner: your rotation VANISHED — neither activated nor cancelled by you; a REVERT (you may be stranded on the key you were leaving)".to_string());
            }
        }
        (Some((_, a)), Some(b)) if a != b => {
            diffs.push(format!("pending owner: the record says activation at {a}, the enclave {b}"))
        }
        _ => {}
    }
    // the TPM binding (C-R12-2): bound only by this tool's anchor; a removed binding is a revert
    if p.tpm_bound != obs_tpm {
        if obs_tpm && p.authorized_anchor {
            p.tpm_bound = true;
            p.authorized_anchor = false;
            visible_change = true;
        } else if obs_tpm {
            diffs.push("tpm_bound: the enclave is TPM-bound and this record never anchored it".to_string());
        } else {
            diffs.push("tpm_bound: you anchored this wallet to a TPM, the enclave holds NO binding — a REVERT of the anti-rollback counter (C-R12-2)".to_string());
        }
    }
    // R13: the owner key is attested in the status — a recovery (no pending step) or a rotation shows here; only
    // the key this tool itself rotated or recovered to is adopted, anything else is a change the owner did not sign
    if !obs_owner.is_empty() && obs_owner != w.owner_pk.to_lowercase() {
        if p.authorized_owner_pk.as_deref().map(str::to_lowercase) == Some(obs_owner.clone()) {
            w.owner_pk = obs_owner.clone();
            p.authorized_owner_pk = None;
            visible_change = true;
        } else {
            diffs.push(format!(
                "owner key: the enclave holds {}…, your record {}… — a rotation or recovery you did not sign",
                &obs_owner[..obs_owner.len().min(16)],
                &w.owner_pk[..w.owner_pk.len().min(16)]
            ));
        }
    }
    // the belt: a digest that moved while every compared field stood still (the fields above cover every part of
    // the digest since R13, and the boundary check already recomputed it — this line is for a tool that lags)
    if diffs.is_empty() && p.digest != obs_digest && !visible_change {
        if p.digest.is_empty() {
            // nothing to compare against yet
        } else {
            diffs.push(format!(
                "policy digest: the record expects {}…, the enclave holds {}… although every visible field agrees — an invisible field changed (a key?); accept only after investigating",
                &p.digest[..p.digest.len().min(16)],
                &obs_digest[..obs_digest.len().min(16)]
            ));
        }
    }
    if diffs.is_empty() {
        p.digest = obs_digest; // the enclave's digest of the policy the record agrees with
    }
    diffs
}

#[allow(non_snake_case)]
fn WalletRecord_policy_fresh(
    mandate_hash: &str,
    frozen: bool,
    pending: Option<(String, u32)>,
    pending_owner: Option<u32>,
    tpm_bound: bool,
    digest: &str,
) -> PolicyRecord {
    PolicyRecord {
        mandate_hash: mandate_hash.to_string(),
        frozen,
        pending,
        pending_owner: pending_owner.map(|a| (None, a)),
        tpm_bound,
        digest: digest.to_string(),
        ..PolicyRecord::default()
    }
}

/// REQ-r12 §2.8, R13 (F-2026-12-02-04): the one door a relayed status passes when a record exists. The daemon is
/// root's; the only thing it relays that is believed is `attested_hex` — the enclave's encoded `StatusResponse`.
/// It is decoded, its signature verified under the record's identity key over the WHOLE structure
/// (`status-attest/v3`), its identity key compared with the record's, and its policy digest recomputed from its
/// own fields (`STATUS_DIGEST_MISMATCH` if the enclave does not add up). What comes back is a JSON value built
/// from the decoded structure alone — the same field names the daemon uses, so every display, record update and
/// comparison downstream reads attested data without knowing it; the daemon's own fields are not read. The
/// daemon's host facts (`enclave`, `tpm_transport`, `persist_error`) ride along under `host_unattested`.
/// No attested bytes at all — the daemon says it has no enclave state, or predates R13 — is `STATUS_UNATTESTED`
/// too: with a record there is no status this tool shows unverified (before R13 `initialised:false` skipped the
/// signature and raised the record; the second model's H-1).
fn verify_status_attestation(st: &serde_json::Value, identity_pk_hex: &str) -> Result<serde_json::Value> {
    let fail = |what: &str| {
        anyhow!("STATUS_UNATTESTED: {what} — the status the server returned does not carry a valid attestation by the enclave's identity key; nothing in it is shown, recorded or trusted (a lying or outdated daemon, or a lost state file?)")
    };
    let Some(hexs) = st["attested_hex"].as_str() else {
        return Err(if st["initialised"].as_bool() == Some(false) {
            fail("the daemon reports no enclave state at all (initialised:false) while your record names a wallet — a withheld or lost state file, or a daemon starting over")
        } else {
            fail("no attested_hex in the status (a daemon before R13?)")
        });
    };
    let raw = hex::decode(hexs).map_err(|_| fail("attested_hex is not hex"))?;
    let r = signer_core::proto::StatusResponse::decode(&raw)
        .map_err(|_| fail("the attested bytes do not decode as a status (an enclave before R13, or garbage)"))?;
    let pk = hex::decode(identity_pk_hex).map_err(|_| fail("record identity_pk"))?;
    let pk: [u8; 33] = pk.as_slice().try_into().map_err(|_| fail("record identity_pk length"))?;
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    if !signer_core::sign::verify_digest_secp(&secp, &pk, &r.attest_digest(), &r.attest_sig) {
        return Err(fail("the signature over the attested bytes does not verify under your record's identity key"));
    }
    if r.identity_pk != pk {
        return Err(fail("the attested status names another identity key than your record"));
    }
    if r.installed {
        let recomputed = signer_core::state::policy_digest_parts(
            &r.mandate_hash,
            r.frozen,
            r.pending,
            r.pending_owner.and_then(|h| r.pending_owner_pk.map(|pk| (pk, h))),
            &r.owner_pk,
            &r.recovery_pk,
            r.tpm_bound,
        );
        if recomputed != r.policy_digest {
            bail!("STATUS_DIGEST_MISMATCH: the policy digest recomputed from the attested fields ({}…) is not the digest the enclave attests ({}…) — an enclave or a relay that does not add up; nothing is shown, recorded or compared; tell the auditor",
                &hex::encode(recomputed)[..16], &hex::encode(r.policy_digest)[..16]);
        }
    }
    Ok(attested_value(&r, st))
}

/// Issue #124: the status as the monitor may read it — attested under the identity key of the wallet record the
/// monitor was given, whichever way it arrived. With `--wallet-record`, `Signerd::get` has verified it already
/// (and only the decoded fields are left); without one the daemon's answer is verified here. Either way the
/// status must name the identity key of the monitor's own wallet file.
fn status_for_monitor(sd: &Signerd, w: &WalletRecord, st: serde_json::Value) -> Result<serde_json::Value> {
    let st = if sd.record.is_some() { st } else { verify_status_attestation(&st, &w.identity_pk)? };
    if st["identity_pk"].as_str().map(str::to_lowercase) != Some(w.identity_pk.to_lowercase()) {
        bail!("STATUS_UNATTESTED: the attested status names another identity key than the monitor's wallet file — --wallet and --wallet-record are records of different wallets?");
    }
    Ok(st)
}

/// Issue #124: what an attested status holds that the owner's record did not authorize — the comparison `status`,
/// `arm` and `anchor` make, for the monitor, which runs on its own. It works on a copy of the record: nothing is
/// written here (with `--wallet-record` the status read has already recorded what the record accepts).
/// `w` is the record as it is now (what the owner signed up to this moment); `before` is the record as read
/// before the status — the chain index and the counts are compared with that one, because another command of the
/// owner can record a NEWER status between the two reads, and the status in hand would then look behind.
fn policy_findings(w: &WalletRecord, before: &WalletRecord, st: &serde_json::Value) -> Result<Vec<String>> {
    let mut out = Vec::new();
    if st["installed"].as_bool() != Some(true) {
        if w.policy.is_some() || w.last_seen_ops.unwrap_or(0) > 0 || w.last_seen_seq.unwrap_or(0) > 0 {
            out.push("the enclave attests NO installed mandate (a keys-only state) while the record holds a policy or counts — a wallet re-initialised or re-installed without you, or a state file from before the install".to_string());
        }
        return Ok(out);
    }
    let mut copy: WalletRecord = serde_json::from_value(serde_json::to_value(w)?)?;
    if let Some(f) = chain_seen(st).and_then(|now| chain_finding(before.last_seen_chain.as_ref(), &now)) {
        out.push(f);
    }
    out.extend(reconcile_policy(&mut copy, st));
    Ok(out)
}

/// The difference between the installed mandate and a new one, field by field (`policy-show`, `policy-sign`), and
/// the enclave's own classification of the change (`signer_core::mandate::compare`).
fn print_mandate_diff(installed: &Mandate, new: &Mandate) -> Result<Change, Immutable> {
    let inst = describe(installed);
    let nw = describe(new);
    for (k, v) in &nw {
        let old = inst.iter().find(|(ik, _)| ik == k).map(|(_, iv)| iv.clone());
        match old {
            Some(ref o) if o == v => println!("  ok   {k:<28} {v}"),
            Some(o) => println!("  DIFF {k:<28} installed: {o}\n       {:<28} file:      {v}", ""),
            None => println!("  NEW  {k:<28} {v}"),
        }
    }
    for (k, v) in &inst {
        if !nw.iter().any(|(nk, _)| nk == k) {
            println!("  GONE {k:<28} {v}");
        }
    }
    if let Some(l) = order_line(installed, new) {
        println!("{l}");
    }
    compare(installed, new)
}

/// REQ-r22 (issue #159): the lines above compare the trusted entries by label, so two mandates that differ only in
/// the ORDER of their entries read "ok" on every line. The order is part of the policy — the first entry that covers
/// an address decides its caps — and the enclave treats any change of it as a loosening. This is the line that says
/// so; `None` when the labels that both lists hold stand in the same order (an entry added or removed shows above,
/// and a swap next to it is still named here).
fn order_line(installed: &Mandate, new: &Mandate) -> Option<String> {
    let labels = |m: &Mandate| m.destinations.trusted.iter().map(|t| t.label.clone()).collect::<Vec<_>>();
    let (a, b) = (labels(installed), labels(new));
    let common = |x: &[String], y: &[String]| x.iter().filter(|l| y.contains(l)).cloned().collect::<Vec<_>>();
    if common(&a, &b) == common(&b, &a) {
        return None;
    }
    Some(format!(
        "  DIFF {:<28} installed: {}\n       {:<28} file:      {}\n       the ORDER of the trusted entries changed. The first entry that covers an address decides its caps, so the signer treats this as a LOOSENING and it waits the timelock, even if nothing else changed. {OLD_BUILDS_ORDER}",
        "trusted (order)",
        a.join(", "),
        "",
        b.join(", ")
    ))
}

/// What the tool cannot see from the mandate: whether the signer it is sent to has the rule of REQ-r22. The builds
/// before it compare the trusted entries by label, so the order line and the overlap warning say this beside the
/// rule (the co-author's review of #169).
const OLD_BUILDS_ORDER: &str = "A signer built before REQ-r22 (v0.1.0, the build of 2026-12-27) applies a changed order AT ONCE if nothing else in the update is looser.";

/// REQ-r22 (the auditor's answer 1 in RESP-r22): the pairs of trusted entries that cover one address. The enclave
/// accepts such a mandate; the first of the two in the list decides the caps of the shared addresses, and the second
/// entry's caps never apply to them. Refusing it would need the derivation inside the enclave's `validate`, so the
/// tool says it, loudly, wherever a mandate is shown before signing.
fn trusted_overlaps(m: &Mandate) -> Vec<(String, String)> {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let t = &m.destinations.trusted;
    let mut out = Vec::new();
    for (i, a) in t.iter().enumerate() {
        for b in t.iter().skip(i.saturating_add(1)) {
            let hit = match (&a.matcher, &b.matcher) {
                (Matcher::Address { script_pubkey: p }, Matcher::Address { script_pubkey: q }) => p == q,
                (Matcher::Address { script_pubkey: p }, d @ Matcher::Descriptor { .. })
                | (d @ Matcher::Descriptor { .. }, Matcher::Address { script_pubkey: p }) => {
                    signer_core::wallet::matches_trusted(&secp, d, &bitcoin::ScriptBuf::from_bytes(p.clone()))
                }
                (
                    Matcher::Descriptor { xpub: x, branches: bx, gap: gx },
                    Matcher::Descriptor { xpub: y, branches: by, gap: gy },
                    // bytes 13.. are the chain code and the key; version, depth, parent and child number (0..13)
                    // decide no address, so one key written with another header is the same key
                ) => x[13..] == y[13..] && *gx > 0 && *gy > 0 && bx.iter().any(|b| by.contains(b)),
            };
            if hit {
                out.push((a.label.clone(), b.label.clone()));
            }
        }
    }
    out
}

fn overlap_lines(m: &Mandate) -> Vec<String> {
    trusted_overlaps(m)
        .into_iter()
        .map(|(first, second)| {
            format!("!! TWO TRUSTED ENTRIES COVER THE SAME ADDRESS: `{first}` and `{second}`. For every address both cover, the caps and the window of `{first}` apply, because it comes first in the list; those of `{second}` never do. If that is not what you mean, remove the address from one of them. The order of the list is part of the policy: changing it later is a loosening and waits the timelock. {OLD_BUILDS_ORDER}")
        })
        .collect()
}

/// Print the overlap warning (REQ-r22); silent when no two entries cover one address.
fn print_overlaps(m: &Mandate) {
    for l in overlap_lines(m) {
        println!("{l}");
    }
}

/// Issue #125: the mandate an update is compared with. It is the installed one only if the ENCLAVE says so: the
/// status must be attested (a wallet record given — without one nothing is signed), must show an installed
/// mandate, and the mandate the owner was shown (`/v1/policy`, or the file carried from the server) must hash to
/// the attested `mandate_hash`. A server that shows an older mandate, so that a loosening reads as a tightening
/// or as no change, is refused here.
fn installed_for_update(have_record: bool, st: &serde_json::Value, shown_mandate_hex: &str) -> Result<Mandate> {
    if !have_record {
        bail!("POLICY_UPDATE_UNVERIFIED: an update is signed only against the installed mandate as the enclave attests it — give --wallet-record <wallet.json>, so that the status is verified under the enclave's identity key; nothing was signed");
    }
    if st["installed"].as_bool() != Some(true) {
        bail!("POLICY_UPDATE_UNVERIFIED: the attested status shows no installed mandate, so there is nothing to update (an install carries nonce 0); nothing was signed");
    }
    let attested = st["mandate_hash"].as_str().unwrap_or("").to_lowercase();
    let shown = hex::decode(shown_mandate_hex).ok().and_then(|b| Mandate::decode(&b).ok()).ok_or_else(|| {
        anyhow!("POLICY_SHOWN_MISMATCH: the installed mandate the server gave does not decode; nothing was signed")
    })?;
    let shown_hash = hex::encode(shown.hash());
    if attested.is_empty() || shown_hash != attested {
        bail!("POLICY_SHOWN_MISMATCH: the mandate shown as installed has hash {}…, the enclave attests {}… — an old or substituted mandate; the difference would be against the wrong one, so nothing was signed (take a fresh `signerd policy --out` file together with the status)",
            &shown_hash[..16], &attested[..attested.len().min(16)]);
    }
    Ok(shown)
}

/// Review of #144, point 1: the nonce comes from the status, so the server chooses whether the update's checks
/// run — a status that says "nothing installed" makes this an install, which shows no difference and asks nothing.
/// An install is therefore signed only with the record (the status is then attested), and, when the record already
/// holds a policy or counts — a state from before the owner's install is answering, or the wallet was initialised
/// again — only if the owner typed `--nonce 0` (the way to repeat an install message that got lost).
fn install_allowed(
    status_installed: bool,
    have_record: bool,
    record_has_history: bool,
    nonce_typed: Option<u64>,
) -> Result<()> {
    if status_installed {
        bail!("POLICY_ALREADY_INSTALLED: the status shows an installed mandate, and a message at nonce 0 is an install — the signer refuses an install over an installed mandate, so nothing is signed. For a change, leave --nonce out: the tool takes the next nonce and shows the difference.");
    }
    if !have_record {
        bail!("POLICY_INSTALL_UNVERIFIED: an install is signed only with --wallet-record <wallet.json> — without the record the status that says \"nothing installed\" is not verified; nothing was signed");
    }
    if record_has_history && nonce_typed != Some(0) {
        bail!("POLICY_INSTALL_OVER_HISTORY: the enclave attests NO installed mandate, but your record holds a policy or counts — a state from before your install is answering (a rollback), or the wallet was initialised again. Signed now, this mandate would be a FIRST INSTALL for that state: no difference shown, no timelock. Nothing was signed. Look at the server first; to repeat an install message that was lost, say so with --nonce 0");
    }
    Ok(())
}

/// Issue #125: a loosening is signed only on a confirmation of its own — the flag, or the word typed at a
/// terminal (`typed`: what was typed, `None` when there is no terminal to ask at).
fn loosening_confirmed(flag: bool, typed: Option<&str>) -> Result<()> {
    if flag {
        return Ok(());
    }
    match typed {
        Some(t) if t.trim() == "LOOSEN" => Ok(()),
        Some(_) => bail!("LOOSENING_UNCONFIRMED: the confirmation was not typed; nothing was signed"),
        None => bail!("LOOSENING_UNCONFIRMED: this update LOOSENS the mandate and there is no terminal to confirm it at — read the difference above and pass --confirm-loosening; nothing was signed"),
    }
}

/// What an unarmed signer waits for (review of #143): on a wallet bound to a TPM nothing waits for the owner — the
/// signer's next block or payout carries a counter proof, and that proof approves the start. Asking for an `arm`
/// there would teach the owner to approve without looking.
fn not_armed_text(st: &serde_json::Value) -> &'static str {
    if st["tpm_bound"].as_bool() == Some(true) {
        "the signer was (re)started; this wallet is bound to the TPM, so the signer approves the start itself, with the counter's proof, at its next block or payout — nothing to do. If this stays while new blocks arrive, the proof does not agree with the sealed state (STATE_STALE): that is `anchor`, after you know why (FAQ, \"Before I re-arm or re-anchor…\")"
    } else {
        "the signer was (re)started and signs nothing until you approve this start: owner-cli arm --key <owner> --wallet-record <wallet.json> — a restart you did not make is worth a look at the server first"
    }
}

/// Review of #143, point 2: the three counts against the record, as `arm` and `anchor` begin. A lower one is the
/// signature of a signer restarted on an older state; the record never lowers a count (`note_status`).
fn count_findings(w: &WalletRecord, st: &serde_json::Value) -> Vec<String> {
    if st["installed"].as_bool() != Some(true) {
        return Vec::new(); // a keys-only state against a record with counts is `policy_findings`'s to say
    }
    [
        ("seq", w.last_seen_seq, "signings"),
        ("ops", w.last_seen_ops, "operations"),
        ("nonce", w.last_seen_nonce, "owner messages"),
    ]
    .into_iter()
    .filter_map(|(name, seen, what)| {
        let (now, seen) = (st[name].as_u64()?, seen.unwrap_or(0));
        (now < seen)
            .then(|| format!("{name} {now} < {seen} in your record ({} {what} undone)", seen.saturating_sub(now)))
    })
    .collect()
}

/// The JSON the rest of this tool reads, built from the decoded attested status alone (the field names are the
/// daemon's, so scripts and the FAQ's examples keep working). `attested_hex` is carried for a later re-check.
fn attested_value(r: &signer_core::proto::StatusResponse, daemon: &serde_json::Value) -> serde_json::Value {
    let mut best = r.best_hash;
    best.reverse();
    let mut v = serde_json::json!({
        "initialised": true,
        "installed": r.installed,
        "tier": r.tier.as_str(),
        "mrenclave": hex::encode(r.mrenclave),
        "session_id": hex::encode(r.session_id),
        "network": r.network,
        "xpub": Xpub::decode(&r.xpub).map(|x| x.to_string()).unwrap_or_default(),
        "fingerprint": hex::encode(r.fingerprint),
        "identity_pk": hex::encode(r.identity_pk),
        "nonce": r.nonce,
        "seq": r.seq,
        "frozen": r.frozen,
        "armed": r.armed,
        "chain_frozen": r.chain_frozen,
        "best_height": r.best_height,
        "best_hash": hex::encode(best),
        "window_start": r.window_start,
        "window_outflow": r.window_outflow,
        "window_unlisted": r.window_unlisted,
        "window_fees": r.window_fees,
        "mandate_hash": hex::encode(r.mandate_hash),
        "pending": r.pending.map(|(h, a)| serde_json::json!([hex::encode(h), a])),
        "pending_owner": r.pending_owner,
        "pending_owner_pk": r.pending_owner_pk.map(hex::encode),
        "clock_label": r.clock_label.as_str(),
        "boot_armed": r.boot_armed,
        "boot_challenge": hex::encode(r.boot_challenge),
        "auto_arm": r.auto_arm,
        "tpm_bound": r.tpm_bound,
        "tpm_expected": r.tpm_expected,
        "tpm_last_fresh": r.tpm_last_fresh,
        "ops": r.ops,
        "policy_digest": hex::encode(r.policy_digest),
        "owner_pk": hex::encode(r.owner_pk),
        "recovery_pk": hex::encode(r.recovery_pk),
        "attest_sig": hex::encode(r.attest_sig),
        "attested_hex": daemon["attested_hex"].clone(),
        "host_unattested": {
            "enclave": daemon["enclave"].clone(),
            "tpm_transport": daemon["tpm_transport"].clone(),
            "persist_error": daemon["persist_error"].clone(),
        },
    });
    // REQ-r18: the chain index the state is bound to and the value it expects there (absent: the counter alone)
    if let Some((h, value)) = r.tpm_chain {
        v["tpm_chain"] = serde_json::json!({ "handle": format!("0x{h:08x}"), "value": hex::encode(value) });
    }
    v
}

/// R13 (F-2026-12-02-01): the attested card must name the keys THIS tool holds and sent — the owner key it
/// derived from the owner's locator, the recovery public key the owner typed or gave as a file — never a value
/// echoed back by the host. A difference means the server substituted a key at `INIT`: the recovery blob is then
/// readable by whoever holds the substituted key, and the wallet is not recorded.
fn check_card_keys(card: &IdentityCard, sent_owner: &[u8; 65], sent_recovery_hex: &str) -> Result<()> {
    let sent_recovery = hex::decode(sent_recovery_hex.trim()).map_err(|_| anyhow!("--recovery-pk is not hex"))?;
    if card.owner_pk != *sent_owner || card.recovery_pk[..] != sent_recovery[..] {
        bail!(
            "CARD_KEYS_MISMATCH: the enclave's attested identity card names owner {}… and recovery {}…, but this tool sent owner {}… and recovery {}… — the server substituted a key at init; do NOT fund this wallet; nothing was recorded; tell the auditor",
            hex::encode(&card.owner_pk[1..9]),
            hex::encode(&card.recovery_pk[1..9]),
            hex::encode(&sent_owner[1..9]),
            hex::encode(sent_recovery.get(1..9).unwrap_or(&[]))
        );
    }
    Ok(())
}

/// R14 (C-R13-4): the TPM identity the owner verified, read from the transport's `tpm-info` file. Issue #39: the file
/// carries the counter index's public area, and the index the Name pins must be a counter — refused otherwise.
fn read_tpm_info(f: &Path) -> Result<([u8; 65], [u8; signer_core::tpm_attest::NV_NAME_LEN])> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(f)?)?;
    let v = unwrap_server_file(v)?;
    let ak = hex::decode(v["ak_pk_hex"].as_str().ok_or_else(|| anyhow!("tpm-info file: ak_pk_hex"))?)?;
    let nm = hex::decode(v["nv_name_hex"].as_str().ok_or_else(|| anyhow!("tpm-info file: nv_name_hex"))?)?;
    let ak = <[u8; 65]>::try_from(ak.as_slice()).map_err(|_| anyhow!("ak_pk: 65 bytes"))?;
    let nm = <[u8; 34]>::try_from(nm.as_slice()).map_err(|_| anyhow!("nv_name: 34 bytes"))?;
    let public = hex::decode(v["nv_public_hex"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
        anyhow!("REFUSED: the tpm-info file has no nv_public_hex (the counter index's public area): it was written by a signerd older than this tool, or by a host hiding what kind of index it is. Run `signerd tpm-info` of the current build")
    })?)?;
    tpm_provenance::check_counter_index(&public, &nm).map_err(|e| anyhow!("REFUSED: {e}"))?;
    Ok((ak, nm))
}

/// R14 / C-R9-D: the counter read attested over the OWNER's own nonce by the named key for the named index — the
/// certify file `signerd` wrote for `GET /v1/tpm/certify?nonce=…`, verified here; returns the certified counter.
fn owner_attested_read(
    ak_pk: &[u8; 65],
    nv_name: &[u8; signer_core::tpm_attest::NV_NAME_LEN],
    proof_file: &Path,
    proof_nonce_file: &Path,
) -> Result<u64> {
    let nonce = <[u8; 32]>::try_from(hex::decode(std::fs::read_to_string(proof_nonce_file)?.trim())?.as_slice())
        .map_err(|_| anyhow!("proof nonce: 32 bytes"))?;
    let pv = unwrap_server_file(serde_json::from_str(&std::fs::read_to_string(proof_file)?)?)?;
    let attest = hex::decode(pv["attest_hex"].as_str().ok_or_else(|| anyhow!("proof file: attest_hex"))?)?;
    let sig_v = hex::decode(pv["sig_hex"].as_str().ok_or_else(|| anyhow!("proof file: sig_hex"))?)?;
    let sig = <[u8; 64]>::try_from(sig_v.as_slice()).map_err(|_| anyhow!("proof sig: 64 bytes"))?;
    signer_core::tpm_attest::certified_counter(&attest, &sig, ak_pk, nv_name, &nonce).map_err(|r| {
        anyhow!("the certify proof is REFUSED ({}): not this key, not this index, or not your nonce — do not initialise against this TPM", r.code())
    })
}

/// R14 (C-R13-4): the attested card must name the genesis anchor THIS tool sent — or none when it sent none — and the
/// birth counter the enclave certified may not be below the owner's own attested read taken before `init`.
fn check_card_genesis(
    card: &IdentityCard,
    sent: Option<&([u8; 65], [u8; signer_core::tpm_attest::NV_NAME_LEN])>,
    owner_read: Option<u64>,
) -> Result<()> {
    let named = card.genesis.as_ref().map(|(g, _)| (g.ak_pk, g.nv_name));
    if named.as_ref() != sent {
        bail!(
            "CARD_ANCHOR_MISMATCH: the enclave's attested identity card names {} but this tool sent {} — the server stripped or substituted the TPM anchor at init; do NOT fund or install this wallet; nothing was recorded; tell the auditor",
            named.map(|(a, n)| format!("TPM key {}… index {}…", hex::encode(&a[1..7]), hex::encode(&n[..6]))).unwrap_or_else(|| "no TPM".into()),
            sent.map(|(a, n)| format!("TPM key {}… index {}…", hex::encode(&a[1..7]), hex::encode(&n[..6]))).unwrap_or_else(|| "no TPM".into()),
        );
    }
    if let (Some((_, born)), Some(read)) = (card.genesis.as_ref(), owner_read) {
        if *born < read {
            bail!("GENESIS_COUNTER_BEHIND: the enclave certified counter {born} at init, below your own attested read {read} taken before it — a counter does not go backwards; another TPM answered; do NOT fund or install this wallet; nothing was recorded; tell the auditor");
        }
    }
    Ok(())
}

/// REQ-r18, at `anchor`: the chain of the state the enclave ATTESTS against the owner's record. A chain is never
/// started or dropped by an anchor; a state without one is bound to the counter ALONE, and that is taken only when
/// the owner asked for it in writing — once, at `init` or here (`--counter-only`), kept in the record.
fn anchor_chain(w: &mut WalletRecord, st: &serde_json::Value, counter_only: bool) -> Result<Option<u32>> {
    let chain = match st["tpm_chain"]["handle"].as_str() {
        Some(h) => {
            let handle = u32::from_str_radix(h.trim_start_matches("0x"), 16)
                .map_err(|_| anyhow!("status: tpm_chain.handle `{h}`"))?;
            let born = w.genesis.as_ref().and_then(|g| g.chain.as_ref());
            match born {
                Some(c) if c.handle.eq_ignore_ascii_case(h) => {
                    println!("chain: index {h}; the TPM must hold this wallet's index there (`signerd tpm-info` shows chain_name_hex {}) — a deleted or foreign index is refused by the enclave, and the wallet is then recovered from the seed", c.name);
                }
                Some(c) => bail!("REFUSED to anchor: the enclave attests a chain at {h}, your record says this wallet was born with its chain at {} — not the state of this wallet; tell the auditor", c.handle),
                None => bail!("REFUSED to anchor: the enclave attests a chain at {h} and your record holds none for this wallet — not the state your record describes; tell the auditor"),
            }
            Some(handle)
        }
        None => {
            if w.genesis.as_ref().is_some_and(|g| g.chain.is_some()) {
                bail!("REFUSED to anchor: your record says this wallet was born with a chain and the enclave attests a state WITHOUT one — a chain is never dropped; not this wallet's state; tell the auditor");
            }
            // the counter alone is the owner's STATED choice: asked for in writing once (here or at `init`),
            // recorded, and said again at every anchor
            if w.counter_only_chosen.is_none() {
                if !counter_only {
                    bail!("REFUSED to anchor: this would bind the wallet to the TPM counter ALONE (no chain index) — on the counter alone root can make several children of one state sign, each within the policy (issue #63). A wallet gets a chain only at `init`, on a server whose `SIGNERD_TPM` names one. If the counter alone is what you want for this wallet, repeat with --counter-only (recorded)");
                }
                w.counter_only_chosen = Some(format!("{} anchor --counter-only", now_utc()));
            }
            eprintln!("WARNING: COUNTER-ONLY binding, by your choice ({}): no chain index. Root can make several children of one state sign, each within the policy (issue #63). A wallet gets a chain at `init`, on a server whose `SIGNERD_TPM` names one.", w.counter_only_chosen.as_deref().unwrap_or(""));
            None
        }
    };
    Ok(chain)
}

/// REQ-r18 (issue #63): which binding the wallet was born with, by its ATTESTED card. A card that names a chain
/// gives the handle, the enclave's key and the birth value; this tool computes the index's Name from them. A card
/// of a wallet born bound to a TPM WITHOUT a chain is refused unless the owner asked for that tier in writing
/// (`--counter-only`): on the counter alone, root can make several children of one state sign (issue #63).
fn check_card_chain(card: &IdentityCard, counter_only: bool) -> Result<Option<ChainRecord>> {
    let handle = card.genesis.as_ref().and_then(|(g, _)| g.chain);
    match (handle, card.chain_birth.as_ref()) {
        (Some(handle), Some((k_pk, birth))) => {
            let policy = signer_core::tpm_chain::policy_signed_digest(&signer_core::tpm_chain::key_name(k_pk));
            let name = signer_core::tpm_chain::chain_name(handle, &policy, true);
            if counter_only {
                eprintln!("note: --counter-only was given and the wallet was born WITH a chain (the stronger binding); recorded as it is");
            }
            println!(
                "TPM chain: index 0x{handle:08x}, born at {}…; after init `signerd tpm-info` must show chain_name_hex {}",
                hex::encode(&birth[..6]),
                hex::encode(name)
            );
            Ok(Some(ChainRecord {
                handle: format!("0x{handle:08x}"),
                k_pk: hex::encode(k_pk),
                birth_value: hex::encode(birth),
                name: hex::encode(name),
            }))
        }
        (None, None) => {
            if card.genesis.is_some() {
                if !counter_only {
                    bail!("CARD_NO_CHAIN: the enclave's attested card binds this wallet to the TPM counter ALONE — no chain index. On the counter alone root can make several children of one state sign (issue #63). The server runs without a chain index (`SIGNERD_TPM` without `chain=`), or stripped it. Nothing was recorded; do NOT fund or install this wallet. If the counter alone is what you want, repeat with --counter-only (recorded)");
                }
                eprintln!("WARNING: COUNTER-ONLY binding, by your choice (--counter-only): no chain index. Root can make several children of one state sign, each within the policy (issue #63). Recorded; said again at every anchor.");
            }
            Ok(None)
        }
        _ => bail!("CARD_CHAIN_INCONSISTENT: the attested card names a chain handle without a birth value, or a birth value without a handle — not a card this tool accepts; nothing was recorded; tell the auditor"),
    }
}

/// R13 (F-2026-12-02-01, the belt): the recovery key the owner holds must be the one the enclave attested at
/// `INIT`. A recovery blob that decrypts under the owner's key proves nothing by itself — whoever held the
/// substituted key could decrypt the enclave's blob and re-encrypt the same seed to the owner's real key; the
/// attested card says which key the enclave actually used.
fn recovery_key_is_attested(card: &IdentityCard, held_pk: &[u8; 65]) -> Result<()> {
    if card.recovery_pk != *held_pk {
        bail!(
            "RECOVERY_KEY_MISMATCH: the recovery key you hold ({}…) is not the one the enclave attested at init ({}…) — a blob that decrypts under your key was re-encrypted by someone who held the attested key; do NOT fund this wallet; tell the auditor",
            hex::encode(&held_pk[1..9]),
            hex::encode(&card.recovery_pk[1..9])
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- CLI

#[derive(Parser)]
#[command(name = "owner-cli", about = "tee-signer owner tool")]
struct Cli {
    /// signerd base URL (through an SSH tunnel in practice).
    #[arg(long, env = "SIGNERD_URL", default_value = "http://127.0.0.1:7390", global = true)]
    signerd: String,
    /// signerd bearer token (or file path with --token-file).
    #[arg(long, env = "SIGNERD_TOKEN", global = true)]
    token: Option<String>,
    #[arg(long, env = "SIGNERD_TOKEN_FILE", global = true)]
    token_file: Option<PathBuf>,
    /// The wallet record on this machine (`init --out`); every status read raises its `last_seen_seq`,
    /// which `arm` needs to tell a rolled-back enclave from the one you last saw (REQ-r7, C-R7-5).
    #[arg(long, env = "OWNER_WALLET", global = true)]
    wallet_record: Option<PathBuf>,
    /// R8 (no tunnel): the daemon's status as a FILE (`signerd status --out …` on the server, carried
    /// here). With it, owner-cli never talks to the server: it reads the enclave's id, nonce, sequence
    /// and boot challenge from the file.
    #[arg(long, env = "OWNER_STATUS", global = true)]
    status_file: Option<PathBuf>,
    /// R8 (no tunnel): write the signed owner message to this FILE (hex) instead of sending it; carry it
    /// to the server and hand it to `signerd submit --file …`.
    #[arg(long, global = true)]
    out: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate an encrypted keyfile (owner, recovery or witness role).
    Keygen {
        /// Keyfile path (`--backend file`); ignored for the TPM.
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "owner")]
        role: String,
        /// `file` (encrypted keyfile), `tpm` (P-256 key created inside the TPM 2.0 and persisted; REQ-r6 §2)
        /// or `piv` (refused: a YubiKey PIV key is generated on the device by `ykman`, which holds the
        /// management key; owner-cli never does — it prints the recipe).
        #[arg(long, default_value = "file")]
        backend: String,
        /// TPM persistent handle for `--backend tpm` (0x81000100 is this project's; other handles belong to other keys).
        #[arg(long, default_value = "0x81000100")]
        handle: String,
        /// `--backend file` only: a reminder of WHERE the passphrase is kept (a password-manager entry, an
        /// envelope) — never what it is or what it looks like. Shown before every passphrase prompt.
        #[arg(long)]
        hint: Option<String>,
    },
    /// Show, set or clear the hint of a keyfile (`--key FILE`; setting asks the passphrase once, so the hint
    /// is checked against it) or the PIN hint in the wallet record (`--pin`, with `--wallet-record`).
    KeyHint {
        #[arg(long, conflicts_with = "pin")]
        key: Option<PathBuf>,
        #[arg(long)]
        pin: bool,
        #[arg(long, conflicts_with = "clear")]
        set: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    /// Write the SAME key into a NEW keyfile under a NEW passphrase (issue #135). Asks the old passphrase, then the
    /// new one twice. The old file is not changed and still opens with the old passphrase: put the new file on fresh
    /// media and destroy the old copies.
    KeyPassphrase {
        /// The existing keyfile.
        #[arg(long)]
        key: PathBuf,
        /// The new keyfile; must not exist.
        #[arg(long)]
        out: PathBuf,
        /// Where the NEW passphrase is kept (the old hint is not carried over).
        #[arg(long)]
        hint: Option<String>,
    },
    /// Print a key's public key (keyfile path, `tpm:<handle>` or `piv:<slot>[@<serial>]`; a YubiKey needs no PIN for this).
    Pubkey {
        #[arg(long)]
        key: String,
    },
    /// Verify a YubiKey slot's attestation to Yubico's pinned root: the key was GENERATED on that device, with
    /// PIN ALWAYS + touch ALWAYS (C-R6-3). No PIN needed. Prints a JSON record; `--out DIR` also saves the certificates.
    PivAttest {
        /// `piv:<slot>[@<serial>]`
        #[arg(long)]
        key: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Initialise the enclave wallet: keys generated inside, owner and recovery bound; stores the identity card and the recovery blob.
    Init {
        #[arg(long)]
        network: String,
        /// Owner key LOCATOR, never a raw key: keyfile path, `tpm:<handle>` or `piv:<slot>[@<serial>]`
        /// (a PIV slot is attested to Yubico's pinned root first and refused unless it verifies; C-R6-3).
        #[arg(long)]
        owner: String,
        /// Recovery public key, hex (a keyfile, kept offline; see `keygen --role recovery`) — or a file holding it.
        #[arg(long, conflicts_with = "recovery_pk_file")]
        recovery_pk: Option<String>,
        #[arg(long)]
        recovery_pk_file: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        /// T2 (C-R5-6): `init` runs the DCAP verifier BEFORE writing the record and refuses to write it on any
        /// failure. These are the `attest` inputs; on T1/T0 hardware no attestation exists and the record is
        /// written labeled TOFU.
        #[arg(long)]
        expect_mrenclave: Option<String>,
        #[arg(long)]
        signing_key_label: Option<String>,
        #[arg(long = "accept-advisory")]
        accept: Vec<String>,
        #[arg(long, default_value = "https://api.trustedservices.intel.com")]
        pccs: String,
        /// Accept an enclave built with AUTO_ARM (the pause after a restart compiled out; REQ-r7 §2.6).
        /// Without it, `init` refuses to write a record for such an enclave.
        #[arg(long)]
        accept_auto_arm: bool,
        /// R8 (no tunnel): the file `signerd init --out …` wrote on the server, carried here; nothing is sent.
        #[arg(long)]
        response: Option<PathBuf>,
        /// R8 (no tunnel, T2): the file `signerd quote --nonce <your nonce> --out …` wrote; verified here with `--nonce`.
        #[arg(long)]
        quote: Option<PathBuf>,
        /// The 32-byte hex nonce YOU chose for that quote (so a saved quote for another nonce is refused) — or the file you wrote it to.
        #[arg(long, conflicts_with = "nonce_file")]
        nonce: Option<String>,
        #[arg(long)]
        nonce_file: Option<PathBuf>,
        /// R14: bind the wallet to this TPM from birth — the `signerd tpm-info` file (the attestation key and the
        /// counter index). Needs `--tpm-proof-file` and `--tpm-proof-nonce-file`: your own attested read of the
        /// counter, taken just before (`GET /v1/tpm/certify?nonce=<your nonce>`). Without it the wallet is born
        /// unbound (T1, the laptop).
        #[arg(long, requires_all = ["tpm_proof_file", "tpm_proof_nonce_file"])]
        tpm_info_file: Option<PathBuf>,
        #[arg(long, requires = "tpm_info_file")]
        tpm_proof_file: Option<PathBuf>,
        #[arg(long, requires = "tpm_info_file")]
        tpm_proof_nonce_file: Option<PathBuf>,
        /// R14 part B: the verdict `tpm-verify-ak` wrote for this TPM (the platform's certified key vouches for your
        /// attestation key), or `none` — a TPM without a certified platform key (the laptop), stated in the record.
        #[arg(long, requires = "tpm_info_file")]
        tpm_provenance: Option<String>,
        /// REQ-r18: accept a wallet bound to the TPM counter ALONE (no chain index). Without this flag such a
        /// wallet is refused: on the counter alone root can make several children of one state sign (issue #63).
        #[arg(long, requires = "tpm_info_file")]
        counter_only: bool,
    },
    /// R14 part B: verify, on this machine, that the platform's certified attestation key (Azure vTPM: the AK at
    /// 0x81000003 with its Microsoft-issued certificate) certified YOUR attestation key over YOUR nonce; writes the
    /// verdict `init --tpm-provenance` takes. Every refusal is named (AK_CERT_CHAIN, AK_CERT_KEY, AK_CERTIFY_*).
    TpmVerifyAk {
        /// The file `signerd tpm-certify-ak --nonce-file <your nonce> --out …` wrote on the server.
        #[arg(long)]
        evidence_file: PathBuf,
        /// The 32-byte hex nonce you chose for it.
        #[arg(long)]
        nonce_file: PathBuf,
        /// The `signerd tpm-info` file: the attestation key you pin.
        #[arg(long)]
        tpm_info_file: PathBuf,
        /// The platform root certificate (PEM or DER), obtained from the provider, not from the server.
        #[arg(long)]
        root_file: PathBuf,
        /// Intermediate certificates (PEM bundle or one DER each); repeatable.
        #[arg(long = "chain-file")]
        chain_files: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Fill a mandate JSON's chain.checkpoint from a node (read-only RPC) or an Esplora API, and print the canonical hex + hash.
    PolicyBuild {
        #[arg(long)]
        json: PathBuf,
        #[arg(long)]
        node_rpc: Option<String>,
        #[arg(long)]
        node_cookie: Option<PathBuf>,
        /// e.g. https://mempool.space/signet/api
        #[arg(long)]
        esplora: Option<String>,
        #[arg(long)]
        checkpoint_height: Option<u32>,
        /// write the completed JSON back
        #[arg(long)]
        write: bool,
    },
    /// Show the installed mandate, or the diff between it and a JSON file.
    PolicyShow {
        #[arg(long)]
        json: Option<PathBuf>,
        /// R8 (no tunnel): the file `signerd policy --out …` wrote on the server, carried here, instead of the live daemon.
        #[arg(long)]
        installed_file: Option<PathBuf>,
    },
    /// Sign a mandate JSON with the owner key and submit it (nonce 0 = install; otherwise an update).
    PolicySign {
        #[arg(long)]
        json: PathBuf,
        #[arg(long)]
        key: String,
        /// For an update (no tunnel): the file `signerd policy --out …` wrote on the server, carried here. The
        /// mandate in it is taken as the installed one only if its hash is the one the attested status names.
        #[arg(long)]
        installed_file: Option<PathBuf>,
        /// For an update that LOOSENS, where no terminal is there to type the confirmation at (scripts).
        #[arg(long)]
        confirm_loosening: bool,
        /// override the nonce (default: installed + 1, or 0 when not installed)
        #[arg(long)]
        nonce: Option<u64>,
        /// print the message hex only; do not submit
        #[arg(long)]
        dry_run: bool,
    },
    /// Owner / recovery messages.
    Cancel {
        #[arg(long)]
        key: String,
    },
    Unfreeze {
        #[arg(long)]
        key: String,
        /// Sign although the enclave remembers less than your record or a receipt shows (issue #163): the state
        /// you would unfreeze is then an older one, with the mandate it had. Logged in the record.
        #[arg(long)]
        i_have_investigated: bool,
    },
    Rearm {
        #[arg(long)]
        key: String,
        #[arg(long)]
        seq: u64,
    },
    /// Approve THIS enclave load (REQ-r7): after every restart the enclave signs nothing until the owner
    /// signs the challenge it drew at that load. Needs `--wallet-record` (the sequence you last saw lives
    /// there, on this machine); refuses when the enclave remembers less than that — the signature of a
    /// state rollback — unless `--i-have-investigated` is given, which is logged in the record.
    Arm {
        #[arg(long)]
        key: String,
        /// Arm over a regression of the counts anyway (an owner-attested acceptance of a rollback; logged).
        #[arg(long)]
        i_have_investigated: bool,
        /// REQ-r12: accept the policy the enclave ATTESTS it holds (its `policy_digest`, as the tool printed it) in
        /// place of the one your record expects — only with --i-have-investigated; both digests are logged.
        #[arg(long)]
        accept_policy: Option<String>,
    },
    /// REQ-r9: pin the TPM counter that proves the state's freshness (or re-pin it after a mismatch).
    /// The counter value is taken from an ATTESTED read — the `signerd tpm-certify` answer over a nonce
    /// you chose — never from the status file (C-R9-D). Arms this load like `arm`.
    Anchor {
        #[arg(long)]
        key: String,
        /// The `signerd tpm-info --out` file (the transport's key and index Name) …
        #[arg(long, conflicts_with_all = ["ak_pk_file", "nv_name_file"])]
        tpm_info_file: Option<PathBuf>,
        /// … or the two values in files of their own (hex), as the owner verified them.
        #[arg(long, requires = "nv_name_file")]
        ak_pk_file: Option<PathBuf>,
        #[arg(long)]
        nv_name_file: Option<PathBuf>,
        /// The `signerd tpm-certify --nonce-file … --out` answer.
        #[arg(long)]
        proof_file: PathBuf,
        /// The nonce you gave to `tpm-certify` (32 bytes hex), the file you carried there.
        #[arg(long)]
        proof_nonce_file: PathBuf,
        /// Anchor over a regression of the counts anyway (an owner-attested acceptance of a rollback; logged).
        #[arg(long)]
        i_have_investigated: bool,
        /// REQ-r12: accept the policy the enclave ATTESTS it holds in place of the one your record expects — only
        /// with --i-have-investigated; both digests are logged.
        #[arg(long)]
        accept_policy: Option<String>,
        /// REQ-r18: bind (or keep) a wallet WITHOUT a chain index on the TPM counter alone. Asked once; recorded.
        /// On the counter alone root can make several children of one state sign (issue #63).
        #[arg(long)]
        counter_only: bool,
    },
    /// Hand the owner role to another key (a timelocked loosening, signed by the current owner).
    RotateOwner {
        #[arg(long)]
        key: String,
        /// New owner key LOCATOR, never a raw key (`piv:` is attested first; C-R6-3).
        #[arg(long)]
        new_owner: String,
    },
    /// Replace a lost owner key with the recovery key's signature.
    Recover {
        #[arg(long)]
        recovery_key: PathBuf,
        /// New owner key LOCATOR, never a raw key (`piv:` is attested first; C-R6-3).
        #[arg(long)]
        new_owner: String,
    },
    /// Freeze signing (no signature needed).
    Freeze,
    /// The owner's monitor (REQ-r4): verifies receipts under the identity key, watches the chain
    /// from an INDEPENDENT source for spends without a receipt, cross-checks the window cap, watches the
    /// feed, issues witness tokens when the mandate requires freshness, and FREEZES (unsigned) on any ALARM.
    Monitor {
        #[arg(long)]
        wallet: PathBuf,
        /// The owner's copy of the installed mandate JSON (caps, ownIndexGap, freshness).
        #[arg(long)]
        mandate: PathBuf,
        /// Independent chain source. Signet/dev: a public Esplora; for value: the owner's own node (C-R4-3).
        #[arg(long, default_value = "https://mempool.space/signet/api")]
        esplora: String,
        #[arg(long, default_value_t = 300)]
        interval: u64,
        /// Pause between Esplora requests in ms (a public Esplora rate-limits; 0 for the owner's node).
        #[arg(long, default_value_t = 300)]
        esplora_delay_ms: u64,
        /// Full scan of the whole reachable range every N passes; the others re-read addresses with history + the live window.
        #[arg(long, default_value_t = 12)]
        full_every: u64,
        /// Append-only JSONL journal (one line per pass = the heartbeat); the HWM sits beside it.
        #[arg(long, default_value = "monitor.jsonl")]
        journal: PathBuf,
        /// One pass, then exit 0 OK / 1 WARN / 2 ALARM.
        #[arg(long)]
        once: bool,
        /// Do not send FREEZE on ALARM (tests only; the reflex is on by default).
        #[arg(long)]
        no_freeze: bool,
        /// Witness key locator (keyfile or tpm:<handle>) when the mandate requires freshness.
        #[arg(long)]
        witness_key: Option<String>,
        /// Consecutive stalled passes before FEED_STALL becomes an ALARM.
        #[arg(long, default_value_t = 3)]
        stall_after: u32,
        /// Override the mandate's maxTipLag for the stall check (tests).
        #[arg(long)]
        max_tip_lag: Option<u32>,
        /// Upper bound on addresses scanned per branch (the computed range is usually far smaller).
        #[arg(long, default_value_t = 2000)]
        max_addresses: u32,
        /// The owner's own node as the chain source (C-R4-3): read-only RPC URL + cookie file; overrides --esplora.
        #[arg(long)]
        node_rpc: Option<String>,
        #[arg(long)]
        node_cookie: Option<PathBuf>,
        /// A spend without receipt the owner has reviewed and accepts (txid); persisted, stops re-alarming.
        #[arg(long = "acknowledge")]
        acknowledge: Vec<String>,
        /// WARN when the mandate's notAfterHeight is this many blocks away or fewer (1008 is about a week).
        #[arg(long, default_value_t = 1008)]
        mandate_end_warn: u32,
    },
    /// Status.
    Status,
    /// T2: fetch a DCAP quote for a fresh nonce from signerd and verify it HERE (REQ-r5 §4):
    /// 1 chain+collateral from Intel PCS, 2 DEBUG==0, 3 MRENCLAVE == card == pinned, 4 MRSIGNER/ProdID/SVN pinned,
    /// 5 card signature + tier T2-release, 6 report_data recomputed with this nonce, 7 TCB policy.
    /// A failure at any step refuses and names the step. The Intel SGX Root CA is pinned in this binary.
    Attest {
        #[arg(long)]
        wallet: PathBuf,
        /// Expected MRENCLAVE (hex) from the reproducible build; defaults to the wallet record's.
        #[arg(long)]
        expect_mrenclave: Option<String>,
        /// Expected MRSIGNER (hex); defaults to the pinned one in the record. `--pin` stores it on the first attest.
        #[arg(long)]
        expect_mrsigner: Option<String>,
        /// What the signing key is, stored with the pin: e.g. "dev key enclave-dev-2.28.pem, not a ceremony key".
        #[arg(long)]
        signing_key_label: Option<String>,
        /// Ledgered exception `ADVISORY-ID:YYYY-MM-DD:reason`, e.g. `INTEL-SA-00334:2026-11-03:LVI mitigated in the build (gate 6)`.
        /// Under SW_HARDENING_NEEDED every advisory the platform reports must be listed, or the quote is refused.
        #[arg(long = "accept-advisory")]
        accept: Vec<String>,
        /// Collateral source: Intel PCS v4 (authoritative). Not Azure THIM.
        #[arg(long, default_value = "https://api.trustedservices.intel.com")]
        pccs: String,
        /// Store MRSIGNER/ProdID/SVN and this attestation in the wallet record.
        #[arg(long)]
        pin: bool,
        /// Write the quote and the verification output as JSON.
        #[arg(long)]
        save: Option<PathBuf>,
        /// Negative vector: verify a previously saved quote (`--save` output) against a FRESH nonce — a
        /// genuine quote from an earlier run must be refused at step 6 (replay).
        #[arg(long)]
        replay: Option<PathBuf>,
        /// R8 (no tunnel): with `--replay <quote file>`, the 32-byte hex nonce YOU chose for it — then the
        /// file is the carried quote and must verify; without `--nonce`, `--replay` is the negative vector.
        #[arg(long, conflicts_with = "nonce_file")]
        nonce: Option<String>,
        /// The file you wrote that nonce to (`openssl rand -hex 32 > nonce.txt`).
        #[arg(long)]
        nonce_file: Option<PathBuf>,
    },
    /// Verify the recovery blob offline: decrypt with the recovery key, derive the xpub, compare.
    RecoveryVerify {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        recovery_key: PathBuf,
        /// print the 24 words (do this on an offline machine)
        #[arg(long)]
        print_mnemonic: bool,
    },
    /// Derive an address of the wallet. The default is the change branch (1): the place for your own money. A coin
    /// there never goes back to its payer, so money you move in from a wallet whose key is on the server cannot be
    /// "returned" to that key (REQ-r20). Branch 0 is the receive branch, where customers pay and refunds work.
    Address {
        #[arg(long)]
        wallet: PathBuf,
        /// 1 = change branch (your own money; the default), 0 = receive branch (customers' payments)
        #[arg(long, default_value_t = 1)]
        branch: u32,
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
    /// Build a PSBT spending one of the wallet's UTXOs (previous tx fetched from an Esplora API).
    PsbtBuild {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long, default_value = "https://mempool.space/signet/api")]
        esplora: String,
        /// The previous transaction's raw hex (from the operator's own node), instead of fetching it from the Esplora.
        #[arg(long)]
        prev_tx_hex: Option<String>,
        /// txid:vout of the wallet's coin
        #[arg(long)]
        utxo: String,
        /// branch/index of the coin's address. The default is the receive branch (0); a coin sent to an address
        /// that `owner-cli address` printed without `--branch` is on the change branch: pass `--branch 1`.
        #[arg(long, default_value_t = 0)]
        branch: u32,
        #[arg(long, default_value_t = 0)]
        index: u32,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        fee: u64,
        #[arg(long, default_value_t = 0)]
        change_index: u32,
        /// REQ-r20: pay `--to` by this voucher (the hex `owner-cli voucher` printed). Checked here against the
        /// address and the amount before the enclave sees it.
        #[arg(long, conflicts_with = "return_to_payer")]
        voucher: Option<String>,
        /// REQ-r20: the payment is a RETURN of this coin to the address that paid it. The transactions that funded
        /// the payment are fetched from the Esplora and attached; `--to` must be the address every one of them
        /// was spent from. The coin must be on the receive branch (`--branch 0`).
        #[arg(long)]
        return_to_payer: bool,
    },
    /// REQ-r20: sign a voucher — your permission to pay ONE address, up to an amount, until a block height. Needs no
    /// server: the enclave it is for comes from the wallet record. The enclave pays a voucher once, refuses it after
    /// `--not-after`, and refuses one that reaches more than 2016 blocks (about two weeks) above its chain tip.
    Voucher {
        /// The wallet record (`init --out`): names the enclave this voucher is for.
        #[arg(long)]
        wallet: PathBuf,
        /// The owner key (keyfile, `tpm:<handle>` or `piv:<slot>[@<serial>]`).
        #[arg(long)]
        key: String,
        /// The address to pay.
        #[arg(long)]
        to: String,
        /// The most this voucher pays, in satoshi.
        #[arg(long)]
        max_amount: u64,
        /// The last block height at which the enclave accepts it.
        #[arg(long)]
        not_after: u32,
    },
    /// Ask signerd to judge and sign a PSBT (base64 or hex); prints the signed PSBT and the receipt.
    Sign {
        #[arg(long)]
        psbt: String,
    },
    /// Finalize a signed P2WPKH PSBT and print the raw transaction hex.
    Finalize {
        #[arg(long)]
        psbt: String,
    },
    /// Broadcast a raw transaction through an Esplora API.
    Broadcast {
        #[arg(long, default_value = "https://mempool.space/signet/api")]
        esplora: String,
        #[arg(long)]
        tx_hex: String,
    },
    /// Issue a freshness-witness token (the monitor's job; here for tests and manual operation).
    WitnessToken {
        #[arg(long)]
        key: String,
        #[arg(long)]
        tip_hash: String,
        #[arg(long)]
        tip_height: u32,
        #[arg(long)]
        last_seen_seq: u64,
        #[arg(long, default_value_t = 1)]
        issued: u64,
        /// submit to signerd (cached for the next sign)
        #[arg(long)]
        submit: bool,
    },
}

/// A file written by `signerd … --out` wraps the answer as `{"http_status", "ok", "response"}`; a bare
/// answer (an older file, or a hand-copied one) is accepted as is.
fn unwrap_server_file(v: serde_json::Value) -> Result<serde_json::Value> {
    if let Some(r) = v.get("response") {
        if v.get("ok") == Some(&serde_json::Value::Bool(false)) {
            bail!("the server file records a refusal: {r}");
        }
        return Ok(r.clone());
    }
    Ok(v)
}

fn client(cli: &Cli) -> Result<Signerd> {
    if let Some(f) = &cli.status_file {
        let st = unwrap_server_file(serde_json::from_str(
            &std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?,
        )?)?;
        return Ok(Signerd {
            url: String::new(),
            token: String::new(),
            record: cli.wallet_record.clone(),
            offline: Some(st),
            out: cli.out.clone(),
        });
    }
    let token = match (&cli.token, &cli.token_file) {
        (Some(t), _) => t.clone(),
        (None, Some(f)) => std::fs::read_to_string(f)?.trim().to_string(),
        _ => bail!("--token or --token-file (live), or --status-file (no tunnel)"),
    };
    Ok(Signerd {
        url: cli.signerd.trim_end_matches('/').to_string(),
        token,
        record: cli.wallet_record.clone(),
        offline: None,
        out: cli.out.clone(),
    })
}

fn submit_message(sd: &Signerd, msg: &Message) -> Result<()> {
    if let Some(out) = &sd.out {
        std::fs::write(out, hex::encode(msg.encode()))?;
        println!("signed message written to {} — carry it to the server and run there: signerd submit --file <it> --out <answer>", out.display());
        return Ok(());
    }
    let r = sd.post("/v1/message", serde_json::json!({"message_hex": hex::encode(msg.encode())}))?;
    println!("{r}");
    Ok(())
}

/// A fresh P-256 signing key from the system's random source: 32 random bytes, taken again in the (2⁻³²) case
/// that they are not a valid scalar. Written out here because `p256` 0.14 draws keys through a `rand_core`
/// generation that this crate's `rand` does not implement; the bytes are the same either way.
fn random_p256_key() -> p256::ecdsa::SigningKey {
    use rand::RngCore;
    loop {
        let mut b = zeroize::Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(b.as_mut());
        if let Ok(k) = p256::ecdsa::SigningKey::from_slice(b.as_ref()) {
            return k;
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(rp) = cli.wallet_record.as_ref() {
        if let Ok(w) = std::fs::read_to_string(rp)
            .map_err(anyhow::Error::from)
            .and_then(|t| Ok(serde_json::from_str::<WalletRecord>(&t)?))
        {
            if let Some(h) = w.owner_pin_hint {
                let _ = PIN_HINT.set(h);
            }
        }
    }
    match &cli.cmd {
        Cmd::KeyHint { key, pin, set, clear } => {
            if *pin {
                let rec_path =
                    cli.wallet_record.clone().ok_or_else(|| anyhow!("--pin needs --wallet-record <wallet.json>"))?;
                let _lock = lock_record(&rec_path)?;
                let mut w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(&rec_path)?)?;
                if let Some(h) = set {
                    let h = h.trim();
                    if h.is_empty() || h.chars().count() > 200 {
                        bail!("hint: 1–200 characters");
                    }
                    if h.chars().all(|c| c.is_ascii_digit()) {
                        bail!(
                            "REFUSED: a PIN hint that is all digits looks like the PIN itself — say WHERE it is kept"
                        );
                    }
                    w.owner_pin_hint = Some(h.to_string());
                    write_record(&rec_path, &w)?;
                    println!("PIN hint set in {}", rec_path.display());
                } else if *clear {
                    w.owner_pin_hint = None;
                    write_record(&rec_path, &w)?;
                    println!("PIN hint cleared");
                } else {
                    println!("{}", w.owner_pin_hint.as_deref().unwrap_or("(no PIN hint in this record)"));
                }
                return Ok(());
            }
            let path = key.clone().ok_or_else(|| anyhow!("--key <keyfile> or --pin"))?;
            let mut kf: KeyFile = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            if let Some(h) = set {
                // the passphrase is asked once: the hint must belong to this key and must not contain it
                let pass =
                    passphrase(&format!("passphrase for the {} key (to check the hint against it)", kf.role), false)?;
                let probe = open_key_with(&path, &pass)?;
                drop(probe);
                kf.hint = Some(check_hint(h, &pass)?);
            } else if *clear {
                kf.hint = None;
            } else {
                println!("{}", kf.hint.as_deref().unwrap_or("(no hint in this keyfile)"));
                return Ok(());
            }
            let tmp = path.with_extension("hint.tmp");
            {
                use std::os::unix::fs::OpenOptionsExt;
                let f = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&tmp)?;
                if let Err(e) = serde_json::to_writer_pretty(&f, &kf)
                    .map_err(anyhow::Error::from)
                    .and_then(|()| sync_file_and_dir(&f, &tmp))
                {
                    drop(f);
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.context("writing the hint failed; keyfile untouched"));
                }
            }
            let check: KeyFile = serde_json::from_str(&std::fs::read_to_string(&tmp)?)?;
            if check.ct_hex != kf.ct_hex || check.pubkey_hex != kf.pubkey_hex {
                std::fs::remove_file(&tmp)?;
                bail!("rewrite check failed; keyfile untouched");
            }
            std::fs::rename(&tmp, &path)?;
            sync_file_and_dir(&std::fs::File::open(&path)?, &path)?;
            println!("hint {} for {}", if kf.hint.is_some() { "set" } else { "cleared" }, path.display());
            return Ok(());
        }
        Cmd::KeyPassphrase { key, out, hint } => {
            if out.exists() {
                bail!("{} exists; refusing to overwrite a key", out.display());
            }
            let kf: KeyFile = serde_json::from_str(&std::fs::read_to_string(key)?)?;
            check_keyfile_params(&kf)?;
            if let (Some(h), Err(_)) = (kf.hint.as_deref(), std::env::var("OWNER_PASSPHRASE")) {
                eprintln!("hint for the {} key: {h}", kf.role);
            }
            let old_pass = passphrase(&format!("CURRENT passphrase for the {} key", kf.role), false)?;
            let probe = open_key_with(key, &old_pass)?; // a wrong passphrase stops here, before the new one is asked
            drop(probe);
            // scripts and tests: OWNER_PASSPHRASE is the current one, OWNER_NEW_PASSPHRASE the new one
            let new_pass = match std::env::var("OWNER_NEW_PASSPHRASE") {
                Ok(p) => p,
                Err(_) => {
                    let a = rpassword::prompt_password(format!("NEW passphrase for the {} key: ", kf.role))?;
                    if rpassword::prompt_password("again: ")? != a {
                        bail!("passphrases differ");
                    }
                    a
                }
            };
            let pk = rekey_keyfile(key, &old_pass, out, &new_pass, hint.as_deref())?;
            if new_pass == old_pass {
                println!(
                    "same key ({}…), and THE SAME PASSPHRASE AS BEFORE (nothing about the passphrase changed): {}",
                    &hex::encode(pk)[..16],
                    out.display()
                );
            } else {
                println!("same key ({}…), new passphrase: {}", &hex::encode(pk)[..16], out.display());
            }
            println!(
                "written and flushed to the drive. The old file {} is unchanged and STILL OPENS WITH THE OLD PASSPHRASE, \
                 and so does every copy of it. Before any old copy is destroyed: make every new copy you mean to keep, \
                 unmount the drive, plug it in again and check each new copy there (recovery key: `recovery-verify`). \
                 Only then destroy the old media — deleting the file from a flash drive does not erase it",
                key.display()
            );
            if hint.is_none() {
                println!("no hint in the new file (the old hint described the old passphrase); set one with `key-hint --key {} --set …`", out.display());
            }
            return Ok(());
        }
        Cmd::Keygen { out, role, backend, handle, hint } => {
            if backend == "piv" {
                bail!(
                    "REFUSED: owner-cli does not generate YubiKey PIV keys (it never holds the management key). Generate the {role} key \
                     on the device, in a slot that is EMPTY (`ykman piv keys info <slot>` must say no key; another project's slot is never overwritten):\n  \
                     ykman piv keys generate -a ECCP256 --pin-policy ALWAYS --touch-policy ALWAYS <slot> <slot>.pub.pem\n\
                     then use the locator piv:<slot> (e.g. piv:9a); `owner-cli pubkey --key piv:<slot>` prints the key"
                );
            }
            if backend == "tpm" {
                let h = tpm_handle(&format!("tpm:{handle}")).unwrap()?;
                let pk = keygen_tpm(h, role)?;
                println!("TPM key created and persisted at 0x{h:08x}; locator: tpm:0x{h:08x}");
                println!("{}", hex::encode(pk));
                return Ok(());
            }
            let out = out.clone().ok_or_else(|| anyhow!("--out is required for --backend file"))?;
            let out = &out;
            let pk = keygen(out, role, hint.as_deref())?;
            println!(
                "{} key written to {} (scrypt N=2^18 + AES-256-GCM; keep it OFF the BTCPay box)",
                role,
                out.display()
            );
            println!("pubkey: {}", hex::encode(pk));
        }
        Cmd::Pubkey { key } => {
            if let Some(h) = tpm_handle(key) {
                let t = hw_signer::tpm::TpmSigner::open_persistent(h?).map_err(|e| anyhow!("TPM open: {e}"))?;
                println!("{}", hex::encode(tpm_pk(&t)?));
            } else if let Some(p) = piv_locator(key) {
                let (slot, serial) = p?;
                let y = open_piv(slot, serial, false)?;
                eprintln!(
                    "YubiKey serial {} slot {}: P-256, PIN policy {:?}, touch policy {:?}",
                    y.serial(),
                    hw_signer::yubikey_piv::slot_name(slot),
                    y.pin_policy(),
                    y.touch_policy()
                );
                println!("{}", hex::encode(hw_pk(&y, "YubiKey")?));
            } else {
                println!("{}", hex::encode(pubkey_of(Path::new(key))?));
            }
        }
        Cmd::PivAttest { key, out } => {
            let (slot, serial) = piv_locator(key).ok_or_else(|| anyhow!("--key must be piv:<slot>[@<serial>]"))??;
            let y = open_piv(slot, serial, false)?;
            let pk = hw_pk(&y, "YubiKey")?;
            let (slot_der, f9_der) = piv_certs(&y)?;
            let a = piv_attest::verify(&slot_der, &f9_der, y.serial(), &pk)?;
            if let Some(dir) = out {
                std::fs::create_dir_all(dir)?;
                let name = hw_signer::yubikey_piv::slot_name(slot);
                std::fs::write(dir.join(format!("slot-{name}.attest.der")), &slot_der)?;
                std::fs::write(dir.join("f9.der"), &f9_der)?;
                std::fs::write(dir.join(format!("slot-{name}.attest.json")), serde_json::to_vec_pretty(&a)?)?;
                eprintln!("certificates and record written to {} (they name the device's serial: keep them out of the repository)", dir.display());
            }
            println!("{}", serde_json::to_string_pretty(&a)?);
            eprintln!(
                "ATTESTED: generated on YubiKey {} (firmware {}), PIN {} / touch {}, chain {}",
                a.serial,
                a.firmware,
                a.pin_policy,
                a.touch_policy,
                a.chain.join(" <- ")
            );
        }
        Cmd::TpmVerifyAk { evidence_file, nonce_file, tpm_info_file, root_file, chain_files, out } => {
            let (ak, _) = read_tpm_info(tpm_info_file)?;
            let nonce = <[u8; 32]>::try_from(hex::decode(std::fs::read_to_string(nonce_file)?.trim())?.as_slice())
                .map_err(|_| anyhow!("nonce: 32 bytes"))?;
            let v = unwrap_server_file(serde_json::from_str(&std::fs::read_to_string(evidence_file)?)?)?;
            let hx = |k: &str| -> Result<Vec<u8>> {
                Ok(hex::decode(v[k].as_str().ok_or_else(|| anyhow!("evidence file: {k}"))?)?)
            };
            let ev = tpm_provenance::Evidence {
                attest: hx("attest_hex")?,
                sig_alg: u16::try_from(v["sig_alg"].as_u64().ok_or_else(|| anyhow!("evidence file: sig_alg"))?)?,
                sig: hx("sig_hex")?,
                platform_ak_public: hx("platform_ak_public_hex")?,
                our_ak_public: hx("our_ak_public_hex")?,
                ak_cert_der: hx("ak_cert_der_hex")?,
            };
            let root = tpm_provenance::read_certs(&std::fs::read(root_file)?)?;
            let [root] = root.as_slice() else { bail!("--root-file: exactly one certificate") };
            let mut inter = Vec::new();
            for f in chain_files {
                inter.extend(tpm_provenance::read_certs(&std::fs::read(f)?)?);
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
            let verdict =
                tpm_provenance::verify(&ev, &ak, &nonce, root, &inter, tpm_provenance::AZURE_VTPM_ROOT_SHA256, now)?;
            for (i, c) in verdict.chain.iter().enumerate() {
                println!("  {i}: {c}");
            }
            println!(
                "VERIFIED: the platform's certified key vouches for your attestation key {}… (root {})",
                hex::encode(&ak[1..7]),
                verdict.root_sha256
            );
            std::fs::write(
                out,
                serde_json::to_string_pretty(&serde_json::json!({
                    "ak_pk_hex": hex::encode(ak),
                    "root_sha256": verdict.root_sha256,
                    "chain": verdict.chain,
                    "verified_at": now_utc(),
                }))?,
            )?;
            println!("verdict written to {}; next: init … --tpm-provenance {}", out.display(), out.display());
        }
        Cmd::Init {
            network,
            owner,
            recovery_pk,
            recovery_pk_file,
            out,
            expect_mrenclave,
            signing_key_label,
            accept,
            pccs,
            accept_auto_arm,
            response,
            quote,
            nonce,
            nonce_file,
            tpm_info_file,
            tpm_proof_file,
            tpm_proof_nonce_file,
            tpm_provenance,
            counter_only,
        } => {
            // before anything is asked of the enclave (it gives the blob out once): never over an existing record —
            // that file may hold the only copy of ANOTHER wallet's recovery blob (review of #145)
            if out.exists() {
                bail!("REFUSED: {} exists. `init` writes the record of a NEW wallet and never over another file: the one there may hold the only copy of an older wallet's recovery blob. Keep it under another name (for example wallet-<its fingerprint>.json) or give another --out; nothing was sent to the signer", out.display());
            }
            let recovery_pk = &value_or_file(recovery_pk, recovery_pk_file, "--recovery-pk or --recovery-pk-file")?;
            // R14: the TPM the wallet is born bound to, verified on THIS machine before anything is sent
            let genesis = match (tpm_info_file, tpm_proof_file, tpm_proof_nonce_file) {
                (Some(i), Some(p), Some(n)) => {
                    let (ak, nv) = read_tpm_info(i)?;
                    // part B first: who vouches for this TPM — fail-closed unless the owner states `none`
                    let prov = match tpm_provenance.as_deref() {
                        None => bail!("REFUSED: --tpm-info-file needs --tpm-provenance <the tpm-verify-ak verdict file | none> (R14 part B)"),
                        Some("none") => {
                            eprintln!("WARNING: TPM provenance NONE — no platform key vouches for this TPM; a software TPM root set up before init would be pinned as genuine (THREAT-MODEL, TOFU). Your explicit choice; recorded.");
                            "none".to_string()
                        }
                        Some(f) => {
                            let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(f)?)?;
                            if v["ak_pk_hex"].as_str().map(|x| x.to_lowercase()) != Some(hex::encode(ak)) {
                                bail!("REFUSED: the provenance verdict {f} is for another attestation key than the tpm-info file names");
                            }
                            let root = v["root_sha256"].as_str().unwrap_or("").to_string();
                            println!("TPM provenance: verified under root {root}… ({})", v["verified_at"].as_str().unwrap_or(""));
                            format!("verified: root {root}, {}", v["verified_at"].as_str().unwrap_or(""))
                        }
                    };
                    let read = owner_attested_read(&ak, &nv, p, n)?;
                    println!(
                        "TPM (your attested read): counter {read}, index {}…, key {}…",
                        hex::encode(&nv[..6]),
                        hex::encode(&ak[1..7])
                    );
                    Some((ak, nv, read, prov))
                }
                _ => None,
            };
            let sent_genesis = genesis.as_ref().map(|(a, n, _, _)| (*a, *n));
            let nonce = &match (nonce, nonce_file) {
                (None, Some(f)) => Some(std::fs::read_to_string(f)?.trim().to_string()),
                (n, _) => n.clone(),
            };
            // no tunnel: with a carried response nothing is sent from this machine at all
            let sd = match response {
                Some(_) => Signerd {
                    url: String::new(),
                    token: String::new(),
                    record: cli.wallet_record.clone(),
                    offline: Some(serde_json::Value::Null),
                    out: cli.out.clone(),
                },
                None => client(&cli)?,
            };
            let (opk, owner_label) = owner_pk_of_locator(owner)?;
            let owner_pk = &hex::encode(opk);
            eprintln!("owner key: {owner_label}");
            if owner_pk == recovery_pk {
                bail!("owner and recovery keys must differ (and live on different media and machines)");
            }
            let net = network_of(network)?;
            let r = match response {
                Some(f) => unwrap_server_file(serde_json::from_str(
                    &std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?,
                )?)?,
                None => {
                    let mut body = serde_json::json!({"network": net as u8, "owner_pk_hex": owner_pk, "recovery_pk_hex": recovery_pk});
                    if let Some((a, n)) = sent_genesis.as_ref() {
                        body["genesis_ak_pk_hex"] = hex::encode(a).into();
                        body["genesis_nv_name_hex"] = hex::encode(n).into();
                    }
                    sd.post("/v1/init", body)?
                }
            };
            let card_hex = r["card_hex"].as_str().unwrap_or("").to_string();
            let card = IdentityCard::decode(&hex::decode(&card_hex)?).map_err(|_| {
                anyhow!("the identity card does not decode as a v3 card (R14: the card names the genesis anchor) — an enclave before R14 returned an older card; a new measurement is a new wallet: do not record this one")
            })?;
            let identity_pk = hex::decode(r["identity_pk"].as_str().unwrap_or(""))?;
            let card_sig = <[u8; 64]>::try_from(hex::decode(r["card_sig_hex"].as_str().unwrap_or(""))?.as_slice())
                .map_err(|_| anyhow!("card sig"))?;
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let idpk = <[u8; 33]>::try_from(identity_pk.as_slice()).map_err(|_| anyhow!("identity pk"))?;
            if !signer_core::sign::verify_digest_secp(&secp, &idpk, &card.digest(), &card_sig) {
                bail!("identity card signature does not verify — do not fund this wallet");
            }
            if card.identity_pk != idpk
                || Xpub::decode(&card.xpub).map(|x| x.to_string()).unwrap_or_default()
                    != r["xpub"].as_str().unwrap_or("")
            {
                bail!("identity card does not name the returned wallet — do not fund this wallet");
            }
            // R13 (F-2026-12-02-01): the card names the keys the enclave bound; they must be the ones THIS tool
            // holds and sent — compared before anything is recorded or printed as a wallet
            check_card_keys(&card, &opk, recovery_pk)?;
            // R14: and the genesis anchor this tool sent (or none), with a birth counter not below the owner's read
            check_card_genesis(&card, sent_genesis.as_ref(), genesis.as_ref().map(|g| g.2))?;
            // REQ-r18: and which binding it was born with — a chain, or the counter alone only when asked for
            let chain = check_card_chain(&card, *counter_only)?;
            if sent_genesis.is_none() {
                // the one binding init is silent about (the counter alone is refused or warned of above): none
                println!("NOTE: this wallet is created WITHOUT a TPM binding, and you run it at your own risk. A rolled-back state is caught only on your side, by the record `arm` compares with and by the monitor. And every start you approve can leave an earlier approved copy signing beside the new one (issue #141). The project recommends a wallet born with the TPM's chain index, which a later `anchor` cannot add. If this server has a TPM, now is the time to start over: fund nothing, wipe the signer's state directory and follow \"How do I put a TPM in front of the signer?\" in the FAQ.");
            }
            let mut rec = WalletRecord {
                network: network.clone(),
                xpub: r["xpub"].as_str().unwrap_or("").into(),
                fingerprint: r["fingerprint"].as_str().unwrap_or("").into(),
                identity_pk: hex::encode(idpk),
                mrsigner: None,
                signing_key_label: None,
                isv_prod_id: None,
                isv_svn: None,
                attested: None,
                trust_label: None,
                enclave_id: hex::encode(signer_core::sha256(&idpk)),
                card_hex,
                card_sig_hex: hex::encode(card_sig),
                mrenclave: hex::encode(card.mrenclave),
                tier: card.tier.clone(),
                recovery_blob_hex: r["recovery_blob_hex"].as_str().unwrap_or("").into(),
                // the ATTESTED keys (equal to the sent ones, checked above), normalised hex
                owner_pk: hex::encode(card.owner_pk),
                recovery_pk: hex::encode(card.recovery_pk),
                last_seen_seq: Some(0),
                rollback_acceptances: None,
                owner_pin_hint: None,
                last_seen_ops: Some(0),
                last_seen_nonce: Some(0),
                policy: None,
                genesis: card.genesis.as_ref().map(|(g, born)| GenesisRecord {
                    ak_pk: hex::encode(g.ak_pk),
                    nv_name: hex::encode(g.nv_name),
                    counter_at_init: *born,
                    owner_read: genesis.as_ref().map(|x| x.2).unwrap_or(0),
                    provenance: genesis.as_ref().map(|x| x.3.clone()).unwrap_or_default(),
                    chain,
                }),
                last_seen_chain: None,
                counter_only_chosen: None,
            };
            if *counter_only && rec.genesis.as_ref().is_some_and(|g| g.chain.is_none()) {
                rec.counter_only_chosen = Some(format!("{} init --counter-only", now_utc()));
            }
            // #172: no record for a wallet of this kind in a build the project has withdrawn
            withdrawn::refuse_init(&rec.mrenclave, rec.genesis.as_ref().is_some_and(|g| g.chain.is_some()))?;
            if is_auto_arm(&rec.tier) {
                eprintln!("AUTO_ARM: this enclave was built with the pause after a restart compiled OUT (REQ-r7 §2.6). Rollback protection is OFF: the loss bound against root is the hot-wallet float. It has its own MRENCLAVE and is never ceremony-signed.");
                if !*accept_auto_arm {
                    bail!("REFUSED: not writing a record for an AUTO_ARM enclave without --accept-auto-arm (the enclave holds a fresh key set: wipe signerd's state dir if you did not mean this)");
                }
            }
            // C-R5-6: on T2 the verifier decides whether a record exists at all. The enclave has
            // generated its keys either way; a failed attestation means: do not keep, do not fund —
            // wipe the daemon's state and start over.
            if tier_base(&rec.tier) == "T2-release" {
                println!("T2 card: running the verifier before writing the record (C-R5-6)");
                if sd.offline.is_some() && quote.is_none() {
                    bail!("REFUSED: a T2 card with no tunnel needs the quote as a file: on the server `signerd quote --nonce <your 32-byte hex> --out quote.json`, then here `--quote quote.json --nonce <the same hex>`; no record is written");
                }
                if let Err(e) = attest_record(
                    &sd,
                    &mut rec,
                    expect_mrenclave.clone(),
                    None,
                    signing_key_label.clone(),
                    accept,
                    pccs,
                    true,
                    quote.clone(),
                    nonce.clone(),
                ) {
                    bail!("REFUSED: attestation failed — {e}\nThe wallet record is NOT written. The enclave holds a fresh, untrusted key set: wipe signerd's state dir and initialise again; do not fund.");
                }
                rec.trust_label = Some("attested".into());
            } else {
                rec.trust_label = Some(format!(
                    "TOFU: tier {} — no attestation exists on this hardware; the identity card is trusted on first use",
                    rec.tier
                ));
                println!("WARNING: {} (not attested)", rec.trust_label.as_deref().unwrap_or(""));
            }
            write_record(out, &rec)?; // synced before the line below says it was written: the blob's only copy
            println!("wallet record written to {}", out.display());
            println!("The recovery blob (the wallet's seed, encrypted to your recovery key) is in this file, and the signer does not store it: the only other copy is the init answer this record was made from, if it came as a file. Copy {} to a second place now — if this machine is lost and the server fails after it, the recovery key has nothing left to open — and then delete the init answer file, here and on the server. The record shows the wallet's addresses and balance (through the xpub) to whoever reads it, and next to the recovery key it is the seed behind that key's passphrase.", out.display());
            println!("tier:        {}", rec.tier);
            println!("MRENCLAVE:   {}", rec.mrenclave);
            println!("xpub:        {}", rec.xpub);
            println!("fingerprint: {}", rec.fingerprint);
            println!("enclave id:  {}", rec.enclave_id);
            println!("Next: verify the recovery blob OFFLINE (`recovery-verify`), then `policy-build` and `policy-sign` (nonce 0 installs).");
        }
        Cmd::PolicyBuild { json, node_rpc, node_cookie, esplora, checkpoint_height, write } => {
            let text = std::fs::read_to_string(json)?;
            let mut j: MandateJson = serde_json::from_str(&text).context("mandate JSON (unknown fields are errors)")?;
            if let (Some(url), Some(cookie)) = (node_rpc, node_cookie) {
                let node = Node::new(url, cookie)?;
                let height = match checkpoint_height {
                    Some(h) => *h,
                    None => {
                        let headers = json_u32(
                            &node.rpc("getblockchaininfo", serde_json::json!([]))?["headers"],
                            "node headers height",
                        )?;
                        headers
                            .checked_sub(6)
                            .ok_or_else(|| anyhow!("the node's chain is shorter than 6 blocks: no checkpoint to pin"))?
                    }
                };
                j.chain = Some(ChainJson { checkpoint: node.checkpoint(height)? });
                println!("checkpoint filled from the node at height {height}");
            } else if let Some(es) = esplora {
                let es = es.trim_end_matches('/');
                let b = busy("fetching the chain checkpoint from the explorer (network)");
                let tip: u32 = http()?
                    .get(format!("{es}/blocks/tip/height"))
                    .send()?
                    .error_for_status()?
                    .text()?
                    .trim()
                    .parse()?;
                let height = checkpoint_height.unwrap_or(tip.saturating_sub(6));
                let hdr = |h: u32| -> Result<serde_json::Value> {
                    let hash = http()?.get(format!("{es}/block-height/{h}")).send()?.error_for_status()?.text()?;
                    let v: serde_json::Value =
                        http()?.get(format!("{es}/block/{}", hash.trim())).send()?.error_for_status()?.json()?;
                    Ok(v)
                };
                let h = hdr(height)?;
                let p = hdr(period_start(height))?;
                drop(b);
                j.chain = Some(ChainJson {
                    checkpoint: CheckpointJson {
                        hash: h["id"].as_str().unwrap_or("").into(),
                        height,
                        time: json_u32(&h["timestamp"], "block timestamp")?,
                        bits: format!("{:08x}", json_u64(&h["bits"], "block bits")?),
                        period_start_time: json_u32(&p["timestamp"], "period start timestamp")?,
                        period_bits: format!("{:08x}", json_u64(&p["bits"], "period start bits")?),
                    },
                });
                println!("checkpoint filled from {es} at height {height} (tip {tip})");
            }
            let m = to_mandate(&j)?;
            if *write {
                std::fs::write(json, serde_json::to_string_pretty(&j)?)?;
                println!("written back to {}", json.display());
            }
            for (k, v) in describe(&m) {
                println!("  {k:<28} {v}");
            }
            print_scan_cost(&m);
            print_overlaps(&m);
            print_payout_lines(&m);
            println!("canonical hex: {}", hex::encode(m.encode()));
        }
        Cmd::PolicyShow { json, installed_file } => {
            let p = match installed_file {
                Some(f) => unwrap_server_file(serde_json::from_str(
                    &std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?,
                )?)?,
                None => client(&cli)?.get("/v1/policy")?,
            };
            let installed = Mandate::decode(&hex::decode(p["mandate_hex"].as_str().unwrap_or(""))?)
                .map_err(|_| anyhow!("installed mandate undecodable"))?;
            println!("installed (nonce {}):", p["nonce"]);
            match json {
                None => {
                    for (k, v) in &describe(&installed) {
                        println!("  {k:<28} {v}");
                    }
                    // an overlap already in force shows here (docs/POLICY.md, "One entry for every address")
                    print_overlaps(&installed);
                    print_payout_lines(&installed);
                }
                Some(path) => {
                    let j: MandateJson = serde_json::from_str(&std::fs::read_to_string(path)?)?;
                    let new = to_mandate(&j)?;
                    let change = print_mandate_diff(&installed, &new);
                    println!("UNVERIFIED preview: the installed side is as the server gave it, not attested — the authoritative difference is the one `policy-sign` prints before it signs");
                    print_scan_cost(&new);
                    print_overlaps(&new);
                    print_payout_lines(&new);
                    match change {
                        Ok(Change::Tightening) => println!("classification: TIGHTENING (applies at once)"),
                        Ok(Change::Loosening) => println!(
                            "classification: LOOSENING (waits {} blocks after acceptance)",
                            installed.timelock_blocks
                        ),
                        Err(e) => println!("classification: REFUSED — immutable field changed: {e:?}"),
                    }
                }
            }
            if !p["pending"].is_null() {
                println!("pending: {}", p["pending"]);
            }
        }
        Cmd::PolicySign { json, key, nonce, dry_run, installed_file, confirm_loosening } => {
            let j: MandateJson = serde_json::from_str(&std::fs::read_to_string(json)?)?;
            let m = to_mandate(&j)?;
            let sd = client(&cli)?;
            let enclave_id = sd.enclave_id()?;
            let st = sd.get("/v1/status")?;
            let nonce_typed = *nonce;
            let nonce = match nonce {
                Some(n) => *n,
                None => {
                    if st["installed"].as_bool() == Some(true) {
                        next_nonce(json_u64(&st["nonce"], "status nonce")?)?
                    } else {
                        0
                    }
                }
            };
            if nonce == 0 {
                let history = match &cli.wallet_record {
                    Some(p) => {
                        let w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(p)?)?;
                        w.policy.is_some() || w.last_seen_ops.unwrap_or(0) > 0 || w.last_seen_seq.unwrap_or(0) > 0
                    }
                    None => false,
                };
                install_allowed(
                    st["installed"].as_bool() == Some(true),
                    cli.wallet_record.is_some(),
                    history,
                    nonce_typed,
                )?;
                // what the tool cannot see and the owner knows (the co-author's re-read of #144): a record without
                // history cannot tell a first install from a state rolled back to before one
                println!("FIRST INSTALL: the signer says that no mandate was ever installed on this wallet. If this wallet ever had a mandate, or has ever paid out, STOP and do not sign: a state from before your install is answering.");
            }
            println!(
                "signing mandate {} for enclave {} at nonce {nonce}",
                hex::encode(m.hash()),
                hex::encode(enclave_id)
            );
            for (k, v) in describe(&m) {
                println!("  {k:<28} {v}");
            }
            print_scan_cost(&m);
            print_overlaps(&m);
            print_payout_lines(&m);
            // issue #125 (DESIGN "policy diff is mandatory before policy sign"): an update is shown against the
            // installed mandate the enclave attests, and a loosening is signed only on a confirmation of its own
            if nonce != 0 {
                let shown = match installed_file {
                    Some(f) => unwrap_server_file(serde_json::from_str(
                        &std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?,
                    )?)?,
                    None => sd.get("/v1/policy").context("the installed mandate is needed for the difference: with no tunnel, write it on the server with `signerd policy --out <file>`, carry the file here and pass --installed-file <file>")?,
                };
                let installed = installed_for_update(
                    cli.wallet_record.is_some(),
                    &st,
                    shown["mandate_hex"].as_str().unwrap_or(""),
                )?;
                println!(
                    "the difference from the installed mandate {} (attested by the enclave):",
                    hex::encode(installed.hash())
                );
                match print_mandate_diff(&installed, &m) {
                    Ok(Change::Tightening) => println!("classification: TIGHTENING (applies at once)"),
                    Ok(Change::Loosening) => {
                        println!(
                            "classification: LOOSENING (waits {} blocks after acceptance)",
                            installed.timelock_blocks
                        );
                        if st["chain_frozen"].as_bool() == Some(true) && installed.checkpoint != m.checkpoint {
                            println!("  BUT the signer is frozen by a deep reorg: a changed checkpoint is a re-pin and applies AT ONCE, at the same height too — it does not wait");
                        }
                        let typed = if !*confirm_loosening && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                            eprint!("This update LOOSENS the mandate. Type LOOSEN to sign it, anything else to stop: ");
                            let mut line = String::new();
                            std::io::stdin().read_line(&mut line)?;
                            Some(line)
                        } else {
                            None
                        };
                        loosening_confirmed(*confirm_loosening, typed.as_deref())?;
                    }
                    Err(e) => bail!("POLICY_IMMUTABLE: this update changes a field no update may change ({e:?}); the enclave would refuse it; nothing was signed"),
                }
                // the enclave refuses every update while one is pending, and the refusal does not use up the nonce:
                // a message signed now would stay valid, to be handed in after the pending change is in force
                if !st["pending"].is_null() {
                    bail!("POLICY_PENDING: a change is pending in the enclave ({}); it refuses every update until that one is in force or cancelled, and a message signed now would stay valid for later — nothing was signed. Cancel the pending change first, or wait for it and sign against the mandate then in force", st["pending"]);
                }
            }
            // WYSIWYS: what is hashed is exactly the canonical bytes shown above (hash line)
            let okey = open_locator(key)?;
            println!("signer (owner key): {}", hex::encode(okey.pk));
            let mut msg = Message::PolicyUpdate { enclave_id, nonce, mandate: m.encode(), sig: [0; 64] };
            sign_message(&okey, &mut msg)?;
            if *dry_run {
                println!("message hex: {}", hex::encode(msg.encode()));
                return Ok(());
            }
            // REQ-r12 §2.4: this mandate is the owner's own — the record accepts it when the attested status shows it
            // installed (a tightening) or pending (a loosening), and at its activation
            authorize(&cli, |p| p.authorized_mandates.push(hex::encode(m.hash())))?;
            if nonce == 0 {
                if sd.out.is_some() {
                    submit_message(&sd, &msg)?; // `signerd submit` routes a nonce-0 PolicyUpdate to /v1/install
                } else {
                    let r = sd.post(
                        "/v1/install",
                        serde_json::json!({"mandate_hex": hex::encode(m.encode()), "sig_hex": hex::encode(msg.sig())}),
                    )?;
                    println!("installed: {r}");
                }
            } else {
                submit_message(&sd, &msg)?;
            }
        }
        Cmd::Cancel { key } => {
            let sd = client(&cli)?;
            let okey = open_locator(key)?;
            let mut msg = Message::Cancel { enclave_id: sd.enclave_id()?, nonce: sd.next_nonce()?, sig: [0; 64] };
            sign_message(&okey, &mut msg)?;
            authorize(&cli, |p| p.authorized_cancel = true)?;
            submit_message(&sd, &msg)?;
        }
        Cmd::Unfreeze { key, i_have_investigated } => {
            let sd = client(&cli)?;
            // Issue #163: an `unfreeze` names the enclave and the next number, not a state. Signed for an older
            // state that root has frozen, it puts that state's mandate back to work. So the state is compared with
            // the record first, as `arm` does: the record and the receipts BEFORE the status. The number that is signed
            // comes from the status that was compared: a later answer of the daemon can be another state's (the
            // co-author's review of #170).
            let nonce = match cli.wallet_record.as_ref() {
                None => {
                    eprintln!("note: no --wallet-record given — the state you unfreeze is NOT compared with what you last saw; an older state, with its older mandate, would be unfrozen unnoticed");
                    sd.next_nonce()?
                }
                Some(rec_path) => {
                    let w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(rec_path)?)?;
                    let receipt_seq = receipt_seq_for_override(&sd, &w);
                    let st = sd.get("/v1/status")?;
                    let (_, _, compared, regressions) = count_regressions(&w, &st, receipt_seq)?;
                    if !regressions.is_empty() {
                        eprintln!("ROLLBACK SIGNATURE: {}. The frozen state is an older one than you last saw: unfreezing it puts its mandate back to work.", regressions.join("; "));
                        if !*i_have_investigated {
                            bail!("REFUSED to unfreeze over a rollback signature; after investigating, repeat with --i-have-investigated (logged in the record)");
                        }
                        let line = format!(
                            "{} unfreeze with --i-have-investigated over: {}",
                            now_utc(),
                            regressions.join("; ")
                        );
                        eprintln!("ACCEPTED BY THE OWNER and logged: {line}");
                        let _lock = lock_record(rec_path)?;
                        let mut now: WalletRecord = serde_json::from_str(&std::fs::read_to_string(rec_path)?)?;
                        now.rollback_acceptances.get_or_insert_with(Vec::new).push(line);
                        write_record(rec_path, &now)?;
                    }
                    let n = next_nonce(compared)?;
                    eprintln!("owner message nonce {n} (the compared status's {compared} + 1)");
                    n
                }
            };
            let okey = open_locator(key)?;
            let mut msg = Message::Unfreeze { enclave_id: sd.enclave_id()?, nonce, sig: [0; 64] };
            sign_message(&okey, &mut msg)?;
            authorize(&cli, |p| p.authorized_unfreeze = true)?;
            submit_message(&sd, &msg)?;
        }
        Cmd::Rearm { key, seq } => {
            let sd = client(&cli)?;
            let okey = open_locator(key)?;
            let mut msg =
                Message::Rearm { enclave_id: sd.enclave_id()?, nonce: sd.next_nonce()?, seq: *seq, sig: [0; 64] };
            sign_message(&okey, &mut msg)?;
            submit_message(&sd, &msg)?;
        }
        Cmd::RotateOwner { key, new_owner } => {
            let sd = client(&cli)?;
            let (new_owner_pk, label) = owner_pk_of_locator(new_owner)?;
            eprintln!("new owner: {label}");
            let okey = open_locator(key)?;
            let mut msg = Message::RotateOwner {
                enclave_id: sd.enclave_id()?,
                nonce: sd.next_nonce()?,
                new_owner_pk,
                sig: [0; 64],
            };
            sign_message(&okey, &mut msg)?;
            authorize(&cli, |p| p.authorized_owner_pk = Some(hex::encode(new_owner_pk)))?;
            submit_message(&sd, &msg)?;
        }
        Cmd::Recover { recovery_key, new_owner } => {
            let sd = client(&cli)?;
            let (new_owner_pk, label) = owner_pk_of_locator(new_owner)?;
            eprintln!("new owner: {label}");
            let rkey = open_key(recovery_key)?;
            let mut msg =
                Message::Recover { enclave_id: sd.enclave_id()?, nonce: sd.next_nonce()?, new_owner_pk, sig: [0; 64] };
            sign_message(&rkey, &mut msg)?;
            authorize(&cli, |p| p.authorized_owner_pk = Some(hex::encode(new_owner_pk)))?;
            submit_message(&sd, &msg)?;
        }
        Cmd::Freeze => {
            let sd = client(&cli)?;
            println!("{}", sd.post("/v1/freeze", serde_json::json!({}))?);
        }
        Cmd::Attest {
            wallet,
            expect_mrenclave,
            expect_mrsigner,
            signing_key_label,
            accept,
            pccs,
            pin,
            save,
            replay,
            nonce,
            nonce_file,
        } => {
            let nonce = &match (nonce, nonce_file) {
                (None, Some(f)) => Some(std::fs::read_to_string(f)?.trim().to_string()),
                (n, _) => n.clone(),
            };
            // a carried quote needs no server; a live attest does
            let sd = if replay.is_some()
                && nonce.is_some()
                && cli.token.is_none()
                && cli.token_file.is_none()
                && cli.status_file.is_none()
            {
                Signerd {
                    url: String::new(),
                    token: String::new(),
                    record: cli.wallet_record.clone(),
                    offline: Some(serde_json::Value::Null),
                    out: cli.out.clone(),
                }
            } else {
                client(&cli)?
            };
            attest(
                &sd,
                wallet,
                expect_mrenclave.clone(),
                expect_mrsigner.clone(),
                signing_key_label.clone(),
                accept,
                pccs,
                *pin,
                save.clone(),
                replay.clone(),
                nonce.clone(),
            )?;
        }
        Cmd::Monitor {
            wallet,
            mandate,
            esplora,
            interval,
            esplora_delay_ms,
            full_every,
            journal,
            once,
            no_freeze,
            witness_key,
            stall_after,
            max_tip_lag,
            max_addresses,
            node_rpc,
            node_cookie,
            acknowledge,
            mandate_end_warn,
        } => {
            let sd = client(&cli)?;
            let cfg = monitor::Cfg {
                wallet: wallet.clone(),
                mandate: mandate.clone(),
                esplora: esplora.clone(),
                interval: *interval,
                journal: journal.clone(),
                once: *once,
                freeze: !*no_freeze,
                witness_key: witness_key.clone(),
                stall_after: *stall_after,
                max_tip_lag: *max_tip_lag,
                max_addresses: *max_addresses,
                esplora_delay_ms: *esplora_delay_ms,
                full_every: *full_every,
                node_rpc: node_rpc.clone(),
                node_cookie: node_cookie.clone(),
                acknowledge: acknowledge.clone(),
                mandate_end_warn: *mandate_end_warn,
            };
            let code = monitor::run(&sd, &cfg)?;
            std::process::exit(code);
        }
        Cmd::Status => {
            let sd = client(&cli)?;
            let st = sd.get("/v1/status")?;
            println!("{}", serde_json::to_string_pretty(&st)?);
            if st["installed"].as_bool() == Some(true) {
                // stderr: `status` stdout is the JSON alone (scripts pipe it into a JSON reader)
                eprintln!(
                    "attested by the enclave's identity key: {} (ops {}, policy digest {}…)",
                    if cli.wallet_record.is_some() {
                        "verified against your record"
                    } else {
                        "NOT CHECKED (no --wallet-record)"
                    },
                    st["ops"],
                    st["policy_digest"].as_str().map(|d| &d[..d.len().min(16)]).unwrap_or("?")
                );
            }
            if st["initialised"].as_bool() == Some(true) && st["boot_armed"].as_bool() == Some(false) {
                eprintln!("NOT ARMED: {}", not_armed_text(&st));
            }
        }
        Cmd::Arm { key, i_have_investigated, accept_policy } => {
            let sd = client(&cli)?;
            let rec_path = cli.wallet_record.clone().ok_or_else(|| anyhow!("arm needs --wallet-record <wallet.json> (or OWNER_WALLET): the counts and the policy you last saw live there"))?;
            // the record FIRST: a status read raises its counts to the enclave's and reconciles the safe directions,
            // and the whole point of this command is to compare the enclave against what the owner saw BEFORE
            let mut w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(&rec_path)?)?;
            // the receipts BEFORE the status, as the monitor reads them: a payout signed between the two reads then
            // leaves the status at or above every receipt read, and an honest signer is never called rolled back
            let receipt_seq = receipt_seq_for_override(&sd, &w);
            let st = sd.get("/v1/status")?;
            let armed = st["boot_armed"].as_bool().unwrap_or(false);
            let challenge_hex = st["boot_challenge"].as_str().unwrap_or("").to_string();
            let session = st["session_id"].as_str().unwrap_or("").to_string();
            if armed {
                bail!("this enclave load is already armed (session {session}); nothing to do");
            }
            println!("enclave load {session}: boot challenge {challenge_hex}");
            let b = override_check(&mut w, &rec_path, &st, *i_have_investigated, accept_policy, "arm", receipt_seq)?;
            let boot_challenge = <[u8; 32]>::try_from(hex::decode(&challenge_hex)?.as_slice())
                .map_err(|_| anyhow!("boot challenge is not 32 bytes"))?;
            let okey = open_locator(key)?;
            let mut msg = Message::Arm {
                enclave_id: sd.enclave_id()?,
                nonce: sd.next_nonce()?,
                boot_challenge,
                seq_seen: b.seq_seen,
                ops_seen: b.ops_seen,
                expected_policy: b.expected_policy,
                sig: [0; 64],
            };
            sign_message(&okey, &mut msg)?;
            submit_message(&sd, &msg)?;
            if sd.out.is_some() {
                println!("after `signerd submit` on the server, `signerd status --out …` there will show boot_armed: true for load {session}");
            } else {
                let st = sd.get("/v1/status")?;
                if st["boot_armed"].as_bool() == Some(true) {
                    println!("armed: this load (session {session}) signs inside the mandate again");
                } else {
                    bail!("the enclave did not report armed after the message was accepted");
                }
            }
        }
        Cmd::Anchor {
            key,
            tpm_info_file,
            ak_pk_file,
            nv_name_file,
            proof_file,
            proof_nonce_file,
            i_have_investigated,
            accept_policy,
            counter_only,
        } => {
            let sd = client(&cli)?;
            let rec_path = cli.wallet_record.clone().ok_or_else(|| anyhow!("anchor needs --wallet-record <wallet.json> (or OWNER_WALLET): the counts and the policy you last saw live there (C-R7-5, REQ-r12)"))?;
            let mut w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(&rec_path)?)?;
            // the pinned material: from the transport's info file, or from the owner's own two files
            let (ak_pk, nv_name): ([u8; 65], [u8; signer_core::tpm_attest::NV_NAME_LEN]) =
                match (tpm_info_file, ak_pk_file, nv_name_file) {
                    (Some(f), _, _) => read_tpm_info(f)?,
                    (None, Some(a), Some(n)) => {
                        let ak = hex::decode(std::fs::read_to_string(a)?.trim())?;
                        let nm = hex::decode(std::fs::read_to_string(n)?.trim())?;
                        (
                            <[u8; 65]>::try_from(ak.as_slice()).map_err(|_| anyhow!("ak_pk: 65 bytes"))?,
                            <[u8; 34]>::try_from(nm.as_slice()).map_err(|_| anyhow!("nv_name: 34 bytes"))?,
                        )
                    }
                    _ => bail!("give --tpm-info-file, or --ak-pk-file and --nv-name-file"),
                };
            // C-R9-D: the counter comes from an attested read over the owner's own nonce
            let proof_nonce =
                <[u8; 32]>::try_from(hex::decode(std::fs::read_to_string(proof_nonce_file)?.trim())?.as_slice())
                    .map_err(|_| anyhow!("proof nonce: 32 bytes"))?;
            let pv: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(proof_file)?)?;
            let pv = unwrap_server_file(pv)?;
            let attest = hex::decode(pv["attest_hex"].as_str().ok_or_else(|| anyhow!("proof file: attest_hex"))?)?;
            let sig_v = hex::decode(pv["sig_hex"].as_str().ok_or_else(|| anyhow!("proof file: sig_hex"))?)?;
            let sig = <[u8; 64]>::try_from(sig_v.as_slice()).map_err(|_| anyhow!("proof sig: 64 bytes"))?;
            let parsed = signer_core::tpm_attest::parse_nv_attest(&attest)
                .map_err(|r| anyhow!("the certify proof does not parse: {}", r.code()))?;
            let probe = signer_core::tpm_attest::TpmAnchor { ak_pk, nv_name, expected: parsed.counter, chain: None };
            let counter = signer_core::tpm_attest::verify_nv_certify(&attest, &sig, &probe, &proof_nonce)
                .map_err(|r| anyhow!("the certify proof is REFUSED ({}): not this key, not this index, or not your nonce — do not anchor", r.code()))?;
            println!(
                "attested counter: {counter} (index {}…, key {}…)",
                hex::encode(&nv_name[..6]),
                hex::encode(&ak_pk[1..7])
            );
            // the receipts BEFORE the status, as the monitor reads them: a payout signed between the two reads then
            // leaves the status at or above every receipt read, and an honest signer is never called rolled back
            let receipt_seq = receipt_seq_for_override(&sd, &w);
            let st = sd.get("/v1/status")?;
            let challenge_hex = st["boot_challenge"].as_str().unwrap_or("").to_string();
            let session = st["session_id"].as_str().unwrap_or("").to_string();
            if st["tpm_bound"].as_bool() == Some(true) {
                println!(
                    "the state is already TPM-bound (expects {}); this anchor RE-PINS it",
                    counter_shown(&st["tpm_expected"])
                );
            }
            println!("enclave load {session}: boot challenge {challenge_hex}");
            // this anchor is the owner's own: the TPM binding it creates is authorized before the check runs, so a
            // first anchor's `tpm_bound false → true` reconciles as the owner's act when the status is read back
            if let Some(p) = w.policy.as_mut() {
                p.authorized_anchor = true;
            }
            // REQ-r18: a state with a chain is anchored WITH it — the handle goes into the signed message (the
            // enclave takes the chain's value from the TPM's attestation, and refuses another handle). An anchor
            // never starts a chain and never drops one.
            let chain = anchor_chain(&mut w, &st, *counter_only)?;
            let b = override_check(&mut w, &rec_path, &st, *i_have_investigated, accept_policy, "anchor", receipt_seq)?;
            let boot_challenge = <[u8; 32]>::try_from(hex::decode(&challenge_hex)?.as_slice())
                .map_err(|_| anyhow!("boot challenge is not 32 bytes"))?;
            let okey = open_locator(key)?;
            let mut msg = Message::Anchor {
                enclave_id: sd.enclave_id()?,
                nonce: sd.next_nonce()?,
                boot_challenge,
                ak_pk,
                nv_name,
                counter,
                chain,
                seq_seen: b.seq_seen,
                ops_seen: b.ops_seen,
                expected_policy: b.expected_policy,
                sig: [0; 64],
            };
            sign_message(&okey, &mut msg)?;
            submit_message(&sd, &msg)?;
            if sd.out.is_some() {
                println!("after `signerd submit` on the server, `signerd status --out …` there will show tpm_bound: true, tpm_expected: at least {} (REQ-r9a: the counter the TPM certifies at apply time, plus one — the daemon's own state writes may have moved it past what you saw) and boot_armed: true for load {session}", counter.saturating_add(1));
            } else {
                let st = sd.get("/v1/status")?;
                if st["tpm_bound"].as_bool() == Some(true) && st["boot_armed"].as_bool() == Some(true) {
                    println!("anchored: the state expects counter {} and this load is armed; restarts now need no owner while the TPM agrees", counter_shown(&st["tpm_expected"]));
                } else {
                    bail!("the enclave did not report tpm_bound + armed after the anchor was accepted");
                }
            }
        }
        Cmd::RecoveryVerify { wallet, recovery_key, print_mnemonic } => {
            let w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(wallet)?)?;
            let rkey = open_key(recovery_key)?;
            // R13 (F-2026-12-02-01 step 3): the key in hand is the key the enclave attested — checked against the
            // signed card in the record, before the blob is even looked at
            let card = IdentityCard::decode(&hex::decode(&w.card_hex)?).map_err(|_| {
                anyhow!("the record's identity card does not decode as a v2 card (R13) — a wallet from before R13; a new measurement is a new wallet")
            })?;
            recovery_key_is_attested(&card, &rkey.pk)?;
            if hex::encode(card.recovery_pk) != w.recovery_pk.to_lowercase() {
                bail!("the record's recovery_pk is not the card's — the record was edited; restore it from the attested card");
            }
            let fp =
                <[u8; 4]>::try_from(hex::decode(&w.fingerprint)?.as_slice()).map_err(|_| anyhow!("fingerprint"))?;
            let xpub = Xpub::from_str(&w.xpub)?.encode();
            let sk_bytes = rkey.scalar()?;
            let entropy = recovery_decrypt(&sk_bytes, &fp, &xpub, &hex::decode(&w.recovery_blob_hex)?)?;
            drop(sk_bytes);
            let mnemonic = signer_core::bip39::mnemonic(&entropy);
            let seed = signer_core::bip39::seed(&mnemonic);
            let net = network_of(&w.network)?;
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let master = bitcoin::bip32::Xpriv::new_master(net.to_bitcoin(), &seed)?;
            let path = bitcoin::bip32::DerivationPath::from(vec![
                bitcoin::bip32::ChildNumber::from_hardened_idx(84)?,
                bitcoin::bip32::ChildNumber::from_hardened_idx(net.coin_type())?,
                bitcoin::bip32::ChildNumber::from_hardened_idx(0)?,
            ]);
            let derived = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path)?);
            if derived.encode() != xpub || *master.fingerprint(&secp).as_bytes() != fp {
                bail!("the recovery blob decrypts, but NOT to this wallet — do not fund it");
            }
            println!("recovery blob OK: decrypts to a 24-word mnemonic whose m/84'/{}'/0' xpub and fingerprint match the wallet record", net.coin_type());
            if *print_mnemonic {
                eprintln!("WARNING: these 24 words ARE the wallet. Whoever sees them takes everything; no enclave, mandate or monitor can undo that.");
                eprintln!("         Print them only on an offline machine, only to restore the wallet elsewhere. Verifying the blob needs no printing.");
                let ok = passphrase("type PRINT to continue", false)?;
                if ok != "PRINT" {
                    bail!("not printed");
                }
                println!("{mnemonic}");
            }
        }
        Cmd::Address { wallet, branch, index } => {
            let w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(wallet)?)?;
            println!("{}", psbt::address(&w.xpub, network_of(&w.network)?, *branch, *index)?);
            if let Some(note) = address_branch_note(*branch) {
                eprintln!("{note}");
            }
        }
        Cmd::Voucher { wallet, key, to, max_amount, not_after } => {
            let w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(wallet)?)?;
            let mut nonce = [0u8; signer_core::voucher::NONCE_LEN];
            {
                use rand::RngCore;
                rand::thread_rng().fill_bytes(&mut nonce);
            }
            let mut v = voucher_for(&w, to, *max_amount, *not_after, nonce)?;
            // no connection is made for a voucher: the height is checked only against a status carried as a file
            match &cli.status_file {
                Some(_) => {
                    match voucher_best_height(&client(&cli)?, &w)? {
                        Some(h) => voucher_height_fits(*not_after, h)?,
                        None => println!("note: the status file names no chain height; --not-after is not checked here"),
                    }
                }
                None => println!(
                    "note: --not-after is not checked here (no --status-file): the enclave refuses a voucher below its chain height, and one more than {} blocks above it",
                    signer_core::voucher::MAX_AHEAD
                ),
            }
            println!(
                "voucher for enclave {}: pay up to {} sat to {to}, not after block {not_after} (once)",
                w.enclave_id, max_amount
            );
            let okey = open_locator(key)?;
            // the enclave verifies a voucher under the owner key it holds (a version 2 mandate written by this tool
            // names no other): a voucher of another key is refused there as VOUCHER_SIG, so it is refused here
            voucher_key_is_the_records(&okey.pk, &w)?;
            println!("signer (the wallet record's owner key): {}", hex::encode(okey.pk));
            v.sig = okey.sign_digest(&v.digest())?;
            if !v.verify(&okey.pk) {
                bail!("the signature just made does not verify under the key's public key — nothing is printed");
            }
            println!("voucher hex: {}", hex::encode(v.encode()));
            println!(
                "The enclave pays it once. \"Used\" means the enclave signed the payment, not that it confirmed: \
                 if the server reports a failure, look for the transaction before you sign another voucher for the \
                 same payment — both would pay."
            );
        }
        Cmd::PsbtBuild {
            wallet,
            esplora,
            prev_tx_hex,
            utxo,
            branch,
            index,
            to,
            amount,
            fee,
            change_index,
            voucher,
            return_to_payer,
        } => {
            let extra = match (voucher, return_to_payer) {
                (Some(h), _) => psbt::Extra::Voucher(hex::decode(h.trim()).context("--voucher is hex")?),
                (None, true) => psbt::Extra::ReturnToPayer,
                (None, false) => psbt::Extra::None,
            };
            let w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(wallet)?)?;
            let b64 = psbt::build(
                &w.xpub,
                &w.fingerprint,
                network_of(&w.network)?,
                esplora,
                prev_tx_hex.as_deref(),
                utxo,
                *branch,
                *index,
                to,
                *amount,
                *fee,
                *change_index,
                &extra,
            )?;
            println!("{b64}");
        }
        Cmd::Sign { psbt } => {
            let sd = client(&cli)?;
            let r = sd.post("/v1/sign", serde_json::json!({"psbt": psbt}))?;
            println!("{}", serde_json::to_string_pretty(&r)?);
        }
        Cmd::Finalize { psbt } => println!("{}", psbt::finalize(psbt)?),
        Cmd::Broadcast { esplora, tx_hex } => println!("{}", psbt::broadcast(esplora, tx_hex)?),
        Cmd::WitnessToken { key, tip_hash, tip_height, last_seen_seq, issued, submit } => {
            let sd = client(&cli)?;
            let wkey = open_locator(key)?;
            let mut msg = Message::WitnessToken {
                enclave_id: sd.enclave_id()?,
                tip_hash: hash_of(tip_hash)?,
                tip_height: *tip_height,
                last_seen_seq: *last_seen_seq,
                issued: *issued,
                sig: [0; 64],
            };
            sign_message(&wkey, &mut msg)?;
            println!("token hex: {}", hex::encode(msg.encode()));
            if *submit {
                submit_message(&sd, &msg)?;
            }
        }
    }
    Ok(())
}

fn recovery_decrypt(recovery_sk: &[u8; 32], fingerprint: &[u8; 4], xpub: &[u8; 78], blob: &[u8]) -> Result<[u8; 32]> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use hkdf::Hkdf;
    use sha2::Sha256;
    if blob.len() != 65 + 32 + 16 {
        bail!("blob length");
    }
    let sk = p256::SecretKey::from_slice(recovery_sk)?;
    let eph_pk = p256::PublicKey::from_sec1_bytes(&blob[..65])?;
    let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), eph_pk.as_affine());
    let hk = Hkdf::<Sha256>::new(Some(b"tee-signer/recovery/v1"), shared.raw_secret_bytes().as_slice());
    let mut info = Vec::with_capacity(82);
    info.extend_from_slice(fingerprint);
    info.extend_from_slice(xpub);
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key).map_err(|_| anyhow!("hkdf"))?;
    let cipher = Aes256Gcm::new((&key).into());
    let mut aad = Vec::with_capacity(82);
    aad.extend_from_slice(fingerprint);
    aad.extend_from_slice(xpub);
    let pt = cipher
        .decrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: &blob[65..], aad: &aad })
        .map_err(|_| anyhow!("the blob does not open with this key for this wallet"))?;
    key.zeroize();
    let mut out = [0u8; 32];
    if pt.len() != 32 {
        bail!("plaintext length");
    }
    out.copy_from_slice(&pt);
    Ok(out)
}

/// SHA-256 of the DER of Intel's SGX Root CA as served at
/// certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem on
/// 2026-11-03 (notAfter 2049-12-31). The PEM is compiled in; the verifier crate's own copy must
/// agree, so the root is pinned twice and supplied by neither the host nor the network (C-R5-2).
const INTEL_SGX_ROOT_CA_SHA256: &str = "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3";
const INTEL_SGX_ROOT_CA_PEM: &str = include_str!("intel_sgx_root_ca.pem");
/// The ceremony enclave-signing key's MRSIGNER, pinned in the repo (`enclave/ceremony/mrsigner.txt`,
/// REQ-r6 §3) and compiled in: the default expectation at step 4 when neither the record nor the
/// command line pins one, so a fused `init` refuses any other signer unless told so explicitly.
const CEREMONY_MRSIGNER: &str = include_str!("../../../enclave/ceremony/mrsigner.txt");

fn pem_der(pem: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    Ok(base64::engine::general_purpose::STANDARD.decode(body.trim())?)
}

/// The `attest` command: load the record, verify, optionally pin and save.
#[allow(clippy::too_many_arguments)]
fn attest(
    sd: &Signerd,
    wallet: &Path,
    expect_mrenclave: Option<String>,
    expect_mrsigner: Option<String>,
    signing_key_label: Option<String>,
    accept: &[String],
    pccs: &str,
    pin: bool,
    save: Option<PathBuf>,
    replay: Option<PathBuf>,
    nonce_hex: Option<String>,
) -> Result<()> {
    let mut w: WalletRecord = serde_json::from_str(&std::fs::read_to_string(wallet)?)?;
    let (_rec, out) = attest_record(
        sd,
        &mut w,
        expect_mrenclave,
        expect_mrsigner,
        signing_key_label,
        accept,
        pccs,
        pin,
        replay,
        nonce_hex,
    )?;
    if pin {
        write_record(wallet, &w)?;
        println!("wallet record updated (pinned MRSIGNER, ProdID, SVN; attestation recorded)");
    }
    if let Some(path) = save {
        std::fs::write(&path, serde_json::to_string_pretty(&out)?)?;
        println!("saved {}", path.display());
    }
    Ok(())
}

/// Step 5 of the verifier (issue #78): is the card that came with the quote the card of the record? **Byte-equal**,
/// for every build: `REPORT` builds the card with the function `INIT` uses (REQ-r19 B). The one exception there was
/// — the R18 build `7aab5535…`, whose `REPORT` left the chain's birth out — went with that build's last wallet
/// (retired 2026-12-27). Returns the record's card, the one INIT's signature is over.
fn quoted_card_is_the_records(rec_card: &[u8], quoted: &[u8]) -> Result<IdentityCard> {
    let rec =
        IdentityCard::decode(rec_card).map_err(|_| anyhow!("step 5 refused: the record's card does not decode"))?;
    if rec_card != quoted {
        bail!("step 5 refused: the enclave's card differs from the wallet record's (xpub/identity/tier changed?)");
    }
    Ok(rec)
}

/// REQ-r5 §4 on an in-memory record (so `init` can refuse to write one — C-R5-6). Every step
/// refuses by name; nothing is a warning. With `pin`, MRSIGNER/ProdID/SVN and the attestation are
/// set on the record (the caller writes it).
#[allow(clippy::too_many_arguments)]
fn attest_record(
    sd: &Signerd,
    w: &mut WalletRecord,
    expect_mrenclave: Option<String>,
    expect_mrsigner: Option<String>,
    signing_key_label: Option<String>,
    accept: &[String],
    pccs: &str,
    pin: bool,
    replay: Option<PathBuf>,
    nonce_hex: Option<String>,
) -> Result<(AttestRecord, serde_json::Value)> {
    use dcap_qvl::quote::Report;
    use dcap_qvl::verify::QuoteVerifier;
    use sha2::Digest;
    use signer_core::proto::quote;

    // the root of trust, pinned twice
    let root_der = pem_der(INTEL_SGX_ROOT_CA_PEM)?;
    let root_sha = hex::encode(sha2::Sha256::digest(&root_der));
    if root_sha != INTEL_SGX_ROOT_CA_SHA256 {
        bail!("refused: the compiled-in Intel SGX Root CA does not match its pinned hash ({root_sha})");
    }
    if !pccs_is_intel_pcs(pccs) {
        bail!("refused: collateral must come from Intel PCS v4 (got {pccs}); Azure THIM is not the authority here (C-R5-2)");
    }

    // the nonce the quote must bind: fresh here (live), or the one the owner chose for a carried quote
    let nonce: [u8; 32] = match &nonce_hex {
        Some(h) => {
            <[u8; 32]>::try_from(hex::decode(h)?.as_slice()).map_err(|_| anyhow!("--nonce must be 32 bytes hex"))?
        }
        None => rand::random(),
    };
    let r = match &replay {
        Some(path) => {
            if nonce_hex.is_some() {
                println!(
                    "NO TUNNEL: verifying the quote carried in {} against the nonce you chose, {}",
                    path.display(),
                    hex::encode(nonce)
                );
            } else {
                println!(
                    "REPLAY VECTOR: verifying the quote saved in {} against the fresh nonce {}",
                    path.display(),
                    hex::encode(nonce)
                );
            }
            unwrap_server_file(serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(path)?)?)?
        }
        None => sd.get(&format!("/v1/quote?nonce={}", hex::encode(nonce)))?,
    };
    let quote_bytes = hex::decode(r["quote_hex"].as_str().ok_or_else(|| anyhow!("quote_hex"))?)?;
    let card_bytes = hex::decode(r["card_hex"].as_str().ok_or_else(|| anyhow!("card_hex"))?)?;
    let card = IdentityCard::decode(&card_bytes).map_err(|_| {
        anyhow!("the enclave's card does not decode as a v2 identity card (R13) — an enclave before R13; a new measurement is a new wallet")
    })?;
    println!("quote: {} bytes via {}", quote_bytes.len(), r["quoted_via"].as_str().unwrap_or("?"));

    // 1. chain + collateral (Intel PCS v4) + expiry
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let b = busy("fetching Intel's collateral and verifying the quote chain (network)");
    let collateral = rt
        .block_on(async {
            let c = dcap_qvl::collateral::CollateralClient::with_default_http(pccs)?;
            c.fetch(&quote_bytes).await
        })
        .map_err(|e| anyhow!("step 1 refused: collateral from {pccs}: {e}"))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let vr = QuoteVerifier::new(root_der).verify(&quote_bytes, &collateral, now).map_err(|e| {
        let m = e.to_string();
        if m.contains("Debug mode") {
            // the verifier crate refuses a debug quote inside its authenticated check — the only
            // place ATTRIBUTES may be believed — so this is step 2, decided before any measurement
            anyhow!("step 2 refused: ATTRIBUTES.DEBUG is set — a debug enclave (host-readable memory) can attest nothing ({m})")
        } else {
            anyhow!("step 1 refused: quote chain/collateral: {m}")
        }
    })?;
    // the verifier crate's own embedded root must agree with ours (two independent pins of one CA)
    QuoteVerifier::new_prod().verify(&quote_bytes, &collateral, now).map_err(|e| {
        anyhow!("step 1 refused: the verifier crate's embedded Intel root disagrees with the pinned one: {e}")
    })?;
    drop(b);
    println!("step 1 ok: quote chain verifies to the pinned Intel SGX Root CA (sha256 {INTEL_SGX_ROOT_CA_SHA256}); collateral from {pccs}");

    // 2. DEBUG == 0, before anything else about the enclave is believed
    let Report::SgxEnclave(body) = vr.report else { bail!("step 2 refused: not an SGX enclave quote") };
    let attr_flags = u64::from_le_bytes(body.attributes[..8].try_into().map_err(|_| anyhow!("attributes"))?);
    if attr_flags & 0x2 != 0 {
        bail!("step 2 refused: ATTRIBUTES.DEBUG is set — a debug enclave (host-readable memory) can attest nothing");
    }
    println!("step 2 ok: ATTRIBUTES.DEBUG = 0 (flags 0x{attr_flags:x})");

    // 3. MRENCLAVE == card == pinned
    let expected_mr = expect_mrenclave.unwrap_or_else(|| w.mrenclave.clone());
    let q_mr = hex::encode(body.mr_enclave);
    if q_mr != hex::encode(card.mrenclave) || q_mr != expected_mr.to_lowercase() {
        bail!("step 3 refused: MRENCLAVE quote {q_mr} / card {} / expected {expected_mr}", hex::encode(card.mrenclave));
    }
    println!("step 3 ok: MRENCLAVE {q_mr}");
    // #172: attest names a withdrawn build at every run; it does not refuse, the owner needs it to move the coins
    eprintln!("{}", withdrawn::attest_line(&q_mr, w.genesis.as_ref().is_some_and(|g| g.chain.is_some())));

    // 4. MRSIGNER / ProdID / SVN
    let q_ms = hex::encode(body.mr_signer);
    let ceremony = CEREMONY_MRSIGNER.trim().to_lowercase();
    let expected = expect_mrsigner
        .as_deref()
        .map(|s| s.to_lowercase())
        .or_else(|| w.mrsigner.clone())
        .unwrap_or_else(|| ceremony.clone());
    if expected != q_ms {
        bail!(
            "step 4 refused: MRSIGNER {q_ms}, expected {expected}{}",
            if expected == ceremony {
                " (the pinned ceremony key; a dev-key enclave must be named explicitly with --expect-mrsigner and labeled)"
            } else {
                ""
            }
        );
    }
    if q_ms == ceremony {
        println!("step 4: MRSIGNER is the pinned ceremony key");
    } else if w.mrsigner.is_none() {
        println!(
            "step 4: MRSIGNER {q_ms} named explicitly ({})",
            signing_key_label.clone().unwrap_or_else(|| "UNLABELED".into())
        );
    }
    if let Some(p) = w.isv_prod_id {
        if p != body.isv_prod_id {
            bail!("step 4 refused: ISV ProdID {} != pinned {p}", body.isv_prod_id)
        }
    }
    if let Some(v) = w.isv_svn {
        if body.isv_svn < v {
            bail!("step 4 refused: ISV SVN {} below pinned {v}", body.isv_svn)
        }
    }
    println!(
        "step 4 ok: MRSIGNER {q_ms} ({}), ProdID {}, SVN {}",
        signing_key_label.clone().or(w.signing_key_label.clone()).unwrap_or_else(|| "label pending".into()),
        body.isv_prod_id,
        body.isv_svn
    );

    // 5. the card is the one INIT signed, under the identity key, and says T2
    let rec_card = hex::decode(&w.card_hex)?;
    let signed_card = quoted_card_is_the_records(&rec_card, &card_bytes)?;
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let idpk = <[u8; 33]>::try_from(hex::decode(&w.identity_pk)?.as_slice()).map_err(|_| anyhow!("identity pk"))?;
    if idpk != card.identity_pk {
        bail!("step 5 refused: the record's identity key is not the one in the quoted card");
    }
    let card_sig = <[u8; 64]>::try_from(hex::decode(&w.card_sig_hex)?.as_slice()).map_err(|_| anyhow!("card sig"))?;
    // the signature is INIT's, over the card of the record (for a wallet born with a chain: the chain's birth included)
    if !signer_core::sign::verify_digest_secp(&secp, &idpk, &signed_card.digest(), &card_sig) {
        bail!("step 5 refused: the card's identity signature does not verify");
    }
    if tier_base(&card.tier) != "T2-release" {
        bail!("step 5 refused: card tier is {}, not T2-release", card.tier);
    }
    if is_auto_arm(&card.tier) {
        eprintln!("AUTO_ARM: the attested card says the pause after a restart is compiled OUT — rollback protection OFF, loss bound against root = hot-wallet float; this MRENCLAVE is not the pinned pause build and is never ceremony-signed (REQ-r7 §2.6, C-R7-7)");
    }
    println!("step 5 ok: card signed by identity {}, tier {}", w.identity_pk, card.tier);

    // 6. report_data binds this nonce and this card
    let expect = signer_core::sha256(&quote::preimage(&nonce, &card_bytes));
    if body.report_data[..32] != expect[..] || body.report_data[32..] != [0u8; 32] {
        // Two different failures hide behind one mismatch (T2 migration, 2026-11-12): the server's quote
        // record names the nonce the server was handed; if report_data binds THAT nonce, the quote is a
        // genuine fresh quote over a nonce that is not ours — the nonce did not reach the server (a stale
        // nonce.txt there) — refused all the same, but the operator is told to check the transfer, not to
        // suspect a replay or a foreign enclave.
        let server_nonce = r["nonce"].as_str().and_then(|h| hex::decode(h).ok());
        if let Some(sn) = server_nonce.as_deref().filter(|n| n.len() == 32 && *n != &nonce[..]) {
            let over_server_nonce =
                signer_core::sha256(&quote::preimage(sn.try_into().unwrap_or(&[0u8; 32]), &card_bytes));
            if body.report_data[..32] == over_server_nonce[..] && body.report_data[32..] == [0u8; 32] {
                bail!(
                    "step 6 refused: the server quoted over nonce {}…, not over yours ({}…) — the nonce you chose did not reach the server (a stale nonce.txt in its exchange directory?). Not a replay by itself: carry your nonce to the server, quote again, verify again",
                    hex::encode(&sn[..8]),
                    hex::encode(&nonce[..8])
                );
            }
        }
        bail!("step 6 refused: report_data does not equal SHA-256(domain ‖ our nonce ‖ card) ‖ 0 — a replayed or foreign quote");
    }
    println!("step 6 ok: report_data = SHA-256(domain ‖ nonce {} ‖ card)", hex::encode(nonce));

    // 7. TCB policy: OK, or SW_HARDENING_NEEDED with every advisory in the ledger; everything else refused
    let status = vr.status.clone();
    let mut used = Vec::new();
    match status.as_str() {
        "UpToDate" => {}
        "SWHardeningNeeded" => {
            let ledger: Vec<(String, String, String)> = accept
                .iter()
                .map(|e| {
                    let mut it = e.splitn(3, ':');
                    (
                        it.next().unwrap_or("").to_string(),
                        it.next().unwrap_or("").to_string(),
                        it.next().unwrap_or("").to_string(),
                    )
                })
                .collect();
            for adv in &vr.advisory_ids {
                match ledger.iter().find(|(id, _, _)| id == adv) {
                    Some((id, date, why)) if !date.is_empty() && !why.is_empty() => used.push(format!("{id} ({date}: {why})")),
                    _ => bail!("step 7 refused: TCB status SWHardeningNeeded with advisory {adv} not in the dated exception ledger (--accept-advisory {adv}:YYYY-MM-DD:reason)"),
                }
            }
            if vr.advisory_ids.is_empty() {
                bail!("step 7 refused: SWHardeningNeeded with no advisory IDs — nothing to ledger against");
            }
        }
        other => bail!("step 7 refused: TCB status {other} (advisories {:?})", vr.advisory_ids),
    }
    if used.is_empty() {
        println!("step 7 ok: TCB status {status} — attested");
    } else {
        println!("step 7 ok: TCB status {status} — attested WITH RECORDED EXCEPTIONS: {}", used.join("; "));
    }

    let quote_sha = hex::encode(sha2::Sha256::digest(&quote_bytes));
    let rec = AttestRecord {
        at_unix: now,
        tier: card.tier.clone(),
        tcb_status: status.clone(),
        advisory_ids: vr.advisory_ids.clone(),
        accepted_exceptions: used.clone(),
        collateral_source: pccs.to_string(),
        verifier: "dcap-qvl 0.7.1 (pure Rust, owner's machine), Intel SGX Root CA pinned".into(),
        quote_sha256: quote_sha.clone(),
    };
    println!(
        "ATTESTED: MRENCLAVE {q_mr}, MRSIGNER {q_ms}, {} ; quote sha256 {quote_sha}",
        if used.is_empty() { "TCB OK".to_string() } else { format!("TCB {status} with recorded exceptions") }
    );
    if pin {
        w.mrsigner = Some(q_ms.clone());
        if signing_key_label.is_some() {
            w.signing_key_label = signing_key_label.clone();
        }
        w.isv_prod_id = Some(body.isv_prod_id);
        w.isv_svn = Some(body.isv_svn);
        w.attested = Some(rec.clone());
        w.trust_label = Some("attested".into());
    }
    let out = serde_json::json!({
        "nonce": hex::encode(nonce), "quote_hex": hex::encode(&quote_bytes), "card_hex": hex::encode(&card_bytes),
        "mrenclave": q_mr, "mrsigner": q_ms, "isv_prod_id": body.isv_prod_id, "isv_svn": body.isv_svn,
        "attributes_flags": format!("0x{attr_flags:x}"), "verification": rec,
    });
    Ok((rec, out))
}

#[cfg(test)]
mod piv_locator_tests {
    use super::*;
    use hw_signer::yubikey_piv::PivSlot;

    #[test]
    fn piv_locator_parses_slot_and_optional_serial() {
        let (slot, serial) = piv_locator("piv:9a").unwrap().unwrap();
        assert_eq!(slot, PivSlot::Authentication);
        assert_eq!(serial, None);
        let (slot, serial) = piv_locator("piv:9c@12345678").unwrap().unwrap();
        assert_eq!(slot, PivSlot::Signature);
        assert_eq!(serial, Some(12345678));
        let (slot, _) = piv_locator("piv:82").unwrap().unwrap();
        assert_eq!(hw_signer::yubikey_piv::slot_name(slot), "82");
    }

    #[test]
    fn owner_role_accepts_only_pin_always_touch_always() {
        use hw_signer::yubikey_piv::{PivPinPolicy as P, PivTouchPolicy as T};
        assert!(owner_slot_policy_ok("piv:9a@1", P::Always, T::Always).is_ok());
        for (pin, touch) in [
            (P::Always, T::Cached),
            (P::Always, T::Never),
            (P::Always, T::Default),
            (P::Once, T::Always),
            (P::Never, T::Always),
            (P::Default, T::Always),
            (P::Once, T::Cached),
            (P::Never, T::Never),
            (P::Default, T::Default),
        ] {
            let e = owner_slot_policy_ok("piv:9a@1", pin, touch).unwrap_err().to_string();
            assert!(e.starts_with("REFUSED:"), "{pin:?}/{touch:?}: {e}");
        }
    }

    #[test]
    fn piv_locator_refuses_garbage_and_ignores_other_locators() {
        assert!(piv_locator("piv:zz").unwrap().is_err());
        assert!(piv_locator("piv:9a@notanumber").unwrap().is_err());
        assert!(piv_locator("piv:").unwrap().is_err());
        assert!(piv_locator("tpm:0x81000100").is_none());
        assert!(piv_locator(".local/signet/owner.key").is_none());
    }
}

#[cfg(test)]
mod hint_tests {
    use super::{check_hint, open_key_with, random_p256_key, rekey_keyfile, write_keyfile, KeyFile};

    #[test]
    fn key_passphrase_writes_the_same_key_under_the_new_passphrase() {
        let d = std::env::temp_dir().join(format!("owner-cli-rekey-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (old, new) = (d.join("old.key"), d.join("new.key"));
        let sk = random_p256_key();
        let pk = write_keyfile(&old, &sk, "recovery", "1234", Some("the envelope".into())).unwrap();
        let before = std::fs::read(&old).unwrap();
        // refusals first: a wrong old passphrase, a short new one, a hint that holds the new one
        assert!(rekey_keyfile(&old, "4321", &new, "five random words here ok", None).is_err());
        assert!(rekey_keyfile(&old, "1234", &new, "abc", None).is_err());
        assert!(rekey_keyfile(&old, "1234", &new, "five random words", Some("five random words")).is_err());
        assert!(!new.exists(), "a refused run leaves no file");
        // the run
        assert_eq!(rekey_keyfile(&old, "1234", &new, "five random words here ok", Some("the manager")).unwrap(), pk);
        assert!(open_key_with(&new, "1234").is_err(), "the old passphrase does not open the new file");
        assert_eq!(std::fs::read(&old).unwrap(), before, "the old file is untouched");
        let kf: KeyFile = serde_json::from_str(&std::fs::read_to_string(&new).unwrap()).unwrap();
        assert_eq!((kf.role.as_str(), kf.hint.as_deref()), ("recovery", Some("the manager")));
        // never over an existing file
        assert!(rekey_keyfile(&old, "1234", &new, "another long passphrase", None).is_err());
        // a new passphrase equal to the old one is accepted (the owner's decision, 2026-12-27): the same key again
        let same = d.join("same.key");
        assert_eq!(rekey_keyfile(&old, "1234", &same, "1234", None).unwrap(), pk);
        std::fs::remove_file(&same).unwrap();
        std::fs::remove_file(&old).unwrap();
        std::fs::remove_file(&new).unwrap();
        std::fs::remove_dir(&d).unwrap();
    }

    #[test]
    fn hint_never_contains_the_passphrase() {
        assert_eq!(
            check_hint("  password manager, entry tee-recovery ", "correct horse").unwrap(),
            "password manager, entry tee-recovery"
        );
        assert!(check_hint("", "x").is_err(), "empty");
        assert!(check_hint(&"h".repeat(201), "x").is_err(), "too long");
        assert!(check_hint("it is Correct Horse battery", "correct horse").is_err(), "hint contains the passphrase");
        assert!(check_hint("horse", "correct horse battery").is_err(), "passphrase contains the hint");
    }
}

#[cfg(test)]
mod rule9_tests {
    //! The SafeMath helpers (rule 9; #18): a value that does not fit is refused by name, never truncated.
    use super::*;

    #[test]
    fn json_u32_refuses_what_does_not_fit() {
        assert_eq!(json_u32(&serde_json::json!(7), "h").unwrap(), 7);
        assert_eq!(json_u32(&serde_json::json!(u32::MAX), "h").unwrap(), u32::MAX);
        assert!(json_u32(&serde_json::json!(u64::from(u32::MAX) + 1), "h").is_err());
        assert!(json_u32(&serde_json::json!(u64::MAX), "h").is_err());
        assert!(json_u32(&serde_json::json!(-1), "h").is_err());
        assert!(json_u32(&serde_json::json!(1.5), "h").is_err());
        assert!(json_u32(&serde_json::json!("7"), "h").is_err());
        assert!(json_u32(&serde_json::Value::Null, "h").is_err());
    }

    #[test]
    fn btc_sat_rounds_as_the_node_does_and_refuses_garbage() {
        assert_eq!(btc_sat(&serde_json::json!(1.0)).unwrap(), 100_000_000);
        assert_eq!(btc_sat(&serde_json::json!(0.00000001)).unwrap(), 1);
        assert_eq!(btc_sat(&serde_json::json!(0.29999999)).unwrap(), 29_999_999);
        assert_eq!(btc_sat(&serde_json::json!(20999999.9769)).unwrap(), 2_099_999_997_690_000);
        assert!(btc_sat(&serde_json::json!(-1.0)).is_err());
        assert!(btc_sat(&serde_json::json!("1.0")).is_err());
        assert!(btc_sat(&serde_json::Value::Null).is_err());
    }

    #[test]
    fn json_u64_never_reads_a_missing_nonce_as_zero() {
        assert_eq!(json_u64(&serde_json::json!(0), "n").unwrap(), 0);
        assert_eq!(json_u64(&serde_json::json!(u64::MAX), "n").unwrap(), u64::MAX);
        assert!(json_u64(&serde_json::Value::Null, "n").is_err());
        assert!(json_u64(&serde_json::json!(-1), "n").is_err());
        assert!(json_u64(&serde_json::json!(1.5), "n").is_err());
        assert!(json_u64(&serde_json::json!("7"), "n").is_err());
    }

    /// issue #23 (the reproducer, inverted by the fix): only Intel's origin, alone or with a path, is asked.
    #[test]
    fn pccs_check_refuses_a_lookalike_host() {
        assert!(pccs_is_intel_pcs("https://api.trustedservices.intel.com"));
        assert!(pccs_is_intel_pcs("https://api.trustedservices.intel.com/"));
        assert!(pccs_is_intel_pcs("https://api.trustedservices.intel.com/sgx/certification/v4"));
        assert!(!pccs_is_intel_pcs("https://api.trustedservices.intel.com.example.net"));
        assert!(!pccs_is_intel_pcs("https://api.trustedservices.intel.com@example.net/"));
        assert!(!pccs_is_intel_pcs("https://api.trustedservices.intel.com:8443/"));
        assert!(!pccs_is_intel_pcs("http://api.trustedservices.intel.com"));
        assert!(!pccs_is_intel_pcs("https://global.acccache.azure.net/sgx/certification/v4"));
    }

    /// issue #23: a counter the status does not carry is shown as absent, never as 0.
    #[test]
    fn counter_shown_never_reads_an_absent_field_as_zero() {
        assert_eq!(counter_shown(&serde_json::json!(2474)), "2474");
        assert_eq!(counter_shown(&serde_json::json!(0)), "0");
        assert!(!counter_shown(&serde_json::Value::Null).contains('0'));
        assert!(!counter_shown(&serde_json::json!("7")).contains('7'));
    }

    #[test]
    fn next_nonce_stops_at_the_end_of_the_range() {
        assert_eq!(next_nonce(0).unwrap(), 1);
        assert_eq!(next_nonce(41).unwrap(), 42);
        assert!(next_nonce(u64::MAX).is_err());
    }

    #[test]
    fn period_start_is_the_retarget_boundary() {
        assert_eq!(period_start(0), 0);
        assert_eq!(period_start(2015), 0);
        assert_eq!(period_start(2016), 2016);
        assert_eq!(period_start(4031), 2016);
        assert_eq!(period_start(u32::MAX), u32::MAX - u32::MAX % 2016);
    }
}

#[cfg(test)]
mod hardening_tests {
    //! #19, #20: a crafted keyfile and an empty scripted passphrase are refused by name.
    use super::*;

    fn keyfile_json(log_n: u8, r: u32, p: u32) -> String {
        serde_json::json!({
            "version": 1, "kdf": "scrypt", "log_n": log_n, "r": r, "p": p,
            "salt_hex": "00".repeat(16), "nonce_hex": "00".repeat(12), "ct_hex": "00".repeat(48),
            "pubkey_hex": format!("04{}", "00".repeat(64)), "role": "owner"
        })
        .to_string()
    }

    #[test]
    fn keyfile_parameters_are_bounded_both_ways() {
        let kf = |l, r, p| -> KeyFile { serde_json::from_str(&keyfile_json(l, r, p)).unwrap() };
        assert!(check_keyfile_params(&kf(18, 8, 1)).is_ok(), "what keygen writes");
        assert!(check_keyfile_params(&kf(20, 8, 4)).is_ok(), "the top of the range");
        assert!(check_keyfile_params(&kf(17, 8, 1)).unwrap_err().to_string().contains("below the required strength"));
        for (l, r, p) in [(40, 8, 1), (21, 8, 1), (18, 9, 1), (18, 0, 1), (18, 8, 5), (18, 8, 0)] {
            let e = check_keyfile_params(&kf(l, r, p)).unwrap_err().to_string();
            assert!(e.contains("out of range"), "({l}, {r}, {p}): {e}");
        }
    }

    #[test]
    fn a_crafted_keyfile_is_refused_before_scrypt_runs() {
        // log_n = 40 would ask scrypt for 128 · 8 · 2^40 bytes — an abort, not an error, if it ran
        let dir = std::env::temp_dir().join(format!("tee-signer-owner-cli-test-{}-keyfile", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("crafted.key");
        std::fs::write(&path, keyfile_json(40, 8, 1)).unwrap();
        let e = match open_key_with(&path, "whatever") {
            Err(e) => e.to_string(),
            Ok(_) => panic!("a crafted keyfile opened"),
        };
        assert!(e.contains("out of range"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_passphrase_floor_applies_when_setting_from_any_source() {
        assert!(passphrase_floor(String::new(), true).is_err(), "an empty scripted passphrase is not one");
        assert!(passphrase_floor("abc".into(), true).is_err());
        assert_eq!(passphrase_floor("abcd".into(), true).unwrap(), "abcd");
        assert_eq!(
            passphrase_floor(String::new(), false).unwrap(),
            "",
            "using a key: the floor was checked when it was set"
        );
    }
}

#[cfg(test)]
mod policy_example_tests {
    //! Issue #152: the setup tells the owner to start from the example of `docs/POLICY.md` §2, so the tool must
    //! read that example as it stands. The test takes the JSON out of the page itself.
    use super::*;

    fn example() -> String {
        let page = include_str!("../../../docs/POLICY.md");
        let from = page.find("## 2. Example").expect("§2 of docs/POLICY.md");
        let rest = page.get(from..).expect("§2");
        let open = rest.find("```json\n").expect("the example's JSON block");
        let body = rest.get(open.saturating_add(8)..).expect("the block's body");
        let close = body.find("```").expect("the block's end");
        body.get(..close).expect("the block").to_string()
    }

    #[test]
    fn the_example_of_policy_md_is_read_by_the_tool() {
        let mut j: MandateJson =
            serde_json::from_str(&example()).expect("the example parses as the tool's mandate JSON");
        assert_eq!(j.version, 2, "the example is a version 2 mandate: no allowance to any address");
        assert!(j.chain.is_none(), "policy-build writes chain.checkpoint; the example leaves it out");
        assert!(
            !j.freshness.required && j.freshness.witness_pub_key.is_none(),
            "the witness is not part of the product"
        );
        // what `policy-build` adds: a checkpoint below the example's end height
        j.chain = Some(ChainJson {
            checkpoint: CheckpointJson {
                hash: "00".repeat(32),
                height: 335_000,
                time: 1_795_274_568,
                bits: "1d14fcee".into(),
                period_start_time: 1_794_548_169,
                period_bits: "1d14fcee".into(),
            },
        });
        let m = to_mandate(&j).expect("the example converts: its key, address and paths are valid");
        assert_eq!(m.validate(), Ok(()), "the enclave's own validation accepts it");
        assert!(j.validity.not_after_height > 335_000, "the end height lies above a checkpoint of the end of 2026");
        let labels: Vec<&str> = m.destinations.trusted.iter().map(|t| t.label.as_str()).collect();
        assert_eq!(labels, ["cold", "exchange-deposit"]);
        // no address entry is covered by another entry (issue #159): each one is held against every other matcher
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        for (i, t) in m.destinations.trusted.iter().enumerate() {
            let Matcher::Address { script_pubkey } = &t.matcher else { continue };
            let script = bitcoin::ScriptBuf::from_bytes(script_pubkey.clone());
            for (k, other) in m.destinations.trusted.iter().enumerate() {
                let covered = signer_core::wallet::matches_trusted(&secp, &other.matcher, &script);
                assert_eq!(covered, i == k, "`{}` against `{}`", t.label, other.label);
            }
        }
    }
}

#[cfg(test)]
mod scan_cost_tests {
    //! C-R11-6: the install-time cost line — the derivation count is Σ branches × gap over the descriptor
    //! entries, the cap is the enclave's `DERIVATION_CAP`, the estimate scales the T2 measurement linearly.
    use super::*;

    fn mandate_with(trusted: &str) -> Mandate {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let master = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Signet, &[7u8; 32]).unwrap();
        let path: bitcoin::bip32::DerivationPath = "84'/1'/0'".parse().unwrap();
        let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
        let json = format!(
            r#"{{ "version": 1, "network": "signet",
  "wallet": {{ "fingerprint": "0badf00d", "account": "84'/1'/0'", "scriptTypes": ["p2wpkh"] }},
  "destinations": {{ "trusted": [{}], "unlisted": {{ "maxPerTx": 100000, "maxPerWindow": 500000 }} }},
  "limits": {{ "maxPerTx": 1000000, "window": {{ "blocks": 144, "maxOutflow": 2000000 }}, "maxFeeAbs": 5000, "maxFeeRate": 50,
             "maxFeePerWindow": null, "maxInputs": 16, "maxOutputs": 8, "ownIndexGap": 100, "maxReorg": 6 }},
  "rules": {{ "sighash": "ALL", "payjoin": "none", "opReturn": "none", "rbf": true }},
  "chain": {{ "checkpoint": {{ "hash": "{}", "height": 332499, "time": 1795274568, "bits": "1d14fcee", "periodStartTime": 1794548169, "periodBits": "1d14fcee" }} }},
  "freshness": {{ "required": false, "witnessPubKey": null, "maxTipLag": 6 }},
  "validity": {{ "notAfterHeight": 500000 }}, "timelockBlocks": 144 }}"#,
            trusted.replace("XPUB", &xpub.to_string()),
            "00".repeat(32)
        );
        let j: MandateJson = serde_json::from_str(&json).expect("test json");
        to_mandate(&j).expect("test mandate")
    }

    /// issue #23: the owner sees the format version and the script types of the mandate they sign.
    #[test]
    fn describe_shows_the_version_and_the_script_types() {
        let d = describe(&mandate_with(""));
        assert!(d.iter().any(|(k, v)| k == "version" && v == "1"), "{d:?}");
        assert!(d.iter().any(|(k, v)| k == "wallet.scriptTypes" && v.contains("P2wpkh")), "{d:?}");
    }

    /// REQ-r22 (issue #159): the tool names two entries that cover one address, and a changed order.
    #[test]
    fn two_entries_on_one_address_are_named_and_a_changed_order_has_its_own_line() {
        let cold =
            r#"{ "label": "cold", "descriptor": "wpkh(XPUB/0/*)", "gap": 20, "maxPerTx": 1000, "maxPerWindow": 1000 }"#;
        let other = r#"{ "label": "exchange", "address": "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "maxPerTx": 1000, "maxPerWindow": 1000 }"#;
        let plain = mandate_with(&format!("{cold}, {other}"));
        assert!(trusted_overlaps(&plain).is_empty() && overlap_lines(&plain).is_empty(), "no address in common");
        // an address entry for the descriptor's address number 3, behind it and in front of it
        let Matcher::Descriptor { xpub, .. } = &plain.destinations.trusted[0].matcher else { panic!("a descriptor") };
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        let path = [bitcoin::bip32::ChildNumber::Normal { index: 0 }, bitcoin::bip32::ChildNumber::Normal { index: 3 }];
        let key = Xpub::decode(xpub).unwrap().derive_pub(&secp, &path).unwrap();
        let tight = TrustedDest {
            label: "tight".into(),
            matcher: Matcher::Address {
                script_pubkey: bitcoin::ScriptBuf::new_p2wpkh(&key.to_pub().wpubkey_hash()).to_bytes(),
            },
            max_per_tx: 10,
            max_per_window: 10,
        };
        let mut behind = plain.clone();
        behind.destinations.trusted.push(tight.clone());
        assert_eq!(behind.validate(), Ok(()), "the enclave accepts it");
        assert_eq!(trusted_overlaps(&behind), [("cold".to_string(), "tight".to_string())]);
        let l = overlap_lines(&behind);
        assert!(
            l.len() == 1 && l[0].starts_with("!! TWO TRUSTED ENTRIES COVER THE SAME ADDRESS: `cold` and `tight`"),
            "{l:?}"
        );
        let mut front = plain.clone();
        front.destinations.trusted.insert(0, tight.clone());
        assert_eq!(trusted_overlaps(&front), [("tight".to_string(), "cold".to_string())]);
        // the same address twice, and two descriptors over one branch of one key
        let mut twice = plain.clone();
        let mut again = twice.destinations.trusted[1].clone();
        again.label = "exchange-2".into();
        twice.destinations.trusted.push(again);
        assert_eq!(trusted_overlaps(&twice), [("exchange".to_string(), "exchange-2".to_string())]);
        let mut wide = plain.clone();
        let mut d = wide.destinations.trusted[0].clone();
        d.label = "cold-wide".into();
        if let Matcher::Descriptor { gap, .. } = &mut d.matcher {
            *gap = 50;
        }
        wide.destinations.trusted.push(d);
        assert_eq!(trusted_overlaps(&wide), [("cold".to_string(), "cold-wide".to_string())]);
        // the same key written with another header (depth, parent, child number): the same addresses, so named
        let mut header = plain.clone();
        let mut h = header.destinations.trusted[0].clone();
        h.label = "cold-header".into();
        if let Matcher::Descriptor { xpub, .. } = &mut h.matcher {
            xpub[4..13].copy_from_slice(&[0u8; 9]);
        }
        assert_ne!(h.matcher, plain.destinations.trusted[0].matcher, "another encoding");
        header.destinations.trusted.push(h);
        assert_eq!(header.validate(), Ok(()), "the enclave accepts it");
        assert_eq!(trusted_overlaps(&header), [("cold".to_string(), "cold-header".to_string())]);
        assert!(overlap_lines(&header)[0].contains("A signer built before REQ-r22"), "the old builds are named");

        // the order line: only when the same labels stand in another order
        assert_eq!(order_line(&plain, &plain), None);
        assert_eq!(order_line(&plain, &behind), None, "an entry added shows as NEW, not as an order change");
        let mut swapped = plain.clone();
        swapped.destinations.trusted.swap(0, 1);
        let line = order_line(&plain, &swapped).expect("a changed order");
        assert!(line.contains("installed: cold, exchange") && line.contains("file:      exchange, cold"), "{line}");
        assert!(line.contains("LOOSENING") && line.contains("applies a changed order AT ONCE"), "{line}");
        // a swap next to an added entry, and next to a removed one, is still named
        let mut swapped_and_more = swapped.clone();
        swapped_and_more.destinations.trusted.push(tight.clone());
        assert!(order_line(&plain, &swapped_and_more).is_some(), "an entry added beside the swap");
        assert!(order_line(&swapped_and_more, &plain).is_some(), "an entry removed beside the swap");
        assert_eq!(order_line(&behind, &plain), None, "an entry removed and no swap");
        assert_eq!(compare(&plain, &swapped), Ok(Change::Loosening), "and the enclave's rule agrees");
        assert_eq!(compare(&swapped, &plain), Ok(Change::Loosening));
    }

    #[test]
    fn no_descriptor_entries_means_no_cost_line() {
        assert!(scan_cost(&mandate_with("")).is_none(), "empty list");
        let addr_only = mandate_with(
            r#"{ "label": "a", "address": "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "maxPerTx": 1000, "maxPerWindow": 1000 }"#,
        );
        assert!(scan_cost(&addr_only).is_none(), "an address entry costs nothing");
        assert!(describe(&addr_only).iter().any(|(k, v)| k == "trusted.scanCost" && v.starts_with("none")));
    }

    #[test]
    fn one_small_descriptor_entry() {
        let m = mandate_with(
            r#"{ "label": "cold", "descriptor": "wpkh(XPUB/0/*)", "gap": 20, "maxPerTx": 1000, "maxPerWindow": 1000 }"#,
        );
        let c = scan_cost(&m).expect("a descriptor entry");
        assert_eq!((c.descriptor_entries, c.derivations, c.cap), (1, 20, 128_000));
        assert_eq!(c.percent_of_cap(), 0);
        assert_eq!(c.tenths_per_signing(), 0, "20 derivations round to under 0.1 s");
        let lines = c.lines();
        assert!(lines[0].contains("1 descriptor entry = 20 key derivations") && lines[0].contains("classifies TWICE"));
        assert!(lines[1].starts_with("!! under 0.1 s per signing"));
    }

    #[test]
    fn the_bounds_are_the_measured_corner() {
        let one = r#"{ "label": "tLL", "descriptor": "wpkh(XPUB/<0;1>/*)", "gap": 1000, "maxPerTx": 1000, "maxPerWindow": 1000 }"#;
        let list: Vec<String> = (0..64).map(|i| one.replace("LL", &format!("{i:02}"))).collect();
        let m = mandate_with(&list.join(","));
        let c = scan_cost(&m).expect("64 descriptor entries");
        assert_eq!((c.descriptor_entries, c.derivations), (64, 128_000), "64 × 2 branches × gap 1000");
        assert_eq!(c.percent_of_cap(), 100);
        assert_eq!(c.tenths_per_signing(), 122, "the measured 12.2 s at the cap");
        let lines = c.lines();
        assert!(lines[0].contains(
            "64 descriptor entries = 128000 key derivations per classification (100% of the enclave's cap of 128000)"
        ));
        assert!(lines[1].starts_with("!! about 12.2 s per signing"));
        assert!(describe(&m).iter().any(|(k, v)| k == "trusted.scanCost" && v.starts_with("128000 key derivations")));
    }
}

/// REQ-r12 §2.4 (C-R12-3): the record's reconciliation accepts the safe directions and the owner's own
/// authorized changes, names every other difference with its direction, and raises the "invisible field"
/// alarm only when the digest moved while every compared field stood still.
#[cfg(test)]
mod reconcile_tests {
    use super::*;

    pub(crate) fn record(policy: Option<PolicyRecord>) -> WalletRecord {
        let mut v = serde_json::json!({
            "network": "regtest", "xpub": "tpub", "fingerprint": "00000000", "identity_pk": "02aa", "enclave_id": "bb",
            "card_hex": "", "card_sig_hex": "", "mrenclave": "", "tier": "T0-nosgx", "recovery_blob_hex": "",
            "owner_pk": "02cc", "recovery_pk": "02dd"
        });
        if let Some(p) = policy {
            v["policy"] = serde_json::to_value(p).unwrap();
        }
        serde_json::from_value(v).unwrap()
    }

    pub(crate) fn status(
        mandate: &str,
        frozen: bool,
        pending: Option<(&str, u32)>,
        tpm_bound: bool,
        digest: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "installed": true, "mandate_hash": mandate, "frozen": frozen,
            "pending": pending.map(|(h, a)| serde_json::json!([h, a])).unwrap_or(serde_json::Value::Null),
            "pending_owner": serde_json::Value::Null, "tpm_bound": tpm_bound, "policy_digest": digest
        })
    }

    fn installed(mandate: &str, digest: &str) -> PolicyRecord {
        PolicyRecord { mandate_hash: mandate.into(), digest: digest.into(), ..PolicyRecord::default() }
    }

    #[test]
    fn an_accepted_visible_change_adopts_the_new_digest_without_the_invisible_alarm() {
        let mut w = record(Some(installed("aa", "d0")));
        // a freeze is taken on sight; the digest moves with it — no diff, the new digest recorded
        assert!(reconcile_policy(&mut w, &status("aa", true, None, false, "d1")).is_empty());
        let p = w.policy.as_ref().unwrap();
        assert!(p.frozen);
        assert_eq!(p.digest, "d1");
        // the same fields, another digest: an invisible field moved — named, nothing adopted
        let diffs = reconcile_policy(&mut w, &status("aa", true, None, false, "d2"));
        assert_eq!(diffs.len(), 1, "{diffs:?}");
        assert!(diffs[0].contains("invisible field"), "{diffs:?}");
        assert_eq!(w.policy.as_ref().unwrap().digest, "d1", "a refused observation never moves the record");
    }

    #[test]
    fn the_owners_own_changes_are_accepted_and_consumed() {
        let mut p = installed("aa", "d0");
        p.authorized_mandates.push("bb".into());
        let mut w = record(Some(p));
        // the tightening this tool signed is installed
        assert!(reconcile_policy(&mut w, &status("bb", false, None, false, "d1")).is_empty());
        let p = w.policy.as_ref().unwrap();
        assert_eq!((p.mandate_hash.as_str(), p.digest.as_str()), ("bb", "d1"));
        assert!(p.authorized_mandates.is_empty(), "an authorization is spent once seen");
        // a loosening this tool signed goes pending, then activates into the mandate (C-R12-3)
        w.policy.as_mut().unwrap().authorized_mandates.push("cc".into());
        assert!(reconcile_policy(&mut w, &status("bb", false, Some(("cc", 144)), false, "d2")).is_empty());
        assert_eq!(w.policy.as_ref().unwrap().pending, Some(("cc".to_string(), 144)));
        assert!(reconcile_policy(&mut w, &status("cc", false, None, false, "d3")).is_empty());
        let p = w.policy.as_ref().unwrap();
        assert_eq!((p.mandate_hash.as_str(), p.pending.clone(), p.digest.as_str()), ("cc", None, "d3"));
        // an unfreeze this tool signed; an anchor this tool made
        w.policy.as_mut().unwrap().frozen = true;
        w.policy.as_mut().unwrap().authorized_unfreeze = true;
        w.policy.as_mut().unwrap().authorized_anchor = true;
        assert!(reconcile_policy(&mut w, &status("cc", false, None, true, "d4")).is_empty());
        let p = w.policy.as_ref().unwrap();
        assert!(!p.frozen && p.tpm_bound && !p.authorized_unfreeze && !p.authorized_anchor);
    }

    #[test]
    fn every_other_difference_is_named_with_its_direction() {
        let mut p = installed("bb", "d1");
        p.frozen = true;
        p.tpm_bound = true;
        let mut w = record(Some(p));
        // the pre-tightening blob, unfrozen, unanchored: three reverts, each named; nothing adopted
        let diffs = reconcile_policy(&mut w, &status("aa", false, None, false, "d9"));
        assert_eq!(diffs.len(), 3, "{diffs:?}");
        assert!(diffs[0].contains("you installed bb") && diffs[0].contains("REVERT"), "{diffs:?}");
        assert!(diffs[1].contains("REVERT of your freeze"), "{diffs:?}");
        assert!(diffs[2].contains("C-R12-2"), "{diffs:?}");
        let p = w.policy.as_ref().unwrap();
        assert!(p.frozen && p.tpm_bound && p.mandate_hash == "bb" && p.digest == "d1");
        // a loosening the owner did not sign
        let mut w = record(Some(installed("aa", "d0")));
        let diffs = reconcile_policy(&mut w, &status("aa", false, Some(("zz", 144)), false, "d5"));
        assert_eq!(diffs.len(), 1, "{diffs:?}");
        assert!(diffs[0].contains("a loosening you did not sign"), "{diffs:?}");
    }

    #[test]
    fn the_first_observation_adopts_only_a_quiet_policy() {
        let mut w = record(None);
        let diffs = reconcile_policy(&mut w, &status("aa", true, None, false, "d0"));
        assert_eq!(diffs.len(), 1, "a frozen first observation is not adopted: {diffs:?}");
        assert!(diffs[0].contains("no policy on record"), "{diffs:?}");
        assert!(w.policy.is_none());
        assert!(reconcile_policy(&mut w, &status("aa", false, None, false, "d1")).is_empty());
        let p = w.policy.as_ref().unwrap();
        assert_eq!((p.mandate_hash.as_str(), p.digest.as_str(), p.frozen), ("aa", "d1", false));
        // a status before the install says nothing about policy
        let mut w = record(None);
        assert!(reconcile_policy(&mut w, &serde_json::json!({ "installed": false })).is_empty());
        assert!(w.policy.is_none());
    }
}

/// R13 vectors on the owner's machine. F-2026-12-02-04 (High, the second model's H-1) — the two reproducers committed
/// before the fix, INVERTED: the display the host rewrote is not read, the attested bytes are; a status without
/// attested bytes is refused and the record untouched. Plus the JSON-boundary negative tests of REQ-r13 §4.5 and
/// the key vectors of §1 (`CARD_KEYS_MISMATCH`, the recovery-key belt).
#[cfg(test)]
pub(crate) mod reaudit_r13 {
    use super::*;
    use signer_core::proto::StatusResponse;

    pub(crate) fn identity() -> (bitcoin::secp256k1::SecretKey, [u8; 33], String) {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[0x71u8; 32]).unwrap();
        let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk).serialize();
        (sk, pk, hex::encode(pk))
    }

    pub(crate) const OWNER: [u8; 65] = [0x04; 65];
    pub(crate) const RECOVERY: [u8; 65] = [0x05; 65];

    /// An attested status of a blob holding `mandate` (frozen or not), signed by the identity key — the digest
    /// recomputed the way the enclave does, so the boundary check agrees.
    pub(crate) fn attested(
        mandate: [u8; 32],
        frozen: bool,
        ops: u64,
        seq: u64,
        nonce: u64,
        installed: bool,
    ) -> StatusResponse {
        let (sk, pk, _) = identity();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let policy_digest = if installed {
            signer_core::state::policy_digest_parts(&mandate, frozen, None, None, &OWNER, &RECOVERY, false)
        } else {
            [0; 32]
        };
        let mut r = StatusResponse {
            installed,
            tier: "T0-nosgx".into(),
            mrenclave: [0; 32],
            session_id: [0x11; 16],
            network: 3,
            xpub: [0; 78],
            fingerprint: [1, 2, 3, 4],
            identity_pk: pk,
            nonce,
            seq,
            frozen,
            armed: true,
            chain_frozen: false,
            best_height: 120,
            best_hash: [9; 32],
            window_start: 100,
            window_outflow: 0,
            window_unlisted: 0,
            window_fees: 0,
            mandate_hash: if installed { mandate } else { [0; 32] },
            pending: None,
            pending_owner: None,
            clock_label: String::new(),
            boot_armed: true,
            boot_challenge: [0x22; 32],
            auto_arm: false,
            tpm_bound: false,
            tpm_expected: 0,
            tpm_last_fresh: false,
            tpm_chain: None,
            ops,
            policy_digest,
            owner_pk: OWNER,
            recovery_pk: RECOVERY,
            pending_owner_pk: None,
            attest_sig: [0; 64],
        };
        r.attest_sig = signer_core::sign::sign_digest_secp(&secp, &sk, &r.attest_digest());
        r
    }

    /// The daemon's JSON: the attested bytes beside DISPLAY fields the host may have rewritten.
    pub(crate) fn daemon_json(r: &StatusResponse, shown_mandate: &str, shown_frozen: bool) -> serde_json::Value {
        serde_json::json!({
            "enclave": "nosgx", "initialised": true, "installed": r.installed, "mandate_hash": shown_mandate, "frozen": shown_frozen,
            "pending": ["ff".repeat(32), 999], "pending_owner": 777, "tpm_bound": !r.tpm_bound,
            "tpm_expected": 55, "ops": r.ops.wrapping_add(100), "seq": r.seq.wrapping_add(100), "nonce": r.nonce.wrapping_add(100),
            "boot_armed": !r.boot_armed, "session_id": hex::encode(r.session_id), "boot_challenge": hex::encode(r.boot_challenge),
            "policy_digest": "00".repeat(32), "owner_pk": "04".repeat(65), "recovery_pk": "04".repeat(65),
            "attest_sig": hex::encode(r.attest_sig), "attested_hex": hex::encode(r.encode()),
            "tpm_transport": "software:/tmp/x", "persist_error": serde_json::Value::Null
        })
    }

    fn record_file(policy: Option<PolicyRecord>, last_ops: u64, last_seq: u64) -> std::path::PathBuf {
        let (_, _, pk_hex) = identity();
        let v = serde_json::json!({
            "network": "regtest", "xpub": "tpub", "fingerprint": "01020304", "identity_pk": pk_hex, "enclave_id": "bb",
            "card_hex": "", "card_sig_hex": "", "mrenclave": "", "tier": "T0-nosgx", "recovery_blob_hex": "",
            "owner_pk": hex::encode(OWNER), "recovery_pk": hex::encode(RECOVERY),
            "last_seen_seq": last_seq, "last_seen_ops": last_ops, "last_seen_nonce": 3,
            "policy": policy.map(|p| serde_json::to_value(p).unwrap())
        });
        let dir = std::env::temp_dir().join(format!(
            "tee-signer-r13-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("wallet.json");
        std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap()).unwrap();
        p
    }

    fn read(path: &Path) -> WalletRecord {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// F-04, inverted: the host shows the NEW mandate over the attested bytes of the OLD blob. The tool reads the
    /// attested bytes: the override sees the revert and refuses; nothing binds the old digest as the owner's.
    #[test]
    fn finding_2026_12_02_04_spoofed_display_is_not_read_the_revert_is_seen() {
        let (_, _, pk_hex) = identity();
        let old = attested([0xaa; 32], false, 7, 1, 3, true);
        let new_hash = hex::encode([0xbb; 32]);
        let st = verify_status_attestation(&daemon_json(&old, &new_hash, true), &pk_hex).expect("verifies");
        assert_eq!(st["mandate_hash"], hex::encode([0xaa; 32]), "the attested mandate, not the shown one");
        assert_eq!(st["frozen"], false);
        assert_eq!(st["ops"], 7);
        assert!(st["pending"].is_null() && st["pending_owner"].is_null());
        assert_eq!(st["policy_digest"], hex::encode(old.policy_digest));
        // the record: the owner installed bb (signed by this tool, observed installed: policy of record bb)
        let p = PolicyRecord {
            mandate_hash: new_hash.clone(),
            digest: hex::encode(signer_core::state::policy_digest_parts(
                &[0xbb; 32],
                false,
                None,
                None,
                &OWNER,
                &RECOVERY,
                false,
            )),
            ..PolicyRecord::default()
        };
        let path = record_file(Some(p), 7, 1);
        let mut w = read(&path);
        let e = override_check(&mut w, &path, &st, false, &None, "arm", None).err().expect("refused").to_string();
        assert!(e.contains("REFUSED to arm: the policy the enclave holds is not the one your record expects"), "{e}");
        let w = read(&path);
        assert_eq!(w.policy.as_ref().unwrap().mandate_hash, new_hash, "the record still expects bb");
        // --accept-policy must name the ATTESTED digest, never the shown one
        let mut w = read(&path);
        let e = override_check(&mut w, &path, &st, true, &Some("00".repeat(32)), "arm", None)
            .err()
            .expect("refused")
            .to_string();
        assert!(e.contains("is not the digest the enclave attests"), "{e}");
    }

    /// #163: what `unfreeze` compares before it signs. The record has seen nonce 3, ops 7, seq 1. A frozen state the
    /// owner knows passes. The state of the finding does not: root froze an older state again and again, so its
    /// operation count is high, but it has seen fewer of the owner's messages, and no freeze can raise that number.
    #[test]
    fn unfreeze_sees_an_older_state_by_the_owners_message_number() {
        let (_, _, pk_hex) = identity();
        let w = read(&record_file(None, 7, 1));
        let current = attested([0xaa; 32], true, 8, 1, 3, true);
        let st = verify_status_attestation(&daemon_json(&current, "", false), &pk_hex).expect("verifies");
        let (seq, ops, nonce, found) = count_regressions(&w, &st, Some(1)).expect("reads");
        assert_eq!((seq, ops, nonce), (1, 8, 3));
        assert!(found.is_empty(), "{found:?}");
        let older = attested([0xaa; 32], true, 40, 1, 2, true);
        let st = verify_status_attestation(&daemon_json(&older, "", false), &pk_hex).expect("verifies");
        let (_, _, _, found) = count_regressions(&w, &st, Some(1)).expect("reads");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("nonce 2 < 3") && found[0].contains("1 owner messages undone"), "{found:?}");
    }

    /// #146: the status is at seq 2 and a receipt the enclave signed carries seq 5 — a state from before that
    /// signing. The record is no help here (it has seen only seq 1, as a restored old copy would), so without the
    /// receipts the check passes; with them it refuses, and `--i-have-investigated` is logged like any rollback.
    /// A receipt at the status's own seq is the ordinary case and raises nothing.
    #[test]
    fn a_status_below_a_signed_receipt_is_refused_by_arm_and_anchor() {
        let (_, _, pk_hex) = identity();
        let p = PolicyRecord {
            mandate_hash: hex::encode([0xaa; 32]),
            digest: hex::encode(signer_core::state::policy_digest_parts(
                &[0xaa; 32],
                false,
                None,
                None,
                &OWNER,
                &RECOVERY,
                false,
            )),
            ..PolicyRecord::default()
        };
        let now = attested([0xaa; 32], false, 9, 2, 4, true);
        let st = verify_status_attestation(&daemon_json(&now, "", false), &pk_hex).expect("verifies");
        for what in ["arm", "anchor"] {
            let path = record_file(Some(p.clone()), 7, 1);
            let mut w = read(&path);
            override_check(&mut w, &path, &st, false, &None, what, None).expect("the record alone sees nothing");
            let mut w = read(&path);
            override_check(&mut w, &path, &st, false, &None, what, Some(2)).expect("a receipt at the status's seq");
            let mut w = read(&path);
            let e = override_check(&mut w, &path, &st, false, &None, what, Some(5)).err().expect("refused").to_string();
            assert!(e.contains(&format!("REFUSED to {what} over a rollback signature")), "{e}");
            assert!(read(&path).rollback_acceptances.is_none(), "a refusal logs no acceptance");
            let mut w = read(&path);
            override_check(&mut w, &path, &st, true, &None, what, Some(5)).expect("accepted by the owner");
            let log = read(&path).rollback_acceptances.unwrap_or_default().join("\n");
            assert!(log.contains("STATUS_BEHIND_RECEIPT") && log.contains("seq 2 < 5"), "{log}");
        }
    }

    /// The re-audit of 2026-12-06, F2 (reproducer before the fix): `arm` and `anchor` read the record, then the
    /// status — whose read raises the record's counts on disk — and `override_check` then wrote the copy it was
    /// handed, read BEFORE the raise. The counts on disk went back to what the owner had seen earlier, so a state
    /// rolled back to anything between the two readings was no longer a regression at the next arm.
    #[test]
    fn reaudit_1206_f2_the_override_does_not_lower_the_counts_the_status_read_raised() {
        let (_, _, pk_hex) = identity();
        let p = PolicyRecord {
            mandate_hash: hex::encode([0xaa; 32]),
            digest: hex::encode(signer_core::state::policy_digest_parts(
                &[0xaa; 32],
                false,
                None,
                None,
                &OWNER,
                &RECOVERY,
                false,
            )),
            ..PolicyRecord::default()
        };
        let path = record_file(Some(p), 7, 1); // the owner last saw ops 7, seq 1, nonce 3
        let now = attested([0xaa; 32], false, 9, 2, 4, true); // the enclave has moved on: ops 9, seq 2, nonce 4
        let st = verify_status_attestation(&daemon_json(&now, "", false), &pk_hex).expect("verifies");
        // the order of `arm`: the record first, then the status read (which notes it), then the check
        let mut w = read(&path);
        note_status(&path, &st).unwrap();
        let raised = read(&path);
        assert_eq!((raised.last_seen_ops, raised.last_seen_seq, raised.last_seen_nonce), (Some(9), Some(2), Some(4)));
        let b =
            override_check(&mut w, &path, &st, false, &None, "arm", None).expect("no regression, the policy of record");
        assert_eq!((b.ops_seen, b.seq_seen), (9, 2), "the message binds the attested counts just read");
        let after = read(&path);
        assert_eq!(
            (after.last_seen_ops, after.last_seen_seq, after.last_seen_nonce),
            (Some(9), Some(2), Some(4)),
            "the record keeps the highest counts an attested status has shown"
        );
    }

    /// F2's neighbour (the co-author's question on #51, the auditor's ruling of 2026-12-06): the enclave treats
    /// `seq_seen`/`ops_seen` as a floor — it refuses a blob that remembers LESS (`state.rs` `check_override_bindings`).
    /// The message carried the record's counts from before the status read, not the attested counts the owner has
    /// just been shown, so the floor stood lower than what the owner saw: with the record at ops 7 and the attested
    /// status at ops 9, a host could hand the arm a blob rolled back to ops 7 or 8 and the enclave would take it.
    #[test]
    fn reaudit_1206_f2_the_message_binds_the_counts_the_owner_has_just_read() {
        let (_, _, pk_hex) = identity();
        let p = PolicyRecord {
            mandate_hash: hex::encode([0xaa; 32]),
            digest: hex::encode(signer_core::state::policy_digest_parts(
                &[0xaa; 32],
                false,
                None,
                None,
                &OWNER,
                &RECOVERY,
                false,
            )),
            ..PolicyRecord::default()
        };
        let path = record_file(Some(p), 7, 1); // the record: ops 7, seq 1
        let now = attested([0xaa; 32], false, 9, 2, 4, true); // attested now: ops 9, seq 2
        let st = verify_status_attestation(&daemon_json(&now, "", false), &pk_hex).expect("verifies");
        // with and without the status read having noted the record first
        for noted in [true, false] {
            let mut w = read(&path);
            if noted {
                note_status(&path, &st).unwrap();
            }
            let b = override_check(&mut w, &path, &st, false, &None, "arm", None).expect("no regression");
            assert_eq!(
                (b.ops_seen, b.seq_seen),
                (9, 2),
                "the floor the enclave checks is what the owner has just been shown, not an older record"
            );
        }
    }

    /// F-04b, inverted: `initialised:false` with a record is a refusal, not a bypass; the record is untouched.
    #[test]
    fn finding_2026_12_02_04b_uninitialised_or_unattested_status_is_refused_and_the_record_untouched() {
        let (_, _, pk_hex) = identity();
        let path = record_file(Some(PolicyRecord { mandate_hash: "aa".into(), ..PolicyRecord::default() }), 7, 1);
        let before = std::fs::read_to_string(&path).unwrap();
        let st = serde_json::json!({
            "initialised": false, "installed": true, "attest_sig": "not a signature",
            "mandate_hash": "aa", "frozen": false, "ops": 99, "seq": 99, "nonce": 99
        });
        let e = verify_status_attestation(&st, &pk_hex).unwrap_err().to_string();
        assert!(e.starts_with("STATUS_UNATTESTED") && e.contains("initialised:false"), "{e}");
        // a status without attested bytes at all (a daemon before R13)
        let e = verify_status_attestation(&serde_json::json!({"initialised": true, "ops": 99}), &pk_hex)
            .unwrap_err()
            .to_string();
        assert!(e.contains("no attested_hex"), "{e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before, "nothing reached the record");
        // a genuinely attested keys-only status against a record with history: an alarm line, no update
        let keys_only = attested([0; 32], false, 0, 0, 0, false);
        let v = verify_status_attestation(&daemon_json(&keys_only, "aa", false), &pk_hex).expect("verifies");
        assert_eq!(v["installed"], false);
        note_status(&path, &v).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before, "an uninstalled status updates nothing");
    }

    /// §4.5: every displayed field altered in the JSON with the attested bytes intact is ignored; the attested
    /// bytes altered are STATUS_UNATTESTED; the attested identity key must be the record's.
    #[test]
    fn the_json_boundary_only_the_attested_bytes_are_read() {
        let (_, _, pk_hex) = identity();
        let r = attested([0xaa; 32], true, 12, 4, 6, true);
        let v = verify_status_attestation(&daemon_json(&r, "deadbeef", false), &pk_hex).unwrap();
        for (k, want) in [
            ("mandate_hash", serde_json::json!(hex::encode([0xaa; 32]))),
            ("frozen", serde_json::json!(true)),
            ("pending", serde_json::Value::Null),
            ("pending_owner", serde_json::Value::Null),
            ("tpm_bound", serde_json::json!(false)),
            ("tpm_expected", serde_json::json!(0)),
            ("ops", serde_json::json!(12)),
            ("seq", serde_json::json!(4)),
            ("nonce", serde_json::json!(6)),
            ("boot_armed", serde_json::json!(true)),
            ("policy_digest", serde_json::json!(hex::encode(r.policy_digest))),
            ("owner_pk", serde_json::json!(hex::encode(OWNER))),
            ("recovery_pk", serde_json::json!(hex::encode(RECOVERY))),
        ] {
            assert_eq!(v[k], want, "{k}: the attested value, not the daemon's");
        }
        assert_eq!(v["host_unattested"]["tpm_transport"], "software:/tmp/x", "host facts ride along, labeled");
        // the attested bytes tampered (one byte of the body): unattested
        let mut j = daemon_json(&r, "aa", false);
        let mut raw = r.encode();
        raw[40] ^= 1;
        j["attested_hex"] = serde_json::json!(hex::encode(&raw));
        assert!(verify_status_attestation(&j, &pk_hex).unwrap_err().to_string().contains("does not verify"));
        // the signature replaced by another key's
        let other = bitcoin::secp256k1::SecretKey::from_slice(&[0x72u8; 32]).unwrap();
        let mut forged = r.clone();
        forged.attest_sig =
            signer_core::sign::sign_digest_secp(&bitcoin::secp256k1::Secp256k1::new(), &other, &forged.attest_digest());
        j["attested_hex"] = serde_json::json!(hex::encode(forged.encode()));
        assert!(verify_status_attestation(&j, &pk_hex).unwrap_err().to_string().contains("does not verify"));
        // a status whose own fields do not add up to its digest (a lagging or lying enclave build)
        let mut bad = r.clone();
        bad.policy_digest[0] ^= 1;
        let (sk, _, _) = identity();
        bad.attest_sig =
            signer_core::sign::sign_digest_secp(&bitcoin::secp256k1::Secp256k1::new(), &sk, &bad.attest_digest());
        j["attested_hex"] = serde_json::json!(hex::encode(bad.encode()));
        assert!(verify_status_attestation(&j, &pk_hex).unwrap_err().to_string().starts_with("STATUS_DIGEST_MISMATCH"));
    }

    /// R14 (C-R13-4): the card's genesis anchor is compared with what this tool sent — stripped, substituted or
    /// invented anchors are CARD_ANCHOR_MISMATCH; a birth counter below the owner's own read is GENESIS_COUNTER_BEHIND.
    #[test]
    fn card_genesis_mismatch_and_a_counter_behind_the_owners_read() {
        let ak = [0x04; 65];
        let mut nv = [0x5a; 34];
        nv[0] = 0x00;
        nv[1] = 0x0b;
        let mut card = IdentityCard {
            mrenclave: [0; 32],
            network: 3,
            xpub: [0; 78],
            fingerprint: [1, 2, 3, 4],
            identity_pk: [2; 33],
            tier: "T2-release".into(),
            owner_pk: OWNER,
            recovery_pk: RECOVERY,
            genesis: Some((signer_core::proto::GenesisId { ak_pk: ak, nv_name: nv, chain: None }, 2000)),
            chain_birth: None,
        };
        assert!(check_card_genesis(&card, Some(&(ak, nv)), Some(2000)).is_ok(), "the same counter");
        assert!(check_card_genesis(&card, Some(&(ak, nv)), Some(1990)).is_ok(), "moved forward: harmless");
        let e = check_card_genesis(&card, Some(&(ak, nv)), Some(2001)).unwrap_err().to_string();
        assert!(e.starts_with("GENESIS_COUNTER_BEHIND"), "{e}");
        let mut other_nv = nv;
        other_nv[33] ^= 1;
        let e = check_card_genesis(&card, Some(&(ak, other_nv)), Some(2000)).unwrap_err().to_string();
        assert!(e.starts_with("CARD_ANCHOR_MISMATCH"), "substituted index: {e}");
        let e = check_card_genesis(&card, None, None).unwrap_err().to_string();
        assert!(e.starts_with("CARD_ANCHOR_MISMATCH"), "an anchor the tool never sent: {e}");
        card.genesis = None;
        let e = check_card_genesis(&card, Some(&(ak, nv)), Some(2000)).unwrap_err().to_string();
        assert!(e.starts_with("CARD_ANCHOR_MISMATCH"), "stripped: {e}");
        assert!(check_card_genesis(&card, None, None).is_ok(), "no TPM sent, none named");

        // REQ-r18: which binding the wallet was born with. No TPM at all: nothing to say.
        assert_eq!(check_card_chain(&card, false).unwrap(), None);
        // bound to a TPM without a chain: refused, unless the owner asked for the counter alone in writing
        card.genesis = Some((signer_core::proto::GenesisId { ak_pk: ak, nv_name: nv, chain: None }, 2000));
        let e = check_card_chain(&card, false).unwrap_err().to_string();
        assert!(e.starts_with("CARD_NO_CHAIN") && e.contains("--counter-only"), "{e}");
        assert_eq!(check_card_chain(&card, true).unwrap(), None, "the stated choice");
        // born with a chain: the record holds the handle, the key, the birth value and the Name computed from them
        // (the Name formulas themselves are checked against a physical TPM in signer-core's tpm_chain tests)
        let mut k_pk = [0x37u8; 65];
        k_pk[0] = 0x04;
        card.genesis = Some((signer_core::proto::GenesisId { ak_pk: ak, nv_name: nv, chain: Some(0x0180_0263) }, 2000));
        card.chain_birth = Some((k_pk, [0x11; 32]));
        let c = check_card_chain(&card, false).unwrap().expect("a chain");
        assert_eq!((c.handle.as_str(), c.birth_value.as_str()), ("0x01800263", "11".repeat(32).as_str()));
        let policy = signer_core::tpm_chain::policy_signed_digest(&signer_core::tpm_chain::key_name(&k_pk));
        assert_eq!(c.name, hex::encode(signer_core::tpm_chain::chain_name(0x0180_0263, &policy, true)));
        // a handle without a birth value, or the reverse, is not a card
        card.chain_birth = None;
        assert!(check_card_chain(&card, true).unwrap_err().to_string().starts_with("CARD_CHAIN_INCONSISTENT"));
        card.genesis = Some((signer_core::proto::GenesisId { ak_pk: ak, nv_name: nv, chain: None }, 2000));
        card.chain_birth = Some((k_pk, [0x11; 32]));
        assert!(check_card_chain(&card, true).unwrap_err().to_string().starts_with("CARD_CHAIN_INCONSISTENT"));
    }

    /// Issue #78, after the R18 build was retired: the card that comes with a quote is the record's card byte for
    /// byte, under every measurement — the retired build's own included, whose short card (INIT's card without the
    /// chain's birth) was once accepted.
    #[test]
    fn the_quoted_card_is_the_records_byte_for_byte() {
        let ak = [0x04; 65];
        let mut nv = [0x5a; 34];
        nv[0] = 0x00;
        nv[1] = 0x0b;
        let mut k_pk = [0x37u8; 65];
        k_pk[0] = 0x04;
        let r18: [u8; 32] = hex::decode("7aab5535e4b64ff74d03f2e88dd0119e9e575a1ac947aedc8070d364ad2363a9")
            .unwrap()
            .try_into()
            .unwrap();
        let card_of = |mrenclave: [u8; 32], chain: Option<u32>, birth: bool| IdentityCard {
            mrenclave,
            network: 3,
            xpub: [9; 78],
            fingerprint: [1, 2, 3, 4],
            identity_pk: [2; 33],
            tier: "T2-release".into(),
            owner_pk: OWNER,
            recovery_pk: RECOVERY,
            genesis: Some((signer_core::proto::GenesisId { ak_pk: ak, nv_name: nv, chain }, 2000)),
            chain_birth: birth.then_some((k_pk, [0x11; 32])),
        };
        for m in [r18, [7u8; 32]] {
            let (full, short) = (card_of(m, Some(0x0180_0201), true), card_of(m, Some(0x0180_0201), false));
            assert_eq!(quoted_card_is_the_records(&full.encode(), &full.encode()).unwrap(), full);
            let e = quoted_card_is_the_records(&full.encode(), &short.encode()).unwrap_err().to_string();
            assert!(e.starts_with("step 5 refused"), "the short card, under {}: {e}", hex::encode(m));
            assert!(quoted_card_is_the_records(&short.encode(), &full.encode()).is_err(), "the reverse");
            let plain = card_of(m, None, false).encode();
            assert_eq!(quoted_card_is_the_records(&plain, &plain).unwrap().encode(), plain);
            let init = full.encode();
            for i in 0..init.len() {
                let mut q = init.clone();
                q[i] ^= 1;
                assert!(quoted_card_is_the_records(&init, &q).is_err(), "byte {i} of the quoted card changed");
            }
            assert!(quoted_card_is_the_records(&init, &init[..init.len().saturating_sub(1)]).is_err(), "truncated");
        }
        assert!(quoted_card_is_the_records(&[0u8; 3], &[0u8; 3]).unwrap_err().to_string().contains("does not decode"));
    }

    /// REQ-r18 (the co-author's review of #67): the anchor that would bind a state WITHOUT a chain to the counter
    /// alone is refused until asked for in writing, once; a chain is never started or dropped by an anchor.
    #[test]
    fn an_anchor_to_the_counter_alone_is_asked_for_in_writing_once() {
        let no_chain = serde_json::json!({});
        let mut w = crate::reconcile_tests::record(None);
        let e = anchor_chain(&mut w, &no_chain, false).unwrap_err().to_string();
        assert!(e.starts_with("REFUSED to anchor") && e.contains("--counter-only"), "{e}");
        assert!(w.counter_only_chosen.is_none(), "a refusal records nothing");
        assert_eq!(anchor_chain(&mut w, &no_chain, true).unwrap(), None);
        let chosen = w.counter_only_chosen.clone().unwrap();
        assert!(chosen.ends_with("anchor --counter-only"), "{chosen}");
        // asked once: the next anchor needs no flag, and the record keeps the first choice
        assert_eq!(anchor_chain(&mut w, &no_chain, false).unwrap(), None);
        assert_eq!(w.counter_only_chosen.as_deref(), Some(chosen.as_str()));
        // the enclave attests a chain the record does not hold: not this wallet's state, flag or no flag
        let chained = serde_json::json!({"tpm_chain": {"handle": "0x01800201"}});
        let e = anchor_chain(&mut crate::reconcile_tests::record(None), &chained, true).unwrap_err().to_string();
        assert!(e.starts_with("REFUSED to anchor") && e.contains("your record holds none"), "{e}");
    }

    /// REQ-r18 (RESP-r18 c5): what the record says of two attested states of a wallet with a chain.
    #[test]
    fn a_sibling_is_the_same_counts_the_same_counter_and_another_chain_value() {
        let seen = |seq: u64, ops: u64, nonce: u64, expected: u64, value: &str| ChainSeen {
            seq,
            ops,
            nonce,
            expected,
            value: value.repeat(32),
        };
        let last = seen(5, 9, 3, 100, "aa");
        assert_eq!(chain_finding(None, &last), None, "a first sight");
        assert_eq!(chain_finding(Some(&last), &last), None, "the same state");
        // the header feed: the same counts, a higher counter, another value
        assert_eq!(chain_finding(Some(&last), &seen(5, 9, 3, 101, "bb")), None);
        // an operation: other counts
        assert_eq!(chain_finding(Some(&last), &seen(5, 10, 3, 101, "bb")), None);
        // the owner's own anchor when the counter did not move: the nonce went up
        assert_eq!(chain_finding(Some(&last), &seen(5, 9, 4, 100, "cc")), None);
        // a second child of the same parent
        let f = chain_finding(Some(&last), &seen(5, 9, 3, 100, "bb")).unwrap();
        assert!(f.starts_with("SIBLING STATE"), "{f}");
        // a state from before writes the counts do not show
        let f = chain_finding(Some(&last), &seen(5, 9, 3, 98, "dd")).unwrap();
        assert!(f.contains("2 state writes undone"), "{f}");
        // and a status without a chain says nothing of chains
        assert_eq!(chain_seen(&serde_json::json!({"seq": 5, "ops": 9, "nonce": 3, "tpm_expected": 100})), None);
        let st = serde_json::json!({"seq": 5, "ops": 9, "nonce": 3, "tpm_expected": 100, "tpm_chain": {"handle": "0x01800263", "value": "aa".repeat(32)}});
        assert_eq!(chain_seen(&st), Some(last));
    }

    /// R14: a born-bound wallet's first status is TPM-bound and adopted as such; a first status WITHOUT the binding is
    /// a revert, never adopted; an unbound wallet's first TPM-bound status is still not adopted silently.
    #[test]
    fn a_born_bound_record_adopts_a_bound_first_status_and_refuses_an_unbound_one() {
        use crate::reconcile_tests::{record, status};
        let g = GenesisRecord {
            ak_pk: "04".into(),
            nv_name: "000b".into(),
            counter_at_init: 2000,
            owner_read: 2000,
            provenance: "none".into(),
            chain: None,
        };
        let mut w = record(None);
        w.genesis = Some(g.clone());
        assert!(reconcile_policy(&mut w, &status("aa", false, None, true, "d1")).is_empty());
        assert!(w.policy.as_ref().unwrap().tpm_bound);
        let mut w = record(None);
        w.genesis = Some(g);
        let d = reconcile_policy(&mut w, &status("aa", false, None, false, "d1"));
        assert!(d.iter().any(|x| x.contains("born bound")), "{d:?}");
        assert!(w.policy.is_none(), "a revert is never adopted");
        let mut w = record(None);
        assert!(!reconcile_policy(&mut w, &status("aa", false, None, true, "d1")).is_empty());
    }

    /// R14, the real-TPM e2e: the install's mandate is authorized before the first status, so the record's policy is
    /// started by `authorize` — for a born-bound wallet it must start TPM-bound, else the first status reads as a
    /// binding this record never made; an unbound wallet's record still starts unbound.
    #[test]
    fn a_born_bound_wallets_install_record_starts_tpm_bound() {
        use crate::reconcile_tests::{record, status};
        let mut w = record(None);
        w.genesis = Some(GenesisRecord {
            ak_pk: "04".into(),
            nv_name: "000b".into(),
            counter_at_init: 2000,
            owner_read: 2000,
            provenance: "none".into(),
            chain: None,
        });
        let mut p = new_policy_record(w.genesis.is_some());
        p.authorized_mandates.push("aa".into());
        w.policy = Some(p);
        let d = reconcile_policy(&mut w, &status("aa", false, None, true, "d1"));
        assert!(!d.iter().any(|x| x.contains("tpm_bound")), "{d:?}");
        assert!(w.policy.as_ref().unwrap().tpm_bound);
        let d = reconcile_policy(&mut w, &status("aa", false, None, false, "d1"));
        assert!(d.iter().any(|x| x.contains("REVERT")), "an unbound status after it is a revert: {d:?}");
        assert!(!new_policy_record(false).tpm_bound);
    }

    /// §1: the attested keys are compared with the ones this tool holds and sent; a substituted recovery key seen
    /// in the status is a difference the record never adopts.
    #[test]
    fn card_keys_mismatch_and_a_substituted_recovery_key_in_the_status() {
        let card = IdentityCard {
            mrenclave: [0; 32],
            network: 3,
            xpub: [0; 78],
            fingerprint: [1, 2, 3, 4],
            identity_pk: [2; 33],
            tier: "T0-nosgx".into(),
            owner_pk: OWNER,
            recovery_pk: RECOVERY,
            genesis: None,
            chain_birth: None,
        };
        assert!(check_card_keys(&card, &OWNER, &hex::encode(RECOVERY)).is_ok());
        assert!(check_card_keys(&card, &OWNER, &hex::encode(RECOVERY).to_uppercase()).is_ok(), "case-insensitive hex");
        let e = check_card_keys(&card, &OWNER, &hex::encode([0x06u8; 65])).unwrap_err().to_string();
        assert!(e.starts_with("CARD_KEYS_MISMATCH"), "{e}");
        assert!(check_card_keys(&card, &[0x07; 65], &hex::encode(RECOVERY)).is_err());
        // the belt: the recovery key in hand must be the attested one
        assert!(recovery_key_is_attested(&card, &RECOVERY).is_ok());
        let e = recovery_key_is_attested(&card, &[0x06; 65]).unwrap_err().to_string();
        assert!(e.starts_with("RECOVERY_KEY_MISMATCH"), "{e}");
        // in a status: the enclave holds another recovery key than the attested one — never adopted
        let (_, _, pk_hex) = identity();
        let mut r = attested([0xaa; 32], false, 7, 1, 3, true);
        r.recovery_pk = [0x06; 65];
        r.policy_digest =
            signer_core::state::policy_digest_parts(&[0xaa; 32], false, None, None, &OWNER, &r.recovery_pk, false);
        let (sk, _, _) = identity();
        r.attest_sig =
            signer_core::sign::sign_digest_secp(&bitcoin::secp256k1::Secp256k1::new(), &sk, &r.attest_digest());
        let v = verify_status_attestation(&daemon_json(&r, "aa", false), &pk_hex).unwrap();
        let path = record_file(None, 0, 0);
        let mut w = read(&path);
        let diffs = reconcile_policy(&mut w, &v);
        assert!(diffs.iter().any(|d| d.contains("SUBSTITUTED recovery key")), "{diffs:?}");
        assert!(w.policy.is_none(), "not adopted as a first observation");
    }
}

#[cfg(test)]
mod address_branch_tests {
    //! REQ-r20 addendum (2026-12-22): the address command hands out the change branch unless asked otherwise, and
    //! says what the receive branch means for the owner's own money.
    use super::*;

    #[test]
    fn the_default_is_the_change_branch_and_the_receive_branch_is_warned_about() {
        let cli = Cli::try_parse_from(["owner-cli", "address", "--wallet", "w.json"]).unwrap();
        let Cmd::Address { branch, index, .. } = cli.cmd else { panic!("not the address command") };
        assert_eq!((branch, index), (1, 0));
        let cli = Cli::try_parse_from(["owner-cli", "address", "--wallet", "w.json", "--branch", "0"]).unwrap();
        let Cmd::Address { branch, .. } = cli.cmd else { panic!("not the address command") };
        assert_eq!(branch, 0);
        assert_eq!(address_branch_note(1), None);
        assert!(address_branch_note(0).unwrap().contains("--branch 1"));
        assert!(address_branch_note(2).unwrap().contains("will not spend"));
    }
}

#[cfg(test)]
mod payouts_r20_tests {
    //! REQ-r20 in the owner's tool: a version 2 mandate JSON, the lines an owner reads before signing it, the
    //! voucher command and the two ways `psbt-build` pays an address off the list — each checked against the
    //! core's own classifier, the code the enclave runs.
    use super::*;
    use bitcoin::bip32::Xpriv;
    use bitcoin::secp256k1::Secp256k1;
    use signer_core::classify::{classify, OutputClass};
    use signer_core::reason::Reason;

    const FP: &str = "0badf00d";

    fn account_xpub(seed: u8) -> Xpub {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(bitcoin::Network::Signet, &[seed; 32]).unwrap();
        let path: bitcoin::bip32::DerivationPath = "84'/1'/0'".parse().unwrap();
        Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap())
    }

    fn json(version: u16, destinations: &str) -> String {
        format!(
            r#"{{ "version": {version}, "network": "signet",
  "wallet": {{ "fingerprint": "{FP}", "account": "84'/1'/0'", "scriptTypes": ["p2wpkh"] }},
  "destinations": {destinations},
  "limits": {{ "maxPerTx": 1000000, "window": {{ "blocks": 144, "maxOutflow": 2000000 }}, "maxFeeAbs": 5000, "maxFeeRate": 50,
             "maxFeePerWindow": 20000, "maxInputs": 16, "maxOutputs": 8, "ownIndexGap": 100, "maxReorg": 6 }},
  "rules": {{ "sighash": "ALL", "payjoin": "none", "opReturn": "none", "rbf": true }},
  "chain": {{ "checkpoint": {{ "hash": "{}", "height": 332499, "time": 1795274568, "bits": "1d14fcee", "periodStartTime": 1794548169, "periodBits": "1d14fcee" }} }},
  "freshness": {{ "required": false, "witnessPubKey": null, "maxTipLag": 6 }},
  "validity": {{ "notAfterHeight": 500000 }}, "timelockBlocks": 144 }}"#,
            "00".repeat(32)
        )
    }

    /// Issue #125: an update is compared only with the mandate the enclave attests as installed.
    #[test]
    fn an_update_is_compared_only_with_the_attested_installed_mandate() {
        let dests = |per_tx: u64| {
            format!(r#"{{ "trusted": [], "unlisted": {{ "maxPerTx": {per_tx}, "maxPerWindow": 500000 }} }}"#)
        };
        let installed = mandate(1, &dests(100_000)).unwrap();
        let older = mandate(1, &dests(900_000)).unwrap();
        let st = |hash: &str, installed: bool| serde_json::json!({ "installed": installed, "mandate_hash": hash });
        let hash = hex::encode(installed.hash());
        let shown = hex::encode(installed.encode());
        // the attested hash and the shown mandate agree: it is the basis of the difference
        assert_eq!(installed_for_update(true, &st(&hash, true), &shown).unwrap().hash(), installed.hash());
        // no record: the status is root's prose — refused before anything is compared or signed
        let e = installed_for_update(false, &st(&hash, true), &shown).unwrap_err().to_string();
        assert!(e.starts_with("POLICY_UPDATE_UNVERIFIED"), "{e}");
        // the server shows an OLDER, looser mandate, against which the owner's loosening would read as a tightening
        let e = installed_for_update(true, &st(&hash, true), &hex::encode(older.encode())).unwrap_err().to_string();
        assert!(e.starts_with("POLICY_SHOWN_MISMATCH"), "{e}");
        assert_eq!(
            compare(&older, &mandate(1, &dests(500_000)).unwrap()),
            Ok(Change::Tightening),
            "what it would have hidden"
        );
        assert_eq!(compare(&installed, &mandate(1, &dests(500_000)).unwrap()), Ok(Change::Loosening));
        // garbage, an empty attested hash, a keys-only state
        assert!(installed_for_update(true, &st(&hash, true), "zz")
            .unwrap_err()
            .to_string()
            .starts_with("POLICY_SHOWN_MISMATCH"));
        assert!(installed_for_update(true, &st("", true), &shown)
            .unwrap_err()
            .to_string()
            .starts_with("POLICY_SHOWN_MISMATCH"));
        assert!(installed_for_update(true, &st(&hash, false), &shown)
            .unwrap_err()
            .to_string()
            .starts_with("POLICY_UPDATE_UNVERIFIED"));
    }

    /// Review of #144, point 1: a status that says "nothing installed" turns an update into an install, which
    /// shows no difference and asks nothing. With a record that has history, nothing is signed unless the owner
    /// typed `--nonce 0`; without a record, nothing at all.
    #[test]
    fn an_install_over_a_record_with_history_is_not_signed() {
        assert!(install_allowed(false, true, false, None).is_ok(), "the first install");
        let e = install_allowed(false, true, true, None).unwrap_err().to_string();
        assert!(e.starts_with("POLICY_INSTALL_OVER_HISTORY") && e.contains("--nonce 0"), "{e}");
        assert!(install_allowed(false, true, true, Some(0)).is_ok(), "a lost install message, repeated on purpose");
        for typed in [None, Some(0)] {
            for history in [false, true] {
                let e = install_allowed(false, false, history, typed).unwrap_err().to_string();
                assert!(e.starts_with("POLICY_INSTALL_UNVERIFIED"), "{e}");
                // #146, the co-author's note: `--nonce 0` typed against a status that shows an installed mandate
                for record in [false, true] {
                    let e = install_allowed(true, record, history, typed).unwrap_err().to_string();
                    assert!(e.starts_with("POLICY_ALREADY_INSTALLED"), "{e}");
                }
            }
        }
    }

    /// Issue #125: a loosening needs a confirmation of its own.
    #[test]
    fn a_loosening_is_signed_only_when_confirmed() {
        assert!(loosening_confirmed(true, None).is_ok(), "the flag, for a script");
        assert!(loosening_confirmed(false, Some("LOOSEN\n")).is_ok(), "the word, typed");
        for typed in ["", "\n", "loosen", "y", "yes", "LOOSEN it"] {
            let e = loosening_confirmed(false, Some(typed)).unwrap_err().to_string();
            assert!(e.starts_with("LOOSENING_UNCONFIRMED"), "{typed:?}: {e}");
        }
        let e = loosening_confirmed(false, None).unwrap_err().to_string();
        assert!(e.starts_with("LOOSENING_UNCONFIRMED") && e.contains("--confirm-loosening"), "{e}");
    }

    fn mandate(version: u16, destinations: &str) -> Result<Mandate> {
        let j: MandateJson = serde_json::from_str(&json(version, destinations))?;
        to_mandate(&j)
    }

    const BOTH: &str = r#"{ "trusted": [], "return": { "maxPerTx": 300000, "maxPerWindow": 600000 }, "voucher": { "maxPerWindow": 900000 } }"#;

    #[test]
    fn a_version_2_mandate_has_nothing_on_that_the_owner_did_not_write() {
        let m = mandate(2, r#"{ "trusted": [] }"#).unwrap();
        assert_eq!(m.validate(), Ok(()));
        let p = m.destinations.payouts.clone().expect("version 2 carries the payouts object");
        assert_eq!((p.ret.max_per_tx, p.ret.max_per_window, p.voucher_max_per_window), (0, 0, 0));
        assert_eq!(p.voucher_pk, None, "this tool writes no voucher key: the owner key signs vouchers");
        let lines = payout_lines(&m);
        assert!(lines.iter().any(|l| l.starts_with("return: off")), "{lines:?}");
        assert!(lines.iter().any(|l| l == "voucher: off"), "{lines:?}");
        assert!(!lines.iter().any(|l| l.starts_with("!!")), "nothing to warn about when both are off: {lines:?}");
    }

    #[test]
    fn return_and_voucher_caps_are_read_shown_and_announced() {
        let m = mandate(2, BOTH).unwrap();
        assert_eq!(m.validate(), Ok(()));
        let p = m.destinations.payouts.clone().unwrap();
        assert_eq!((p.ret.max_per_tx, p.ret.max_per_window, p.voucher_max_per_window), (300_000, 600_000, 900_000));
        let d = describe(&m);
        for (k, v) in [
            ("return.maxPerTx", "300000"),
            ("return.maxPerWindow", "600000"),
            ("voucher.maxPerWindow", "900000"),
            ("voucher.key", "the owner key"),
        ] {
            assert!(d.iter().any(|(dk, dv)| dk == k && dv == v), "{k} missing in {d:?}");
        }
        let lines = payout_lines(&m);
        assert!(
            lines.iter().any(|l| l.starts_with(
                "!! return: a compromised server can make the wallet send back up to 600000 sat per window"
            ) && l.contains("change branch")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.starts_with("voucher: up to 900000 sat per window") && l.contains("SIGNED")),
            "{lines:?}"
        );
        // with vouchers on, the owner key is a key that pays: said before the owner signs the mandate
        assert!(
            lines.iter().any(|l| l.starts_with("!! voucher: with this class on, your OWNER KEY pays")
                && l.contains("900000 sat per window")
                && l.contains("does not wait the timelock")),
            "{lines:?}"
        );
        // the mandate round-trips through the canonical bytes the owner signs
        assert_eq!(Mandate::decode(&m.encode()).as_ref(), Ok(&m));
    }

    #[test]
    fn a_version_1_allowance_is_called_what_it_is() {
        let m = mandate(1, r#"{ "trusted": [], "unlisted": { "maxPerTx": 100000, "maxPerWindow": 500000 } }"#).unwrap();
        let lines = payout_lines(&m);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("!! unlisted: a compromised server can take up to 500000 sat per window")
                    && l.contains("not a protection")),
            "{lines:?}"
        );
        let off = mandate(1, r#"{ "trusted": [], "unlisted": { "maxPerTx": 0, "maxPerWindow": 0 } }"#).unwrap();
        let lines = payout_lines(&off);
        assert!(!lines.iter().any(|l| l.contains("unlisted")), "an allowance of zero is not announced: {lines:?}");
        // the fee sentence (RESP-r20 condition 7) is there for every mandate
        assert!(
            lines.iter().any(|l| l.starts_with("fees: a compromised server can burn up to 20000 sat per window")),
            "{lines:?}"
        );
        let mut uncapped = off.clone();
        uncapped.limits.max_fee_per_window = None;
        assert!(
            payout_lines(&uncapped)
                .iter()
                .any(|l| l.starts_with("!! fees: no cap per window") && l.contains("2000000 sat")),
            "{:?}",
            payout_lines(&uncapped)
        );
    }

    #[test]
    fn the_two_versions_do_not_mix() {
        let e = mandate(1, BOTH).unwrap_err().to_string();
        assert!(e.contains("need a version 2 mandate"), "{e}");
        let e = mandate(2, r#"{ "trusted": [], "unlisted": { "maxPerTx": 1, "maxPerWindow": 1 } }"#)
            .unwrap_err()
            .to_string();
        assert!(e.contains("no `unlisted` allowance"), "{e}");
        // a voucher key is not something this tool writes: the field is unknown to it
        assert!(mandate(2, r#"{ "trusted": [], "voucher": { "maxPerWindow": 1, "key": "04" } }"#).is_err());
    }

    fn record(xpub: &Xpub) -> WalletRecord {
        serde_json::from_value(serde_json::json!({
            "network": "signet", "xpub": xpub.to_string(), "fingerprint": FP,
            "identity_pk": "02".repeat(33), "enclave_id": "ab".repeat(32),
            "card_hex": "", "card_sig_hex": "", "mrenclave": "", "tier": "T0", "recovery_blob_hex": "",
            "owner_pk": "", "recovery_pk": ""
        }))
        .expect("a wallet record")
    }

    fn file_key(seed: u8) -> OpenKey {
        let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
        let mut pk = [0u8; 65];
        pk.copy_from_slice(sk.verifying_key().to_sec1_point(false).as_bytes());
        OpenKey { signer: Signer::File(sk), pk }
    }

    fn tx(inputs: Vec<bitcoin::OutPoint>, outputs: Vec<(bitcoin::ScriptBuf, u64)>) -> bitcoin::Transaction {
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs
                .into_iter()
                .map(|previous_output| bitcoin::TxIn {
                    previous_output,
                    script_sig: bitcoin::ScriptBuf::new(),
                    sequence: bitcoin::Sequence::MAX,
                    witness: bitcoin::Witness::new(),
                })
                .collect(),
            output: outputs
                .into_iter()
                .map(|(script_pubkey, v)| bitcoin::TxOut { value: bitcoin::Amount::from_sat(v), script_pubkey })
                .collect(),
        }
    }

    fn account(xpub: &Xpub) -> signer_core::wallet::Account {
        signer_core::wallet::Account {
            fingerprint: [0x0b, 0xad, 0xf0, 0x0d],
            path: AccountPath { purpose: 84, coin: 1, account: 0 },
            xpub: *xpub,
        }
    }

    fn spk(addr: &str) -> bitcoin::ScriptBuf {
        bitcoin::Address::from_str(addr).unwrap().assume_checked().script_pubkey()
    }

    /// The whole path of the voucher command: signed with a key file's key, verified by the core under that key,
    /// carried by `psbt-build --voucher`, and classified by the core as a voucher payment of that address.
    #[test]
    fn a_voucher_signed_here_is_the_one_the_core_verifies_and_psbt_build_carries() {
        let xpub = account_xpub(7);
        let w = record(&xpub);
        let payee = psbt::address(&account_xpub(9).to_string(), Network::Signet, 0, 3).unwrap();
        let key = file_key(0x42);
        let mut v = voucher_for(&w, &payee, 250_000, 340_000, [5; 16]).unwrap();
        v.sig = key.sign_digest(&v.digest()).unwrap();
        assert!(v.verify(&key.pk));
        assert!(!v.verify(&file_key(0x43).pk), "another key's voucher does not verify");
        // the command signs only with the key the record names as the owner key
        let mut named = record(&xpub);
        assert!(voucher_key_is_the_records(&key.pk, &named).is_err(), "a record that names no owner key");
        named.owner_pk = hex::encode(key.pk).to_uppercase();
        assert!(voucher_key_is_the_records(&key.pk, &named).is_ok());
        // the height is taken only from a status the enclave attests under the record's identity key (review of
        // #147): the attested bytes say 120 whatever the server's own fields say; a status without them is refused
        {
            use crate::reaudit_r13 as r13;
            let (_, _, pk_hex) = r13::identity();
            let mut rec: WalletRecord = serde_json::from_value(serde_json::to_value(&named).unwrap()).unwrap();
            rec.identity_pk = pk_hex;
            let r = r13::attested([7; 32], false, 1, 0, 1, true);
            let mut shown = r13::daemon_json(&r, "", false);
            shown["best_height"] = 999_999.into();
            let sd = |st: serde_json::Value| Signerd {
                url: String::new(),
                token: String::new(),
                record: None,
                offline: Some(st),
                out: None,
            };
            assert_eq!(voucher_best_height(&sd(shown.clone()), &rec).unwrap(), Some(120));
            shown.as_object_mut().unwrap().remove("attested_hex");
            let e = voucher_best_height(&sd(shown), &rec).unwrap_err().to_string();
            assert!(e.starts_with("STATUS_UNATTESTED"), "{e}");
        }
        // the height rules, at the enclave's own boundaries
        assert!(voucher_height_fits(100, 100).is_ok());
        assert!(voucher_height_fits(100 + signer_core::voucher::MAX_AHEAD, 100).is_ok()); // arithmetic: test constant
        let e = voucher_height_fits(99, 100).unwrap_err().to_string();
        assert!(e.starts_with("VOUCHER_EXPIRED"), "{e}");
        let e = voucher_height_fits(101 + signer_core::voucher::MAX_AHEAD, 100).unwrap_err().to_string(); // arithmetic: test constant
        assert!(e.starts_with("VOUCHER_TOO_FAR"), "{e}");
        let e = voucher_key_is_the_records(&file_key(0x43).pk, &named).unwrap_err().to_string();
        assert!(e.contains("VOUCHER_SIG") && e.contains("nothing is signed"), "{e}");
        assert_eq!(v.enclave_id, [0xab; 32]);
        assert_eq!(signer_core::voucher::Voucher::decode(&v.encode()).as_ref(), Ok(&v));

        let own = psbt::address(&xpub.to_string(), Network::Signet, 0, 4).unwrap();
        let prev = tx(vec![bitcoin::OutPoint::null()], vec![(spk(&own), 1_000_000)]);
        let prev_hex = hex::encode(bitcoin::consensus::serialize(&prev));
        let utxo = format!("{}:0", prev.compute_txid());
        let build = |amount: u64, to: &str| {
            psbt::build(
                &w.xpub,
                FP,
                Network::Signet,
                "http://127.0.0.1:1",
                Some(&prev_hex),
                &utxo,
                0,
                4,
                to,
                amount,
                1_000,
                0,
                &psbt::Extra::Voucher(v.encode()),
            )
        };
        let p = psbt::parse_psbt(&build(200_000, &payee).unwrap()).unwrap();
        let m = mandate(2, BOTH).unwrap();
        let c = classify(&Secp256k1::new(), &p.serialize(), &account(&xpub), &m, [0, 0]).expect("classifies");
        assert!(
            matches!(&c.outputs[0], OutputClass::Voucher { amount: 200_000, voucher } if **voucher == v),
            "{:?}",
            c.outputs[0]
        );
        // the voucher's field key on the wire: the BTCPay plugin asserts the same constant
        // (btcpay/BTCPayServer.Plugins.TeeSigner.Tests/PayoutMarksTests.cs), so the two cannot drift apart
        assert!(
            hex::encode(p.serialize()).contains("fc0a7465652d7369676e657203"),
            "the PSBT does not carry the voucher key"
        );
        // refused here, before the enclave: above the voucher, and to another address
        assert!(build(250_001, &payee).unwrap_err().to_string().contains("above the voucher"));
        let other = psbt::address(&account_xpub(9).to_string(), Network::Signet, 0, 4).unwrap();
        assert!(build(200_000, &other).unwrap_err().to_string().contains("another address"));
        // and a voucher for an address of another network is not written at all
        assert!(voucher_for(&w, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 1, 1, [0; 16]).is_err());
        assert!(voucher_for(&w, &payee, 0, 1, [0; 16]).is_err());
    }

    /// `psbt-build --return-to-payer` without the network: the funding transactions given by hand. The core
    /// classifies the result as a return; two payers, a wrong funder and a change-branch coin are refused here.
    #[test]
    fn a_return_marked_here_is_one_the_core_classifies_and_the_lies_are_refused_here() {
        let xpub = account_xpub(7);
        let w = record(&xpub);
        let payer_addr = psbt::address(&account_xpub(11).to_string(), Network::Signet, 0, 0).unwrap();
        let payer = spk(&payer_addr);
        let stranger = spk(&psbt::address(&account_xpub(12).to_string(), Network::Signet, 0, 0).unwrap());
        let g0 = tx(vec![bitcoin::OutPoint::null()], vec![(payer.clone(), 400_000)]);
        let g1 = tx(vec![bitcoin::OutPoint::null()], vec![(payer.clone(), 400_001)]);
        let own = psbt::address(&xpub.to_string(), Network::Signet, 0, 4).unwrap();
        let paying = tx(
            vec![
                bitcoin::OutPoint { txid: g0.compute_txid(), vout: 0 },
                bitcoin::OutPoint { txid: g1.compute_txid(), vout: 0 },
            ],
            vec![(spk(&own), 700_000)],
        );
        let prev_hex = hex::encode(bitcoin::consensus::serialize(&paying));
        let utxo = format!("{}:0", paying.compute_txid());
        let plain = psbt::build(
            &w.xpub,
            FP,
            Network::Signet,
            "http://127.0.0.1:1",
            Some(&prev_hex),
            &utxo,
            0,
            4,
            &payer_addr,
            600_000,
            1_000,
            0,
            &psbt::Extra::None,
        )
        .unwrap();
        let m = mandate(2, BOTH).unwrap();
        let secp = Secp256k1::new();

        // unmarked, the payment is to an unknown address: version 2 refuses it
        let p0 = psbt::parse_psbt(&plain).unwrap();
        let e = classify(&secp, &p0.serialize(), &account(&xpub), &m, [0, 0]).map(|c| c.outputs);
        assert!(matches!(e, Ok(ref o) if matches!(o[0], OutputClass::Unlisted { .. })), "{e:?}");

        let mut p = psbt::parse_psbt(&plain).unwrap();
        psbt::mark_return(&mut p, &paying, &[g0.clone(), g1.clone()], &payer).unwrap();
        let c = classify(&secp, &p.serialize(), &account(&xpub), &m, [0, 0]).expect("classifies");
        assert!(matches!(c.outputs[0], OutputClass::Return { input: 0, amount: 600_000 }), "{:?}", c.outputs[0]);
        // the field keys on the wire: the BTCPay plugin writes the same bytes and asserts the same constants
        // (btcpay/BTCPayServer.Plugins.TeeSigner.Tests/PayoutMarksTests.cs), so the two cannot drift apart
        let wire = hex::encode(p.serialize());
        for key in ["fc0a7465652d7369676e65720100", "fc0a7465652d7369676e65720101", "fc0a7465652d7369676e657202"] {
            assert!(wire.contains(key), "the marked PSBT does not carry the key {key}");
        }

        // the lies, refused by this tool with words
        let mut q = psbt::parse_psbt(&plain).unwrap();
        let e = psbt::mark_return(&mut q, &paying, &[g0.clone(), g1.clone()], &stranger).unwrap_err().to_string();
        assert!(e.contains("needs a voucher"), "{e}");
        let e = psbt::mark_return(&mut q, &paying, &[g1.clone(), g0.clone()], &payer).unwrap_err().to_string();
        assert!(e.contains("does not have the txid"), "{e}");
        let e = psbt::mark_return(&mut q, &paying, std::slice::from_ref(&g0), &payer).unwrap_err().to_string();
        assert!(e.contains("1 funding transactions for 2 inputs"), "{e}");
        assert!(q.inputs[0].proprietary.is_empty() && q.outputs[0].proprietary.is_empty(), "a refusal marks nothing");

        // a coin on the change branch: refused here before any network call, and by the core if marked by hand
        let own1 = psbt::address(&xpub.to_string(), Network::Signet, 1, 4).unwrap();
        let paying1 = tx(vec![bitcoin::OutPoint { txid: g0.compute_txid(), vout: 0 }], vec![(spk(&own1), 700_000)]);
        let prev1 = hex::encode(bitcoin::consensus::serialize(&paying1));
        let utxo1 = format!("{}:0", paying1.compute_txid());
        let b = |extra: &psbt::Extra| {
            psbt::build(
                &w.xpub,
                FP,
                Network::Signet,
                "http://127.0.0.1:1",
                Some(&prev1),
                &utxo1,
                1,
                4,
                &payer_addr,
                600_000,
                1_000,
                0,
                extra,
            )
        };
        let e = b(&psbt::Extra::ReturnToPayer).unwrap_err().to_string();
        assert!(e.contains("never returned"), "{e}");
        let mut by_hand = psbt::parse_psbt(&b(&psbt::Extra::None).unwrap()).unwrap();
        psbt::mark_return(&mut by_hand, &paying1, &[g0], &payer).unwrap();
        let r = classify(&secp, &by_hand.serialize(), &account(&xpub), &m, [0, 0]).unwrap_err();
        assert!(r.0.contains(&Reason::ReturnChangeCoin), "{r:?}");
    }

    /// The exact forms the owner types.
    #[test]
    fn the_commands_parse_in_the_form_the_documents_give() {
        // the FAQ's update ("How do I change the mandate, day to day?")
        let cli = Cli::try_parse_from([
            "owner-cli",
            "--status-file",
            "status.json",
            "--wallet-record",
            "wallet.json",
            "--out",
            "policy-v2.msg",
            "policy-sign",
            "--json",
            "mandate-v2.json",
            "--installed-file",
            "policy.json",
            "--key",
            "tpm:0x81000100",
        ])
        .unwrap();
        assert!(matches!(cli.cmd, Cmd::PolicySign { installed_file: Some(_), confirm_loosening: false, .. }));
        // the FAQ's monitor command ("How do I watch for a change I did not sign?")
        let cli = Cli::try_parse_from([
            "owner-cli",
            "--signerd",
            "http://127.0.0.1:7390",
            "--token-file",
            "token",
            "--wallet-record",
            "wallet.json",
            "monitor",
            "--wallet",
            "wallet.json",
            "--mandate",
            "mandate.json",
            "--journal",
            "monitor.jsonl",
        ])
        .unwrap();
        assert!(cli.wallet_record.is_some() && cli.token_file.is_some());
        assert!(matches!(
            cli.cmd,
            Cmd::Monitor { once: false, no_freeze: false, stall_after: 3, mandate_end_warn: 1008, interval: 300, .. }
        ));
        let cli = Cli::try_parse_from([
            "owner-cli",
            "voucher",
            "--wallet",
            "w.json",
            "--key",
            "piv:9a",
            "--to",
            "tb1q…",
            "--max-amount",
            "250000",
            "--not-after",
            "340000",
        ])
        .unwrap();
        assert!(matches!(cli.cmd, Cmd::Voucher { max_amount: 250_000, not_after: 340_000, .. }));
        // the FAQ's form with the carried status: the option stands before the word `voucher`
        let cli = Cli::try_parse_from([
            "owner-cli",
            "--status-file",
            "status.json",
            "voucher",
            "--wallet",
            "wallet.json",
            "--key",
            "piv:9a",
            "--to",
            "tb1q…",
            "--max-amount",
            "250000",
            "--not-after",
            "340000",
        ])
        .unwrap();
        assert!(cli.status_file.is_some() && matches!(cli.cmd, Cmd::Voucher { not_after: 340_000, .. }));
        let base = [
            "owner-cli",
            "psbt-build",
            "--wallet",
            "w.json",
            "--utxo",
            "00:0",
            "--to",
            "tb1q…",
            "--amount",
            "1",
            "--fee",
            "1",
        ];
        let with = |extra: &[&str]| Cli::try_parse_from(base.iter().chain(extra.iter()).copied()).map(|c| c.cmd);
        assert!(matches!(
            with(&["--voucher", "00"]),
            Ok(Cmd::PsbtBuild { voucher: Some(_), return_to_payer: false, .. })
        ));
        assert!(matches!(
            with(&["--return-to-payer"]),
            Ok(Cmd::PsbtBuild { voucher: None, return_to_payer: true, .. })
        ));
        assert!(with(&["--voucher", "00", "--return-to-payer"]).is_err(), "one output is one class");
    }
}
