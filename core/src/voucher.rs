//! REQ-r20 §3.2: the voucher. The owner signs, on his own device, "this enclave may pay up to this much to this
//! script, until this height, once". The enclave checks the signature under the key the mandate names (or the owner
//! key), the script, the amount and the height against its own header chain, and keeps the voucher's nonce in the
//! sealed state so that one voucher pays once.
//!
//! The message has its own domain tag (RESP-r20, Q4): a voucher signature never verifies as a mandate, an arm or
//! any other owner message, and none of those verifies as a voucher.

use alloc::vec::Vec;

use crate::encoding::{Dec, DecodeError, Enc};

/// Domain of the signed voucher. Changing it is a wire-format change.
pub const DOMAIN: &str = "tee-signer/voucher/v1";
/// Length of a voucher's nonce.
pub const NONCE_LEN: usize = 16;
/// Longest script a voucher may name. No address stands for a longer one (P2WSH and P2TR are 34 bytes, P2PKH 25,
/// the longest witness program 42); a bare script is not something an owner signs a voucher for.
pub const MAX_SCRIPT: usize = 42;
/// Longest encoded voucher: a bound checked before anything is decoded.
pub const MAX_VOUCHER_BYTES: usize = 192;
/// Most outputs of one transaction that may carry a voucher. Checked before any voucher is decoded.
pub const MAX_PER_TX: usize = 4;
/// How far past the enclave's best height a voucher's `not_after` may reach: two weeks of blocks. Without the bound
/// a voucher signed "without expiry" would hold its place in the used list for good, and 256 of them would close
/// the class until the wallet moved to a new enclave.
pub const MAX_AHEAD: u32 = 2_016;
/// Most used vouchers the sealed state remembers: those whose `not_after` has not passed yet. The payment that
/// would add one more is refused by name (`VOUCHER_LIST_FULL`) and nothing is charged: a state the judge returns
/// always decodes. An entry is 20 bytes, so the list adds at most 5,120 bytes to a blob bounded at 512 KiB. With
/// `MAX_AHEAD` this is the class's throughput: at most 256 voucher payments outstanding at a time, each place free
/// again when its voucher's height has passed.
pub const MAX_USED: usize = 256;

/// A voucher, as carried next to the output it pays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voucher {
    /// The enclave it is for (`SHA-256(identity public key)`).
    pub enclave_id: [u8; 32],
    /// The script it pays.
    pub script: Vec<u8>,
    /// The most it pays.
    pub max_amount: u64,
    /// Last height, on the enclave's own header chain, at which it pays.
    pub not_after: u32,
    /// Its nonce: one voucher, one payment.
    pub nonce: [u8; NONCE_LEN],
    /// P-256 signature, `r ‖ s`, over `domain_digest(DOMAIN, payload)`.
    pub sig: [u8; 64],
}

/// A voucher that has paid: its nonce, and the height after which it could not pay anyway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Used {
    /// The nonce.
    pub nonce: [u8; NONCE_LEN],
    /// The voucher's `not_after`.
    pub not_after: u32,
}

impl Voucher {
    /// The signed bytes.
    pub fn payload(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.fixed(&self.enclave_id).bytes(&self.script).u64(self.max_amount).u32(self.not_after).fixed(&self.nonce);
        e.finish()
    }

    /// The digest the signature is over.
    pub fn digest(&self) -> [u8; 32] {
        crate::domain_digest(DOMAIN, &self.payload())
    }

    /// Canonical encoding: the payload, then the signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.payload();
        v.extend_from_slice(&self.sig);
        v
    }

    /// Strict decode: the length bound first, no trailing byte, a script of 1 to `MAX_SCRIPT` bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_VOUCHER_BYTES {
            return Err(DecodeError);
        }
        let mut d = Dec::new(bytes);
        let v = Voucher {
            enclave_id: d.fixed()?,
            script: d.bytes(MAX_SCRIPT)?,
            max_amount: d.u64()?,
            not_after: d.u32()?,
            nonce: d.fixed()?,
            sig: d.fixed()?,
        };
        d.finish()?;
        if v.script.is_empty() {
            return Err(DecodeError);
        }
        Ok(v)
    }

    /// The signature under `pk` (SEC1 uncompressed P-256).
    pub fn verify(&self, pk: &[u8; 65]) -> bool {
        crate::update::verify_p256(pk, &self.digest(), &self.sig)
    }
}
