//! PSBT → classified transaction (invariants I1–I4, I7, I8 structure).
//!
//! Every input and output is classified by *what the enclave can derive or match itself*:
//! - an input is **own** only if the PSBT's origin hint names our fingerprint and account, and the
//!   key the enclave derives at that path reproduces the previous output's script (I1);
//! - every input — own or foreign — must carry the **full previous transaction** whose txid is
//!   the outpoint's, and amounts come from it (I2);
//! - an output is **own** only if its origin hint names our fingerprint and account, the index is
//!   within the sealed bound plus the mandate's gap, and the derived script matches (I3);
//! - an output is **trusted** only if it matches a mandate destination (I4);
//! - everything else is **unlisted**, except a zero-value `OP_RETURN` under `opReturn = zero-value`.
//!
//! Host hints (`bip32_derivation`) are pointers to a derivation to verify, never decisions: a hint
//! that does not reproduce the script refuses the transaction. A missing hint on an own output
//! makes it not own — the safe direction: under a version 1 mandate it counts as unlisted (charged
//! to the budget), under version 2 it is a script the owner did not list (`DEST_UNKNOWN` unless it
//! is a return or carries a voucher).

use alloc::vec::Vec;

use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Psbt, Transaction};

use crate::mandate::{Mandate, OpReturnRule, ScriptType};
use crate::reason::{Reason, Refusal};
use crate::wallet::{match_trusted_outputs, Account, OwnPath, DERIVATION_CAP};

/// An input after classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputClass {
    /// The wallet's own; the enclave will sign it.
    Own {
        /// Branch/index under the account.
        path: OwnPath,
        /// Amount from the verified previous transaction.
        amount: u64,
        /// Script type.
        script_type: ScriptType,
    },
    /// Someone else's (payjoin). Never signed.
    Foreign {
        /// Amount from the verified previous transaction.
        amount: u64,
    },
}

/// An output after classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputClass {
    /// To one of the wallet's own keys (change or self-send).
    Own {
        /// Branch/index.
        path: OwnPath,
        /// Amount.
        amount: u64,
    },
    /// To a trusted destination of the mandate.
    Trusted {
        /// Index into `mandate.destinations.trusted`.
        dest: usize,
        /// Amount.
        amount: u64,
    },
    /// REQ-r20 §10: a received coin going back to the one script that paid it.
    Return {
        /// The own input (index in the transaction) whose coin is returned.
        input: usize,
        /// Amount.
        amount: u64,
    },
    /// Anything else.
    Unlisted {
        /// Amount.
        amount: u64,
    },
    /// REQ-r20 §3.2: an output that carries a voucher naming its script and covering its amount. Whether the
    /// voucher is the owner's, for this enclave, in time and unused is the judge's to decide: it holds the state.
    Voucher {
        /// Amount.
        amount: u64,
        /// The voucher, decoded.
        voucher: alloc::boxed::Box<crate::voucher::Voucher>,
    },
    /// A zero-value OP_RETURN tolerated by the mandate.
    OpReturn,
}

/// The classified transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classified {
    /// Inputs, in transaction order.
    pub inputs: Vec<InputClass>,
    /// Outputs, in transaction order.
    pub outputs: Vec<OutputClass>,
    /// Transaction version.
    pub version: i32,
    /// Any input signals RBF.
    pub rbf: bool,
    /// Lower bound on the final vsize (conservative for the fee-rate check: a smaller vsize means
    /// a higher computed rate, i.e. more refusals, never fewer).
    pub vsize_lower_bound: u64,
    /// Txid of the unsigned transaction.
    pub txid: [u8; 32],
}

/// Byte sizes used for the vsize lower bound.
mod size {
    /// Outpoint 36 + empty scriptSig varint 1 + sequence 4.
    pub const INPUT_BASE: u64 = 41;
    /// Witness for a P2WPKH input: count 1, sig push 1 + 70 (shortest low-s DER), key push 1 + 33.
    pub const WITNESS_P2WPKH: u64 = 106;
    /// Witness for a foreign input, lower bound: P2TR key path, count 1 + push 1 + 64.
    pub const WITNESS_FOREIGN_LB: u64 = 66;
    /// Version 4 + locktime 4.
    pub const TX_FIXED: u64 = 8;
    /// Segwit marker and flag.
    pub const MARKER_FLAG: u64 = 2;
}

fn varint_len(n: u64) -> u64 {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

#[cfg(feature = "hollow-test")]
/// Guard knobs for the hollow-test suite only (I2, I3). Absent from every non-test build.
#[derive(Clone, Copy, Debug)]
pub struct ClassifyGuards {
    /// I2: require `non_witness_utxo` and recompute its txid.
    pub require_prevtx: bool,
    /// I3: verify that the derived script reproduces an own output's script.
    pub verify_own_output_script: bool,
}

#[cfg(feature = "hollow-test")]
impl Default for ClassifyGuards {
    fn default() -> Self {
        ClassifyGuards { require_prevtx: true, verify_own_output_script: true }
    }
}

#[cfg(feature = "hollow-test")]
/// Classify with explicit guard knobs (hollow-test suite only).
pub fn classify_with_guards<C: bitcoin::secp256k1::Verification>(
    secp: &Secp256k1<C>,
    psbt_bytes: &[u8],
    account: &Account,
    mandate: &Mandate,
    own_index_bound: [u32; 2],
    g: ClassifyGuards,
) -> Result<Classified, Refusal> {
    let psbt = Psbt::deserialize(psbt_bytes).map_err(|_| Refusal::one(Reason::PsbtParse))?;
    classify_inner(secp, &psbt, account, mandate, own_index_bound, g)
}

/// Decode and classify. `own_index_bound` is the sealed `[receive, change]` bound.
pub fn classify<C: bitcoin::secp256k1::Verification>(
    secp: &Secp256k1<C>,
    psbt_bytes: &[u8],
    account: &Account,
    mandate: &Mandate,
    own_index_bound: [u32; 2],
) -> Result<Classified, Refusal> {
    let psbt = Psbt::deserialize(psbt_bytes).map_err(|_| Refusal::one(Reason::PsbtParse))?;
    classify_psbt(secp, &psbt, account, mandate, own_index_bound)
}

/// Classify an already-decoded PSBT.
pub fn classify_psbt<C: bitcoin::secp256k1::Verification>(
    secp: &Secp256k1<C>,
    psbt: &Psbt,
    account: &Account,
    mandate: &Mandate,
    own_index_bound: [u32; 2],
) -> Result<Classified, Refusal> {
    classify_inner(
        secp,
        psbt,
        account,
        mandate,
        own_index_bound,
        #[cfg(feature = "hollow-test")]
        ClassifyGuards::default(),
    )
}

/// REQ-r20: the proprietary fields of this project in a PSBT. Prefix, then a subtype.
pub const PSBT_PREFIX: &[u8] = b"tee-signer";
/// Per input: one funding transaction of the input's previous transaction. Key data: one byte, the index `j` of
/// the previous transaction's input it funds. Value: the full transaction, consensus-serialised.
pub const PSBT_IN_FUNDING_TX: u8 = 0x01;
/// Per output: "this output returns the coin of input `k`". No key data. Value: `k`, four bytes little-endian.
pub const PSBT_OUT_RETURN_OF: u8 = 0x02;
/// Per output: "this output is paid by this voucher". No key data. Value: the voucher, `voucher::Voucher::encode`.
pub const PSBT_OUT_VOUCHER: u8 = 0x03;
/// The wallet's change branch (`…/1/*`). A coin on it is never returnable (REQ-r20 addendum, 2026-12-22).
pub const CHANGE_BRANCH: u32 = 1;

type Proprietary = alloc::collections::BTreeMap<bitcoin::psbt::raw::ProprietaryKey, Vec<u8>>;

/// The funding transactions an input carries, checked and handed to the rule of `ret`: the script every input of
/// `prev` spends. Bounds first: the count before any decoding, every key of the one known shape.
fn funding_script(prev: &Transaction, fields: &Proprietary) -> Result<bitcoin::ScriptBuf, Refusal> {
    if fields.len() > crate::ret::RETURN_MAX_FUNDING_INPUTS || prev.input.len() > crate::ret::RETURN_MAX_FUNDING_INPUTS
    {
        return Err(Reason::ReturnFunding.into());
    }
    let mut txs: Vec<Transaction> = Vec::with_capacity(fields.len());
    // the map is ordered by key, so indices 0, 1, 2… arrive in order: each must be the next one
    for (key, value) in fields {
        if key.prefix != PSBT_PREFIX || key.subtype != PSBT_IN_FUNDING_TX {
            return Err(Reason::UnknownField.into());
        }
        if key.key.len() != 1 || usize::from(key.key[0]) != txs.len() {
            return Err(Reason::ReturnGrandparent.into());
        }
        let g: Transaction =
            bitcoin::consensus::deserialize(value).map_err(|_| Refusal::one(Reason::ReturnGrandparent))?;
        txs.push(g);
    }
    crate::ret::sole_funding_script(prev, &txs).map_err(|e| {
        Refusal::one(match e {
            crate::ret::NotReturnable::NoFunder | crate::ret::NotReturnable::TooManyInputs => Reason::ReturnFunding,
            crate::ret::NotReturnable::GrandparentCount | crate::ret::NotReturnable::GrandparentMismatch => {
                Reason::ReturnGrandparent
            }
            crate::ret::NotReturnable::SeveralScripts => Reason::ReturnSeveralPayers,
        })
    })
}

/// What the one proprietary field of an output says.
enum OutputMark {
    /// "Returns the coin of this input."
    ReturnOf(usize),
    /// "Paid by this voucher."
    Voucher(alloc::boxed::Box<crate::voucher::Voucher>),
}

/// The one proprietary field an output may carry: exactly one, of a known kind, with no key data.
fn output_mark(fields: &Proprietary) -> Result<OutputMark, Refusal> {
    let mut it = fields.iter();
    let (Some((key, value)), None) = (it.next(), it.next()) else { return Err(Reason::UnknownField.into()) };
    if key.prefix != PSBT_PREFIX || !key.key.is_empty() {
        return Err(Reason::UnknownField.into());
    }
    match key.subtype {
        PSBT_OUT_RETURN_OF => {
            let bytes: [u8; 4] = value.as_slice().try_into().map_err(|_| Refusal::one(Reason::ReturnScript))?;
            let k = usize::try_from(u32::from_le_bytes(bytes)).map_err(|_| Refusal::one(Reason::ReturnScript))?;
            Ok(OutputMark::ReturnOf(k))
        }
        PSBT_OUT_VOUCHER => {
            let v = crate::voucher::Voucher::decode(value).map_err(|_| Refusal::one(Reason::VoucherParse))?;
            Ok(OutputMark::Voucher(alloc::boxed::Box::new(v)))
        }
        _ => Err(Reason::UnknownField.into()),
    }
}

fn classify_inner<C: bitcoin::secp256k1::Verification>(
    secp: &Secp256k1<C>,
    psbt: &Psbt,
    account: &Account,
    mandate: &Mandate,
    own_index_bound: [u32; 2],
    #[cfg(feature = "hollow-test")] g: ClassifyGuards,
) -> Result<Classified, Refusal> {
    #[cfg(feature = "hollow-test")]
    let (require_prevtx, verify_own_output_script) = (g.require_prevtx, g.verify_own_output_script);
    #[cfg(not(feature = "hollow-test"))]
    let (require_prevtx, verify_own_output_script) = (true, true);
    let tx: &Transaction = &psbt.unsigned_tx;
    let limits = &mandate.limits;

    // --- structure and bounds first, before any derivation work ---
    if psbt.version != 0 {
        return Err(Reason::PsbtParse.into());
    }
    if !psbt.unknown.is_empty() || !psbt.proprietary.is_empty() {
        return Err(Reason::UnknownField.into());
    }
    if tx.input.len() != psbt.inputs.len() || tx.output.len() != psbt.outputs.len() {
        return Err(Reason::PsbtParse.into());
    }
    if tx.input.is_empty() || tx.output.is_empty() {
        return Err(Reason::PsbtParse.into());
    }
    if tx.input.len() > limits.max_inputs as usize {
        return Err(Reason::TooManyInputs.into());
    }
    if tx.output.len() > limits.max_outputs as usize {
        return Err(Reason::TooManyOutputs.into());
    }
    // duplicate outpoints make the transaction invalid; refuse rather than double-count
    for (i, a) in tx.input.iter().enumerate() {
        if tx.input.iter().skip(i.saturating_add(1)).any(|b| b.previous_output == a.previous_output) {
            return Err(Reason::PsbtParse.into());
        }
    }
    let version = tx.version.0;
    let rbf = tx.input.iter().any(|i| i.sequence.is_rbf());

    let mut base: u64 = size::TX_FIXED
        .saturating_add(varint_len(tx.input.len() as u64))
        .saturating_add(varint_len(tx.output.len() as u64));
    let mut witness: u64 = size::MARKER_FLAG;

    // REQ-r20: the return class exists under a version 2 mandate only (a version 1 mandate keeps every PSBT rule
    // it had, the refusal of any proprietary field included)
    let returns_on = mandate.version == crate::mandate::MANDATE_VERSION_2 && mandate.destinations.payouts.is_some();
    // the count of coins offered as returnable is bounded before any funding transaction is decoded
    if psbt.inputs.iter().filter(|p| !p.proprietary.is_empty()).count() > crate::ret::RETURN_MAX_COINS {
        return Err(if returns_on { Reason::ReturnTooMany } else { Reason::UnknownField }.into());
    }
    // the count of outputs that carry a voucher is bounded before any voucher is decoded
    let vouchers = psbt
        .outputs
        .iter()
        .filter(|p| p.proprietary.keys().any(|k| k.prefix == PSBT_PREFIX && k.subtype == PSBT_OUT_VOUCHER))
        .count();
    if returns_on && vouchers > crate::voucher::MAX_PER_TX {
        return Err(Reason::VoucherTooMany.into());
    }
    // per input: the one script that funded its coin, if the host offered the coin as returnable and it is
    let mut returnable: Vec<Option<bitcoin::ScriptBuf>> = alloc::vec![None; tx.input.len()];
    // per input: an own coin on the change branch that the host offered as returnable (never returnable)
    let mut change_coin: Vec<bool> = alloc::vec![false; tx.input.len()];

    // --- inputs ---
    let mut inputs = Vec::with_capacity(tx.input.len());
    for (i, txin) in tx.input.iter().enumerate() {
        let pin = &psbt.inputs[i];
        if !pin.unknown.is_empty() {
            return Err(Reason::UnknownField.into());
        }
        // REQ-r20: the one proprietary field an input may carry is a funding transaction of its previous
        // transaction, and only under a version 2 mandate; anything else stays UNKNOWN_FIELD
        if !pin.proprietary.is_empty() && !returns_on {
            return Err(Reason::UnknownField.into());
        }
        // sighash: absent (defaults to ALL at signing) or exactly ALL
        if let Some(sh) = pin.sighash_type {
            if sh.to_u32() != 1 {
                return Err(Reason::Sighash.into());
            }
        }
        // I2: full previous transaction, txid recomputed and matched
        let prevout: bitcoin::TxOut = if require_prevtx {
            let prev = pin.non_witness_utxo.as_ref().ok_or_else(|| Refusal::one(Reason::InputNoPrevTx))?;
            if prev.compute_txid() != txin.previous_output.txid {
                return Err(Reason::InputPrevTxMismatch.into());
            }
            let p = prev
                .output
                .get(txin.previous_output.vout as usize)
                .ok_or_else(|| Refusal::one(Reason::InputPrevTxMismatch))?
                .clone();
            // if a witness_utxo is also present it must agree; a disagreeing pair is a lie somewhere
            if let Some(w) = &pin.witness_utxo {
                if *w != p {
                    return Err(Reason::InputPrevTxMismatch.into());
                }
            }
            p
        } else {
            // hollow-test only: the I2 guard removed — amounts taken from the host's witness_utxo
            pin.witness_utxo.clone().ok_or_else(|| Refusal::one(Reason::InputNoPrevTx))?
        };
        let amount = prevout.value.to_sat();
        base = base.saturating_add(size::INPUT_BASE);

        // I1: own only through a hint that the derivation reproduces
        let mut own: Option<OwnPath> = None;
        for (hint_pk, (fp, path)) in &pin.bip32_derivation {
            if let Some(p) = account.own_path_from_origin(fp, path) {
                let derived = account.pubkey_at(secp, p).ok_or_else(|| Refusal::one(Reason::InputNotOwn))?;
                if derived.0 != *hint_pk {
                    return Err(Reason::InputNotOwn.into());
                }
                let script = account.p2wpkh_at(secp, p).ok_or_else(|| Refusal::one(Reason::InputNotOwn))?;
                if script.as_script() != prevout.script_pubkey.as_script() {
                    return Err(Reason::InputNotOwn.into());
                }
                own = Some(p);
            }
        }
        if !pin.proprietary.is_empty() {
            // a foreign input has no coin of the wallet's to return; without the full previous transaction (the
            // hollow-test build with I2 removed) there is nothing to read the funders from
            let (path, prev) = match (&own, &pin.non_witness_utxo) {
                (Some(path), Some(prev)) if require_prevtx => (path, prev),
                _ => return Err(Reason::ReturnScript.into()),
            };
            // REQ-r20 addendum (2026-12-22): a return pays whoever holds the payer's key, and the enclave cannot
            // tell a customer's key from one that sits on the server. So the change branch is the place where no
            // return reaches: a coin on it never becomes returnable, whoever paid it. The branch is the verified
            // derivation's above, not the host's word. Refused by name where an output claims such a coin.
            if path.branch == CHANGE_BRANCH {
                change_coin[i] = true;
            } else {
                returnable[i] = Some(funding_script(prev, &pin.proprietary)?);
            }
        }
        match own {
            Some(path) => {
                if !prevout.script_pubkey.is_p2wpkh() {
                    return Err(Reason::InputScriptType.into());
                }
                if !mandate.wallet.script_types.contains(&ScriptType::P2wpkh) {
                    return Err(Reason::InputScriptType.into());
                }
                witness = witness.saturating_add(size::WITNESS_P2WPKH);
                inputs.push(InputClass::Own { path, amount, script_type: ScriptType::P2wpkh });
            }
            None => {
                witness = witness.saturating_add(size::WITNESS_FOREIGN_LB);
                inputs.push(InputClass::Foreign { amount });
            }
        }
    }

    // --- outputs ---
    let mut outputs = Vec::with_capacity(tx.output.len());
    // R11 (C-EXT1-4): the outputs that are neither OP_RETURN nor own are matched against the trusted
    // destinations in ONE pass after this loop (each descriptor's keys derived once, compared against every
    // such output), so the loop leaves them `Unlisted` and remembers which they are
    let mut pending: Vec<usize> = Vec::new();
    let mut return_of: Vec<Option<usize>> = alloc::vec![None; tx.output.len()];
    let mut voucher_of: Vec<Option<alloc::boxed::Box<crate::voucher::Voucher>>> = alloc::vec![None; tx.output.len()];
    for (i, txout) in tx.output.iter().enumerate() {
        let pout = &psbt.outputs[i];
        if !pout.unknown.is_empty() {
            return Err(Reason::UnknownField.into());
        }
        // REQ-r20: the one proprietary field an output may carry names the input whose coin it returns
        if !pout.proprietary.is_empty() {
            if !returns_on {
                return Err(Reason::UnknownField.into());
            }
            match output_mark(&pout.proprietary)? {
                OutputMark::ReturnOf(k) => return_of[i] = Some(k),
                OutputMark::Voucher(v) => voucher_of[i] = Some(v),
            }
        }
        let spk = &txout.script_pubkey;
        let amount = txout.value.to_sat();
        base = base.saturating_add(8).saturating_add(varint_len(spk.len() as u64)).saturating_add(spk.len() as u64);

        if spk.is_op_return() {
            if mandate.rules.op_return != OpReturnRule::ZeroValue || amount != 0 {
                return Err(Reason::OpReturnForbidden.into());
            }
            outputs.push(OutputClass::OpReturn);
            continue;
        }

        // I3: own through a verified hint, within bound + gap
        let mut own: Option<OwnPath> = None;
        for (hint_pk, (fp, path)) in &pout.bip32_derivation {
            if let Some(p) = account.own_path_from_origin(fp, path) {
                if p.branch > 1 {
                    continue;
                }
                let derived = account.pubkey_at(secp, p).ok_or_else(|| Refusal::one(Reason::OutputScriptType))?;
                if derived.0 != *hint_pk {
                    // a hint naming our path with someone else's key: not ours, and not honest
                    return Err(Reason::OutputScriptType.into());
                }
                let script = account.p2wpkh_at(secp, p).ok_or_else(|| Refusal::one(Reason::OutputScriptType))?;
                if verify_own_output_script && script.as_script() != spk.as_script() {
                    return Err(Reason::OutputScriptType.into());
                }
                let bound = own_index_bound[p.branch as usize];
                let limit = bound.saturating_add(limits.own_index_gap);
                if p.index >= limit {
                    return Err(Reason::ChangeIndexBeyondGap.into());
                }
                own = Some(p);
            }
        }
        if let Some(path) = own {
            outputs.push(OutputClass::Own { path, amount });
            continue;
        }
        pending.push(i);
        outputs.push(OutputClass::Unlisted { amount });
    }
    // I4: trusted by match — one scan, bounded by DERIVATION_CAP (refused during the scan, never at its end)
    if !pending.is_empty() && !mandate.destinations.trusted.is_empty() {
        let scripts: Vec<&bitcoin::Script> = pending.iter().map(|&i| tx.output[i].script_pubkey.as_script()).collect();
        let found = match_trusted_outputs(secp, &mandate.destinations.trusted, &scripts, DERIVATION_CAP)
            .map_err(Refusal::one)?;
        for (&i, dest) in pending.iter().zip(found.dest) {
            if let (Some(dest), OutputClass::Unlisted { amount }) = (dest, &outputs[i]) {
                outputs[i] = OutputClass::Trusted { dest, amount: *amount };
            }
        }
    }
    // REQ-r20 §10: `return`, after own and trusted (the precedence of §8: an output that is the wallet's own or a
    // listed destination is that, whatever it is marked as). The host names the coin; nothing else is its word:
    // the script is the one every input of the coin's transaction spent, the amount is bounded by the coin, and
    // a coin backs one return. A marked output that fails any of these is refused by name, never left to the
    // next class. That the script is not the wallet's own is not decided here: an output to an own script
    // with a verified hint is `Own` above, and one without a hint moves the money to a key of the wallet's.
    let mut returned: Vec<bool> = alloc::vec![false; tx.input.len()];
    for (i, hint) in return_of.iter().enumerate() {
        let (Some(input), OutputClass::Unlisted { amount }) = (*hint, &outputs[i]) else { continue };
        let amount = *amount;
        if change_coin.get(input).copied().unwrap_or(false) {
            return Err(Reason::ReturnChangeCoin.into());
        }
        let script =
            returnable.get(input).and_then(|s| s.as_ref()).ok_or_else(|| Refusal::one(Reason::ReturnScript))?;
        if script.as_script() != tx.output[i].script_pubkey.as_script() {
            return Err(Reason::ReturnScript.into());
        }
        let Some(InputClass::Own { amount: coin, .. }) = inputs.get(input) else {
            return Err(Reason::ReturnScript.into());
        };
        if amount > *coin {
            return Err(Reason::ReturnAboveCoin.into());
        }
        let used = returned.get_mut(input).ok_or_else(|| Refusal::one(Reason::ReturnScript))?;
        if *used {
            return Err(Reason::ReturnTwice.into());
        }
        *used = true;
        outputs[i] = OutputClass::Return { input, amount };
    }
    // REQ-r20 §3.2: `voucher`, after own, trusted and return. Here only what the transaction itself shows: the
    // voucher names this output's script and covers its amount. A voucher on an output that is the wallet's own or
    // a listed destination is not looked at and not used up (the precedence of §8).
    for (i, v) in voucher_of.into_iter().enumerate() {
        let (Some(voucher), OutputClass::Unlisted { amount }) = (v, &outputs[i]) else { continue };
        let amount = *amount;
        if voucher.script.as_slice() != tx.output[i].script_pubkey.as_bytes() {
            return Err(Reason::VoucherScript.into());
        }
        if amount > voucher.max_amount {
            return Err(Reason::VoucherAmount.into());
        }
        outputs[i] = OutputClass::Voucher { amount, voucher };
    }

    let weight = base.saturating_mul(4).saturating_add(witness);
    let vsize_lower_bound = weight.saturating_add(3).checked_div(4).unwrap_or(u64::MAX);
    let txid: [u8; 32] = *tx.compute_txid().as_ref();

    Ok(Classified { inputs, outputs, version, rbf, vsize_lower_bound, txid })
}
