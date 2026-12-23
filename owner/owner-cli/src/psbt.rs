//! PSBT helpers for the owner's manual sends and the end-to-end test: build (previous transaction
//! from an Esplora API, origin hints for the enclave), finalize P2WPKH, broadcast. BTCPay does
//! all of this itself in R3; these exist so a merchant can move coins without BTCPay and so the
//! R2 signet run has a path.

use std::str::FromStr;

use anyhow::{anyhow, bail, Result};
use bitcoin::absolute::LockTime;
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use signer_core::mandate::Network;

fn child(xpub: &Xpub, branch: u32, index: u32) -> Result<bitcoin::CompressedPublicKey> {
    let secp = Secp256k1::new();
    Ok(xpub.derive_pub(&secp, &[ChildNumber::from_normal_idx(branch)?, ChildNumber::from_normal_idx(index)?])?.to_pub())
}

pub fn address(xpub: &str, net: Network, branch: u32, index: u32) -> Result<String> {
    let x = Xpub::from_str(xpub)?;
    let pk = child(&x, branch, index)?;
    Ok(Address::p2wpkh(&pk, net.to_bitcoin()).to_string())
}

fn origin(fp: &str, coin: u32, branch: u32, index: u32) -> Result<(Fingerprint, DerivationPath)> {
    let f = <[u8; 4]>::try_from(hex::decode(fp)?.as_slice()).map_err(|_| anyhow!("fingerprint"))?;
    Ok((
        Fingerprint::from(f),
        DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(84)?,
            ChildNumber::from_hardened_idx(coin)?,
            ChildNumber::from_hardened_idx(0)?,
            ChildNumber::from_normal_idx(branch)?,
            ChildNumber::from_normal_idx(index)?,
        ]),
    ))
}

/// What a payment to an address off the mandate's list rides on (REQ-r20).
pub enum Extra {
    /// An ordinary payment: own, listed, or refused.
    None,
    /// The encoded voucher for the payment output.
    Voucher(Vec<u8>),
    /// The payment returns the coin to the address that paid it.
    ReturnToPayer,
}

fn field(subtype: u8, key: Vec<u8>) -> bitcoin::psbt::raw::ProprietaryKey {
    bitcoin::psbt::raw::ProprietaryKey { prefix: signer_core::classify::PSBT_PREFIX.to_vec(), subtype, key }
}

/// The checks this tool can make on a voucher before the enclave does: it decodes, names the payment's script and
/// covers the amount. The signature, the enclave, the height and the nonce are the enclave's to judge.
pub fn check_voucher(bytes: &[u8], script: &ScriptBuf, amount: u64) -> Result<()> {
    let v =
        signer_core::voucher::Voucher::decode(bytes).map_err(|_| anyhow!("--voucher does not decode as a voucher"))?;
    if v.script.as_slice() != script.as_bytes() {
        bail!("the voucher is for another address than --to");
    }
    if amount > v.max_amount {
        bail!("--amount {amount} is above the voucher's {}", v.max_amount);
    }
    Ok(())
}

/// The transactions that funded `paying` (one per input, in input order), each checked here the way the enclave
/// checks it: its txid is the input's, and the output it spends pays `payer`.
pub fn check_funders(paying: &Transaction, funders: &[Transaction], payer: &ScriptBuf) -> Result<()> {
    let n = paying.input.len();
    if n == 0 || n > signer_core::ret::RETURN_MAX_FUNDING_INPUTS {
        bail!(
            "the transaction that paid this coin has {n} inputs; a return is possible with 1 to {}",
            signer_core::ret::RETURN_MAX_FUNDING_INPUTS
        );
    }
    if funders.len() != n {
        bail!("{} funding transactions for {n} inputs", funders.len());
    }
    for (j, (i, g)) in paying.input.iter().zip(funders).enumerate() {
        if g.compute_txid() != i.previous_output.txid {
            bail!("funding transaction {j} does not have the txid input {j} spends");
        }
        let spent = g
            .output
            .get(i.previous_output.vout as usize)
            .ok_or_else(|| anyhow!("funding transaction {j} has no output {}", i.previous_output.vout))?;
        if &spent.script_pubkey != payer {
            bail!(
                "input {j} of the paying transaction was not spent from --to: a return goes to the ONE address \
                 that paid the whole coin; this coin needs a voucher"
            );
        }
    }
    Ok(())
}

/// Mark output 0 of `psbt` as the return of its input 0 (the coin `paying` created) and attach the funding
/// transactions the enclave reads the payer from. Refuses here what the enclave would refuse.
pub fn mark_return(psbt: &mut Psbt, paying: &Transaction, funders: &[Transaction], payer: &ScriptBuf) -> Result<()> {
    check_funders(paying, funders, payer)?;
    for (j, g) in funders.iter().enumerate() {
        let j = u8::try_from(j).map_err(|_| anyhow!("funding index"))?;
        psbt.inputs[0].proprietary.insert(field(signer_core::classify::PSBT_IN_FUNDING_TX, vec![j]), serialize(g));
    }
    psbt.outputs[0]
        .proprietary
        .insert(field(signer_core::classify::PSBT_OUT_RETURN_OF, vec![]), 0u32.to_le_bytes().to_vec());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn build(
    xpub: &str,
    fp: &str,
    net: Network,
    esplora: &str,
    prev_tx_hex: Option<&str>,
    utxo: &str,
    branch: u32,
    index: u32,
    to: &str,
    amount: u64,
    fee: u64,
    change_index: u32,
    extra: &Extra,
) -> Result<String> {
    let x = Xpub::from_str(xpub)?;
    let (txid_s, vout_s) = utxo.split_once(':').ok_or_else(|| anyhow!("--utxo txid:vout"))?;
    let txid = Txid::from_str(txid_s)?;
    let vout: u32 = vout_s.parse()?;
    // the previous transaction: given by the operator (from their own node), else from the Esplora
    let hex_tx = match prev_tx_hex {
        Some(h) => h.trim().to_string(),
        None => crate::http()?
            .get(format!("{}/tx/{txid}/hex", esplora.trim_end_matches('/')))
            .send()?
            .error_for_status()?
            .text()?,
    };
    let prev: Transaction = deserialize(&hex::decode(hex_tx.trim())?)?;
    if prev.compute_txid() != txid {
        bail!("the previous transaction given does not have the txid of --utxo");
    }
    let prevout = prev.output.get(vout as usize).ok_or_else(|| anyhow!("vout out of range"))?;
    let own_pk = child(&x, branch, index)?;
    let own_spk = ScriptBuf::new_p2wpkh(&own_pk.wpubkey_hash());
    if prevout.script_pubkey != own_spk {
        bail!("that output is not the wallet's address at {branch}/{index}");
    }
    let in_amount = prevout.value.to_sat();
    let change = in_amount
        .checked_sub(amount)
        .and_then(|v| v.checked_sub(fee))
        .ok_or_else(|| anyhow!("amount + fee exceed the coin"))?;
    let dest = Address::from_str(to)?.require_network(net.to_bitcoin())?;
    let mut outputs = vec![TxOut { value: Amount::from_sat(amount), script_pubkey: dest.script_pubkey() }];
    let change_pk = child(&x, 1, change_index)?;
    if change >= 546 {
        outputs.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: ScriptBuf::new_p2wpkh(&change_pk.wpubkey_hash()),
        });
    }
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid, vout },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: outputs,
    };
    let mut psbt = Psbt::from_unsigned_tx(tx)?;
    match extra {
        Extra::None => {}
        Extra::Voucher(bytes) => {
            check_voucher(bytes, &dest.script_pubkey(), amount)?;
            psbt.outputs[0].proprietary.insert(field(signer_core::classify::PSBT_OUT_VOUCHER, vec![]), bytes.clone());
        }
        Extra::ReturnToPayer => {
            if branch != 0 {
                bail!("a coin on branch {branch} is never returned (only the receive branch, 0): REQ-r20");
            }
            if amount > in_amount {
                bail!("a return cannot exceed the coin");
            }
            let es = esplora.trim_end_matches('/');
            let mut funders = Vec::with_capacity(prev.input.len());
            for i in prev.input.iter().take(signer_core::ret::RETURN_MAX_FUNDING_INPUTS.saturating_add(1)) {
                let h = crate::http()?
                    .get(format!("{es}/tx/{}/hex", i.previous_output.txid))
                    .send()?
                    .error_for_status()?
                    .text()?;
                funders.push(deserialize::<Transaction>(&hex::decode(h.trim())?)?);
            }
            mark_return(&mut psbt, &prev, &funders, &dest.script_pubkey())?;
        }
    }
    psbt.inputs[0].non_witness_utxo = Some(prev);
    psbt.inputs[0].bip32_derivation.insert(own_pk.0, origin(fp, net.coin_type(), branch, index)?);
    if change >= 546 {
        psbt.outputs[1].bip32_derivation.insert(change_pk.0, origin(fp, net.coin_type(), 1, change_index)?);
    }
    use base64::Engine;
    Ok(base64::engine::general_purpose::STANDARD.encode(psbt.serialize()))
}

pub(crate) fn parse_psbt(s: &str) -> Result<Psbt> {
    if let Ok(b) = hex::decode(s.trim()) {
        if let Ok(p) = Psbt::deserialize(&b) {
            return Ok(p);
        }
    }
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD.decode(s.trim())?;
    Ok(Psbt::deserialize(&b)?)
}

pub fn finalize(s: &str) -> Result<String> {
    let mut psbt = parse_psbt(s)?;
    for input in psbt.inputs.iter_mut() {
        if input.final_script_witness.is_some() {
            continue;
        }
        if input.partial_sigs.len() != 1 {
            bail!("an input has {} partial signatures; expected 1", input.partial_sigs.len());
        }
        let (pk, sig) = input.partial_sigs.iter().next().map(|(k, v)| (*k, *v)).unwrap();
        let cpk = bitcoin::CompressedPublicKey::try_from(pk)?;
        input.final_script_witness = Some(Witness::p2wpkh(&sig, &cpk.0));
        input.partial_sigs.clear();
        input.sighash_type = None;
        input.bip32_derivation.clear();
    }
    let tx = psbt.extract_tx()?;
    Ok(hex::encode(serialize(&tx)))
}

pub fn broadcast(esplora: &str, tx_hex: &str) -> Result<String> {
    let r =
        crate::http()?.post(format!("{}/tx", esplora.trim_end_matches('/'))).body(tx_hex.trim().to_string()).send()?;
    let status = r.status();
    let text = r.text()?;
    if !status.is_success() {
        bail!("broadcast: {status} {text}");
    }
    Ok(text)
}
