//! REQ-r20 §10: which script, if any, a received coin may be returned to.
//!
//! A coin is an own output of a transaction `T`. It is *returnable* only if **every** input of `T` spends an
//! output with one and the same script `S`. Then all value in `T` came from `S`, so every own output of `T` is
//! `S`'s money and the returns from `T` cannot exceed what `S` put in — with no arithmetic on contributions and
//! no state. A `T` whose inputs spend two scripts (a coinjoin, a payer with several addresses, a payjoin, where
//! one input is the wallet's own) is not returnable, and such a refund needs a voucher.
//!
//! Nothing here is taken from the host on its word: each input's previous transaction (`T`'s "grandparents" from
//! the point of view of the transaction being signed) is carried in full, and its txid is recomputed and matched
//! against the outpoint `T` spends — the rule I2 applies to `T` itself, one level up. A forged `T` or grandparent
//! yields a signature for a coin that was never mined, which is worthless: the property every own input rests on.
//!
//! This module decides the script only. That `S` is not the wallet's own, that the output pays `S`, the amount
//! against the coin, one return per coin and the caps are the caller's (classify/judge).

use bitcoin::{ScriptBuf, Transaction};

/// The most inputs `T` may have for its coins to be returnable (REQ-r20 §9/§10; the auditor's Q3: the trusted
/// parser's work is bounded before it starts). A `T` over the bound is refused by name, never truncated.
pub const RETURN_MAX_FUNDING_INPUTS: usize = 8;

/// The most coins one transaction may offer as returnable (the auditor's Q3: an explicit count, so the trusted
/// parser's added work is at most this many coins × `RETURN_MAX_FUNDING_INPUTS` funding transactions, all inside
/// the PSBT's own size bound). One more is refused by name before any funding transaction is decoded.
pub const RETURN_MAX_COINS: usize = 4;

/// Why a coin of `T` is not returnable to anyone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReturnable {
    /// `T` has no input, or one that spends nothing (a coinbase).
    NoFunder,
    /// `T` has more inputs than `RETURN_MAX_FUNDING_INPUTS`.
    TooManyInputs,
    /// The number of grandparent transactions supplied is not the number of `T`'s inputs.
    GrandparentCount,
    /// A grandparent's txid is not the txid of the outpoint the input spends, or the output index is out of range.
    GrandparentMismatch,
    /// `T`'s inputs spend outputs of more than one script: more than one payer, or one of them the wallet.
    SeveralScripts,
}

/// The one script every input of `t` spends. `grandparents[j]` must be the full transaction whose output
/// `t.input[j]` spends.
pub fn sole_funding_script(t: &Transaction, grandparents: &[Transaction]) -> Result<ScriptBuf, NotReturnable> {
    // bounds first, before any hashing
    if t.input.is_empty() {
        return Err(NotReturnable::NoFunder);
    }
    if t.input.len() > RETURN_MAX_FUNDING_INPUTS {
        return Err(NotReturnable::TooManyInputs);
    }
    if grandparents.len() != t.input.len() {
        return Err(NotReturnable::GrandparentCount);
    }
    let mut sole: Option<&bitcoin::Script> = None;
    for (txin, g) in t.input.iter().zip(grandparents) {
        if txin.previous_output.is_null() {
            return Err(NotReturnable::NoFunder);
        }
        if g.compute_txid() != txin.previous_output.txid {
            return Err(NotReturnable::GrandparentMismatch);
        }
        let spent = usize::try_from(txin.previous_output.vout)
            .ok()
            .and_then(|v| g.output.get(v))
            .ok_or(NotReturnable::GrandparentMismatch)?;
        let script = spent.script_pubkey.as_script();
        match sole {
            None => sole = Some(script),
            Some(s) if s == script => {}
            Some(_) => return Err(NotReturnable::SeveralScripts),
        }
    }
    sole.map(ScriptBuf::from).ok_or(NotReturnable::NoFunder)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, Sequence, TxIn, TxOut, Witness};

    fn script(tag: u8) -> ScriptBuf {
        // a P2WPKH-shaped script with a recognisable program; the rule compares bytes, not types
        let mut b = vec![0x00, 0x14];
        b.extend_from_slice(&[tag; 20]);
        ScriptBuf::from_bytes(b)
    }

    /// A transaction with the given outputs and no real inputs of interest (distinct by `salt`).
    fn funding(salt: u32, outs: &[(u8, u64)]) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(salt),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: outs.iter().map(|&(t, v)| TxOut { value: Amount::from_sat(v), script_pubkey: script(t) }).collect(),
        }
    }

    /// `T` spending `(grandparent, vout)` pairs and paying the given outputs.
    fn spend(from: &[(&Transaction, u32)], outs: &[(u8, u64)]) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: from
                .iter()
                .map(|(g, vout)| TxIn {
                    previous_output: OutPoint { txid: g.compute_txid(), vout: *vout },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: outs.iter().map(|&(t, v)| TxOut { value: Amount::from_sat(v), script_pubkey: script(t) }).collect(),
        }
    }

    const PAYER: u8 = 0xa1;
    const OTHER: u8 = 0xb2;
    const WALLET: u8 = 0xee;

    #[test]
    fn one_input_one_script_is_returnable_to_it() {
        let g = funding(1, &[(PAYER, 120_000)]);
        let t = spend(&[(&g, 0)], &[(WALLET, 100_000), (PAYER, 19_000)]);
        assert_eq!(sole_funding_script(&t, &[g]), Ok(script(PAYER)));
    }

    #[test]
    fn several_inputs_from_one_script_are_returnable() {
        // one payer who spends three coins of one address (or an exchange's batch from one hot address)
        let g1 = funding(1, &[(PAYER, 50_000)]);
        let g2 = funding(2, &[(OTHER, 1), (PAYER, 60_000)]);
        let g3 = funding(3, &[(PAYER, 70_000)]);
        let t = spend(&[(&g1, 0), (&g2, 1), (&g3, 0)], &[(WALLET, 170_000)]);
        assert_eq!(sole_funding_script(&t, &[g1, g2, g3]), Ok(script(PAYER)));
    }

    #[test]
    fn a_coinjoin_participant_cannot_take_the_customers_payment() {
        // the co-author's finding on REQ-r20 §3.1: the attacker is one input of a joint T that pays the merchant
        // 1 BTC of the customer's money; the first rule let root "return" that coin to the attacker's script
        let customer = funding(1, &[(PAYER, 100_000_000)]);
        let attacker = funding(2, &[(OTHER, 1_000_000)]);
        let t = spend(&[(&customer, 0), (&attacker, 0)], &[(WALLET, 100_000_000), (OTHER, 990_000)]);
        assert_eq!(sole_funding_script(&t, &[customer, attacker]), Err(NotReturnable::SeveralScripts));
    }

    #[test]
    fn a_payjoin_coin_would_over_refund_50_000_000_sat_and_is_not_returnable() {
        // the auditor's finding on §9: the payer pays 1 BTC, the merchant adds 0.5 BTC of his own, the own
        // output is 1.5 BTC; returning that coin to the payer hands over 0.5 BTC of the merchant's funds
        let payer = funding(1, &[(PAYER, 120_000_000)]);
        let own = funding(2, &[(WALLET, 50_000_000)]);
        let t = spend(&[(&payer, 0), (&own, 0)], &[(WALLET, 150_000_000), (PAYER, 19_990_000)]);
        assert_eq!(sole_funding_script(&t, &[payer, own]), Err(NotReturnable::SeveralScripts));
    }

    #[test]
    fn a_grandparent_that_is_not_the_one_spent_refuses() {
        let g = funding(1, &[(PAYER, 120_000)]);
        let forged = funding(9, &[(OTHER, 120_000)]);
        let t = spend(&[(&g, 0)], &[(WALLET, 100_000)]);
        assert_eq!(sole_funding_script(&t, &[forged]), Err(NotReturnable::GrandparentMismatch));
    }

    #[test]
    fn an_output_index_outside_the_grandparent_refuses() {
        let g = funding(1, &[(PAYER, 120_000)]);
        let mut t = spend(&[(&g, 0)], &[(WALLET, 100_000)]);
        t.input[0].previous_output.vout = 1;
        assert_eq!(sole_funding_script(&t, &[g]), Err(NotReturnable::GrandparentMismatch));
    }

    #[test]
    fn a_missing_or_extra_grandparent_refuses() {
        let g1 = funding(1, &[(PAYER, 50_000)]);
        let g2 = funding(2, &[(PAYER, 60_000)]);
        let t = spend(&[(&g1, 0), (&g2, 0)], &[(WALLET, 100_000)]);
        assert_eq!(sole_funding_script(&t, core::slice::from_ref(&g1)), Err(NotReturnable::GrandparentCount));
        assert_eq!(sole_funding_script(&t, &[g1.clone(), g2.clone(), g1]), Err(NotReturnable::GrandparentCount));
    }

    #[test]
    fn the_input_count_bound_holds_on_both_sides() {
        let gs: Vec<Transaction> =
            (0..=RETURN_MAX_FUNDING_INPUTS).map(|i| funding(u32::try_from(i).unwrap(), &[(PAYER, 10_000)])).collect();
        let at: Vec<(&Transaction, u32)> = gs.iter().take(RETURN_MAX_FUNDING_INPUTS).map(|g| (g, 0)).collect();
        let t_at = spend(&at, &[(WALLET, 70_000)]);
        assert_eq!(sole_funding_script(&t_at, &gs[..RETURN_MAX_FUNDING_INPUTS]), Ok(script(PAYER)));
        let over: Vec<(&Transaction, u32)> = gs.iter().map(|g| (g, 0)).collect();
        let t_over = spend(&over, &[(WALLET, 80_000)]);
        assert_eq!(sole_funding_script(&t_over, &gs), Err(NotReturnable::TooManyInputs));
    }

    #[test]
    fn a_coinbase_has_no_funder() {
        let t = funding(1, &[(WALLET, 5_000_000_000)]);
        let g = funding(2, &[(PAYER, 1)]);
        assert_eq!(sole_funding_script(&t, &[g]), Err(NotReturnable::NoFunder));
        let empty = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![], output: vec![] };
        assert_eq!(sole_funding_script(&empty, &[]), Err(NotReturnable::NoFunder));
    }
}
