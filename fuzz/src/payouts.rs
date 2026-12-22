//! REQ-r20: the `payouts` target. The two classes of a version 2 mandate take host bytes into the enclave that no
//! version 1 mandate lets through: the funding transactions of a coin offered as returnable, the mark on an output
//! that returns it, and a voucher. The other targets drive version 1 mandates only, under which all three are
//! refused before they are parsed.
//!
//! `mode ‖ …`:
//! - 0: raw bytes → `Voucher::decode`; what decodes is canonical and inside its bounds.
//! - 1: raw PSBT bytes under a version 2 mandate → `classify`, then `judge`; what is classified as a return or a
//!   voucher payment is checked against the harness's own reading of the PSBT.
//! - 2: a scripted return with one host lie on demand; accepted exactly when the script is honest.
//! - 3: a scripted voucher payment with one lie on demand; accepted exactly when the script is honest.
//!
//! Every assertion names its oracle (P1…P6).

use bitcoin::absolute::LockTime;
use bitcoin::psbt::raw::ProprietaryKey;
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use signer_core::classify::{
    classify, Classified, InputClass, OutputClass, PSBT_IN_FUNDING_TX, PSBT_OUT_RETURN_OF, PSBT_OUT_VOUCHER,
    PSBT_PREFIX,
};
use signer_core::judge::{judge, Verdict};
use signer_core::mandate::{ClassCaps, Mandate, Payouts, MANDATE_VERSION_2};
use signer_core::state::State;
use signer_core::voucher::{self, Used, Voucher};

use crate::fixtures::{self, Keys, Wallet, ENCLAVE_ID};

const H: u32 = 250_100;
const FEE: u64 = 2_000;
const COIN: u64 = 600_000;
const SPARE: u64 = 1_000_000;
const RETURN_CAP: u64 = 1_000_000;
const VOUCHER_CAP: u64 = 1_000_000;
const VOUCHER_MAX: u64 = 400_000;

fn secp() -> &'static Secp256k1<All> {
    static S: std::sync::OnceLock<Secp256k1<All>> = std::sync::OnceLock::new();
    S.get_or_init(Secp256k1::new)
}

struct Fx {
    w: Wallet,
    cold: Wallet,
    keys: Keys,
}

fn fx() -> &'static Fx {
    static F: std::sync::OnceLock<Fx> = std::sync::OnceLock::new();
    F.get_or_init(|| Fx { w: fixtures::wallet(0x01), cold: fixtures::wallet(0x02), keys: fixtures::keys() })
}

/// A version 2 mandate with both classes on, at the given voucher cap.
fn mandate(voucher_cap: u64) -> Mandate {
    let f = fx();
    let mut m = fixtures::base_mandate(&f.w, &f.cold);
    m.version = MANDATE_VERSION_2;
    m.destinations.unlisted = ClassCaps { max_per_tx: 0, max_per_window: 0 };
    m.destinations.payouts = Some(Payouts {
        ret: ClassCaps { max_per_tx: RETURN_CAP, max_per_window: RETURN_CAP.saturating_mul(2) },
        voucher_max_per_window: voucher_cap,
        voucher_pk: None,
    });
    m.limits.max_fee_per_window = Some(500_000);
    assert_eq!(m.validate(), Ok(()), "harness: the version 2 fixture mandate is valid");
    m
}

fn state(voucher_cap: u64) -> State {
    fixtures::init_state(mandate(voucher_cap), &fx().keys, H)
}

fn payer() -> ScriptBuf {
    fixtures::foreign_spk(11)
}
fn other_payer() -> ScriptBuf {
    fixtures::foreign_spk(12)
}

fn txin(prev: &Transaction, vout: u32) -> TxIn {
    TxIn {
        previous_output: OutPoint { txid: prev.compute_txid(), vout },
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

fn key(subtype: u8, key: Vec<u8>) -> ProprietaryKey {
    ProprietaryKey { prefix: PSBT_PREFIX.to_vec(), subtype, key }
}

// ------------------------------------------------------------------------------------------------
// the harness's own reading of a classified PSBT (P1, P2)
// ------------------------------------------------------------------------------------------------

/// P1: a `Return` is what the PSBT itself shows — the coin is the wallet's, on the receive branch; every input of
/// the transaction that paid it spends one script, read from a funding transaction whose txid is the outpoint's; the
/// output pays that script, no more than the coin; one return per coin. P2: a `Voucher` output carries a voucher
/// that decodes to the classified one, names the output's script and covers its amount.
fn check(psbt: &Psbt, c: &Classified) {
    let tx = &psbt.unsigned_tx;
    assert_eq!(c.outputs.len(), tx.output.len(), "P1: output count");
    let mut returned: Vec<usize> = Vec::new();
    let mut vouchers = 0usize;
    for (i, oc) in c.outputs.iter().enumerate() {
        let txout = &tx.output[i];
        match oc {
            OutputClass::Return { input, amount } => {
                assert_eq!(*amount, txout.value.to_sat(), "P1: the counted return is not the output's value");
                let Some(InputClass::Own { path, amount: coin, .. }) = c.inputs.get(*input) else {
                    panic!("P1: a return of an input that is not the wallet's own");
                };
                assert_eq!(path.branch, 0, "P1: a coin on the change branch was returned");
                assert!(amount <= coin, "P1: a return above the coin");
                assert!(!returned.contains(input), "P1: two returns on one coin");
                returned.push(*input);
                let pin = &psbt.inputs[*input];
                let prev = pin.non_witness_utxo.as_ref().expect("P1: a returned coin without its transaction");
                assert!(
                    !prev.input.is_empty() && prev.input.len() <= signer_core::ret::RETURN_MAX_FUNDING_INPUTS,
                    "P1: the paying transaction's input count is outside the bound"
                );
                assert_eq!(pin.proprietary.len(), prev.input.len(), "P1: funding transactions ≠ inputs");
                for (j, pi) in prev.input.iter().enumerate() {
                    let k = key(PSBT_IN_FUNDING_TX, vec![u8::try_from(j).expect("≤ 8")]);
                    let bytes = pin.proprietary.get(&k).expect("P1: a funding transaction is missing");
                    let g: Transaction = bitcoin::consensus::deserialize(bytes).expect("P1: a funder does not parse");
                    assert_eq!(g.compute_txid(), pi.previous_output.txid, "P1: a funder is not the outpoint's");
                    let spent = &g.output[pi.previous_output.vout as usize];
                    assert_eq!(
                        spent.script_pubkey, txout.script_pubkey,
                        "P1: the return pays a script that did not fund the coin"
                    );
                }
            }
            OutputClass::Voucher { amount, voucher } => {
                vouchers += 1;
                assert_eq!(*amount, txout.value.to_sat(), "P2: the counted voucher payment is not the output's value");
                let fields = &psbt.outputs[i].proprietary;
                assert_eq!(fields.len(), 1, "P2: a voucher output with another field");
                let bytes = fields.get(&key(PSBT_OUT_VOUCHER, vec![])).expect("P2: no voucher on a voucher output");
                let v = Voucher::decode(bytes).expect("P2: the voucher does not decode");
                assert_eq!(&v, voucher.as_ref(), "P2: the classified voucher is not the one carried");
                assert_eq!(v.script.as_slice(), txout.script_pubkey.as_bytes(), "P2: the voucher names another script");
                assert!(*amount <= v.max_amount, "P2: paid above the voucher");
            }
            OutputClass::Own { amount, .. }
            | OutputClass::Trusted { amount, .. }
            | OutputClass::Unlisted { amount } => {
                assert_eq!(*amount, txout.value.to_sat(), "P1: a counted amount is not the output's value")
            }
            OutputClass::OpReturn => assert_eq!(txout.value.to_sat(), 0, "an OP_RETURN with value classified"),
        }
    }
    assert!(returned.len() <= signer_core::ret::RETURN_MAX_COINS, "P1: more returns than the bound");
    assert!(vouchers <= voucher::MAX_PER_TX, "P2: more vouchers than the bound");
}

/// P3: what an accepted judgement leaves behind. Every voucher is the owner's, for this enclave, in time, within
/// reach and new; its nonce is in the list after; the floor did not go down; the list is inside its bound; the
/// class sums are the outputs'; the state seals and opens.
fn check_accept(before: &State, c: &Classified, after: &State, summary: &signer_core::judge::Summary) {
    let best = before.chain.best.expect("a judged state has a best header").height;
    let (mut ret, mut paid) = (0u64, 0u64);
    for oc in &c.outputs {
        match oc {
            OutputClass::Return { amount, .. } => ret += amount,
            OutputClass::Voucher { amount, voucher: v } => {
                paid += amount;
                assert!(v.verify(&before.owner_pk), "P3: a voucher not signed by the owner was accepted");
                assert_eq!(v.enclave_id, before.enclave_id, "P3: a voucher for another enclave was accepted");
                assert!(v.not_after >= best, "P3: an expired voucher was accepted");
                assert!(v.not_after >= before.voucher_floor, "P3: a voucher below the floor was accepted");
                assert!(v.not_after <= best + voucher::MAX_AHEAD, "P3: a voucher beyond the reach was accepted");
                assert!(!before.vouchers_used.iter().any(|u| u.nonce == v.nonce), "P3: a used voucher paid again");
                assert!(after.vouchers_used.iter().any(|u| u.nonce == v.nonce), "P3: a paid voucher is not recorded");
            }
            OutputClass::Unlisted { .. } => panic!("P3: a payment to an unknown destination accepted under version 2"),
            _ => {}
        }
    }
    assert_eq!((summary.ret, summary.voucher), (ret, paid), "P3: the summary's class sums are not the outputs'");
    // the two classes are CHARGED: the window holds what it held plus this payment (the harness's states are at the
    // judged height, so no slot leaves the window in between)
    assert_eq!(
        after.window.ret_sum().expect("sum"),
        before.window.ret_sum().expect("sum") + ret,
        "P3: a return was not charged to its window"
    );
    assert_eq!(
        after.window.voucher_sum().expect("sum"),
        before.window.voucher_sum().expect("sum") + paid,
        "P3: a voucher payment was not charged to its window"
    );
    let caps = before.mandate.destinations.payouts.as_ref().expect("version 2 fixture");
    if ret > 0 {
        assert!(ret <= caps.ret.max_per_tx, "P3: returns above the per-transaction cap");
    }
    assert!(after.window.ret_sum().expect("sum") <= caps.ret.max_per_window, "P3: returns above the window cap");
    if paid > 0 || c.outputs.iter().any(|o| matches!(o, OutputClass::Voucher { .. })) {
        assert!(
            after.window.voucher_sum().expect("sum") <= caps.voucher_max_per_window,
            "P3: voucher payments above the window cap"
        );
    }
    assert!(after.voucher_floor >= before.voucher_floor, "P3: the floor went down");
    assert!(after.vouchers_used.len() <= voucher::MAX_USED, "P3: the used list is over its bound");
    for gone in before.vouchers_used.iter().filter(|u| !after.vouchers_used.contains(u)) {
        assert!(gone.not_after < after.voucher_floor, "P3: an entry left the list and the floor does not cover it");
    }
    assert_eq!(State::decode(&after.encode()).as_ref(), Ok(after), "P3: the accepted state does not seal and open");
}

fn run(s: &State, psbt_bytes: &[u8]) -> Option<(Classified, Option<State>)> {
    let f = fx();
    let c = classify(secp(), psbt_bytes, &f.w.account, &s.mandate, s.own_index_bound).ok()?;
    let psbt = Psbt::deserialize(psbt_bytes).expect("P1: classified bytes do not deserialize");
    check(&psbt, &c);
    match judge(s, &c, None) {
        Verdict::Accept { state, summary } => {
            check_accept(s, &c, &state, &summary);
            Some((c, Some(state)))
        }
        Verdict::Refuse { .. } => Some((c, None)),
    }
}

// ------------------------------------------------------------------------------------------------
// mode 2: the scripted return (P4)
// ------------------------------------------------------------------------------------------------

/// Build the return the eight script bytes describe; `true` when nothing in it is a lie.
fn scripted_return(r: &[u8; 8]) -> (Psbt, bool) {
    let f = fx();
    let n = 1 + usize::from(r[0] % 9); // 1..=9 funders; 9 is one past the bound
    let second_script = r[1] & 1 != 0 && n >= 2;
    let branch = u32::from((r[1] >> 1) & 1);
    let marked = (r[1] >> 2) & 1 == 0;
    let tamper = match r[2] % 4 {
        3 if n < 2 => 0,
        t => t,
    };
    let amount = match r[3] % 3 {
        0 => 500_000,
        1 => COIN,
        _ => COIN + 1,
    };
    let to_other = r[4] & 1 != 0;
    let salt = 1_000 + u32::from(r[5]);

    let mut gs: Vec<Transaction> = (0..n)
        .map(|j| {
            let s = if second_script && j == 1 { other_payer() } else { payer() };
            fixtures::funding_tx(&[(s, 700_000)], salt * 100 + j as u32)
        })
        .collect();
    let t = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: gs.iter().map(|g| txin(g, 0)).collect(),
        output: vec![TxOut { value: Amount::from_sat(COIN), script_pubkey: f.w.spk(branch, 5) }],
    };
    match tamper {
        1 => {
            gs.pop();
        }
        2 => gs[0] = fixtures::funding_tx(&[(payer(), 700_000)], salt * 100 + 77),
        3 => gs.swap(0, 1),
        _ => {}
    }
    let spare = fixtures::funding_tx(&[(f.w.spk(0, 6), SPARE)], salt * 100 + 99);
    let to = if to_other { other_payer() } else { payer() };
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![txin(&t, 0), txin(&spare, 0)],
        output: vec![
            TxOut { value: Amount::from_sat(amount), script_pubkey: to },
            TxOut { value: Amount::from_sat(COIN + SPARE - amount - FEE), script_pubkey: f.w.spk(1, 0) },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).expect("unsigned");
    psbt.inputs[0].non_witness_utxo = Some(t);
    psbt.inputs[0].bip32_derivation.insert(f.w.pubkey(branch, 5), f.w.origin(branch, 5));
    for (j, g) in gs.iter().enumerate() {
        psbt.inputs[0].proprietary.insert(key(PSBT_IN_FUNDING_TX, vec![j as u8]), bitcoin::consensus::serialize(g));
    }
    psbt.inputs[1].non_witness_utxo = Some(spare);
    psbt.inputs[1].bip32_derivation.insert(f.w.pubkey(0, 6), f.w.origin(0, 6));
    if marked {
        psbt.outputs[0].proprietary.insert(key(PSBT_OUT_RETURN_OF, vec![]), 0u32.to_le_bytes().to_vec());
    }
    psbt.outputs[1].bip32_derivation.insert(f.w.pubkey(1, 0), f.w.origin(1, 0));
    let honest = n <= 8 && !second_script && branch == 0 && marked && tamper == 0 && amount <= COIN && !to_other;
    (psbt, honest)
}

// ------------------------------------------------------------------------------------------------
// mode 3: the scripted voucher payment (P5)
// ------------------------------------------------------------------------------------------------

fn payee() -> ScriptBuf {
    fixtures::foreign_spk(31)
}

/// Build the voucher payment the eight script bytes describe and the state it meets; `true` when nothing is a lie.
fn scripted_voucher(r: &[u8; 8]) -> (State, Psbt, bool) {
    let f = fx();
    let signer = r[0] % 3;
    let other_enclave = r[1] & 1 != 0;
    let other_script = (r[1] >> 1) & 1 != 0;
    let amount = match r[2] % 3 {
        0 => 100_000,
        1 => VOUCHER_MAX,
        _ => VOUCHER_MAX + 1,
    };
    let not_after = match r[3] % 4 {
        0 => H,
        1 => H + voucher::MAX_AHEAD,
        2 => H - 1,
        _ => H + voucher::MAX_AHEAD + 1,
    };
    let reused = r[4] & 1 != 0;
    let tampered = (r[4] >> 1) & 1 != 0;
    let cap = r[5] % 3;
    let full = r[6] & 1 != 0;
    let floor_above = (r[6] >> 1) & 1 != 0;
    let passed = (r[6] >> 2) & 1 != 0;

    let mut v = Voucher {
        enclave_id: if other_enclave { [0xdd; 32] } else { ENCLAVE_ID },
        script: if other_script { fixtures::foreign_spk(32).to_bytes() } else { payee().to_bytes() },
        max_amount: VOUCHER_MAX,
        not_after,
        nonce: [r[7]; voucher::NONCE_LEN],
        sig: [0; 64],
    };
    let k = match signer {
        0 => &f.keys.owner,
        1 => &f.keys.recovery,
        _ => &f.keys.witness,
    };
    v.sig = k.sign_digest(&v.digest());
    if tampered {
        v.max_amount += 1_000;
    }

    let mut s = state(if cap == 1 { 0 } else { VOUCHER_CAP });
    if cap == 2 {
        let h = s.window.head_slot();
        s.window.voucher[h] = VOUCHER_CAP; // full: any payment is over, a zero-value one is not possible here
    }
    if reused {
        s.vouchers_used.push(Used { nonce: v.nonce, not_after: H + 5 });
    }
    if passed {
        // a voucher that paid and whose height the chain view has just passed: the judge drops it from the list in
        // this payment and raises the floor over it (P3 holds the floor to that)
        let mut nonce = [0xe1; voucher::NONCE_LEN];
        nonce[0] = !r[7]; // never the scripted voucher's nonce
        s.vouchers_used.push(Used { nonce, not_after: H - 1 });
    }
    if full {
        let mut i = 0u16;
        while s.vouchers_used.len() < voucher::MAX_USED {
            let mut nonce = [0xf0; voucher::NONCE_LEN];
            nonce[..2].copy_from_slice(&i.to_le_bytes());
            nonce[2] = !r[7]; // never the scripted voucher's nonce
            s.vouchers_used.push(Used { nonce, not_after: H + 5 });
            i += 1;
        }
    }
    if floor_above {
        s.voucher_floor = H + 1;
    }

    let prev = fixtures::funding_tx(&[(f.w.spk(0, 7), 3_000_000)], 4_242);
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![txin(&prev, 0)],
        output: vec![
            TxOut { value: Amount::from_sat(amount), script_pubkey: payee() },
            TxOut { value: Amount::from_sat(3_000_000 - amount - FEE), script_pubkey: f.w.spk(1, 0) },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).expect("unsigned");
    psbt.inputs[0].non_witness_utxo = Some(prev);
    psbt.inputs[0].bip32_derivation.insert(f.w.pubkey(0, 7), f.w.origin(0, 7));
    psbt.outputs[0].proprietary.insert(key(PSBT_OUT_VOUCHER, vec![]), v.encode());
    psbt.outputs[1].bip32_derivation.insert(f.w.pubkey(1, 0), f.w.origin(1, 0));

    let in_time = (H..=H + voucher::MAX_AHEAD).contains(&not_after) && !(floor_above && not_after < H + 1);
    let honest = signer == 0
        && !other_enclave
        && !other_script
        && amount <= VOUCHER_MAX
        && in_time
        && !reused
        && !tampered
        && cap == 0
        && (!full || passed); // the entry that leaves makes room in a full list
    (s, psbt, honest)
}

// ------------------------------------------------------------------------------------------------
// the target
// ------------------------------------------------------------------------------------------------

/// The `payouts` target body.
pub fn payouts_target(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else { return };
    match mode % 4 {
        0 => {
            // P6: a voucher that decodes is canonical and inside its bounds
            let Ok(v) = Voucher::decode(rest) else { return };
            assert_eq!(v.encode(), rest, "P6: Voucher accepted non-canonical bytes");
            assert!(rest.len() <= voucher::MAX_VOUCHER_BYTES, "P6: a voucher over its length bound decoded");
            assert!(
                !v.script.is_empty() && v.script.len() <= voucher::MAX_SCRIPT,
                "P6: script length outside the bound"
            );
        }
        1 => {
            run(&state(VOUCHER_CAP), rest);
        }
        2 => {
            let Some(r) = rest.first_chunk::<8>() else { return };
            let (psbt, honest) = scripted_return(r);
            let out = run(&state(VOUCHER_CAP), &psbt.serialize());
            let accepted = matches!(&out, Some((_, Some(_))));
            assert_eq!(
                accepted,
                honest,
                "P4: a scripted return was {} (script {r:?})",
                if accepted { "ACCEPTED although it carries a lie" } else { "refused although it is honest" }
            );
            if let Some((c, Some(_))) = &out {
                assert!(
                    matches!(c.outputs[0], OutputClass::Return { input: 0, .. }),
                    "P4: the honest return is not classified as one"
                );
            }
        }
        _ => {
            let Some(r) = rest.first_chunk::<8>() else { return };
            let (s, psbt, honest) = scripted_voucher(r);
            let out = run(&s, &psbt.serialize());
            let accepted = matches!(&out, Some((_, Some(_))));
            assert_eq!(
                accepted,
                honest,
                "P5: a scripted voucher payment was {} (script {r:?})",
                if accepted { "ACCEPTED although it carries a lie" } else { "refused although it is honest" }
            );
        }
    }
}

/// Seeds for the target: a voucher, an honest return and an honest voucher payment as raw PSBTs, and scripts.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = Vec::new();
    let honest_voucher = [0u8, 0, 0, 0, 0, 0, 0, 7];
    let (_, vp, ok) = scripted_voucher(&honest_voucher);
    assert!(ok);
    let voucher_bytes = vp.outputs[0].proprietary.values().next().expect("the voucher").clone();
    v.push([vec![0u8], voucher_bytes.clone()].concat());
    v.push([vec![0u8], voucher_bytes, vec![0u8]].concat()); // a byte after the end: must not decode (P6)
    v.push([vec![1u8], vp.serialize()].concat());
    let honest_return = [0u8, 0, 0, 0, 0, 0, 0, 0];
    let (rp, ok) = scripted_return(&honest_return);
    assert!(ok);
    v.push([vec![1u8], rp.serialize()].concat());
    // scripts: the honest one and one per lie, for each class
    for s in [
        honest_return,
        [7, 0, 0, 1, 0, 0, 0, 0], // eight funders, the whole coin
        [8, 0, 0, 0, 0, 0, 0, 0], // nine funders
        [1, 1, 0, 0, 0, 0, 0, 0], // two scripts
        [0, 2, 0, 0, 0, 0, 0, 0], // the change branch
        [0, 4, 0, 0, 0, 0, 0, 0], // not marked
        [1, 0, 1, 0, 0, 0, 0, 0], // a funder missing
        [0, 0, 2, 0, 0, 0, 0, 0], // a forged funder
        [1, 0, 3, 0, 0, 0, 0, 0], // funders swapped
        [0, 0, 0, 2, 0, 0, 0, 0], // above the coin
        [0, 0, 0, 0, 1, 0, 0, 0], // to another script
    ] {
        v.push([vec![2u8], s.to_vec()].concat());
    }
    for s in [
        honest_voucher,
        [0, 0, 1, 1, 0, 0, 0, 7], // at the amount bound, at the reach
        [1, 0, 0, 0, 0, 0, 0, 7], // another key
        [0, 1, 0, 0, 0, 0, 0, 7], // another enclave
        [0, 2, 0, 0, 0, 0, 0, 7], // another script
        [0, 0, 2, 0, 0, 0, 0, 7], // above the voucher
        [0, 0, 0, 2, 0, 0, 0, 7], // expired
        [0, 0, 0, 3, 0, 0, 0, 7], // beyond the reach
        [0, 0, 0, 0, 1, 0, 0, 7], // used
        [0, 0, 0, 0, 2, 0, 0, 7], // changed after signing
        [0, 0, 0, 0, 0, 1, 0, 7], // the class off
        [0, 0, 0, 0, 0, 2, 0, 7], // the window full
        [0, 0, 0, 0, 0, 0, 1, 7], // the list full
        [0, 0, 0, 0, 0, 0, 2, 7], // below the floor
        [0, 0, 0, 0, 0, 0, 4, 7], // an entry leaves the list: the floor rises over it
        [0, 0, 0, 0, 0, 0, 5, 7], // a full list, and the entry that leaves makes room
    ] {
        v.push([vec![3u8], s.to_vec()].concat());
    }
    v
}
