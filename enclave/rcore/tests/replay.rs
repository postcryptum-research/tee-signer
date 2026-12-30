//! The whole ecall surface through `rcore_call` in host simulation (`nosgx`): two-step init,
//! identity card and recovery blob checks, headers on a mined regtest chain, judge → sign with
//! the two-phase rule, the session high-water mark refusing a forked base blob, and the replay
//! of every `vectors/r1/*.json` through the real dispatcher.

use bitcoin::absolute::LockTime;
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::block::Header;
use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::pow::CompactTarget;
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use p256::ecdsa::signature::hazmat::PrehashSigner;

use signer_core::mandate::*;
use signer_core::proto::{self, op, IdentityCard, Response};
use signer_core::receipt::Receipt;
use signer_core::sign::verify_digest_secp;
use signer_core::state::State;
use signer_core::update::Message;

/// The session mark is process-global (one enclave = one process); every test of this file serializes on it.
static SESSION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn call(op_code: u32, input: &[u8]) -> Response {
    let mut out = vec![0u8; 2 * 1024 * 1024];
    let mut out_len = 0usize;
    let rc =
        unsafe { rcore::rcore_call(op_code, input.as_ptr(), input.len(), out.as_mut_ptr(), out.len(), &mut out_len) };
    assert_eq!(rc, 0, "rcore_call status");
    Response::decode(&out[..out_len]).unwrap()
}

struct P256Key {
    sk: p256::ecdsa::SigningKey,
    pk: [u8; 65],
}

fn p256_key(b: u8) -> P256Key {
    let mut bytes = [b; 32];
    bytes[0] = 1;
    let sk = p256::ecdsa::SigningKey::from_bytes((&bytes).into()).unwrap();
    let point = sk.verifying_key().to_sec1_point(false);
    let mut pk = [0u8; 65];
    pk.copy_from_slice(point.as_bytes());
    P256Key { sk, pk }
}

impl P256Key {
    fn sign(&self, msg: &mut Message) {
        let d = msg.digest();
        let sig: p256::ecdsa::Signature = self.sk.sign_prehash(&d).unwrap();
        let mut s = [0u8; 64];
        s.copy_from_slice(&sig.to_bytes());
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
    }
    fn raw_sk(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b.copy_from_slice(&self.sk.to_bytes());
        b
    }
}

/// Host-side wallet from the same entropy the enclave got (test seed).
#[allow(dead_code)]
struct Wallet {
    account_xpriv: Xpriv,
    xpub: Xpub,
    fingerprint: [u8; 4],
}

fn wallet(entropy: &[u8; 32], net: bitcoin::Network, coin: u32) -> Wallet {
    let secp = Secp256k1::new();
    let seed = signer_core::bip39::seed(&signer_core::bip39::mnemonic(entropy));
    let master = Xpriv::new_master(net, &seed).unwrap();
    let path = DerivationPath::from(vec![
        ChildNumber::from_hardened_idx(84).unwrap(),
        ChildNumber::from_hardened_idx(coin).unwrap(),
        ChildNumber::from_hardened_idx(0).unwrap(),
    ]);
    let account_xpriv = master.derive_priv(&secp, &path).unwrap();
    let xpub = Xpub::from_priv(&secp, &account_xpriv);
    let mut fingerprint = [0u8; 4];
    fingerprint.copy_from_slice(master.fingerprint(&secp).as_bytes());
    Wallet { account_xpriv, xpub, fingerprint }
}

impl Wallet {
    fn spk(&self, secp: &Secp256k1<All>, branch: u32, index: u32) -> ScriptBuf {
        let k = self
            .xpub
            .derive_pub(
                secp,
                &[ChildNumber::from_normal_idx(branch).unwrap(), ChildNumber::from_normal_idx(index).unwrap()],
            )
            .unwrap();
        ScriptBuf::new_p2wpkh(&k.to_pub().wpubkey_hash())
    }
    fn pubkey(&self, secp: &Secp256k1<All>, branch: u32, index: u32) -> bitcoin::secp256k1::PublicKey {
        self.xpub
            .derive_pub(
                secp,
                &[ChildNumber::from_normal_idx(branch).unwrap(), ChildNumber::from_normal_idx(index).unwrap()],
            )
            .unwrap()
            .to_pub()
            .0
    }
    fn origin(&self, coin: u32, branch: u32, index: u32) -> (Fingerprint, DerivationPath) {
        (
            Fingerprint::from(self.fingerprint),
            DerivationPath::from(vec![
                ChildNumber::from_hardened_idx(84).unwrap(),
                ChildNumber::from_hardened_idx(coin).unwrap(),
                ChildNumber::from_hardened_idx(0).unwrap(),
                ChildNumber::from_normal_idx(branch).unwrap(),
                ChildNumber::from_normal_idx(index).unwrap(),
            ]),
        )
    }
}

fn mine(prev: &Header, time: u32, salt: u32) -> Header {
    let limit = bitcoin::params::Params::REGTEST.max_attainable_target;
    let mut h = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: prev.block_hash(),
        merkle_root: bitcoin::TxMerkleNode::from_byte_array([salt.to_le_bytes()[0]; 32]),
        time,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    while h.validate_pow(limit).is_err() {
        h.nonce = h.nonce.checked_add(1).expect("a regtest header is mined within the nonce space");
    }
    h
}

fn regtest_mandate(fp: [u8; 4], cp: &Header) -> Mandate {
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

fn payout_psbt(
    secp: &Secp256k1<All>,
    w: &Wallet,
    coin: u32,
    in_index: u32,
    in_amount: u64,
    out_amount: u64,
    fee: u64,
) -> Psbt {
    let prev = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(777),
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::from_sat(in_amount), script_pubkey: w.spk(secp, 0, in_index) }],
    };
    let foreign = wallet(&[0x77; 32], bitcoin::Network::Regtest, 1).spk(secp, 0, 1);
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: prev.compute_txid(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut { value: Amount::from_sat(out_amount), script_pubkey: foreign },
            TxOut {
                value: Amount::from_sat(
                    in_amount
                        .checked_sub(out_amount)
                        .and_then(|v| v.checked_sub(fee))
                        .expect("fixture: the inputs cover the outputs and the fee"),
                ),
                script_pubkey: w.spk(secp, 1, 0),
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].non_witness_utxo = Some(prev);
    psbt.inputs[0].bip32_derivation.insert(w.pubkey(secp, 0, in_index), w.origin(coin, 0, in_index));
    psbt.outputs[1].bip32_derivation.insert(w.pubkey(secp, 1, 0), w.origin(coin, 1, 0));
    psbt
}

#[test]
fn full_flow_init_install_headers_judge_sign_and_fork_refusal() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let owner = p256_key(0xa1);
    let recovery = p256_key(0xb2);
    let entropy = [0x33u8; 32];

    // --- INIT (test variant with a known seed; the real INIT draws it) ---
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init: init.clone(), seed: entropy, identity_sk: [0x55; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    assert_eq!(ir.xpub, w.xpub.encode(), "the enclave derives the same account as the host from the same entropy");
    assert_eq!(ir.fingerprint, w.fingerprint);
    // identity card verifies under the identity key and names the wallet
    let card = IdentityCard::decode(&ir.card).unwrap();
    assert_eq!(card.xpub, ir.xpub);
    assert_eq!(card.tier, "T0-nosgx");
    assert!(verify_digest_secp(&secp, &ir.identity_pk, &card.digest(), &ir.card_sig));
    // the recovery blob opens with the recovery key to the entropy, and is bound to this wallet
    let got = rcore::recovery::decrypt(&recovery.raw_sk(), &ir.fingerprint, &ir.xpub, &ir.recovery_blob).unwrap();
    assert_eq!(got, entropy);
    assert!(rcore::recovery::decrypt(&owner.raw_sk(), &ir.fingerprint, &ir.xpub, &ir.recovery_blob).is_none());
    // a keys-only blob answers STATUS with installed=false and is refused by everything else
    let r = call(op::STATUS, &ir.sealed);
    assert!(r.ok);
    assert!(!proto::StatusResponse::decode(&r.payload).unwrap().installed);
    let r = call(op::POLICY, &ir.sealed);
    assert!(!r.ok && r.reasons == vec!["STATE_UNSEALABLE"]);

    // --- INSTALL the owner-signed mandate (now that the fingerprint is known) ---
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let mandate = regtest_mandate(ir.fingerprint, &cp);
    assert_eq!(mandate.validate(), Ok(()));
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    // a mandate signed by the recovery key is refused
    let mut bad = m.clone();
    recovery.sign(&mut bad);
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: ir.sealed.clone(), data: mandate.encode(), extra: Some(bad.sig().to_vec()) }
            .encode(),
    );
    assert!(!r.ok && r.reasons == vec!["POLICY_SIG"]);
    // a mandate for a different fingerprint is refused
    let mut other = mandate.clone();
    other.wallet.fingerprint = [9; 4];
    let mut mo = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: other.encode(), sig: [0; 64] };
    owner.sign(&mut mo);
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: ir.sealed.clone(), data: other.encode(), extra: Some(mo.sig().to_vec()) }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["POLICY_WALLET"]);
    // the right one installs
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: ir.sealed.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }
            .encode(),
    );
    assert!(r.ok, "{:?}", r.reasons);
    let sealed0 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    // installing twice is refused
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: sealed0.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }.encode(),
    );
    assert!(!r.ok);

    // --- STATUS / POLICY ---
    let r = call(op::STATUS, &sealed0);
    assert!(r.ok);
    let st = proto::StatusResponse::decode(&r.payload).unwrap();
    assert_eq!(st.best_height, 100);
    assert_eq!(st.seq, 0);
    assert!(st.clock_label.contains("regtest"));
    let r = call(op::POLICY, &sealed0);
    let pol = proto::PolicyResponse::decode(&r.payload).unwrap();
    assert_eq!(pol.mandate, mandate.encode());
    assert_eq!(pol.sig, *m.sig());

    // --- HEADERS: mine 10 on the checkpoint ---
    let mut hs = Vec::new();
    let mut prev = cp;
    for i in 0..10u32 {
        let h = mine(&prev, prev.time + 10, 100 + i);
        hs.push(serialize(&h));
        prev = h;
    }
    let raw: Vec<u8> = hs.concat();
    let r = call(op::HEADERS, &proto::SealedWith { sealed: sealed0.clone(), data: raw, extra: None }.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let hr = proto::HeadersResponse::decode(&r.payload).unwrap();
    assert_eq!(hr.accepted, 10);
    assert_eq!(hr.best_height, 110);
    let sealed1 = hr.sealed;

    // --- JUDGE → SIGN ---
    let psbt = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900_000, 2_000);
    let bytes = psbt.serialize();
    let r = call(op::JUDGE, &proto::SealedWith { sealed: sealed1.clone(), data: bytes.clone(), extra: None }.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let jr = proto::JudgeResponse::decode(&r.payload).unwrap();
    let charged = jr.sealed;
    let preview = Receipt::decode(&jr.receipt).unwrap();
    assert_eq!(preview.seq, 1);
    assert_eq!(preview.net_outflow, 902_000);
    // SIGN with the UNCHARGED blob refuses (two-phase)
    let r = call(op::SIGN, &proto::SealedWith { sealed: sealed1.clone(), data: bytes.clone(), extra: None }.encode());
    assert!(!r.ok, "sign needs the charged blob");
    // SIGN with the charged blob but a different PSBT (same txid, hint stripped) refuses
    let mut stripped = psbt.clone();
    stripped.outputs[1].bip32_derivation.clear();
    let r = call(
        op::SIGN,
        &proto::SealedWith { sealed: charged.clone(), data: stripped.serialize(), extra: None }.encode(),
    );
    assert!(!r.ok, "sign needs the exact judged bytes");
    // SIGN with the charged blob and the exact bytes signs; the receipt verifies
    let r = call(op::SIGN, &proto::SealedWith { sealed: charged.clone(), data: bytes.clone(), extra: None }.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let sr = proto::SignResponse::decode(&r.payload).unwrap();
    let signed = Psbt::deserialize(&sr.psbt).unwrap();
    let (pk, sig) = signed.inputs[0].partial_sigs.iter().next().unwrap();
    let mut cache = SighashCache::new(&signed.unsigned_tx);
    let sh = cache
        .p2wpkh_signature_hash(0, &w.spk(&secp, 0, 5), Amount::from_sat(2_000_000), EcdsaSighashType::All)
        .unwrap();
    secp.verify_ecdsa(&bitcoin::secp256k1::Message::from_digest(sh.to_byte_array()), &sig.signature, &pk.inner)
        .unwrap();
    let receipt = Receipt::decode(&sr.receipt).unwrap();
    assert_eq!(receipt, preview);
    assert!(verify_digest_secp(&secp, &ir.identity_pk, &receipt.digest(), &sr.receipt_sig));
    assert_eq!(sr.session_id, st.session_id);
    // signing again with the same charged blob is idempotent (same signature)
    let r2 = call(op::SIGN, &proto::SealedWith { sealed: charged.clone(), data: bytes.clone(), extra: None }.encode());
    assert!(r2.ok);
    assert_eq!(proto::SignResponse::decode(&r2.payload).unwrap().psbt, sr.psbt);

    // --- the fork: a second JUDGE from the same base blob is refused by the session mark ---
    let psbt_b = payout_psbt(&secp, &w, 1, 6, 2_000_000, 800_000, 2_000);
    let r =
        call(op::JUDGE, &proto::SealedWith { sealed: sealed1.clone(), data: psbt_b.serialize(), extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["SEQ_BEHIND_SESSION"], "{:?}", r.reasons);
    // and so is every other operation on the stale blob
    let r = call(op::HEADERS, &proto::SealedWith { sealed: sealed1.clone(), data: vec![], extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["SEQ_BEHIND_SESSION"]);
    // the charged blob continues normally
    let r =
        call(op::JUDGE, &proto::SealedWith { sealed: charged.clone(), data: psbt_b.serialize(), extra: None }.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let charged2 = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
    let st2 = proto::StatusResponse::decode(&call(op::STATUS, &charged2).payload).unwrap();
    assert_eq!(st2.seq, 2);
    assert_eq!(st2.window_outflow, 902_000 + 802_000);
    // --- after an enclave "reload" the volatile mark is gone — and so is the owner's approval:
    // REQ-r7 makes a reloaded process one that judges and signs nothing until `Arm` ---
    call(op::TEST_RESET_SESSION, &[]);
    let r =
        call(op::JUDGE, &proto::SealedWith { sealed: sealed1.clone(), data: psbt_b.serialize(), extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["NOT_ARMED"], "a reload is unarmed: {:?}", r.reasons);
    let r = call(op::SIGN, &proto::SealedWith { sealed: charged.clone(), data: bytes.clone(), extra: None }.encode());
    assert!(
        !r.ok && r.reasons == vec!["NOT_ARMED"],
        "the signing entrypoint checks the boot-arm itself: {:?}",
        r.reasons
    );
    let st3 = proto::StatusResponse::decode(&call(op::STATUS, &charged2).payload).unwrap();
    assert_ne!(st3.session_id, st.session_id);
    assert!(!st3.boot_armed && !st3.auto_arm);
    assert_ne!(st3.boot_challenge, st.boot_challenge, "a fresh challenge per load");
    // REQ-r12: every override carries the record's expected policy — here the attested digest of the blob it is
    // applied to — and the owner's operation count (0: the owner has seen at least nothing)
    let pol = |b: &[u8]| status_of(b).policy_digest;
    // a replayed Arm — an earlier load's challenge — is refused
    let mut stale = Message::Arm {
        enclave_id,
        nonce: 1,
        boot_challenge: st.boot_challenge,
        seq_seen: 2,
        ops_seen: 0,
        expected_policy: pol(&charged2),
        sig: [0; 64],
    };
    owner.sign(&mut stale);
    let r = call(
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: charged2.clone(), data: stale.encode(), extra: None }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["ARM_CHALLENGE"], "{:?}", r.reasons);
    // the owner saw #2: a rolled-back blob (#0) cannot be armed with that knowledge
    let mut arm_old = Message::Arm {
        enclave_id,
        nonce: 1,
        boot_challenge: st3.boot_challenge,
        seq_seen: 2,
        ops_seen: 0,
        expected_policy: pol(&sealed1),
        sig: [0; 64],
    };
    owner.sign(&mut arm_old);
    let r = call(
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: sealed1.clone(), data: arm_old.encode(), extra: None }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["ARM_SEQ_BEHIND"], "{:?}", r.reasons);
    // the wrong key, the wrong nonce
    let thief = p256_key(0xb2);
    let mut arm_thief = Message::Arm {
        enclave_id,
        nonce: 1,
        boot_challenge: st3.boot_challenge,
        seq_seen: 2,
        ops_seen: 0,
        expected_policy: pol(&charged2),
        sig: [0; 64],
    };
    thief.sign(&mut arm_thief);
    let r = call(
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: charged2.clone(), data: arm_thief.encode(), extra: None }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["POLICY_SIG"], "{:?}", r.reasons);
    let mut arm_nonce = Message::Arm {
        enclave_id,
        nonce: 7,
        boot_challenge: st3.boot_challenge,
        seq_seen: 2,
        ops_seen: 0,
        expected_policy: pol(&charged2),
        sig: [0; 64],
    };
    owner.sign(&mut arm_nonce);
    let r = call(
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: charged2.clone(), data: arm_nonce.encode(), extra: None }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["POLICY_NONCE"], "{:?}", r.reasons);
    // still unarmed after all of that
    assert!(!proto::StatusResponse::decode(&call(op::STATUS, &charged2).payload).unwrap().boot_armed);
    // the genuine Arm over THIS load's challenge, on the current blob
    let mut arm = Message::Arm {
        enclave_id,
        nonce: 1,
        boot_challenge: st3.boot_challenge,
        seq_seen: 2,
        ops_seen: 0,
        expected_policy: pol(&charged2),
        sig: [0; 64],
    };
    owner.sign(&mut arm);
    let r = call(
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: charged2.clone(), data: arm.encode(), extra: None }.encode(),
    );
    assert!(r.ok, "{:?}", r.reasons);
    let charged2 = proto::SealedResponse::decode(&r.payload).unwrap().sealed; // the nonce is consumed: 1
    let st4 = proto::StatusResponse::decode(&call(op::STATUS, &charged2).payload).unwrap();
    assert!(st4.boot_armed && st4.nonce == 1 && st4.seq == 2, "{st4:?}");
    // the same Arm again within the load: the nonce is spent
    let r = call(
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: charged2.clone(), data: arm.encode(), extra: None }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["POLICY_NONCE"], "{:?}", r.reasons);
    // C-R7-3: arming ratcheted the mark to #2 — the stale blob is refused inside this armed process
    let r =
        call(op::JUDGE, &proto::SealedWith { sealed: sealed1.clone(), data: psbt_b.serialize(), extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["SEQ_BEHIND_SESSION"], "{:?}", r.reasons);

    // --- FREEZE (unauthenticated) then a message ---
    let r = call(op::FREEZE, &charged2);
    assert!(r.ok);
    let frozen = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    let r = call(op::JUDGE, &proto::SealedWith { sealed: frozen.clone(), data: bytes.clone(), extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["FROZEN"]);
    let mut un = Message::Unfreeze { enclave_id, nonce: 2, sig: [0; 64] }; // 1 went to the Arm
    owner.sign(&mut un);
    let r = call(op::APPLY_MESSAGE, &proto::SealedWith { sealed: frozen, data: un.encode(), extra: None }.encode());
    assert!(r.ok, "{:?}", r.reasons);
    // a truncated blob is refused here; a bit-flipped one is refused by the SDK's MAC on
    // hardware (the nosgx stand-in has no MAC — that check is the R2 hardware smoke test)
    let truncated = charged2[..charged2.len() - 1].to_vec();
    let r = call(op::STATUS, &truncated);
    assert!(!r.ok && r.reasons == vec!["STATE_UNSEALABLE"]);
}

#[derive(serde::Deserialize)]
struct Vector {
    name: String,
    expect: String,
    reasons: Vec<String>,
    disarms: bool,
    state_hex: String,
    psbt_hex: String,
    witness_hex: Option<String>,
}

#[test]
fn replay_r1_vectors_through_the_dispatcher() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/r1");
    let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    names.sort();
    assert!(names.len() >= 50);
    let w = wallet(&[0x01; 32], bitcoin::Network::Signet, 1);
    let mut failures = Vec::new();
    for path in names {
        let v: Vector = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let state_bytes = hex::decode(&v.state_hex).unwrap();
        let state = State::decode(&state_bytes).unwrap();
        call(op::TEST_RESET_SESSION, &[]);
        let treq = proto::TestInitRequest {
            init: proto::InitRequest {
                network: 2,
                owner_pk: state.owner_pk,
                recovery_pk: state.recovery_pk,
                genesis: None,
            },
            seed: [0x01; 32],
            identity_sk: [0x55; 32],
            state: state_bytes,
        };
        let r = call(op::TEST_INIT, &treq.encode());
        assert!(r.ok, "{}: test init {:?}", v.name, r.reasons);
        let ir = proto::InitResponse::decode(&r.payload).unwrap();
        assert_eq!(ir.fingerprint, w.fingerprint, "{}: fixture wallet", v.name);
        let psbt = hex::decode(&v.psbt_hex).unwrap();
        let witness = v.witness_hex.as_ref().map(|h| hex::decode(h).unwrap());
        let r = call(
            op::JUDGE,
            &proto::SealedWith { sealed: ir.sealed.clone(), data: psbt.clone(), extra: witness }.encode(),
        );
        let mut got = r.reasons.clone();
        got.sort();
        let mut want = v.reasons.clone();
        want.sort();
        match v.expect.as_str() {
            "accept" => {
                if !r.ok {
                    failures.push(format!("{}: expected accept, got {:?}", v.name, r.reasons));
                    continue;
                }
                let jr = proto::JudgeResponse::decode(&r.payload).unwrap();
                let r =
                    call(op::SIGN, &proto::SealedWith { sealed: jr.sealed, data: psbt.clone(), extra: None }.encode());
                if !r.ok {
                    failures.push(format!("{}: sign {:?}", v.name, r.reasons));
                    continue;
                }
                let sr = proto::SignResponse::decode(&r.payload).unwrap();
                let signed = Psbt::deserialize(&sr.psbt).unwrap();
                let mut cache = SighashCache::new(&signed.unsigned_tx);
                let mut n = 0;
                for (i, input) in signed.inputs.iter().enumerate() {
                    for (pk, sig) in &input.partial_sigs {
                        let prev = input.non_witness_utxo.as_ref().unwrap();
                        let prevout = &prev.output[signed.unsigned_tx.input[i].previous_output.vout as usize];
                        let sh = cache
                            .p2wpkh_signature_hash(i, &prevout.script_pubkey, prevout.value, EcdsaSighashType::All)
                            .unwrap();
                        if secp
                            .verify_ecdsa(
                                &bitcoin::secp256k1::Message::from_digest(sh.to_byte_array()),
                                &sig.signature,
                                &pk.inner,
                            )
                            .is_err()
                        {
                            failures.push(format!("{}: bad signature on input {i}", v.name));
                        }
                        n += 1;
                    }
                }
                if n == 0 {
                    failures.push(format!("{}: nothing signed", v.name));
                }
                let receipt = Receipt::decode(&sr.receipt).unwrap();
                if !verify_digest_secp(&secp, &ir.identity_pk, &receipt.digest(), &sr.receipt_sig) {
                    failures.push(format!("{}: receipt sig", v.name));
                }
            }
            "refuse" => {
                if r.ok {
                    failures.push(format!("{}: expected refuse {:?}, got accept", v.name, want));
                    continue;
                }
                if got != want {
                    failures.push(format!("{}: reasons {:?} want {:?}", v.name, got, want));
                }
                if v.disarms == r.payload.is_empty() {
                    failures.push(format!(
                        "{}: disarm payload presence {} want {}",
                        v.name,
                        !r.payload.is_empty(),
                        v.disarms
                    ));
                }
            }
            _ => unreachable!(),
        }
    }
    assert!(failures.is_empty(), "replay failures:\n{}", failures.join("\n"));
}

/// `REPORT` (REQ-r5 §3): the report binds the identity card and the verifier's nonce in
/// `report_data`, changes nothing, and refuses anything but a 544-byte input.
#[test]
fn report_binds_card_and_nonce() {
    // it resets the process-global session like every test here; without the lock it did so under a test running
    // beside it, which then lost its deposited nonce (`TPM_NONCE`) — a failure that came and went with timing
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = p256_key(0xa1);
    let recovery = p256_key(0xb2);
    let entropy = [0x33u8; 32];
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x55; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let card = IdentityCard::decode(&ir.card).unwrap();

    let nonce = [0x77u8; 32];
    let mut data = vec![0u8; proto::quote::TARGET_INFO_LEN];
    data.extend_from_slice(&nonce);
    let r = call(op::REPORT, &proto::SealedWith { sealed: ir.sealed.clone(), data, extra: None }.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let rr = proto::ReportResponse::decode(&r.payload).unwrap();
    assert_eq!(rr.card.encode(), card.encode(), "the card the report binds is the card INIT signed");
    let expect = signer_core::sha256(&proto::quote::preimage(&nonce, &card.encode()));
    let o = proto::quote::REPORT_DATA_OFFSET;
    assert_eq!(&rr.report[o..o + 32], &expect[..], "report_data[..32] = SHA-256(domain ‖ nonce ‖ card)");
    assert_eq!(rr.report[o + 32..o + 64], [0u8; 32]);
    // the same blob, a different nonce: a different binding (anti-replay is the verifier's nonce)
    let mut data2 = vec![0u8; proto::quote::TARGET_INFO_LEN];
    data2.extend_from_slice(&[0x78u8; 32]);
    let r2 = call(op::REPORT, &proto::SealedWith { sealed: ir.sealed.clone(), data: data2, extra: None }.encode());
    let rr2 = proto::ReportResponse::decode(&r2.payload).unwrap();
    assert_ne!(rr2.report[o..o + 32], rr.report[o..o + 32]);
    // read-only: status after is the status before
    let s1 = call(op::STATUS, &ir.sealed);
    assert!(s1.ok);
    // one byte short, one byte long, a stray `extra`: ENCODING
    for bad in [543usize, 545] {
        let r = call(
            op::REPORT,
            &proto::SealedWith { sealed: ir.sealed.clone(), data: vec![0u8; bad], extra: None }.encode(),
        );
        assert!(!r.ok && r.reasons.iter().any(|x| x == "ENCODING"), "{bad}: {:?}", r.reasons);
    }
    let r4 = call(
        op::REPORT,
        &proto::SealedWith { sealed: ir.sealed.clone(), data: vec![0u8; 544], extra: Some(vec![1]) }.encode(),
    );
    assert!(!r4.ok && r4.reasons.iter().any(|x| x == "ENCODING"), "{:?}", r4.reasons);
    // a blob that does not unseal: no report at all
    let r5 = call(op::REPORT, &proto::SealedWith { sealed: vec![9u8; 40], data: vec![0u8; 544], extra: None }.encode());
    assert!(!r5.ok && r5.reasons.iter().any(|x| x == "STATE_UNSEALABLE"), "{:?}", r5.reasons);
}

/// REQ-r9: a software TPM for the T0 bench — an AK, a counter index Name and a live counter; it
/// certifies honestly unless asked to lie, and only ever increments.
struct SoftTpm {
    ak: P256Key,
    name: [u8; signer_core::tpm_attest::NV_NAME_LEN],
    counter: u64,
}

impl SoftTpm {
    fn new(seed: u8, tag: u8, counter: u64) -> Self {
        let mut name = [tag; signer_core::tpm_attest::NV_NAME_LEN];
        name[0] = 0x00;
        name[1] = 0x0B;
        SoftTpm { ak: p256_key(seed), name, counter }
    }
    fn increment(&mut self) {
        self.counter = self.counter.checked_add(1).expect("the soft TPM counter space");
    }
    /// An honest `TPM2_NV_Certify` over `nonce`: the attest names this index and the live counter.
    fn certify(&self, nonce: &[u8; 32]) -> proto::TpmProof {
        self.certify_as(nonce, &self.name, self.counter, &self.ak)
    }
    fn certify_as(&self, nonce: &[u8; 32], name: &[u8; 34], counter: u64, key: &P256Key) -> proto::TpmProof {
        let attest = signer_core::tpm_attest::build_nv_attest(&[0u8; 34], nonce, name, counter);
        let d = signer_core::sha256(&attest);
        let sig: p256::ecdsa::Signature = key.sk.sign_prehash(&d).unwrap();
        let sig = sig.normalize_s();
        let mut s = [0u8; 64];
        s.copy_from_slice(&sig.to_bytes());
        proto::TpmProof { attest, sig: s, chain: None }
    }
}

/// The host's side of a `Fresh` call when the state is TPM-bound: nonce → certify → deposit → call.
fn fresh_call(tpm: &SoftTpm, op_code: u32, input: &[u8]) -> Response {
    let nonce: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
    let r = call(op::TPM_PROOF, &tpm.certify(&nonce).encode());
    assert!(r.ok, "deposit: {:?}", r.reasons);
    call(op_code, input)
}

/// REQ-r9a: the host's side of an `Anchor` — `call_fresh` deposits a proof for every APPLY_MESSAGE, and
/// the enclave verifies it against the SEALED identity and pins the LIVE value (the deposit is
/// mandatory, C4). `tpm` is the TPM the host actually talks to — honest or not.
fn anchor_call(tpm: &SoftTpm, sealed: &[u8], msg: &Message) -> Response {
    fresh_call(
        tpm,
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: sealed.to_vec(), data: msg.encode(), extra: None }.encode(),
    )
}

/// A proof-less APPLY_MESSAGE (no nonce, no deposit).
fn bare_apply(sealed: &[u8], msg: &Message) -> Response {
    call(op::APPLY_MESSAGE, &proto::SealedWith { sealed: sealed.to_vec(), data: msg.encode(), extra: None }.encode())
}

fn status_of(sealed: &[u8]) -> proto::StatusResponse {
    let r = call(op::STATUS, sealed);
    assert!(r.ok, "{:?}", r.reasons);
    proto::StatusResponse::decode(&r.payload).unwrap()
}

#[test]
fn tpm_counter_freshness_r9() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = p256_key(0xc1);
    let recovery = p256_key(0xd2);
    let entropy = [0x44u8; 32];
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x66; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let mandate = regtest_mandate(ir.fingerprint, &cp);
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: ir.sealed.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }
            .encode(),
    );
    assert!(r.ok, "{:?}", r.reasons);
    let unbound = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    let st = status_of(&unbound);
    assert!(!st.tpm_bound && st.tpm_expected == 0 && st.boot_armed, "an unanchored state is R7 as before: {st:?}");

    // --- the owner's TPM, verified on the laptop; its live counter happens to be 1000 ---
    let mut tpm = SoftTpm::new(0xe3, 0x5A, 1000);

    // --- Anchor negatives first: wrong challenge, seq ahead, malformed key, wrong nonce, wrong signer ---
    let challenge = st.boot_challenge;
    // REQ-r12: the Anchor carries the record's expected policy — the attested digest of the blob it targets
    let mk =
        |nonce: u64, challenge: [u8; 32], ak_pk: [u8; 65], name: [u8; 34], counter: u64, seq_seen: u64, on: &[u8]| {
            Message::Anchor {
                enclave_id,
                nonce,
                boot_challenge: challenge,
                ak_pk,
                nv_name: name,
                counter,
                chain: None,
                seq_seen,
                ops_seen: 0,
                expected_policy: status_of(on).policy_digest,
                sig: [0; 64],
            }
        };
    let mut bad = mk(1, [9; 32], tpm.ak.pk, tpm.name, tpm.counter, 0, &unbound);
    owner.sign(&mut bad);
    let r = anchor_call(&tpm, &unbound, &bad);
    assert!(!r.ok && r.reasons == vec!["ARM_CHALLENGE"], "{:?}", r.reasons);
    let mut bad = mk(1, challenge, tpm.ak.pk, tpm.name, tpm.counter, 5, &unbound);
    owner.sign(&mut bad);
    let r = anchor_call(&tpm, &unbound, &bad);
    assert!(!r.ok && r.reasons == vec!["ARM_SEQ_BEHIND"], "{:?}", r.reasons);
    // the proof behind that Anchor verified, the core refused the message: the flag reads false all the same
    assert!(!status_of(&unbound).tpm_last_fresh, "a core refusal behind a verified proof clears the flag");
    let mut sha1_name = tpm.name;
    sha1_name[1] = 0x04;
    let mut bad = mk(1, challenge, tpm.ak.pk, sha1_name, tpm.counter, 0, &unbound);
    owner.sign(&mut bad);
    let r = anchor_call(&tpm, &unbound, &bad);
    assert!(!r.ok && r.reasons == vec!["POLICY_INVALID"], "{:?}", r.reasons);
    assert!(!status_of(&unbound).tpm_last_fresh, "a malformed identity clears the flag (no proof was verified)");
    let mut bad = mk(3, challenge, tpm.ak.pk, tpm.name, tpm.counter, 0, &unbound);
    owner.sign(&mut bad);
    let r = anchor_call(&tpm, &unbound, &bad);
    assert!(!r.ok && r.reasons == vec!["POLICY_NONCE"], "{:?}", r.reasons);
    let mut bad = mk(1, challenge, tpm.ak.pk, tpm.name, tpm.counter, 0, &unbound);
    recovery.sign(&mut bad);
    let r = anchor_call(&tpm, &unbound, &bad);
    assert!(!r.ok && r.reasons == vec!["POLICY_SIG"], "{:?}", r.reasons);

    // --- the genuine Anchor: the state pins the TPM and expects counter+1 after the seal ---
    let mut anchor = mk(1, challenge, tpm.ak.pk, tpm.name, tpm.counter, 0, &unbound);
    owner.sign(&mut anchor);
    // REQ-r9a C4: even the first, binding anchor needs the host's live proof — no proof-less path
    let r = bare_apply(&unbound, &anchor);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "proof-less Anchor: {:?}", r.reasons);
    assert!(!status_of(&unbound).tpm_bound, "a refused Anchor binds nothing");
    let r = anchor_call(&tpm, &unbound, &anchor);
    assert!(r.ok, "{:?}", r.reasons);
    let bound1 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment(); // the host increments after persisting the new blob
    let st = status_of(&bound1);
    assert!(st.tpm_bound && st.tpm_expected == 1001 && st.nonce == 1, "{st:?}");

    // --- every Fresh op now needs a proof; a pure read does not ---
    let r = call(op::FREEZE, &bound1);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "no proof deposited: {:?}", r.reasons);
    let r = call(op::POLICY, &bound1);
    assert!(r.ok, "POLICY is a labeled pure read: {:?}", r.reasons);
    // a proof deposited without a live nonce is refused
    let r = call(op::TPM_PROOF, &tpm.certify(&[1; 32]).encode());
    assert!(!r.ok && r.reasons == vec!["TPM_NONCE"], "{:?}", r.reasons);
    // an honest proof: FREEZE goes through and the seal bumps to 1002
    let r = fresh_call(&tpm, op::FREEZE, &bound1);
    assert!(r.ok, "{:?}", r.reasons);
    let frozen = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    let st = status_of(&frozen);
    assert!(st.frozen && st.tpm_expected == 1002 && st.tpm_last_fresh, "{st:?}");
    // the nonce and the proof were consumed: the same op again needs a new round trip
    let r = call(op::FREEZE, &frozen);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "{:?}", r.reasons);

    // --- the rollback: the pre-freeze blob expects 1001, the TPM certifies 1002 ---
    let r = fresh_call(&tpm, op::FREEZE, &bound1);
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "{:?}", r.reasons);
    assert!(!status_of(&frozen).tpm_last_fresh);
    // a crash between seal and increment looks the same: blob at 1002, counter still 1001
    let mut lagging = SoftTpm::new(0xe3, 0x5A, 1001);
    let r = fresh_call(&lagging, op::FREEZE, &frozen);
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "{:?}", r.reasons);
    lagging.increment();

    // --- replay: a proof for an earlier nonce ---
    let nonce_a: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
    let proof_a = tpm.certify(&nonce_a);
    let nonce_b: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap(); // a new nonce forgets nonce_a
    assert_ne!(nonce_a, nonce_b);
    assert!(call(op::TPM_PROOF, &proof_a.encode()).ok);
    let r = call(op::FREEZE, &frozen);
    assert!(!r.ok && r.reasons == vec!["TPM_NONCE"], "{:?}", r.reasons);

    // --- a foreign TPM (another AK), a foreign index, a malformed attest ---
    let other = SoftTpm::new(0xf4, 0x5A, 1002);
    let n: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
    assert!(call(op::TPM_PROOF, &other.certify(&n).encode()).ok);
    let r = call(op::FREEZE, &frozen);
    assert!(!r.ok && r.reasons == vec!["TPM_SIG"], "{:?}", r.reasons);
    let n: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
    let mut other_name = tpm.name;
    other_name[5] ^= 1;
    assert!(call(op::TPM_PROOF, &tpm.certify_as(&n, &other_name, tpm.counter, &tpm.ak).encode()).ok);
    let r = call(op::FREEZE, &frozen);
    assert!(!r.ok && r.reasons == vec!["TPM_INDEX"], "{:?}", r.reasons);
    let n: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
    let mut p = tpm.certify(&n);
    p.attest.truncate(40);
    assert!(call(op::TPM_PROOF, &p.encode()).ok, "the deposit does not verify; the next Fresh op does");
    let r = call(op::FREEZE, &frozen);
    assert!(!r.ok && r.reasons == vec!["TPM_PARSE"], "{:?}", r.reasons);
    // the proof is consumed whatever the verdict
    let r = call(op::FREEZE, &frozen);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "{:?}", r.reasons);

    // --- an unattended reload: no owner, a fresh proof arms the load by itself ---
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&frozen);
    assert!(!st.boot_armed && !st.tpm_last_fresh, "a reload starts unarmed: {st:?}");
    let mut un = Message::Unfreeze { enclave_id, nonce: 2, sig: [0; 64] };
    owner.sign(&mut un);
    // the owner's message itself is a Fresh op: without a proof it is TPM_REQUIRED, not NOT_ARMED
    let r =
        call(op::APPLY_MESSAGE, &proto::SealedWith { sealed: frozen.clone(), data: un.encode(), extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "{:?}", r.reasons);
    let r = fresh_call(
        &tpm,
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: frozen.clone(), data: un.encode(), extra: None }.encode(),
    );
    assert!(r.ok, "fresh proof after a reload: {:?}", r.reasons);
    let live = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    let st = status_of(&live);
    assert!(
        st.boot_armed && !st.frozen && st.tpm_expected == 1003 && st.nonce == 2,
        "auto-armed on a fresh proof: {st:?}"
    );

    // --- a reload onto a rolled-back blob stays unarmed: STATE_STALE, never auto-arm ---
    call(op::TEST_RESET_SESSION, &[]);
    let r = fresh_call(&tpm, op::FREEZE, &bound1);
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "{:?}", r.reasons);
    assert!(!status_of(&live).boot_armed, "a stale proof never arms");
    // an owner message other than Anchor cannot rescue a stale blob either: it needs the proof
    let mut fr = Message::Unfreeze { enclave_id, nonce: 3, sig: [0; 64] };
    owner.sign(&mut fr);
    let r = fresh_call(
        &tpm,
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: bound1.clone(), data: fr.encode(), extra: None }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "{:?}", r.reasons);
    // ...until the owner re-anchors ON THE STALE BLOB (§2.5 + REQ-r9a): the override does not compare
    // the proof against the stale blob's expectation (C5), but it is NOT exempt from the proof (C4) —
    // the live, attested value becomes the new expectation; the blob's nonce is 1 → next 2
    let st = status_of(&bound1);
    assert!(st.tpm_expected == 1001 && st.nonce == 1, "{st:?}");
    let mut re = mk(2, st.boot_challenge, tpm.ak.pk, tpm.name, tpm.counter, 0, &bound1);
    owner.sign(&mut re);
    let r = bare_apply(&bound1, &re);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "REQ-r9a C4, no proof-less Anchor: {:?}", r.reasons);
    let r = anchor_call(&tpm, &bound1, &re);
    assert!(r.ok, "the Anchor bypasses the stale blob's expectation, not the proof: {:?}", r.reasons);
    let live2 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    let st = status_of(&live2);
    assert!(st.boot_armed && st.tpm_expected == tpm.counter && st.nonce == 2, "{st:?}");
    // a captured old Anchor (nonce 2 again) is refused after the fact, proof or not
    let r = bare_apply(&live2, &re);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "{:?}", r.reasons);
    let r = anchor_call(&tpm, &live2, &re);
    assert!(!r.ok && r.reasons == vec!["POLICY_NONCE"], "{:?}", r.reasons);
    // the re-anchored blob is fresh again: a proven FREEZE goes through
    let r = fresh_call(&tpm, op::FREEZE, &live2);
    assert!(r.ok, "{:?}", r.reasons);
    tpm.increment();
    // R13 rule 2 (L-01): the FREEZE sealed a later blob of this lineage; the blob it was applied to is behind the
    // operation mark now — a rollback, refused before any proof is looked at, with or without one, flag false
    let r = bare_apply(&live2, &re);
    assert!(!r.ok && r.reasons == vec!["STATE_ROLLBACK"], "{:?}", r.reasons);
    let r = anchor_call(&tpm, &live2, &re);
    assert!(!r.ok && r.reasons == vec!["STATE_ROLLBACK"], "{:?}", r.reasons);
    assert!(!status_of(&live2).tpm_last_fresh, "a rollback refusal leaves the flag false");
}

/// REQ-r9a (RESP-r9a §4): the Anchor pins the LIVE counter of the proof the host deposits, verified
/// against the SEALED TPM identity, the owner's attested value as the lower bound. Vectors 1–5, 7, 7b.
#[test]
fn anchor_pins_the_live_counter_r9a() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = p256_key(0xc7);
    let recovery = p256_key(0xd8);
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: [0x45u8; 32], identity_sk: [0x67; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let mandate = regtest_mandate(ir.fingerprint, &cp);
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: ir.sealed.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }
            .encode(),
    );
    assert!(r.ok, "{:?}", r.reasons);
    let unbound = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    // REQ-r12: the Anchor carries the record's expected policy — the attested digest of the blob it targets
    let mk = |nonce: u64, challenge: [u8; 32], ak_pk: [u8; 65], name: [u8; 34], counter: u64, on: &[u8]| {
        let mut a = Message::Anchor {
            enclave_id,
            nonce,
            boot_challenge: challenge,
            ak_pk,
            nv_name: name,
            counter,
            chain: None,
            seq_seen: 0,
            ops_seen: 0,
            expected_policy: status_of(on).policy_digest,
            sig: [0; 64],
        };
        owner.sign(&mut a);
        a
    };
    let nonce_issue = || -> [u8; 32] { call(op::TPM_NONCE, &[]).payload.try_into().unwrap() };

    // the node's TPM, at 500 when the owner reads it
    let mut tpm = SoftTpm::new(0xe5, 0x5B, 500);
    let st = status_of(&unbound);
    let a1 = mk(1, st.boot_challenge, tpm.ak.pk, tpm.name, tpm.counter, &unbound);

    // --- vector 2: no proof → TPM_REQUIRED, nothing bound ---
    let r = bare_apply(&unbound, &a1);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "{:?}", r.reasons);
    assert!(!status_of(&unbound).tpm_bound);

    // --- vector 1, the 2026-11-18 case: the owner attested 500; the feed persisted TWO blocks before the
    // apply (each persist increments) — the anchor must pin the live 502, not the owner's 500 ---
    tpm.increment();
    tpm.increment();
    let r = anchor_call(&tpm, &unbound, &a1);
    assert!(r.ok, "vector 1 (k=2): {:?}", r.reasons);
    let bound = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment(); // the host increments after persisting the anchored blob
    let st = status_of(&bound);
    assert!(
        st.tpm_bound && st.tpm_expected == 503 && st.tpm_expected == tpm.counter && st.boot_armed && st.nonce == 1,
        "the blob expects the LIVE counter + 1: {st:?}"
    );
    // the next Fresh op is accepted — with the owner's snapshot (500 → 501) it would have been STATE_STALE
    let r = fresh_call(&tpm, op::FREEZE, &bound);
    assert!(r.ok, "no STATE_STALE after the anchor: {:?}", r.reasons);
    let frozen = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    let mut un = Message::Unfreeze { enclave_id, nonce: 2, sig: [0; 64] };
    owner.sign(&mut un);
    let r = fresh_call(
        &tpm,
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: frozen.clone(), data: un.encode(), extra: None }.encode(),
    );
    assert!(r.ok, "{:?}", r.reasons);
    let live1 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    let st = status_of(&live1);
    assert!(st.tpm_expected == 505 && tpm.counter == 505 && !st.frozen && st.nonce == 2, "{st:?}");

    // --- vector 3: the host's live proof certifies a counter BELOW what the owner saw → ANCHOR_COUNTER_BEHIND,
    // proof consumed, state unchanged ---
    let a3 = mk(3, st.boot_challenge, tpm.ak.pk, tpm.name, tpm.counter, &live1);
    assert!(status_of(&live1).tpm_last_fresh, "the Unfreeze that made live1 applied on a fresh proof");
    let n = nonce_issue();
    assert!(call(op::TPM_PROOF, &tpm.certify_as(&n, &tpm.name, tpm.counter - 1, &tpm.ak).encode()).ok);
    let r = bare_apply(&live1, &a3);
    assert!(!r.ok && r.reasons == vec!["ANCHOR_COUNTER_BEHIND"], "{:?}", r.reasons);
    assert!(!status_of(&live1).tpm_last_fresh, "the proof verified, the value was refused: the flag clears");
    let r = bare_apply(&live1, &a3);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "the proof was consumed: {:?}", r.reasons);
    assert!(status_of(&live1).tpm_expected == 505 && status_of(&live1).nonce == 2, "unchanged");
    // prime the flag with a proven op, then a proof-less refusal must clear it. R13 rule 2: the proven FREEZE seals
    // a later blob of this lineage — the blob it was applied to is behind the operation mark from here on (a
    // rollback: STATE_ROLLBACK before any proof is looked at, flag false), so the vectors continue on the sealed
    // blob and the host's counter follows (FREEZE is idempotent: the frozen blob freezes again)
    let r = fresh_call(&tpm, op::FREEZE, &live1);
    assert!(r.ok, "{:?}", r.reasons);
    let superseded = live1;
    let live1 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    assert!(status_of(&live1).tpm_last_fresh);
    let r = bare_apply(&superseded, &a3);
    assert!(!r.ok && r.reasons == vec!["STATE_ROLLBACK"], "L-01, the pre-FREEZE blob at the same seq: {:?}", r.reasons);
    assert!(!status_of(&superseded).tpm_last_fresh, "a rollback refusal leaves the flag false");
    let r = fresh_call(&tpm, op::FREEZE, &live1);
    assert!(r.ok, "{:?}", r.reasons);
    let live1 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    assert!(status_of(&live1).tpm_last_fresh);
    let r = bare_apply(&live1, &a3);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "{:?}", r.reasons);
    assert!(!status_of(&live1).tpm_last_fresh, "a proof-less refusal clears the flag");

    // --- vector 4: foreign AK → TPM_SIG; wrong Name → TPM_INDEX; replayed nonce → TPM_NONCE; truncated →
    // TPM_PARSE; the same Anchor again without a deposit → TPM_REQUIRED ---
    let other = SoftTpm::new(0xf6, 0x5B, tpm.counter); // same Name tag, another key
    let n = nonce_issue();
    assert!(call(op::TPM_PROOF, &other.certify(&n).encode()).ok);
    let r = bare_apply(&live1, &a3);
    assert!(!r.ok && r.reasons == vec!["TPM_SIG"], "{:?}", r.reasons);
    let mut other_name = tpm.name;
    other_name[7] ^= 1;
    let n = nonce_issue();
    assert!(call(op::TPM_PROOF, &tpm.certify_as(&n, &other_name, tpm.counter, &tpm.ak).encode()).ok);
    let r = bare_apply(&live1, &a3);
    assert!(!r.ok && r.reasons == vec!["TPM_INDEX"], "{:?}", r.reasons);
    let n_a = nonce_issue();
    let p_a = tpm.certify(&n_a);
    let _n_b = nonce_issue();
    assert!(call(op::TPM_PROOF, &p_a.encode()).ok);
    let r = bare_apply(&live1, &a3);
    assert!(!r.ok && r.reasons == vec!["TPM_NONCE"], "{:?}", r.reasons);
    let n = nonce_issue();
    let mut p = tpm.certify(&n);
    p.attest.truncate(40);
    assert!(call(op::TPM_PROOF, &p.encode()).ok);
    let r = bare_apply(&live1, &a3);
    assert!(!r.ok && r.reasons == vec!["TPM_PARSE"], "{:?}", r.reasons);
    let r = bare_apply(&live1, &a3);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "{:?}", r.reasons);

    // --- vector 7 (negative): a bound state; the host handed the owner ANOTHER TPM's identity and deposits a
    // valid proof from that TPM → ANCHOR_TPM_MISMATCH, proof consumed, state unchanged ---
    let rogue = SoftTpm::new(0xf7, 0x5C, tpm.counter + 40);
    let a7 = mk(3, st.boot_challenge, rogue.ak.pk, rogue.name, rogue.counter, &live1);
    // a proven op first (its blob adopted, R13): the flag reads true going into the mismatch
    let r = fresh_call(&tpm, op::FREEZE, &live1);
    assert!(r.ok, "{:?}", r.reasons);
    let live1 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    assert!(status_of(&live1).tpm_last_fresh);
    let r = anchor_call(&rogue, &live1, &a7);
    assert!(!r.ok && r.reasons == vec!["ANCHOR_TPM_MISMATCH"], "{:?}", r.reasons);
    assert!(!status_of(&live1).tpm_last_fresh, "a mismatch clears the flag — the rogue proof was never verified");
    let r = bare_apply(&live1, &a7);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "the rogue proof was consumed: {:?}", r.reasons);
    let st = status_of(&live1);
    assert!(
        st.tpm_expected == 508 && st.tpm_expected == tpm.counter && st.nonce == 2 && st.tpm_bound,
        "unchanged: {st:?}"
    );
    // the same forged identity with the honest TPM's proof is the mismatch too (identity before signature)
    let r = fresh_call(&tpm, op::FREEZE, &live1);
    assert!(r.ok, "{:?}", r.reasons);
    let live1 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    assert!(status_of(&live1).tpm_last_fresh);
    let r = anchor_call(&tpm, &live1, &a7);
    assert!(!r.ok && r.reasons == vec!["ANCHOR_TPM_MISMATCH"], "{:?}", r.reasons);
    assert!(!status_of(&live1).tpm_last_fresh, "the honest proof was not verified either: identity first");

    // --- vector 5 + 7b (positive): the blob is STALE (expects 509, the TPM moved on to 511 — a rollback, or
    // two persists the blob never saw); an unattended reload stays unarmed; the owner's same-identity re-pin
    // with a live proof APPLIES, expects 512 after the host's increment, arms; a proven op then goes through ---
    tpm.increment();
    tpm.increment();
    let r = fresh_call(&tpm, op::FREEZE, &live1);
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "{:?}", r.reasons);
    call(op::TEST_RESET_SESSION, &[]);
    assert!(!status_of(&live1).boot_armed, "a reload onto a stale blob stays unarmed");
    let st = status_of(&live1);
    let a7b = mk(3, st.boot_challenge, tpm.ak.pk, tpm.name, tpm.counter, &live1);
    let r = anchor_call(&tpm, &live1, &a7b);
    assert!(r.ok, "vector 7b, the honest same-identity re-pin must apply as cleanly as 7 refuses: {:?}", r.reasons);
    let live2 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    let st = status_of(&live2);
    assert!(
        st.tpm_bound
            && st.tpm_expected == 512
            && st.tpm_expected == tpm.counter
            && st.boot_armed
            && st.tpm_last_fresh
            && st.nonce == 3,
        "{st:?}"
    );
    let r = fresh_call(&tpm, op::FREEZE, &live2);
    assert!(r.ok, "a proven op after the re-pin: {:?}", r.reasons);
    let frozen2 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    assert!(status_of(&frozen2).tpm_expected == 513 && tpm.counter == 513);

    // --- vector 1 again on a LIVE bound state (a re-pin while the feed runs, k=1 — exactly 2026-11-18 16:11):
    // the owner attests 513, one persist lands before the apply, the anchor pins 514 ---
    let st = status_of(&frozen2);
    let a_live = mk(4, st.boot_challenge, tpm.ak.pk, tpm.name, tpm.counter, &frozen2);
    tpm.increment(); // the feed persisted a block inside the owner's window
    let r = anchor_call(&tpm, &frozen2, &a_live);
    assert!(r.ok, "{:?}", r.reasons);
    let live3 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    let st = status_of(&live3);
    assert!(st.tpm_expected == 515 && st.tpm_expected == tpm.counter && st.nonce == 4, "{st:?}");
    let mut un = Message::Unfreeze { enclave_id, nonce: 5, sig: [0; 64] };
    owner.sign(&mut un);
    let r = fresh_call(
        &tpm,
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: live3.clone(), data: un.encode(), extra: None }.encode(),
    );
    assert!(r.ok, "no STATE_STALE after a live re-pin with a persist in the window: {:?}", r.reasons);
}

/// R11 (C-EXT1-3), vector (a): a sealed state whose mandate fails `validate` — installed as given by TEST_INIT,
/// which a test build allows — is refused `STATE_INVALID` by every op at `open()`, before any gate reads a bound
/// and before `open_full_fresh` takes the single-use counter proof: the nonce stays live and a second deposit is
/// accepted. The control shows a valid bound state's Fresh op consuming the proof (a second deposit refused).
#[test]
fn validate_on_open_refuses_an_invalid_state_and_leaves_the_proof_unconsumed() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = p256_key(0xa1);
    let recovery = p256_key(0xb2);
    call(op::TEST_RESET_SESSION, &[]);
    // the keys, to learn the enclave id and the fingerprint the mandate must name
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init: init.clone(), seed: [0x31; 32], identity_sk: [0x71; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let mandate = regtest_mandate(ir.fingerprint, &cp);
    let tpm = SoftTpm::new(0xe7, 0x5C, 500);
    let anchor =
        signer_core::tpm_attest::TpmAnchor { ak_pk: tpm.ak.pk, nv_name: tpm.name, expected: tpm.counter, chain: None };
    // a valid state, then one bound change that makes its mandate fail validate
    let mut bad = State::new_at_init(enclave_id, owner.pk, recovery.pk, mandate.clone(), [0; 64]).unwrap();
    bad.tpm = Some(anchor.clone());
    bad.mandate.limits.own_index_gap = bounds::MAX_OWN_INDEX_GAP.checked_add(1).unwrap();
    assert!(bad.mandate.validate().is_err());
    let treq =
        proto::TestInitRequest { init: init.clone(), seed: [0x31; 32], identity_sk: [0x71; 32], state: bad.encode() };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "TEST_INIT installs as given: {:?}", r.reasons);
    let invalid = proto::InitResponse::decode(&r.payload).unwrap().sealed;
    // Stale op: refused at the door
    let r = call(op::STATUS, &invalid);
    assert!(!r.ok && r.reasons == vec!["STATE_INVALID"], "{:?}", r.reasons);
    let r = call(op::POLICY, &invalid);
    assert!(!r.ok && r.reasons == vec!["STATE_INVALID"], "{:?}", r.reasons);
    // Fresh op with a deposited proof: refused the same way, the proof NOT taken (the nonce stays live)
    let nonce: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
    let proof = tpm.certify(&nonce).encode();
    assert!(call(op::TPM_PROOF, &proof).ok);
    let r = call(op::FREEZE, &invalid);
    assert!(!r.ok && r.reasons == vec!["STATE_INVALID"], "{:?}", r.reasons);
    assert!(call(op::TPM_PROOF, &proof).ok, "the nonce is still live: STATE_INVALID did not consume the proof");
    // the control: the same proof over a VALID bound state is taken by the Fresh op — a second deposit is refused
    let mut good = State::new_at_init(enclave_id, owner.pk, recovery.pk, mandate, [0; 64]).unwrap();
    good.tpm = Some(anchor);
    let treq = proto::TestInitRequest { init, seed: [0x31; 32], identity_sk: [0x71; 32], state: good.encode() };
    let valid = proto::InitResponse::decode(&call(op::TEST_INIT, &treq.encode()).payload).unwrap().sealed;
    let r = call(op::FREEZE, &valid);
    assert!(r.reasons != vec!["STATE_INVALID"], "a valid state is not STATE_INVALID: {:?}", r.reasons);
    let r = call(op::TPM_PROOF, &proof);
    assert!(!r.ok && r.reasons == vec!["TPM_NONCE"], "the Fresh op consumed the proof: {:?}", r.reasons);
}

/// REQ-r12 — the state inside a sealed blob (test-init build only), for the differential invariant.
fn state_of(sealed: &[u8]) -> State {
    rcore::test_support::unseal_state(sealed).expect("a sealed blob with a state")
}

/// REQ-r12 §2.2, the completeness proof as a property: `child.ops == parent.ops + 1` iff the child differs from the
/// parent in anything but the chain view and the TPM's expected value; otherwise the count is unchanged. Structural:
/// the parent is cloned, the child's two excluded fields are copied onto it, the rest must be equal (a future
/// `State` field is covered without editing this).
fn ops_invariant(parent: &[u8], child: &[u8], what: &str) {
    let p = state_of(parent);
    let c = state_of(child);
    let mut q = p.clone();
    q.chain = c.chain.clone();
    if let (Some(qt), Some(ct)) = (q.tpm.as_mut(), c.tpm.as_ref()) {
        qt.expected = ct.expected;
        // REQ-r18: the chain's expected value moves with every seal, like the counter's
        if let (Some(qc), Some(cc)) = (qt.chain.as_mut(), ct.chain.as_ref()) {
            qc.value = cc.value;
        }
    }
    q.ops = c.ops;
    let only_excluded_differ = q == c;
    let expected = if only_excluded_differ { p.ops } else { p.ops.checked_add(1).unwrap() };
    assert_eq!(c.ops, expected, "{what}: ops {} → {} with only_excluded_differ = {only_excluded_differ}", p.ops, c.ops);
}

/// REQ-r12 (F-2026-12-01-01): the attended override sees every operation. The operation count advances at every
/// sealing op but HEADERS (the invariant above, checked after each step); the override carries the owner's expected
/// policy and is refused `ARM_POLICY_MISMATCH` on a reverted blob — a pre-tightening one, a pre-freeze one (the
/// HIGH-ceiling instance: the same seq AND the same nonce), a pre-anchor one (C-R12-2, the TPM binding peeled off);
/// a rollback that keeps the policy but loses operations is refused `ARM_OPS_BEHIND`; the status is attested by the
/// identity key and a tampered one does not verify; a pending activation is judged by the activated digest (C-R12-3).
#[test]
fn override_sees_every_operation_r12() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let owner = p256_key(0xc7);
    let recovery = p256_key(0xd8);
    let entropy = [0x45u8; 32];
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x67; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let mandate = regtest_mandate(ir.fingerprint, &cp);
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let sealed_with = |sealed: &[u8], data: Vec<u8>, extra: Option<Vec<u8>>| {
        proto::SealedWith { sealed: sealed.to_vec(), data, extra }.encode()
    };
    let apply = |sealed: &[u8], msg: &Message| -> Response {
        call(op::APPLY_MESSAGE, &sealed_with(sealed, msg.encode(), None))
    };
    let sealed_of = |r: &Response| proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    let pol = |b: &[u8]| status_of(b).policy_digest;

    // INSTALL: the first state, ops = 1
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    let r = call(op::INSTALL, &sealed_with(&ir.sealed, mandate.encode(), Some(m.sig().to_vec())));
    assert!(r.ok, "{:?}", r.reasons);
    let installed = sealed_of(&r);
    assert_eq!(state_of(&installed).ops, 1, "the installed blob is operation 1");
    let st0 = status_of(&installed);
    assert_eq!(
        (st0.ops, st0.policy_digest),
        (1, state_of(&installed).policy_digest()),
        "status carries ops and the digest"
    );

    // the status attestation: the identity key signs it; a tampered status does not verify (§2.8)
    assert!(verify_digest_secp(&secp, &st0.identity_pk, &st0.attest_digest(), &st0.attest_sig), "attested status");
    let mut forged = st0.clone();
    forged.ops = forged.ops.checked_add(1).unwrap();
    assert!(
        !verify_digest_secp(&secp, &st0.identity_pk, &forged.attest_digest(), &forged.attest_sig),
        "a forged ops fails"
    );
    let mut forged = st0.clone();
    forged.policy_digest[0] ^= 1;
    assert!(
        !verify_digest_secp(&secp, &st0.identity_pk, &forged.attest_digest(), &forged.attest_sig),
        "a forged policy fails"
    );
    let mut forged = st0.clone();
    forged.frozen = !forged.frozen; // R13 (F-2026-12-02-04): the whole response is under the signature
    assert!(
        !verify_digest_secp(&secp, &st0.identity_pk, &forged.attest_digest(), &forged.attest_sig),
        "frozen is covered directly (status-attest/v3); before R13 only the digest carried it"
    );
    for (what, forged) in [
        ("mandate_hash", {
            let mut f = st0.clone();
            f.mandate_hash[0] ^= 1;
            f
        }),
        ("pending", {
            let mut f = st0.clone();
            f.pending = Some(([9; 32], 1));
            f
        }),
        ("owner_pk", {
            let mut f = st0.clone();
            f.owner_pk[1] ^= 1;
            f
        }),
        ("recovery_pk", {
            let mut f = st0.clone();
            f.recovery_pk[1] ^= 1;
            f
        }),
        ("boot_armed", {
            let mut f = st0.clone();
            f.boot_armed = !f.boot_armed;
            f
        }),
        ("installed", {
            let mut f = st0.clone();
            f.installed = !f.installed;
            f
        }),
    ] {
        assert!(
            !verify_digest_secp(&secp, &st0.identity_pk, &forged.attest_digest(), &forged.attest_sig),
            "{what} is covered directly"
        );
    }
    assert_eq!(st0.owner_pk, owner.pk, "the status attests the owner key");
    assert_eq!(st0.recovery_pk, recovery.pk, "and the recovery key");

    // HEADERS: the chain view only — ops unchanged
    let mut hs = Vec::new();
    let mut last_hdr = cp;
    for i in 0..3u32 {
        let h = mine(&last_hdr, last_hdr.time.checked_add(10).unwrap(), 300u32.checked_add(i).unwrap());
        hs.push(serialize(&h));
        last_hdr = h;
    }
    let r = call(op::HEADERS, &sealed_with(&installed, hs.concat(), None));
    assert!(r.ok, "{:?}", r.reasons);
    let fed = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
    ops_invariant(&installed, &fed, "HEADERS");
    assert_eq!(state_of(&fed).ops, 1);

    // JUDGE: ops + 1 and seq + 1; the receipt carries the parent's count
    let psbt = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900_000, 2_000);
    let r = call(op::JUDGE, &sealed_with(&fed, psbt.serialize(), None));
    assert!(r.ok, "{:?}", r.reasons);
    let jr = proto::JudgeResponse::decode(&r.payload).unwrap();
    let charged = jr.sealed;
    ops_invariant(&fed, &charged, "JUDGE");
    let receipt = Receipt::decode(&jr.receipt).unwrap();
    assert_eq!((receipt.ops, receipt.seq), (1, 1), "the receipt carries the judged state's count");
    assert_eq!((state_of(&charged).ops, state_of(&charged).seq), (2, 1));

    // FREEZE: no signature, no nonce, no seq — ops + 1 and a different policy digest (the HIGH-ceiling instance)
    let r = call(op::FREEZE, &charged);
    assert!(r.ok, "{:?}", r.reasons);
    let frozen = sealed_of(&r);
    ops_invariant(&charged, &frozen, "FREEZE");
    let (sc, sf) = (state_of(&charged), state_of(&frozen));
    assert_eq!((sc.seq, sc.nonce), (sf.seq, sf.nonce), "a freeze moves neither seq nor nonce — the finding");
    assert_ne!(pol(&charged), pol(&frozen), "…but it moves the policy digest");
    assert_eq!(sf.ops, 3);

    // Unfreeze (owner, nonce 1): ops + 1
    let mut un = Message::Unfreeze { enclave_id, nonce: 1, sig: [0; 64] };
    owner.sign(&mut un);
    let r = apply(&frozen, &un);
    assert!(r.ok, "{:?}", r.reasons);
    let unfrozen = sealed_of(&r);
    ops_invariant(&frozen, &unfrozen, "Unfreeze");
    assert_eq!(pol(&unfrozen), pol(&charged), "unfreeze restores the pre-freeze policy digest");

    // a tightening (owner, nonce 2): nonce moves, seq does not, ops + 1, the digest changes
    let mut tighter = mandate.clone();
    tighter.destinations.unlisted.max_per_tx = tighter.destinations.unlisted.max_per_tx.checked_sub(1).unwrap();
    let mut t = Message::PolicyUpdate { enclave_id, nonce: 2, mandate: tighter.encode(), sig: [0; 64] };
    owner.sign(&mut t);
    let r = apply(&unfrozen, &t);
    assert!(r.ok, "{:?}", r.reasons);
    let tight = sealed_of(&r);
    ops_invariant(&unfrozen, &tight, "PolicyUpdate (tightening)");
    let (su, stt) = (state_of(&unfrozen), state_of(&tight));
    assert_eq!(su.seq, stt.seq, "a tightening does not move seq — the finding");
    assert_eq!((stt.nonce, stt.ops), (2, 5), "install 0, unfreeze 1, tightening 2; five operations");
    assert_ne!(pol(&unfrozen), pol(&tight));

    // --- the override, a new load (the R7 Arm path; the record: seq 1, ops 5, the tightened policy) ---
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&tight);
    assert!(!st.boot_armed, "a new load is unarmed");
    let arm = |nonce: u64, seq_seen: u64, ops_seen: u64, policy: [u8; 32]| {
        let mut a = Message::Arm {
            enclave_id,
            nonce,
            boot_challenge: st.boot_challenge,
            seq_seen,
            ops_seen,
            expected_policy: policy,
            sig: [0; 64],
        };
        owner.sign(&mut a);
        a
    };
    // vector 1: the pre-tightening blob — the owner's record says the tightened policy → ARM_POLICY_MISMATCH,
    // even though seq (1) and the counts the host could serve agree; the policy is checked before the counts
    // (the pre-tightening blob's next nonce is 2 — the host serves exactly that to the owner's tool)
    let r = apply(&unfrozen, &arm(2, 1, 5, pol(&tight)));
    assert!(!r.ok && r.reasons == vec!["ARM_POLICY_MISMATCH"], "pre-tightening blob: {:?}", r.reasons);
    assert!(!status_of(&tight).boot_armed, "nothing armed");
    // vector 2: the pre-freeze blob against a record that saw the freeze — same seq, same nonce, refused all the same
    let r = apply(&charged, &arm(1, 1, 3, pol(&frozen)));
    assert!(!r.ok && r.reasons == vec!["ARM_POLICY_MISMATCH"], "pre-freeze blob: {:?}", r.reasons);
    // the owner who really expects the pre-freeze state (their record never saw the freeze) can arm it: the
    // refusal above is the new binding, not a broken Arm
    let r = apply(&charged, &arm(1, 1, 2, pol(&charged)));
    assert!(r.ok, "the pre-freeze blob with its own policy and count arms: {:?}", r.reasons);
    let armed_charged = sealed_of(&r);
    ops_invariant(&charged, &armed_charged, "Arm");
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&tight);
    let arm = |nonce: u64, seq_seen: u64, ops_seen: u64, policy: [u8; 32]| {
        let mut a = Message::Arm {
            enclave_id,
            nonce,
            boot_challenge: st.boot_challenge,
            seq_seen,
            ops_seen,
            expected_policy: policy,
            sig: [0; 64],
        };
        owner.sign(&mut a);
        a
    };
    // the honest Arm on the current blob: applied, ops + 1, the policy digest unchanged by an Arm
    let r = apply(&tight, &arm(3, 1, 5, pol(&tight)));
    assert!(r.ok, "{:?}", r.reasons);
    let armed = sealed_of(&r);
    ops_invariant(&tight, &armed, "Arm");
    assert_eq!(state_of(&armed).ops, 6);
    assert_eq!(pol(&armed), pol(&tight), "an Arm moves no policy field");
    // vector: a rollback that keeps the policy and seq but loses an operation (the pre-Arm blob against a record
    // that saw the Arm) → ARM_OPS_BEHIND — the count catches what neither seq nor the policy can
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&armed);
    let arm = |nonce: u64, seq_seen: u64, ops_seen: u64, policy: [u8; 32]| {
        let mut a = Message::Arm {
            enclave_id,
            nonce,
            boot_challenge: st.boot_challenge,
            seq_seen,
            ops_seen,
            expected_policy: policy,
            sig: [0; 64],
        };
        owner.sign(&mut a);
        a
    };
    let r = apply(&tight, &arm(3, 1, 6, pol(&tight)));
    assert!(!r.ok && r.reasons == vec!["ARM_OPS_BEHIND"], "pre-Arm blob, one operation behind: {:?}", r.reasons);
    let r = apply(&armed, &arm(4, 1, 6, pol(&armed)));
    assert!(r.ok, "the current blob arms: {:?}", r.reasons);
    let armed2 = sealed_of(&r);

    // --- C-R12-2: the TPM binding is in the digest — a pre-anchor blob cannot be armed by an owner who anchored ---
    let mut tpm = SoftTpm::new(0xe9, 0x5B, 700);
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&armed2);
    let mut anchor = Message::Anchor {
        enclave_id,
        nonce: 5,
        boot_challenge: st.boot_challenge,
        ak_pk: tpm.ak.pk,
        nv_name: tpm.name,
        counter: tpm.counter,
        chain: None,
        seq_seen: 1,
        ops_seen: 7,
        expected_policy: pol(&armed2),
        sig: [0; 64],
    };
    owner.sign(&mut anchor);
    let r = anchor_call(&tpm, &armed2, &anchor);
    assert!(r.ok, "the binding anchor: {:?}", r.reasons);
    let bound = sealed_of(&r);
    tpm.increment();
    ops_invariant(&armed2, &bound, "Anchor");
    assert_ne!(pol(&bound), pol(&armed2), "tpm_bound is a field of the policy digest (C-R12-2)");
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&bound);
    let mut peel = Message::Arm {
        enclave_id,
        nonce: 5,
        boot_challenge: st.boot_challenge,
        seq_seen: 1,
        ops_seen: 8,
        expected_policy: pol(&bound),
        sig: [0; 64],
    };
    owner.sign(&mut peel);
    let r = apply(&armed2, &peel);
    assert!(
        !r.ok && r.reasons == vec!["ARM_POLICY_MISMATCH"],
        "the pre-anchor blob (no TPM binding) against the anchored record: {:?}",
        r.reasons
    );

    // --- C-R12-3, the enclave's side: a pending loosening is judged by the ACTIVATED digest once due ---
    let mut looser = tighter.clone();
    looser.destinations.unlisted.max_per_tx = looser.destinations.unlisted.max_per_tx.checked_add(5).unwrap();
    let mut l = Message::PolicyUpdate { enclave_id, nonce: 6, mandate: looser.encode(), sig: [0; 64] };
    owner.sign(&mut l);
    let r = fresh_call(&tpm, op::APPLY_MESSAGE, &sealed_with(&bound, l.encode(), None));
    assert!(r.ok, "the loosening goes pending: {:?}", r.reasons);
    let pending = sealed_of(&r);
    tpm.increment();
    ops_invariant(&bound, &pending, "PolicyUpdate (loosening, pending)");
    let sp = state_of(&pending);
    let act_h = sp.pending.as_ref().expect("pending").activation_height;
    // feed headers past the activation height (HEADERS never activates; the count stays)
    let mut hs = Vec::new();
    let mut height = state_of(&pending).chain.best.unwrap().height;
    let mut blob = pending.clone();
    while height < act_h {
        let h = mine(&last_hdr, last_hdr.time.checked_add(10).unwrap(), 900u32.checked_add(height).unwrap());
        hs.push(serialize(&h));
        last_hdr = h;
        height = height.checked_add(1).unwrap();
        if hs.len() == 100 || height == act_h {
            let r = fresh_call(&tpm, op::HEADERS, &sealed_with(&blob, hs.concat(), None));
            assert!(r.ok, "headers to {height}: {:?}", r.reasons);
            let next = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
            tpm.increment();
            ops_invariant(&blob, &next, "HEADERS (towards the activation)");
            blob = next;
            hs.clear();
        }
    }
    let best = state_of(&blob).chain.best.unwrap();
    assert!(best.height >= act_h && state_of(&blob).pending.is_some(), "due but not yet activated: no op ran");
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&blob);
    assert!(st.pending.is_none(), "the attested status shows the ACTIVATED policy (status activates a local copy)");
    let activated_digest = st.policy_digest;
    let pre_activation_digest = state_of(&blob).policy_digest();
    assert_ne!(activated_digest, pre_activation_digest);
    let mk = |nonce: u64, policy: [u8; 32]| {
        let mut a = Message::Anchor {
            enclave_id,
            nonce,
            boot_challenge: st.boot_challenge,
            ak_pk: tpm.ak.pk,
            nv_name: tpm.name,
            counter: tpm.counter,
            chain: None,
            seq_seen: 1,
            ops_seen: state_of(&blob).ops,
            expected_policy: policy,
            sig: [0; 64],
        };
        owner.sign(&mut a);
        a
    };
    let r = anchor_call(&tpm, &blob, &mk(7, pre_activation_digest));
    assert!(
        !r.ok && r.reasons == vec!["ARM_POLICY_MISMATCH"],
        "the pre-activation digest is refused once due: {:?}",
        r.reasons
    );
    let r = anchor_call(&tpm, &blob, &mk(7, activated_digest));
    assert!(r.ok, "the activated digest — the owner's own authorized loosening — is accepted: {:?}", r.reasons);
    let after = sealed_of(&r);
    tpm.increment(); // the host increments after persisting the anchored blob (expected = live + 1)
    ops_invariant(&blob, &after, "Anchor (with the activation)");
    assert!(state_of(&after).pending.is_none() && state_of(&after).mandate == looser);

    // --- RESP-r12 (the auditor's optional vector): a due pending-OWNER rotation activated inside the override ---
    // The rotation pends (ops +1); HEADERS past its activation height never activates; the override activates it
    // first (REQ-r10-F02), so its signature must be the ROTATED owner's and its policy the post-rotation digest
    // (`owner_pk` and `pending_owner` are both in the digest).
    let new_owner = p256_key(0xe9);
    let mut rot = Message::RotateOwner { enclave_id, nonce: 8, new_owner_pk: new_owner.pk, sig: [0; 64] };
    owner.sign(&mut rot);
    let r = fresh_call(&tpm, op::APPLY_MESSAGE, &sealed_with(&after, rot.encode(), None));
    assert!(r.ok, "the rotation goes pending: {:?}", r.reasons);
    let pending_rot = sealed_of(&r);
    tpm.increment();
    ops_invariant(&after, &pending_rot, "RotateOwner (pending)");
    let act_h = state_of(&pending_rot).pending_owner.as_ref().expect("pending owner").activation_height;
    let mut hs = Vec::new();
    let mut height = state_of(&pending_rot).chain.best.unwrap().height;
    let mut blob = pending_rot.clone();
    while height < act_h {
        let h = mine(&last_hdr, last_hdr.time.checked_add(10).unwrap(), 900u32.checked_add(height).unwrap());
        hs.push(serialize(&h));
        last_hdr = h;
        height = height.checked_add(1).unwrap();
        if hs.len() == 100 || height == act_h {
            let r = fresh_call(&tpm, op::HEADERS, &sealed_with(&blob, hs.concat(), None));
            assert!(r.ok, "headers to {height}: {:?}", r.reasons);
            let next = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
            tpm.increment();
            ops_invariant(&blob, &next, "HEADERS (towards the rotation's activation)");
            blob = next;
            hs.clear();
        }
    }
    let sb = state_of(&blob);
    assert!(
        sb.chain.best.unwrap().height >= act_h && sb.pending_owner.is_some() && sb.owner_pk == owner.pk,
        "due but not yet rotated: no op ran"
    );
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&blob);
    let rotated_digest = st.policy_digest;
    let pre_rotation_digest = sb.policy_digest();
    assert_ne!(rotated_digest, pre_rotation_digest, "the rotation moves the digest (owner_pk, pending_owner)");
    let anchor_for = |policy: [u8; 32]| Message::Anchor {
        enclave_id,
        nonce: 9,
        boot_challenge: st.boot_challenge,
        ak_pk: tpm.ak.pk,
        nv_name: tpm.name,
        counter: tpm.counter,
        chain: None,
        seq_seen: 1,
        ops_seen: sb.ops,
        expected_policy: policy,
        sig: [0; 64],
    };
    // the OLD owner's signature over the right digest: the rotation activates first, the signature no longer verifies
    let mut a = anchor_for(rotated_digest);
    owner.sign(&mut a);
    let r = anchor_call(&tpm, &blob, &a);
    assert!(
        !r.ok && r.reasons != vec!["ARM_POLICY_MISMATCH"],
        "the old owner's signature is refused once the rotation is due (not a policy mismatch): {:?}",
        r.reasons
    );
    // the NEW owner's signature over the pre-rotation digest: the policy check refuses
    let mut a = anchor_for(pre_rotation_digest);
    new_owner.sign(&mut a);
    let r = anchor_call(&tpm, &blob, &a);
    assert!(
        !r.ok && r.reasons == vec!["ARM_POLICY_MISMATCH"],
        "the pre-rotation digest is refused once due: {:?}",
        r.reasons
    );
    // the NEW owner's signature over the post-rotation digest: accepted, the key rotated inside the override
    let mut a = anchor_for(rotated_digest);
    new_owner.sign(&mut a);
    let r = anchor_call(&tpm, &blob, &a);
    assert!(r.ok, "the rotated owner's override with the post-rotation digest is accepted: {:?}", r.reasons);
    let done = sealed_of(&r);
    ops_invariant(&blob, &done, "Anchor (with the rotation)");
    let sd = state_of(&done);
    assert!(sd.pending_owner.is_none() && sd.owner_pk == new_owner.pk, "the owner key rotated inside the override");
}

/// F-2026-12-02-02 (Critical, the auditor's full re-audit of `ea02248`): the auditor's proof of concept, committed
/// before any fix as the finding's reproducer (it passed: a real signature was released from a TPM-anchor-stripped,
/// proof-less blob after a restart) — INVERTED by the R13 fix (`REQ-r13-reaudit-design-2026-12-02.md` §2). Each
/// of the four rules is hit by the link of the PoC it kills: rule 3 the re-INSTALL (`INSTALL_AFTER_ANCHOR`), rule 4
/// the pre-anchor blob (`TPM_REQUIRED`), rule 2 the superseded blob and the keys-only blob in a load that has worked
/// on the lineage (`STATE_ROLLBACK`); the stated residual (C-R13-1) is pinned at the end: a fresh load that has seen
/// nothing installs the keys-only blob, UNARMED.
#[test]
fn finding_2026_12_02_02_keys_only_reinstall_is_refused_after_the_anchor() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let owner = p256_key(0xc1);
    let recovery = p256_key(0xd2);
    let entropy = [0x44u8; 32];

    // INIT: the enclave returns the one-time keys-only blob (state = None); the host keeps it
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x66; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let keys_only = ir.sealed.clone();
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let enclave_id = signer_core::sha256(&ir.identity_pk);

    // INSTALL the owner-signed mandate on the real lineage
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let mandate = regtest_mandate(ir.fingerprint, &cp);
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: keys_only.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }
            .encode(),
    );
    assert!(r.ok, "install: {:?}", r.reasons);
    let unbound = proto::SealedResponse::decode(&r.payload).unwrap().sealed;

    // headers so a payout can be judged
    let mut hs = Vec::new();
    let mut prev = cp;
    for i in 0..10u32 {
        let h = mine(&prev, prev.time.checked_add(10).unwrap(), 100u32.checked_add(i).unwrap());
        hs.push(serialize(&h));
        prev = h;
    }
    let raw: Vec<u8> = hs.concat();
    let r = call(op::HEADERS, &proto::SealedWith { sealed: unbound.clone(), data: raw.clone(), extra: None }.encode());
    assert!(r.ok, "headers: {:?}", r.reasons);
    let unbound = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;

    // ANCHOR the real blob to the owner's TPM (R9): it now claims the counter bound
    let mut tpm = SoftTpm::new(0xe3, 0x5A, 1000);
    let st = status_of(&unbound);
    let mut anchor = Message::Anchor {
        enclave_id,
        nonce: 1,
        boot_challenge: st.boot_challenge,
        ak_pk: tpm.ak.pk,
        nv_name: tpm.name,
        counter: tpm.counter,
        chain: None,
        seq_seen: st.seq,
        ops_seen: 0,
        expected_policy: st.policy_digest,
        sig: [0; 64],
    };
    owner.sign(&mut anchor);
    let r = anchor_call(&tpm, &unbound, &anchor);
    assert!(r.ok, "anchor: {:?}", r.reasons);
    let bound = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    assert!(status_of(&bound).tpm_bound, "the real blob is TPM-anchored");

    // (A) the protection is live: a proof-less JUDGE on the anchored blob is refused
    let psbt = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900_000, 2_000);
    let bytes = psbt.serialize();
    let r = call(op::JUDGE, &proto::SealedWith { sealed: bound.clone(), data: bytes.clone(), extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "R9 guards the anchored blob: {:?}", r.reasons);

    // (B) the break: a restart; the whole process armed with ONE genuine fresh proof on the real anchored blob
    call(op::TEST_RESET_SESSION, &[]);
    assert!(!status_of(&bound).boot_armed, "a reload starts unarmed");
    let r = fresh_call(&tpm, op::FREEZE, &bound);
    assert!(r.ok, "self-arm via a fresh proof on the real blob: {:?}", r.reasons);

    // R13 rule 3 (INSTALL_AFTER_ANCHOR): no second lineage in a load that has verified a proof of the anchored one —
    // the PoC's re-INSTALL of the retained keys-only blob is refused before the signature is even looked at
    let install = |sealed: &[u8]| {
        call(
            op::INSTALL,
            &proto::SealedWith { sealed: sealed.to_vec(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }
                .encode(),
        )
    };
    let r = install(&keys_only);
    assert!(!r.ok && r.reasons == vec!["INSTALL_AFTER_ANCHOR"], "keys-only re-INSTALL: {:?}", r.reasons);

    // R13 rule 4 (TPM_REQUIRED): the wallet's own pre-anchor blob (tpm = None) is not waved through for having
    // nothing to prove — not for the chain view, not for a judgement
    let r = call(op::HEADERS, &proto::SealedWith { sealed: unbound.clone(), data: raw.clone(), extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "proof-less HEADERS on the unanchored blob: {:?}", r.reasons);
    let r = call(op::JUDGE, &proto::SealedWith { sealed: unbound.clone(), data: bytes.clone(), extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "proof-less JUDGE on the unanchored blob: {:?}", r.reasons);

    // R13 rule 2 (STATE_ROLLBACK, L-01): the FREEZE in (B) sealed a later blob of the anchored lineage and the host
    // kept the old one — its seq is unchanged (no signature) and its counter still matches the TPM (the host never
    // incremented), so R9 and the signing mark both pass; the operation mark refuses it, fresh proof and all
    let r = fresh_call(
        &tpm,
        op::JUDGE,
        &proto::SealedWith { sealed: bound.clone(), data: bytes.clone(), extra: None }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["STATE_ROLLBACK"], "the pre-FREEZE blob: {:?}", r.reasons);

    // a fresh load that worked on the real lineage first: the keys-only blob (ops 0) is behind the operation mark
    call(op::TEST_RESET_SESSION, &[]);
    let r = call(op::FREEZE, &unbound);
    assert!(r.ok, "the unanchored blob in a load that has seen no anchor: {:?}", r.reasons);
    let r = install(&keys_only);
    assert!(
        !r.ok && r.reasons == vec!["STATE_ROLLBACK"],
        "keys-only INSTALL after an op on the lineage: {:?}",
        r.reasons
    );

    // the stated residual (C-R13-1, THREAT-MODEL §5): in a fresh load that has seen nothing, the keys-only blob
    // installs — UNARMED: the reinstalled lineage judges nothing until the owner arms it in person, and the owner's
    // tool refuses on the regressions its record shows (ops, tpm_bound, policy)
    call(op::TEST_RESET_SESSION, &[]);
    let r = install(&keys_only);
    assert!(r.ok, "the residual: {:?}", r.reasons);
    let b0 = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    let st = status_of(&b0);
    assert!(!st.tpm_bound && !st.boot_armed, "reinstalled: unanchored and unarmed — {st:?}");
    let r = call(op::HEADERS, &proto::SealedWith { sealed: b0.clone(), data: raw, extra: None }.encode());
    assert!(r.ok, "the chain view needs no arm: {:?}", r.reasons);
    let b0 = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
    let r = call(op::JUDGE, &proto::SealedWith { sealed: b0, data: bytes, extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["NOT_ARMED"], "no signature leaves the reinstalled lineage: {:?}", r.reasons);
}

/// R14 (C-R13-4; `REQ-r14-genesis-anchor-design-2026-12-03.md` §1.5). Before R14 the INIT blob carried no TPM binding,
/// so a fresh process INSTALLed it with no counter proof however far the real lineage had moved on (the reproducer at
/// `9c64945` asserted that). INVERTED: an INIT naming a TPM proves it, pins the genesis anchor in the envelope and
/// births the state bound; the retained INIT blob in a fresh process is `TPM_REQUIRED` without a proof and
/// `STATE_STALE` with a live one once the lineage has written. The no-TPM path (genesis `None`) keeps today's T1
/// behaviour — the second half pins it.
#[test]
fn finding_r14_keys_only_install_in_a_fresh_process_needs_no_proof() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = p256_key(0xc1);
    let recovery = p256_key(0xd2);
    let entropy = [0x47u8; 32];
    let mut tpm = SoftTpm::new(0xe5, 0x5C, 2000);
    let genesis_id = proto::GenesisId { ak_pk: tpm.ak.pk, nv_name: tpm.name, chain: None };
    let genesis_hdr = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis_hdr, 1_000_000, 1);

    // INIT with a genesis anchor: the proof is required and verified; the card names the anchor and the birth counter
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest {
        network: 3,
        owner_pk: owner.pk,
        recovery_pk: recovery.pk,
        genesis: Some(genesis_id.clone()),
    };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x66; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "INIT naming a TPM without a proof: {:?}", r.reasons);
    let r = fresh_call(&tpm, op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let card = proto::IdentityCard::decode(&ir.card).unwrap();
    assert_eq!(
        card.genesis,
        Some((genesis_id.clone(), 2000)),
        "card v3 names the genesis anchor and the birth counter"
    );
    tpm.increment(); // the host persisted the keys-only blob: 2001
    let keys_only = ir.sealed.clone();
    let st = status_of(&keys_only);
    assert!(st.tpm_bound && st.tpm_expected == 2001, "the keys-only blob is born bound: {st:?}");
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let mandate = regtest_mandate(ir.fingerprint, &cp);
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    let install_in =
        proto::SealedWith { sealed: keys_only.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }.encode();

    // INSTALL is a Fresh op on a genesis envelope: no proof → TPM_REQUIRED; the live counter → born bound
    let r = call(op::INSTALL, &install_in);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "INSTALL without a proof: {:?}", r.reasons);
    let r = fresh_call(&tpm, op::INSTALL, &install_in);
    assert!(r.ok, "install: {:?}", r.reasons);
    tpm.increment(); // 2002
    let lineage = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    let st = status_of(&lineage);
    assert!(st.tpm_bound && st.tpm_expected == 2002 && st.ops == 1, "born bound: {st:?}");
    let r = fresh_call(&tpm, op::FREEZE, &lineage);
    assert!(r.ok, "freeze: {:?}", r.reasons);
    tpm.increment(); // 2003

    // a restart; the host presents the retained INIT blob
    call(op::TEST_RESET_SESSION, &[]);
    let r = call(op::INSTALL, &install_in);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "the INIT blob without a proof: {:?}", r.reasons);
    let r = fresh_call(&tpm, op::INSTALL, &install_in);
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "the INIT blob with a live proof: {:?}", r.reasons);
    // and a proof from another TPM is no proof of this one
    let other = SoftTpm::new(0xe6, 0x5D, 2001);
    let r = fresh_call(&other, op::INSTALL, &install_in);
    assert!(
        !r.ok && r.reasons != vec!["STATE_STALE"] && r.reasons[0].starts_with("TPM_"),
        "another TPM: {:?}",
        r.reasons
    );

    // a malformed identity is refused at INIT, before anything is created
    call(op::TEST_RESET_SESSION, &[]);
    let bad = proto::InitRequest {
        network: 3,
        owner_pk: owner.pk,
        recovery_pk: recovery.pk,
        genesis: Some(proto::GenesisId { ak_pk: [0x04; 65], nv_name: tpm.name, chain: None }),
    };
    let treq_bad = proto::TestInitRequest { init: bad, seed: entropy, identity_sk: [0x66; 32], state: vec![] };
    let r = fresh_call(&tpm, op::TEST_INIT, &treq_bad.encode());
    assert!(!r.ok && r.reasons == vec!["INIT_ANCHOR_INVALID"], "{:?}", r.reasons);

    // the T1 path (no TPM named) is unchanged: the INIT blob installs in a fresh process, unanchored and unarmed
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x66; 32], state: vec![] };
    let ir = proto::InitResponse::decode(&call(op::TEST_INIT, &treq.encode()).payload).unwrap();
    assert_eq!(proto::IdentityCard::decode(&ir.card).unwrap().genesis, None);
    call(op::TEST_RESET_SESSION, &[]);
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: ir.sealed, data: mandate.encode(), extra: Some(m.sig().to_vec()) }.encode(),
    );
    assert!(r.ok, "T1: {:?}", r.reasons);
    let st = status_of(&proto::SealedResponse::decode(&r.payload).unwrap().sealed);
    assert!(!st.tpm_bound && !st.boot_armed, "T1: unanchored and unarmed — {st:?}");
}

/// F-2026-12-02-01 (Critical): before R13 the attested identity card did not bind the recovery key — two INITs with
/// the same seed and identity key but different `recovery_pk` produced byte-identical cards and card signatures, so
/// a host that substituted the recovery key left nothing in the attested material for the owner to compare. INVERTED
/// by the card v2 of R13 (`REQ-r13-reaudit-design-2026-12-02.md` §1): the card names both keys the enclave bound.
#[test]
fn finding_2026_12_02_01_identity_card_binds_the_recovery_key() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = p256_key(0xc1);
    let recovery_real = p256_key(0xd2);
    let recovery_subst = p256_key(0xd3);
    let entropy = [0x45u8; 32];
    let mut cards = Vec::new();
    for rec in [&recovery_real, &recovery_subst] {
        call(op::TEST_RESET_SESSION, &[]);
        let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: rec.pk, genesis: None };
        let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x66; 32], state: vec![] };
        let r = call(op::TEST_INIT, &treq.encode());
        assert!(r.ok, "{:?}", r.reasons);
        let ir = proto::InitResponse::decode(&r.payload).unwrap();
        cards.push((ir.card.clone(), ir.card_sig));
    }
    assert_ne!(cards[0].0, cards[1].0, "R13 card v2: the card bytes bind the recovery key");
    assert_ne!(cards[0].1, cards[1].1, "and so does the card signature");
    for ((card_bytes, _), rec) in cards.iter().zip([&recovery_real, &recovery_subst]) {
        let card = proto::IdentityCard::decode(card_bytes).expect("a v2 card decodes");
        assert_eq!(card.recovery_pk, rec.pk, "the card names the recovery key the enclave bound");
        assert_eq!(card.owner_pk, owner.pk, "and the owner key it bound");
    }
}

/// F-2026-12-02-03 (High): before R13 the PSBT was classified against the opened (pre-activation) mandate while the
/// judge activated the pending one before reading the caps, so a `Trusted{dest}` index resolved against the new
/// list: a pending loosening that reordered the trusted list, activated inside JUDGE, let a payout to the first OLD
/// entry (cap 1 000) be charged against the first NEW entry (cap 200 000) and ACCEPTED. INVERTED by R13 §3: the
/// mandate due at this height is activated before classification, so one list classifies, judges and receipts.
#[test]
fn finding_2026_12_02_03_classified_against_the_activated_mandate() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let owner = p256_key(0xc1);
    let recovery = p256_key(0xd2);
    let entropy = [0x46u8; 32];
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x66; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    // the payout helper pays `foreign`; X is that script with a small cap, Y another script with a large one
    let foreign = wallet(&[0x77; 32], bitcoin::Network::Regtest, 1).spk(&secp, 0, 1);
    let other = wallet(&[0x78; 32], bitcoin::Network::Regtest, 1).spk(&secp, 0, 1);
    let x = |cap: u64| TrustedDest {
        label: "x".into(),
        matcher: Matcher::Address { script_pubkey: foreign.to_bytes() },
        max_per_tx: cap,
        max_per_window: cap,
    };
    let y = |cap: u64| TrustedDest {
        label: "y".into(),
        matcher: Matcher::Address { script_pubkey: other.to_bytes() },
        max_per_tx: cap,
        max_per_window: cap,
    };
    let mut old = regtest_mandate(ir.fingerprint, &cp);
    old.destinations.trusted = vec![x(1_000), y(100_000)];
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: old.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: ir.sealed.clone(), data: old.encode(), extra: Some(m.sig().to_vec()) }.encode(),
    );
    assert!(r.ok, "install: {:?}", r.reasons);
    let mut blob = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    // a loosening that REORDERS the list (Y first, with a raised cap): pending, timelocked
    let mut new = old.clone();
    new.destinations.trusted = vec![y(200_000), x(1_000)];
    let mut m2 = Message::PolicyUpdate { enclave_id, nonce: 1, mandate: new.encode(), sig: [0; 64] };
    owner.sign(&mut m2);
    let r =
        call(op::APPLY_MESSAGE, &proto::SealedWith { sealed: blob.clone(), data: m2.encode(), extra: None }.encode());
    assert!(r.ok, "the loosening goes pending: {:?}", r.reasons);
    blob = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    let act_h = state_of(&blob).pending.as_ref().expect("pending").activation_height;
    // headers past the activation height (HEADERS never activates)
    let mut last = cp;
    let mut height = 100u32;
    let mut hs = Vec::new();
    while height < act_h {
        let h = mine(&last, last.time.checked_add(10).unwrap(), 500u32.checked_add(height).unwrap());
        hs.push(serialize(&h));
        last = h;
        height = height.checked_add(1).unwrap();
        if hs.len() == 100 || height == act_h {
            let r =
                call(op::HEADERS, &proto::SealedWith { sealed: blob.clone(), data: hs.concat(), extra: None }.encode());
            assert!(r.ok, "headers to {height}: {:?}", r.reasons);
            blob = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
            hs.clear();
        }
    }
    let sb = state_of(&blob);
    assert!(sb.pending.is_some() && sb.mandate == old, "due but not yet activated: the opened mandate is the old one");
    // R13 §3: the mandate due at this height is activated BEFORE classification, so the payout of 50 000 to X is
    // charged to X (cap 1 000) wherever X stands in the activated list — refused. Before R13 it was classified
    // against the old list (index 0 = X) and judged against the new one (index 0 = Y, cap 200 000): accepted.
    let psbt = payout_psbt(&secp, &w, 1, 5, 2_000_000, 50_000, 2_000);
    let r = call(op::JUDGE, &proto::SealedWith { sealed: blob.clone(), data: psbt.serialize(), extra: None }.encode());
    assert!(!r.ok && r.reasons.contains(&"CAP_TRUSTED_TX".to_string()), "X's own cap applies: {:?}", r.reasons);
    // within X's cap: accepted, judged and receipted against the ACTIVATED mandate
    let psbt = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900, 2_000);
    let r = call(op::JUDGE, &proto::SealedWith { sealed: blob.clone(), data: psbt.serialize(), extra: None }.encode());
    assert!(r.ok, "within X's cap under the activated list: {:?}", r.reasons);
    let jr = proto::JudgeResponse::decode(&r.payload).unwrap();
    let sc = state_of(&jr.sealed);
    assert!(sc.pending.is_none() && sc.mandate == new, "the pending mandate activated in the call");
    let receipt = signer_core::receipt::Receipt::decode(&jr.receipt).unwrap();
    assert_eq!(receipt.mandate_hash, new.hash(), "the receipt names the mandate that judged");
    assert_eq!(receipt.trusted, vec![("x".to_string(), 900)], "charged to X under the activated list");
}

/// L-06 (R13): the proof slot takes the largest proof the decoder accepts — an attest of `MAX_ATTEST_LEN` (512)
/// bytes with the 64-byte signature and the 4-byte length prefix, 580 bytes. Before R13 the slot was 576 bytes: an
/// attest of 509–512 bytes decoded but was refused at the deposit (`TPM_NONCE`), a size-dependent refusal no vector
/// covered. The deposit only — such a proof fails verification at the next proof-gated call like any other garbage.
#[test]
fn tpm_proof_deposit_takes_the_largest_decodable_proof_l06() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for len in [508usize, 509, 511, 512] {
        call(op::TEST_RESET_SESSION, &[]);
        assert!(call(op::TPM_NONCE, &[]).ok);
        let r = call(op::TPM_PROOF, &proto::TpmProof { attest: vec![0xA5; len], sig: [1; 64], chain: None }.encode());
        assert!(r.ok, "an attest of {len} bytes is deposited: {:?}", r.reasons);
    }
    call(op::TEST_RESET_SESSION, &[]);
    assert!(call(op::TPM_NONCE, &[]).ok);
    let r = call(op::TPM_PROOF, &proto::TpmProof { attest: vec![0xA5; 513], sig: [1; 64], chain: None }.encode());
    assert!(!r.ok && r.reasons == vec!["TPM_PARSE"], "above the decoder's bound: {:?}", r.reasons);
    call(op::TEST_RESET_SESSION, &[]);
}

/// The re-audit of 2026-12-06, F1 (reproducer before the fix, REQ-r17): SIGN re-checked the session and the rollback
/// counters, and none of the liveness gates JUDGE refuses on. A transaction judged before the owner's FREEZE was
/// signed after it; the same held for the deep-reorg freeze. The property: SIGN signs only in a state in which JUDGE
/// would not refuse for liveness.
#[test]
fn reaudit_1206_f1_sign_refuses_what_judge_refuses_for_liveness() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let owner = p256_key(0xc1);
    let recovery = p256_key(0xd2);
    let entropy = [0x47u8; 32];
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x67; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let foreign = wallet(&[0x77; 32], bitcoin::Network::Regtest, 1).spk(&secp, 0, 1);
    let mut mandate = regtest_mandate(ir.fingerprint, &cp);
    mandate.limits.max_reorg = 2;
    mandate.destinations.trusted = vec![TrustedDest {
        label: "x".into(),
        matcher: Matcher::Address { script_pubkey: foreign.to_bytes() },
        max_per_tx: 100_000,
        max_per_window: 100_000,
    }];
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: ir.sealed.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }
            .encode(),
    );
    assert!(r.ok, "install: {:?}", r.reasons);
    let mut blob = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    // five headers, so that a fork from the first is deeper than max_reorg = 2
    let mut main = Vec::new();
    let mut last = cp;
    for i in 0..5u32 {
        let h = mine(&last, last.time.checked_add(10).unwrap(), 100u32.checked_add(i).unwrap());
        main.push(h);
        last = h;
    }
    let raw: Vec<u8> = main.iter().flat_map(serialize).collect();
    let r = call(op::HEADERS, &proto::SealedWith { sealed: blob.clone(), data: raw, extra: None }.encode());
    assert!(r.ok, "headers: {:?}", r.reasons);
    blob = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;

    let psbt = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900, 2_000).serialize();
    let r = call(op::JUDGE, &proto::SealedWith { sealed: blob.clone(), data: psbt.clone(), extra: None }.encode());
    assert!(r.ok, "judge: {:?}", r.reasons);
    let judged = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
    let sign = |sealed: &[u8]| {
        call(op::SIGN, &proto::SealedWith { sealed: sealed.to_vec(), data: psbt.clone(), extra: None }.encode())
    };

    // the control: the judged blob, untouched, signs
    let r = sign(&judged);
    assert!(r.ok, "JUDGE then SIGN on the same blob: {:?}", r.reasons);

    // REQ-r17 §6: a third request field is refused by SIGN, HEADERS and APPLY, not ignored
    let third = Some(vec![1u8, 2, 3]);
    let r = call(
        op::SIGN,
        &proto::SealedWith { sealed: judged.clone(), data: psbt.clone(), extra: third.clone() }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["PSBT_PARSE".to_string()], "SIGN with a third field: {:?}", r.reasons);
    let one_more = mine(&main[4], main[4].time.checked_add(10).unwrap(), 300);
    let r = call(
        op::HEADERS,
        &proto::SealedWith { sealed: judged.clone(), data: serialize(&one_more), extra: third.clone() }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["HEADER_INVALID".to_string()], "HEADERS with a third field: {:?}", r.reasons);
    let mut un = Message::Unfreeze { enclave_id, nonce: 1, sig: [0; 64] };
    owner.sign(&mut un);
    let r = call(
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: judged.clone(), data: un.encode(), extra: third }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["POLICY_INVALID".to_string()], "APPLY with a third field: {:?}", r.reasons);

    // REQ-r17 §6: a batch that changes nothing returns no blob — a fork with no more work (accepted 0, the sealed
    // field empty), and a refused batch (no payload at all)
    let side = mine(&main[3], main[3].time.checked_add(10).unwrap(), 400); // height of main[4]: equal work
    let r =
        call(op::HEADERS, &proto::SealedWith { sealed: judged.clone(), data: serialize(&side), extra: None }.encode());
    assert!(r.ok, "a fork with equal work: {:?}", r.reasons);
    let hr = proto::HeadersResponse::decode(&r.payload).unwrap();
    assert!(hr.sealed.is_empty() && hr.accepted == 0, "nothing changed, nothing sealed");
    let mut odd = mine(&main[4], main[4].time.checked_add(10).unwrap(), 500);
    odd.bits = CompactTarget::from_consensus(0x1d00_ffff);
    let r =
        call(op::HEADERS, &proto::SealedWith { sealed: judged.clone(), data: serialize(&odd), extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["HEADER_INVALID".to_string()] && r.payload.is_empty(), "{:?}", r.reasons);

    // the deep-reorg freeze after the judgement: a fork from main[0] with more work (HEADERS does not advance the
    // operation count, so the session's counters do not tell the two blobs apart)
    let mut fork = Vec::new();
    let mut last = main[0];
    for i in 0..6u32 {
        let h = mine(&last, last.time.checked_add(10).unwrap(), 900u32.checked_add(i).unwrap());
        fork.push(h);
        last = h;
    }
    let raw: Vec<u8> = fork.iter().flat_map(serialize).collect();
    let r = call(op::HEADERS, &proto::SealedWith { sealed: judged.clone(), data: raw, extra: None }.encode());
    assert!(!r.ok && r.reasons == vec!["CHAIN_REORG".to_string()], "the deep fork freezes: {:?}", r.reasons);
    let chain_frozen = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
    assert!(state_of(&chain_frozen).chain.frozen);
    let r = sign(&chain_frozen);
    assert!(
        !r.ok && r.reasons == vec!["CHAIN_REORG".to_string()],
        "SIGN on a frozen chain: ok={} {:?}",
        r.ok,
        r.reasons
    );

    // the owner's FREEZE after the judgement
    let r = call(op::FREEZE, &judged);
    assert!(r.ok, "freeze: {:?}", r.reasons);
    let frozen = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    assert!(state_of(&frozen).frozen);
    let r = sign(&frozen);
    assert!(!r.ok && r.reasons == vec!["FROZEN".to_string()], "SIGN after FREEZE: ok={} {:?}", r.ok, r.reasons);
}

/// The co-author's review of REQ-r17 (pull request #50, 2026-12-06), the sixth gate of F1: a judgement must not
/// survive a change of policy. `last_judged` was written by JUDGE and cleared by nothing, `seq` does not move on
/// APPLY, and SIGN classifies without checking a cap — so a payment judged under one policy was signed under another:
/// after the owner's tightening, and after a pending change matured inside SIGN's own `activate_pending`.
#[test]
fn reaudit_1206_f1_a_judgement_does_not_survive_a_change_of_policy() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let owner = p256_key(0xc3);
    let recovery = p256_key(0xd4);
    let entropy = [0x48u8; 32];
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let foreign = wallet(&[0x77; 32], bitcoin::Network::Regtest, 1).spk(&secp, 0, 1);
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    // a fresh enclave with `mandate` installed: (blob, enclave_id)
    let install = |edit: &dyn Fn(&mut Mandate)| {
        call(op::TEST_RESET_SESSION, &[]);
        let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
        let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x68; 32], state: vec![] };
        let r = call(op::TEST_INIT, &treq.encode());
        assert!(r.ok, "{:?}", r.reasons);
        let ir = proto::InitResponse::decode(&r.payload).unwrap();
        let enclave_id = signer_core::sha256(&ir.identity_pk);
        let mut mandate = regtest_mandate(ir.fingerprint, &cp);
        edit(&mut mandate);
        let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
        owner.sign(&mut m);
        let r = call(
            op::INSTALL,
            &proto::SealedWith { sealed: ir.sealed.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }
                .encode(),
        );
        assert!(r.ok, "install: {:?}", r.reasons);
        (proto::SealedResponse::decode(&r.payload).unwrap().sealed, enclave_id, mandate)
    };
    let apply = |sealed: &[u8], enclave_id: [u8; 32], new: &Mandate| {
        let mut m = Message::PolicyUpdate { enclave_id, nonce: 1, mandate: new.encode(), sig: [0; 64] };
        owner.sign(&mut m);
        let r = call(
            op::APPLY_MESSAGE,
            &proto::SealedWith { sealed: sealed.to_vec(), data: m.encode(), extra: None }.encode(),
        );
        assert!(r.ok, "apply: {:?}", r.reasons);
        proto::SealedResponse::decode(&r.payload).unwrap().sealed
    };
    let judge = |sealed: &[u8], psbt: &[u8]| {
        call(op::JUDGE, &proto::SealedWith { sealed: sealed.to_vec(), data: psbt.to_vec(), extra: None }.encode())
    };
    let sign = |sealed: &[u8], psbt: &[u8]| {
        call(op::SIGN, &proto::SealedWith { sealed: sealed.to_vec(), data: psbt.to_vec(), extra: None }.encode())
    };

    // 1. the owner's tightening between JUDGE and SIGN: 5 000 sat judged under an unlisted cap of 10 000, the cap
    //    lowered to 1 000 at once — the judgement is gone, and a new JUDGE refuses the payment by the new cap
    let (blob, enclave_id, installed) = install(&|m| m.destinations.unlisted.max_per_tx = 10_000);
    let psbt = payout_psbt(&secp, &w, 1, 5, 2_000_000, 5_000, 2_000).serialize();
    let r = judge(&blob, &psbt);
    assert!(r.ok, "judge: {:?}", r.reasons);
    let judged = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
    let mut tight = installed.clone();
    tight.destinations.unlisted.max_per_tx = 1_000;
    let tightened = apply(&judged, enclave_id, &tight);
    assert_eq!(state_of(&tightened).mandate.destinations.unlisted.max_per_tx, 1_000, "the tightening is in force");
    let r = sign(&tightened, &psbt);
    assert!(!r.ok, "SIGN after the owner's tightening signed a payment judged under the old cap");
    assert_eq!(r.reasons, vec!["PSBT_PARSE".to_string()], "as for a blob that judged nothing");
    let r = judge(&tightened, &psbt);
    assert!(!r.ok && r.reasons.iter().any(|x| x.starts_with("CAP_UNLISTED_TX")), "{:?}", r.reasons);

    // 2. a pending change that matures between JUDGE and SIGN: 900 sat judged under the trusted entry "x"; the
    //    removal of "x" (pending since before the judgement) matures with three headers; in the mandate then in force
    //    the address is unlisted, whose cap of 500 refuses the payment — SIGN must not sign it on the old judgement
    let (blob, enclave_id, installed) = install(&|m| {
        m.timelock_blocks = 2;
        m.destinations.unlisted.max_per_tx = 500;
        m.destinations.trusted = vec![TrustedDest {
            label: "x".into(),
            matcher: Matcher::Address { script_pubkey: foreign.to_bytes() },
            max_per_tx: 100_000,
            max_per_window: 100_000,
        }];
    });
    let mut removal = installed.clone();
    removal.destinations.trusted.clear();
    let pending = apply(&blob, enclave_id, &removal);
    let act_h = state_of(&pending).pending.as_ref().expect("the removal waits").activation_height;
    let psbt = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900, 2_000).serialize();
    let r = judge(&pending, &psbt);
    assert!(r.ok, "judge under the installed entry: {:?}", r.reasons);
    let judged = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
    let (mut last, mut height, mut raw) = (cp, 100u32, Vec::new());
    while height < act_h {
        let h = mine(&last, last.time.checked_add(10).unwrap(), 700u32.checked_add(height).unwrap());
        raw.extend(serialize(&h));
        last = h;
        height = height.checked_add(1).unwrap();
    }
    let r = call(op::HEADERS, &proto::SealedWith { sealed: judged.clone(), data: raw, extra: None }.encode());
    assert!(r.ok, "headers: {:?}", r.reasons);
    let matured = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
    let r = sign(&matured, &psbt);
    assert!(!r.ok, "SIGN signed on a judgement made under a mandate that is no longer the one in force");
    assert_eq!(r.reasons, vec!["PSBT_PARSE".to_string()]);
    let r = judge(&matured, &psbt);
    assert!(!r.ok && r.reasons.iter().any(|x| x.starts_with("CAP_UNLISTED_TX")), "{:?}", r.reasons);
    // the control: before the headers, the same judged blob signs
    let r = sign(&judged, &psbt);
    assert!(r.ok, "JUDGE then SIGN with nothing between: {:?}", r.reasons);
}

/// Issue #63 (the co-author's review of `main` `e644d60`, 2026-12-09; rated HIGH by the auditor): on a TPM-bound
/// wallet the per-window cap is not enforced against the host. The counter proof certifies a VALUE, and every child
/// sealed from one parent expects the same value, parent + 1. So the host judges k payouts from ONE parent blob —
/// a restart between each, the counter untouched, so the parent stays the fresh blob and its proof arms every load
/// with no owner — increments ONCE, and signs all k. No rollback, no substituted TPM.
///
/// This test RECORDS THE DEFECT: it passes while the defect is present. The fix (a design request to the auditor)
/// turns the marked assertions around: of the siblings exactly one may sign, the others `STATE_STALE`.
/// **After REQ-r18 (the fix of #63):** this wallet is bound by an `Anchor` to the counter ALONE — the binding
/// without a chain index, which exists only as the owner's stated choice (REQ-r18a §3b). For that binding the
/// sequence below still holds, and this test keeps recording it: the counter stops a rollback, not a fan-out. The
/// turn-around the comments below announce is `r18_of_eight_siblings_one_signs`, on a wallet born with a chain:
/// one sibling signs, seven are `STATE_STALE`.
#[test]
fn finding_issue_63_fan_out_from_one_blob_at_one_counter_value() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let owner = p256_key(0xc1);
    let recovery = p256_key(0xd2);
    let entropy = [0x49u8; 32];

    // --- a wallet with the tests' mandate (unlisted: 1,000,000 sat per transaction, 5,000,000 per window),
    //     ten headers, anchored to the owner's TPM ---
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x66; 32], state: vec![] };
    let r = call(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "{:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let mandate = regtest_mandate(ir.fingerprint, &cp);
    assert_eq!(mandate.destinations.unlisted.max_per_window, 5_000_000, "the cap this test is about");
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    let r = call(
        op::INSTALL,
        &proto::SealedWith { sealed: ir.sealed.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }
            .encode(),
    );
    assert!(r.ok, "install: {:?}", r.reasons);
    let unbound = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    let mut hs = Vec::new();
    let mut prev = cp;
    for i in 0..10u32 {
        let h = mine(&prev, prev.time.checked_add(10).unwrap(), 100u32.checked_add(i).unwrap());
        hs.push(serialize(&h));
        prev = h;
    }
    let r = call(op::HEADERS, &proto::SealedWith { sealed: unbound, data: hs.concat(), extra: None }.encode());
    assert!(r.ok, "headers: {:?}", r.reasons);
    let unbound = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
    let mut tpm = SoftTpm::new(0xe6, 0x5D, 3000);
    let st = status_of(&unbound);
    let mut anchor = Message::Anchor {
        enclave_id,
        nonce: 1,
        boot_challenge: st.boot_challenge,
        ak_pk: tpm.ak.pk,
        nv_name: tpm.name,
        counter: tpm.counter,
        chain: None,
        seq_seen: st.seq,
        ops_seen: 0,
        expected_policy: st.policy_digest,
        sig: [0; 64],
    };
    owner.sign(&mut anchor);
    let r = anchor_call(&tpm, &unbound, &anchor);
    assert!(r.ok, "anchor: {:?}", r.reasons);
    let parent = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.increment();
    let st = status_of(&parent);
    assert!(st.tpm_bound && st.tpm_expected == 3001, "the parent is TPM-anchored and expects the live counter: {st:?}");

    // eight payouts of 900,000 sat (902,000 with the fee), each from its own coin: every one is under the
    // per-transaction cap, and the window has room for five
    let payout =
        |i: u32| payout_psbt(&secp, &w, 1, 5u32.checked_add(i).unwrap(), 2_000_000, 900_000, 2_000).serialize();
    let with = |sealed: &[u8], data: &[u8]| {
        proto::SealedWith { sealed: sealed.to_vec(), data: data.to_vec(), extra: None }.encode()
    };

    // --- the control: the honest order (judge, increment, sign) on a TPM at the same value. The cap holds. ---
    {
        let mut honest = SoftTpm::new(0xe6, 0x5D, 3001); // the same key and index, its own timeline
        call(op::TEST_RESET_SESSION, &[]);
        let mut blob = parent.clone();
        let mut signed = 0u32;
        for i in 0..8u32 {
            let r = fresh_call(&honest, op::JUDGE, &with(&blob, &payout(i)));
            if !r.ok {
                assert_eq!(r.reasons, vec!["CAP_UNLISTED_WINDOW"], "the honest order stops at the window cap");
                break;
            }
            blob = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
            honest.increment();
            let r = fresh_call(&honest, op::SIGN, &with(&blob, &payout(i)));
            assert!(r.ok, "honest sign {i}: {:?}", r.reasons);
            signed = signed.checked_add(1).unwrap();
        }
        assert_eq!(signed, 5, "five payouts of 902,000 sat fit a 5,000,000-sat window, the sixth does not");
    }

    // --- the fan-out: eight judgements from the SAME parent, a restart between each, the counter untouched ---
    let mut children = Vec::new();
    for i in 0..8u32 {
        call(op::TEST_RESET_SESSION, &[]); // a restart: the volatile marks are gone, nothing else changed
        let r = fresh_call(&tpm, op::JUDGE, &with(&parent, &payout(i)));
        // THE DEFECT: the parent is accepted as fresh every time, with no owner (the fix: still true for each —
        // the judgement itself is harmless; what must change is how many of the children can ever sign)
        assert!(r.ok, "judgement {i} from the same parent: {:?}", r.reasons);
        let child = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
        assert_eq!(status_of(&child).tpm_expected, 3002, "every sibling expects the same next counter value");
        children.push(child);
    }
    assert_eq!(tpm.counter, 3001, "the counter has not moved through eight judgements");

    // --- ONE increment, then sign every sibling ---
    tpm.increment();
    let mut txids = std::collections::BTreeSet::new();
    let mut outflow = 0u64;
    for (i, child) in children.iter().enumerate() {
        call(op::TEST_RESET_SESSION, &[]);
        let r = fresh_call(&tpm, op::SIGN, &with(child, &payout(u32::try_from(i).unwrap())));
        // THE DEFECT (the fix turns this around: one sibling signs, seven are STATE_STALE)
        assert!(r.ok, "sibling {i} signs after the single increment: {:?}", r.reasons);
        let sr = proto::SignResponse::decode(&r.payload).unwrap();
        let signed = Psbt::deserialize(&sr.psbt).unwrap();
        assert_eq!(signed.inputs[0].partial_sigs.len(), 1, "sibling {i} carries the enclave's signature");
        txids.insert(signed.unsigned_tx.compute_txid());
        let receipt = Receipt::decode(&sr.receipt).unwrap();
        assert_eq!(
            receipt.seq, 1,
            "every sibling is the wallet's 'first' payout: the same sequence number eight times"
        );
        outflow = outflow.checked_add(receipt.net_outflow).unwrap();
    }
    // THE DEFECT, in numbers (the fix: one transaction, 902,000 sat)
    assert_eq!(txids.len(), 8, "eight distinct transactions signed");
    assert_eq!(outflow, 7_216_000, "7,216,000 sat left a window whose cap is 5,000,000");
    assert_eq!(tpm.counter, 3002, "for one increment of the hardware counter");
}

// ---------------------------------------------------------------------------------------------------------------
// REQ-r18 / REQ-r18a (issue #63): the chain index. The break-tests of REQ-r18 §5 and REQ-r18a §6 on a software
// model of the TPM (the same tests run on a real index through `signerd`'s `tss` transport).

/// The chain index as a TPM holds it: extend type, written only under `PolicySigned(K)`. Sessions belong to the
/// TPM, not to the index, so they survive `recreate` — which is why an unspent authorisation does too.
struct Chain {
    handle: u32,
    policy: Option<[u8; 32]>,
    value: Option<[u8; 32]>,
    sessions: Vec<[u8; 32]>,
    drawn: u64,
}

impl Chain {
    fn new(handle: u32) -> Self {
        Chain { handle, policy: None, value: None, sessions: Vec::new(), drawn: 0 }
    }
    /// `TPM2_NV_DefineSpace` (owner authorisation: root can do this with any policy).
    fn define(&mut self, k_pk: &[u8; 65]) {
        use signer_core::tpm_chain::{key_name, policy_signed_digest};
        self.policy = Some(policy_signed_digest(&key_name(k_pk)));
        self.value = None;
    }
    /// `TPM2_NV_UndefineSpace` + `TPM2_NV_DefineSpace` under the same policy.
    fn recreate(&mut self) {
        self.value = None;
    }
    fn name(&self) -> [u8; 34] {
        signer_core::tpm_chain::chain_name(self.handle, &self.policy.expect("defined"), self.value.is_some())
    }
    /// `TPM2_StartAuthSession`: a fresh nonceTPM.
    fn session(&mut self) -> [u8; 32] {
        self.drawn = self.drawn.checked_add(1).unwrap();
        let mut seed = [0x5E; 40];
        seed[32..].copy_from_slice(&self.drawn.to_le_bytes());
        let n = signer_core::sha256(&seed);
        self.sessions.push(n);
        n
    }
    /// `TPM2_PolicySigned` + `TPM2_NV_Extend` in the session with this nonce. The session is consumed by a command
    /// that succeeds; a refused one leaves it as it was (a TPM renews the nonce only on success), so root keeps
    /// whatever a TPM would let it keep.
    fn extend(&mut self, nonce: &[u8; 32], auth: &proto::ChainAuth) -> bool {
        use signer_core::tpm_chain::{child_value, key_name, nv_extend_cphash, policy_signed_digest};
        let Some(at) = self.sessions.iter().position(|n| n == nonce) else { return false };
        if self.policy != Some(policy_signed_digest(&key_name(&auth.k_pk))) {
            return false;
        }
        let mut m = [0u8; 68];
        m[..32].copy_from_slice(nonce);
        m[36..].copy_from_slice(&nv_extend_cphash(&self.name(), &auth.r));
        if !signer_core::update::verify_p256(&auth.k_pk, &signer_core::sha256(&m), &auth.sig) {
            return false;
        }
        self.sessions.swap_remove(at);
        self.value = Some(child_value(&self.value.unwrap_or([0; 32]), &auth.r));
        true
    }
}

/// A TPM with both objects: the counter and the chain.
struct Tpm2 {
    soft: SoftTpm,
    chain: Chain,
}

impl Tpm2 {
    /// One deposit: the counter's attestation and, when the index is written, the chain's — over the one nonce.
    fn certify(&self, nonce: &[u8; 32]) -> proto::TpmProof {
        let mut p = self.soft.certify(nonce);
        if let Some(v) = self.chain.value {
            let attest = signer_core::tpm_attest::build_nv_attest_bytes(&[0u8; 34], nonce, &self.chain.name(), &v);
            let sig: p256::ecdsa::Signature = self.soft.ak.sk.sign_prehash(&signer_core::sha256(&attest)).unwrap();
            let sig = sig.normalize_s();
            p.chain = Some((attest, sig.to_bytes().into()));
        }
        p
    }
    /// A proof-gated call that does not seal (SIGN): nonce → certify → deposit → call.
    fn fresh(&self, op_code: u32, input: &[u8]) -> Response {
        let nonce: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
        assert!(call(op::TPM_PROOF, &self.certify(&nonce).encode()).ok);
        call(op_code, input)
    }
    /// A sealing call, the host's first half: open a policy session, hand its nonce in, then the proof-gated call.
    /// Returns the response and the session nonce; nothing is applied to the TPM.
    fn sealing(&mut self, op_code: u32, input: &[u8]) -> (Response, [u8; 32]) {
        let s = self.chain.session();
        assert!(call(op::CHAIN_NONCE, &s).ok);
        (self.fresh(op_code, input), s)
    }
    /// The host's second half, in the honest order: take the authorisation, extend, increment.
    fn apply(&mut self, session: &[u8; 32]) -> proto::ChainAuth {
        let r = call(op::CHAIN_AUTH, &[]);
        assert!(r.ok, "an authorisation is waiting: {:?}", r.reasons);
        let auth = proto::ChainAuth::decode(&r.payload).unwrap();
        assert!(self.chain.extend(session, &auth), "the TPM accepts the enclave's authorisation");
        self.soft.increment();
        auth
    }
}

/// A wallet born bound to a counter and a chain, with the tests' mandate installed and ten headers: the blob, the
/// TPM, the keys-only blob and the owner's install message (both of which the host keeps).
#[allow(clippy::type_complexity)]
fn born_with_chain(
    entropy: [u8; 32],
    owner: &P256Key,
    recovery: &P256Key,
    counter: u64,
) -> (Vec<u8>, Tpm2, Vec<u8>, Vec<u8>, proto::InitResponse) {
    call(op::TEST_RESET_SESSION, &[]);
    let mut tpm = Tpm2 { soft: SoftTpm::new(0xe9, 0x5E, counter), chain: Chain::new(0x0180_0263) };
    let genesis_id = proto::GenesisId { ak_pk: tpm.soft.ak.pk, nv_name: tpm.soft.name, chain: Some(tpm.chain.handle) };
    let init =
        proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: Some(genesis_id) };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x66; 32], state: vec![] };
    // INIT: the index does not exist yet (its policy names K); the deposit carries the counter alone
    let (r, s0) = tpm.sealing(op::TEST_INIT, &treq.encode());
    assert!(r.ok, "init: {:?}", r.reasons);
    let ir = proto::InitResponse::decode(&r.payload).unwrap();
    let card = proto::IdentityCard::decode(&ir.card).unwrap();
    let (k_pk, v0) = card.chain_birth.expect("the card names K and the chain's birth value");
    assert_eq!(card.genesis.as_ref().unwrap().0.chain, Some(tpm.chain.handle), "and the handle");
    // the host: persist, define the index from K, spend the first authorisation, increment
    tpm.chain.define(&k_pk);
    let first = tpm.apply(&s0);
    assert_eq!(first.k_pk, k_pk);
    assert_eq!(tpm.chain.value, Some(v0), "the index stands at the birth value the card names");
    let st = status_of(&ir.sealed);
    assert_eq!(st.tpm_chain, Some((tpm.chain.handle, v0)), "the keys-only blob expects it");

    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis, 1_000_000, 1);
    let mandate = regtest_mandate(ir.fingerprint, &cp);
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
    owner.sign(&mut m);
    let install =
        proto::SealedWith { sealed: ir.sealed.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) }.encode();
    let (r, s) = tpm.sealing(op::INSTALL, &install);
    assert!(r.ok, "install: {:?}", r.reasons);
    let mut blob = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    tpm.apply(&s);
    let mut hs = Vec::new();
    let mut prev = cp;
    for i in 0..10u32 {
        let h = mine(&prev, prev.time.checked_add(10).unwrap(), 100u32.checked_add(i).unwrap());
        hs.push(serialize(&h));
        prev = h;
    }
    let (r, s) = tpm.sealing(op::HEADERS, &proto::SealedWith { sealed: blob, data: hs.concat(), extra: None }.encode());
    assert!(r.ok, "headers: {:?}", r.reasons);
    blob = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
    tpm.apply(&s);
    (blob, tpm, ir.sealed.clone(), install, ir)
}

/// REQ-r18 §5 break-tests 1 and 2, and the turn-around of the reproducer of #63 for a wallet with a chain: eight
/// judgements from one parent across restarts, their eight authorisations alive — **exactly one ever signs**, the
/// other seven are `STATE_STALE`; and a withheld extend gives no signature at all.
#[test]
fn r18_of_eight_siblings_one_signs() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let (owner, recovery, entropy) = (p256_key(0xc1), p256_key(0xd2), [0x4Au8; 32]);
    let (parent, mut tpm, _, _, _) = born_with_chain(entropy, &owner, &recovery, 3000);
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let payout =
        |i: u32| payout_psbt(&secp, &w, 1, 5u32.checked_add(i).unwrap(), 2_000_000, 900_000, 2_000).serialize();
    let with = |sealed: &[u8], data: &[u8]| {
        proto::SealedWith { sealed: sealed.to_vec(), data: data.to_vec(), extra: None }.encode()
    };

    // eight judgements from the SAME parent, a restart between each; every authorisation is taken and kept alive
    let mut children = Vec::new();
    for i in 0..8u32 {
        call(op::TEST_RESET_SESSION, &[]);
        let (r, s) = tpm.sealing(op::JUDGE, &with(&parent, &payout(i)));
        assert!(r.ok, "judgement {i} from the same parent (harmless by itself): {:?}", r.reasons);
        let child = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
        let auth = proto::ChainAuth::decode(&call(op::CHAIN_AUTH, &[]).payload).unwrap();
        children.push((child, s, auth));
    }
    let expectations: std::collections::BTreeSet<_> =
        children.iter().map(|(c, _, _)| status_of(c).tpm_chain.unwrap().1).collect();
    assert_eq!(expectations.len(), 8, "one seal, one r: the eight siblings expect eight different chain values");

    // break-test 2 — a withheld extend: the counter alone moved, no sibling opens
    tpm.soft.increment();
    for (i, (child, _, _)) in children.iter().enumerate() {
        call(op::TEST_RESET_SESSION, &[]);
        let r = tpm.fresh(op::SIGN, &with(child, &payout(u32::try_from(i).unwrap())));
        assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "no extend, no signature ({i}): {:?}", r.reasons);
    }

    // break-test 1 — root spends sibling 3's authorisation: that sibling, and no other, opens and signs
    assert!(tpm.chain.extend(&children[3].1.clone(), &children[3].2.clone()));
    let mut signed = Vec::new();
    let try_all = |tpm: &Tpm2, signed: &mut Vec<usize>| {
        for (i, (child, _, _)) in children.iter().enumerate() {
            call(op::TEST_RESET_SESSION, &[]);
            let r = tpm.fresh(op::SIGN, &with(child, &payout(u32::try_from(i).unwrap())));
            if r.ok {
                signed.push(i);
            } else {
                assert_eq!(r.reasons, vec!["STATE_STALE"], "sibling {i}: {:?}", r.reasons);
            }
        }
    };
    try_all(&tpm, &mut signed);
    assert_eq!(signed, vec![3], "exactly one of the eight siblings signs");
    // root then spends the seven authorisations it still holds, one by one, trying every sibling after each: the
    // TPM takes them — they are K's, over live sessions — and each lands on a value no blob expects
    for i in [0usize, 1, 2, 4, 5, 6, 7] {
        assert!(tpm.chain.extend(&children[i].1.clone(), &children[i].2.clone()), "a live authorisation is accepted");
        let mut more = Vec::new();
        try_all(&tpm, &mut more);
        assert!(more.is_empty(), "after spending sibling {i}'s authorisation nothing signs: {more:?}");
    }

    // replaying the spent authorisations, in new sessions, moves nothing
    let at = tpm.chain.value;
    for (_, _, auth) in &children {
        let s = tpm.chain.session();
        assert!(!tpm.chain.extend(&s, auth), "a spent authorisation names a dead session");
    }
    assert_eq!(tpm.chain.value, at);
}

/// REQ-r18 §5 break-tests 3 and 4, REQ-r18a §6 break-tests 6–9 and the amended 7 (§3b): the index deleted and
/// re-created opens nothing and can never be written again; no call but `INIT` signs over the unwritten Name; the
/// kept keys-only blob does not install again; an `Anchor` neither starts a chain nor drops one; a session nonce of
/// another length signs nothing; the two attestations come in one deposit.
#[test]
fn r18_recreated_index_and_the_single_first_extend() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let (owner, recovery, entropy) = (p256_key(0xc1), p256_key(0xd2), [0x4Bu8; 32]);
    let (blob, mut tpm, keys_only, install, ir) = born_with_chain(entropy, &owner, &recovery, 7000);
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let payout = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900_000, 2_000).serialize();
    let with = |sealed: &[u8], data: &[u8]| {
        proto::SealedWith { sealed: sealed.to_vec(), data: data.to_vec(), extra: None }.encode()
    };

    // break-test 9 (RESP-r18 c3): a session nonce of any length but 32 is refused at the deposit, and a seal without
    // one signs nothing and seals nothing
    for len in [0usize, 16, 31, 33, 64] {
        let r = call(op::CHAIN_NONCE, &vec![0xAB; len]);
        assert!(!r.ok && r.reasons == vec!["TPM_NONCE"], "a {len}-byte session nonce: {:?}", r.reasons);
    }
    let r = tpm.fresh(op::JUDGE, &with(&blob, &payout));
    assert!(!r.ok && r.reasons == vec!["TPM_NONCE"], "no session nonce, no seal: {:?}", r.reasons);
    let r = call(op::CHAIN_AUTH, &[]);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "and no authorisation to take: {:?}", r.reasons);

    // RESP-r18 c6: the chain's attestation rides in the same deposit — without it the state does not open; with
    // one for another value, or for the unwritten Name, it does not open
    let s = tpm.chain.session();
    assert!(call(op::CHAIN_NONCE, &s).ok);
    let nonce: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
    assert!(call(op::TPM_PROOF, &tpm.soft.certify(&nonce).encode()).ok);
    let r = call(op::JUDGE, &with(&blob, &payout));
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "the counter's attestation alone: {:?}", r.reasons);
    let ak_sign = |attest: &[u8]| -> [u8; 64] {
        let s: p256::ecdsa::Signature = tpm.soft.ak.sk.sign_prehash(&signer_core::sha256(attest)).unwrap();
        s.normalize_s().to_bytes().into()
    };
    let k_policy = tpm.chain.policy.unwrap();
    let live = tpm.chain.value.unwrap();
    for (name, value, reason) in [
        (signer_core::tpm_chain::chain_name(tpm.chain.handle, &k_policy, true), [0x77u8; 32], "STATE_STALE"),
        (signer_core::tpm_chain::chain_name(tpm.chain.handle, &k_policy, false), live, "TPM_INDEX"),
    ] {
        let nonce: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
        let mut p = tpm.soft.certify(&nonce);
        let attest = signer_core::tpm_attest::build_nv_attest_bytes(&[0u8; 34], &nonce, &name, &value);
        p.chain = Some((attest.clone(), ak_sign(&attest)));
        assert!(call(op::CHAIN_NONCE, &tpm.chain.session()).ok && call(op::TPM_PROOF, &p.encode()).ok);
        let r = call(op::JUDGE, &with(&blob, &payout));
        assert!(!r.ok && r.reasons == vec![reason], "a chain attestation that is not this blob's: {:?}", r.reasons);
    }
    // a refused call leaves no session nonce behind for a later seal
    let nonce: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
    assert!(call(op::TPM_PROOF, &tpm.certify(&nonce).encode()).ok);
    let r = call(op::JUDGE, &with(&blob, &payout));
    assert!(!r.ok && r.reasons == vec!["TPM_NONCE"], "the nonce of a refused call is gone: {:?}", r.reasons);
    // … and the deposit is one: a second deposit for the same call is refused (the nonce was consumed)
    let r = call(op::TPM_PROOF, &tpm.certify(&nonce).encode());
    assert!(!r.ok && r.reasons == vec!["TPM_NONCE"], "no second deposit: {:?}", r.reasons);

    // one honest payout: judge, extend, increment, sign
    call(op::TEST_RESET_SESSION, &[]);
    let (r, s) = tpm.sealing(op::JUDGE, &with(&blob, &payout));
    assert!(r.ok, "judge: {:?}", r.reasons);
    let judged = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
    tpm.apply(&s);
    let r = tpm.fresh(op::SIGN, &with(&judged, &payout));
    assert!(r.ok, "the honest order signs: {:?}", r.reasons);

    // an Anchor that names no chain on this state is refused (no downgrade), with a valid deposit
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&judged);
    let anchor_for = |chain: Option<u32>, st: &proto::StatusResponse| {
        let mut a = Message::Anchor {
            enclave_id,
            nonce: st.nonce.checked_add(1).unwrap(),
            boot_challenge: st.boot_challenge,
            ak_pk: tpm.soft.ak.pk,
            nv_name: tpm.soft.name,
            counter: tpm.soft.counter,
            chain,
            seq_seen: st.seq,
            ops_seen: st.ops,
            expected_policy: st.policy_digest,
            sig: [0; 64],
        };
        owner.sign(&mut a);
        a
    };
    let downgrade = anchor_for(None, &st);
    let other = anchor_for(Some(0x0180_0264), &st);
    let good = anchor_for(Some(tpm.chain.handle), &st);
    for (m, what) in [(&downgrade, "no chain"), (&other, "another handle")] {
        let (r, _) = tpm.sealing(
            op::APPLY_MESSAGE,
            &proto::SealedWith { sealed: judged.clone(), data: m.encode(), extra: None }.encode(),
        );
        assert!(!r.ok && r.reasons == vec!["ANCHOR_TPM_MISMATCH"], "an Anchor naming {what}: {:?}", r.reasons);
    }

    // break-test 6, the chain alone: give root the counter — a model counter set back to birth + 1 is what a kept
    // attestation gives a prepared root — and the kept keys-only blob still does not install: the index stands at
    // the lineage's current value, not at the birth value
    let real_counter = tpm.soft.counter;
    tpm.soft.counter = 7001;
    call(op::TEST_RESET_SESSION, &[]);
    let (r, _) = tpm.sealing(op::INSTALL, &install);
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "counter at birth + 1, chain moved on: {:?}", r.reasons);
    assert!(!call(op::CHAIN_AUTH, &[]).ok);

    // --- the index is deleted and re-created under the same policy (root, owner authorisation) ---
    tpm.chain.recreate();
    // … and with the index unwritten: the same, by the chain alone (it cannot be attested, so nothing is proven)
    call(op::TEST_RESET_SESSION, &[]);
    let (r, _) = tpm.sealing(op::INSTALL, &install);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "counter at birth + 1, chain unwritten: {:?}", r.reasons);
    assert!(!call(op::CHAIN_AUTH, &[]).ok, "break-test 7: INSTALL returns no authorisation, for any Name");
    tpm.soft.counter = real_counter;
    // break-test 3: nothing opens — the unwritten index cannot even be attested
    call(op::TEST_RESET_SESSION, &[]);
    let r = tpm.fresh(op::SIGN, &with(&judged, &payout));
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "the re-created index opens nothing: {:?}", r.reasons);
    // the owner's Anchor, with the right handle, cannot bring it back either: an Anchor never starts a chain
    let (r, _) = tpm.sealing(
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: judged.clone(), data: good.encode(), extra: None }.encode(),
    );
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "an Anchor on an unwritten index: {:?}", r.reasons);
    let r = call(op::CHAIN_AUTH, &[]);
    assert!(!r.ok, "and it left no authorisation behind");
    // break-test 6 — return to birth: the kept keys-only blob and the kept install message, in a fresh process
    call(op::TEST_RESET_SESSION, &[]);
    let (r, _) = tpm.sealing(op::INSTALL, &install);
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "the keys-only blob does not install again: {:?}", r.reasons);
    let _ = keys_only;
    // every authorisation the wallet ever issued is spent: the re-created index stays unwritten for ever
    assert_eq!(tpm.chain.value, None);

    // break-test 4 — re-created under a policy root satisfies: root writes it at will; its Name is another one
    let attacker = p256_key(0x99);
    tpm.chain.define(&attacker.pk);
    tpm.chain.value = Some(status_of(&judged).tpm_chain.unwrap().1); // root sets the very value the blob expects
    call(op::TEST_RESET_SESSION, &[]);
    let r = tpm.fresh(op::SIGN, &with(&judged, &payout));
    assert!(!r.ok && r.reasons == vec!["TPM_INDEX"], "an index of another policy is not this index: {:?}", r.reasons);

    // RESP-r18 §6 — a new INIT on the same server, without the owner: it draws its own seed, so it is another
    // wallet with another K. It reaches neither the old coins nor the old index, and the old blob stays shut.
    tpm.chain.define(&ir_k(&ir)); // the index as the old wallet's policy defines it, unwritten
    call(op::TEST_RESET_SESSION, &[]);
    let genesis_id = proto::GenesisId { ak_pk: tpm.soft.ak.pk, nv_name: tpm.soft.name, chain: Some(tpm.chain.handle) };
    let init =
        proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: Some(genesis_id) };
    let (r, s) = tpm.sealing(op::INIT, &init.encode());
    assert!(r.ok, "a new INIT is not refused — it is simply another wallet: {:?}", r.reasons);
    let fresh = proto::InitResponse::decode(&r.payload).unwrap();
    assert_ne!(fresh.xpub, ir.xpub, "other keys: the old wallet's coins are not this wallet's");
    let auth = proto::ChainAuth::decode(&call(op::CHAIN_AUTH, &[]).payload).unwrap();
    assert_ne!(auth.k_pk, ir_k(&ir), "another K");
    assert!(!tpm.chain.extend(&s, &auth), "its first authorisation does not write the old wallet's index");
    call(op::TEST_RESET_SESSION, &[]);
    let r = tpm.fresh(op::SIGN, &with(&judged, &payout));
    assert!(!r.ok, "and the old wallet's blob stays shut: {:?}", r.reasons);
}

/// K's public key as the wallet's identity card names it.
fn ir_k(ir: &proto::InitResponse) -> [u8; 65] {
    proto::IdentityCard::decode(&ir.card).unwrap().chain_birth.unwrap().0
}

/// REQ-r18a §3b as vectors. (a) An old pair: a proof taken before an extend and deposited after it opens the parent
/// once more — the two attestations are not one reading, and nothing leans on them being one — and the child of
/// that opening never opens. (b) The amended break-test 7: the owner's `Anchor` on S and a judgement of S in another
/// load, both authorisations alive — one extend, and exactly one of the two children signs.
#[test]
fn r18_an_old_pair_and_the_anchor_sibling() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let (owner, recovery, entropy) = (p256_key(0xc1), p256_key(0xd2), [0x4Cu8; 32]);
    let (parent, mut tpm, _, _, ir) = born_with_chain(entropy, &owner, &recovery, 9000);
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let payout =
        |i: u32| payout_psbt(&secp, &w, 1, 5u32.checked_add(i).unwrap(), 2_000_000, 900_000, 2_000).serialize();
    let with = |sealed: &[u8], data: &[u8]| {
        proto::SealedWith { sealed: sealed.to_vec(), data: data.to_vec(), extra: None }.encode()
    };

    // (a) load A: a judgement of the parent; its authorisation is taken and not yet spent
    call(op::TEST_RESET_SESSION, &[]);
    let (r, s1) = tpm.sealing(op::JUDGE, &with(&parent, &payout(0)));
    assert!(r.ok, "{:?}", r.reasons);
    let child1 = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
    let auth1 = proto::ChainAuth::decode(&call(op::CHAIN_AUTH, &[]).payload).unwrap();
    // load B: a nonce, and the pair as it stands NOW — kept
    call(op::TEST_RESET_SESSION, &[]);
    let nonce: [u8; 32] = call(op::TPM_NONCE, &[]).payload.try_into().unwrap();
    let old_pair = tpm.certify(&nonce);
    // the host moves the TPM on: child1's extend and the increment
    assert!(tpm.chain.extend(&s1, &auth1));
    tpm.soft.increment();
    // the old pair is deposited: the parent opens once more, and a second child is sealed
    let s2 = tpm.chain.session();
    assert!(call(op::CHAIN_NONCE, &s2).ok && call(op::TPM_PROOF, &old_pair.encode()).ok);
    let r = call(op::JUDGE, &with(&parent, &payout(1)));
    assert!(r.ok, "an old pair opens the parent: the pair is not one reading ({:?})", r.reasons);
    let child2 = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
    let auth2 = proto::ChainAuth::decode(&call(op::CHAIN_AUTH, &[]).payload).unwrap();
    // … whose child never opens: before its extend, and after it
    call(op::TEST_RESET_SESSION, &[]);
    let r = tpm.fresh(op::SIGN, &with(&child2, &payout(1)));
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "{:?}", r.reasons);
    let r = tpm.fresh(op::SIGN, &with(&child1, &payout(0)));
    assert!(r.ok, "the child whose extend happened signs: {:?}", r.reasons);
    assert!(tpm.chain.extend(&s2, &auth2), "the TPM takes the second authorisation");
    for (child, i) in [(&child2, 1u32), (&child1, 0)] {
        call(op::TEST_RESET_SESSION, &[]);
        let r = tpm.fresh(op::SIGN, &with(child, &payout(i)));
        assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "after it nothing opens: {:?}", r.reasons);
    }

    // (b) a second wallet, S its current blob
    let (s_blob, mut tpm, _, _, ir) = born_with_chain([0x4D; 32], &owner, &recovery, 9500);
    let w = wallet(&[0x4D; 32], bitcoin::Network::Regtest, 1);
    let payout = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900_000, 2_000).serialize();
    let enclave_id2 = signer_core::sha256(&ir.identity_pk);
    let _ = enclave_id;
    call(op::TEST_RESET_SESSION, &[]);
    let st = status_of(&s_blob);
    let mut anchor = Message::Anchor {
        enclave_id: enclave_id2,
        nonce: st.nonce.checked_add(1).unwrap(),
        boot_challenge: st.boot_challenge,
        ak_pk: tpm.soft.ak.pk,
        nv_name: tpm.soft.name,
        counter: tpm.soft.counter,
        chain: Some(tpm.chain.handle),
        seq_seen: st.seq,
        ops_seen: st.ops,
        expected_policy: st.policy_digest,
        sig: [0; 64],
    };
    owner.sign(&mut anchor);
    let (r, sa) = tpm.sealing(
        op::APPLY_MESSAGE,
        &proto::SealedWith { sealed: s_blob.clone(), data: anchor.encode(), extra: None }.encode(),
    );
    assert!(r.ok, "the owner's Anchor on a written index: {:?}", r.reasons);
    let a_blob = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    let auth_a = proto::ChainAuth::decode(&call(op::CHAIN_AUTH, &[]).payload).unwrap();
    // another load judges S itself
    call(op::TEST_RESET_SESSION, &[]);
    let (r, sc) = tpm.sealing(op::JUDGE, &with(&s_blob, &payout));
    assert!(r.ok, "{:?}", r.reasons);
    let c_blob = proto::JudgeResponse::decode(&r.payload).unwrap().sealed;
    let auth_c = proto::ChainAuth::decode(&call(op::CHAIN_AUTH, &[]).payload).unwrap();
    assert_eq!(status_of(&a_blob).tpm_expected, status_of(&c_blob).tpm_expected, "both expect the same counter");
    assert_ne!(status_of(&a_blob).tpm_chain, status_of(&c_blob).tpm_chain, "and different chain values");
    // one extend (C's) and the increment: C signs; A — judged — does not
    assert!(tpm.chain.extend(&sc, &auth_c));
    tpm.soft.increment();
    call(op::TEST_RESET_SESSION, &[]);
    let r = tpm.fresh(op::SIGN, &with(&c_blob, &payout));
    assert!(r.ok, "C signs: {:?}", r.reasons);
    call(op::TEST_RESET_SESSION, &[]);
    let (r, _) = tpm.sealing(op::JUDGE, &with(&a_blob, &payout));
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "A, the Anchor's child, does not open: {:?}", r.reasons);
    // spending A's authorisation as well, and re-creating the index, change nothing for A
    assert!(tpm.chain.extend(&sa, &auth_a));
    let (r, _) = tpm.sealing(op::JUDGE, &with(&a_blob, &payout));
    assert!(!r.ok && r.reasons == vec!["STATE_STALE"], "{:?}", r.reasons);
    tpm.chain.recreate();
    let (r, _) = tpm.sealing(op::JUDGE, &with(&a_blob, &payout));
    assert!(!r.ok && r.reasons == vec!["TPM_REQUIRED"], "{:?}", r.reasons);
}

/// The three ways a wallet is born, for the card test below.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Born {
    WithoutTpm,
    BoundToCounter,
    WithChain,
}

/// REQ-r19 B3 (issue #78): **the card `INIT` signs is the card a quote covers** — for each kind of wallet, on the
/// keys-only blob, on the installed state after its first seal, and after ten more. `REPORT` built its own card
/// from the envelope and left `chain_birth` out, so for a wallet born with a chain the quote covered every field
/// but the last; nothing compared the two. This is the comparison, on the host build: `REPORT`'s pure part (the
/// card and the 32 bytes it puts into `report_data`) needs no hardware.
#[test]
fn r19_the_card_of_init_is_the_card_of_report_for_every_kind_of_wallet() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for born in [Born::WithoutTpm, Born::BoundToCounter, Born::WithChain] {
        call(op::TEST_RESET_SESSION, &[]);
        let (owner, recovery) = (p256_key(0xa1), p256_key(0xb2));
        let mut tpm = Tpm2 { soft: SoftTpm::new(0xe9, 0x5E, 40), chain: Chain::new(0x0180_0263) };
        // one sealing call, the host's whole part of it for this kind of wallet
        let seal = |tpm: &mut Tpm2, op_code: u32, input: &[u8]| -> Response {
            match born {
                Born::WithoutTpm => call(op_code, input),
                Born::BoundToCounter => {
                    let r = fresh_call(&tpm.soft, op_code, input);
                    if r.ok {
                        tpm.soft.increment();
                    }
                    r
                }
                Born::WithChain => {
                    let (r, s) = tpm.sealing(op_code, input);
                    if r.ok {
                        tpm.apply(&s);
                    }
                    r
                }
            }
        };
        // what REPORT says about a blob: the card, and report_data[..32]
        let check = |sealed: &[u8], nonce: [u8; 32], init_card: &[u8], when: &str| {
            let mut data = vec![0u8; proto::quote::TARGET_INFO_LEN];
            data.extend_from_slice(&nonce);
            let r = call(op::REPORT, &proto::SealedWith { sealed: sealed.to_vec(), data, extra: None }.encode());
            assert!(r.ok, "{born:?}, {when}: {:?}", r.reasons);
            let rr = proto::ReportResponse::decode(&r.payload).unwrap();
            assert_eq!(rr.card.encode(), init_card, "{born:?}, {when}: REPORT's card is INIT's card, byte for byte");
            let o = proto::quote::REPORT_DATA_OFFSET;
            assert_eq!(
                rr.report[o..o + 32],
                signer_core::sha256(&proto::quote::preimage(&nonce, init_card)),
                "{born:?}, {when}: report_data = SHA-256(domain ‖ nonce ‖ the card INIT signed)"
            );
        };

        let genesis = match born {
            Born::WithoutTpm => None,
            Born::BoundToCounter => {
                Some(proto::GenesisId { ak_pk: tpm.soft.ak.pk, nv_name: tpm.soft.name, chain: None })
            }
            Born::WithChain => {
                Some(proto::GenesisId { ak_pk: tpm.soft.ak.pk, nv_name: tpm.soft.name, chain: Some(tpm.chain.handle) })
            }
        };
        let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis };
        let treq = proto::TestInitRequest { init, seed: [0x37; 32], identity_sk: [0x66; 32], state: vec![] }.encode();
        let ir = if born == Born::WithChain {
            // the index does not exist until the host defines it from K, which the card names
            let (r, s0) = tpm.sealing(op::TEST_INIT, &treq);
            assert!(r.ok, "{born:?}, init: {:?}", r.reasons);
            let ir = proto::InitResponse::decode(&r.payload).unwrap();
            tpm.chain.define(&ir_k(&ir));
            tpm.apply(&s0);
            ir
        } else {
            let r = seal(&mut tpm, op::TEST_INIT, &treq);
            assert!(r.ok, "{born:?}, init: {:?}", r.reasons);
            proto::InitResponse::decode(&r.payload).unwrap()
        };
        let card = proto::IdentityCard::decode(&ir.card).unwrap();
        assert_eq!(card.chain_birth.is_some(), born == Born::WithChain, "{born:?}: the card names a chain or none");
        assert_eq!(card.genesis.is_some(), born != Born::WithoutTpm);
        check(&ir.sealed, [0x70; 32], &ir.card, "the keys-only blob");

        // INSTALL: the first seal of a state
        let genesis_header = Header {
            version: bitcoin::block::Version::TWO,
            prev_blockhash: bitcoin::BlockHash::all_zeros(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time: 1_000_000,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        let cp = mine(&genesis_header, 1_000_000, 1);
        let mandate = regtest_mandate(ir.fingerprint, &cp);
        let enclave_id = signer_core::sha256(&ir.identity_pk);
        let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.encode(), sig: [0; 64] };
        owner.sign(&mut m);
        let install =
            proto::SealedWith { sealed: ir.sealed.clone(), data: mandate.encode(), extra: Some(m.sig().to_vec()) };
        let r = seal(&mut tpm, op::INSTALL, &install.encode());
        assert!(r.ok, "{born:?}, install: {:?}", r.reasons);
        let mut blob = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
        check(&blob, [0x71; 32], &ir.card, "the installed state, one seal");

        // ten more seals, each its own blob
        let mut prev = cp;
        for i in 0..10u32 {
            let h = mine(&prev, prev.time.checked_add(10).unwrap(), 100u32.checked_add(i).unwrap());
            let with = proto::SealedWith { sealed: blob, data: serialize(&h), extra: None };
            let r = seal(&mut tpm, op::HEADERS, &with.encode());
            assert!(r.ok, "{born:?}, headers {i}: {:?}", r.reasons);
            blob = proto::HeadersResponse::decode(&r.payload).unwrap().sealed;
            prev = h;
        }
        check(&blob, [0x72; 32], &ir.card, "after ten more seals");

        // the test would pass vacuously if nothing had moved under the card: the state's own chain value did
        if born == Born::WithChain {
            let birth = card.chain_birth.unwrap().1;
            let now = state_of(&blob).tpm.unwrap().chain.unwrap().value;
            assert_ne!(now, birth, "the state's chain value moved with every seal; the card's birth value did not");
            assert_eq!(tpm.chain.value, Some(now), "and the index stands where the state expects it");
        }
        // an older blob of the same wallet gives the same card: the card is the wallet's, not a blob's
        check(&ir.sealed, [0x73; 32], &ir.card, "the keys-only blob again, after the lineage moved on");
    }
}

/// A wallet without a TPM, created and installed in the load that is running: its sealed state, its enclave id and
/// its entropy. `TEST_INIT` fixes the seed and the identity key; a `INIT` of the enclave draws both itself.
fn no_tpm_wallet(owner: &P256Key, recovery: &P256Key, entropy: [u8; 32], identity_sk: [u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk, state: vec![] };
    let ir = proto::InitResponse::decode(&call(op::TEST_INIT, &treq.encode()).payload).unwrap();
    install_first(owner, ir)
}

/// The first mandate of a keys-only blob, signed by its owner and installed.
fn install_first(owner: &P256Key, ir: proto::InitResponse) -> (Vec<u8>, [u8; 32]) {
    let (install, enclave_id) = install_request(owner, ir);
    let r = call(op::INSTALL, &install);
    assert!(r.ok, "{:?}", r.reasons);
    (proto::SealedResponse::decode(&r.payload).unwrap().sealed, enclave_id)
}

/// The `INSTALL` request of the regtest mandate for a keys-only blob, signed by `owner`.
fn install_request(owner: &P256Key, ir: proto::InitResponse) -> (Vec<u8>, [u8; 32]) {
    let genesis = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let mandate = regtest_mandate(ir.fingerprint, &mine(&genesis, 1_000_000, 1)).encode();
    let enclave_id = signer_core::sha256(&ir.identity_pk);
    let mut m = Message::PolicyUpdate { enclave_id, nonce: 0, mandate: mandate.clone(), sig: [0; 64] };
    owner.sign(&mut m);
    let install = proto::SealedWith { sealed: ir.sealed, data: mandate, extra: Some(m.sig().to_vec()) };
    (install.encode(), enclave_id)
}

/// The owner's `Arm` over this load's challenge for the state in hand.
fn arm_for(owner: &P256Key, enclave_id: [u8; 32], sealed: &[u8]) -> Message {
    let st = status_of(sealed);
    let mut m = Message::Arm {
        enclave_id,
        nonce: st.nonce.checked_add(1).unwrap(),
        boot_challenge: st.boot_challenge,
        seq_seen: st.seq,
        ops_seen: 0,
        expected_policy: st.policy_digest,
        sig: [0; 64],
    };
    owner.sign(&mut m);
    m
}

/// REQ-r23 A, issue #166 (found by the co-author, 2026-12-30). A wallet without a TPM waits for its owner after a
/// restart. Creating another wallet needs no signature, and an `Arm` by another wallet's owner is that owner's to
/// give: neither may approve the start for THIS wallet. Before the fix the approval named a count and the TPM's
/// identity, all zeros without a TPM, so both did.
#[test]
fn finding_issue_166_the_restart_approval_names_the_wallet() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let (owner, recovery, entropy) = (p256_key(0xa1), p256_key(0xb2), [0x33u8; 32]);
    call(op::TEST_RESET_SESSION, &[]);
    let (state, enclave_id) = no_tpm_wallet(&owner, &recovery, entropy, [0x55; 32]);
    // vector 3: the first setup is unchanged — the load that created the wallet is armed for it
    assert!(status_of(&state).boot_armed, "the load that ran INIT and INSTALL is armed for its wallet");
    // some history for this wallet (two stops, each lifted by the owner), so that its count stays above the other
    // wallet's below: the marks of a load are not per wallet, and a blob under them is refused as a rollback before
    // the approval is even asked for
    let mut state = state;
    for nonce in 1..=2u64 {
        let r = call(op::FREEZE, &state);
        assert!(r.ok, "{:?}", r.reasons);
        let mut m = Message::Unfreeze { enclave_id, nonce, sig: [0; 64] };
        owner.sign(&mut m);
        let r = bare_apply(&proto::SealedResponse::decode(&r.payload).unwrap().sealed, &m);
        assert!(r.ok, "{:?}", r.reasons);
        state = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    }

    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let data = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900_000, 2_000).serialize();
    let pay = proto::SealedWith { sealed: state.clone(), data, extra: None }.encode();
    let (a, b) = (p256_key(0xe1), p256_key(0xf1)); // keys the host made up
    let other = proto::InitRequest { network: 3, owner_pk: a.pk, recovery_pk: b.pk, genesis: None };

    // vectors 1 and 7: five restarts, each followed by the INIT of another wallet — nothing is signed
    for round in 0..5 {
        call(op::TEST_RESET_SESSION, &[]); // a restart: this wallet waits for its owner
        assert_eq!(call(op::JUDGE, &pay).reasons, vec!["NOT_ARMED"], "round {round}: after the restart");
        assert!(call(op::INIT, &other.encode()).ok);
        // REQ-r23 B3 (issue #171): that INIT is a seal, and from its first seal on a load works only on the blob it
        // sealed last, so this wallet's state is refused as STATE_ROLLBACK before the approval is asked for. Part A
        // is what the status shows underneath: the load is not armed for this wallet (with B3 taken out, the two
        // calls answer NOT_ARMED — `fuzz/injected-defects.sh` has that case)
        assert_eq!(
            call(op::JUDGE, &pay).reasons,
            vec!["STATE_ROLLBACK"],
            "round {round}: a load that sealed another wallet's blob worked on this one"
        );
        assert_eq!(call(op::SIGN, &pay).reasons, vec!["STATE_ROLLBACK"], "round {round}: SIGN");
        assert!(!status_of(&state).boot_armed, "round {round}: the INIT of another wallet armed this one");
    }

    // vector 2: the other wallet installed, a restart, and an Arm signed by ITS owner: it arms that wallet only
    call(op::TEST_RESET_SESSION, &[]);
    let ir = proto::InitResponse::decode(&call(op::INIT, &other.encode()).payload).unwrap();
    let (other_state, other_id) = install_first(&a, ir);
    call(op::TEST_RESET_SESSION, &[]);
    let r = bare_apply(&other_state, &arm_for(&a, other_id, &other_state));
    assert!(r.ok, "{:?}", r.reasons);
    let other_state = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    assert!(status_of(&other_state).boot_armed, "the other wallet is armed by its own owner");
    assert_eq!(call(op::JUDGE, &pay).reasons, vec!["STATE_ROLLBACK"], "B3: the load sealed the other wallet's state");
    assert!(!status_of(&state).boot_armed, "the Arm of another wallet's owner armed this one");
    // B3: this load takes no other blob any more, this wallet's own owner included
    assert_eq!(bare_apply(&state, &arm_for(&owner, enclave_id, &state)).reasons, vec!["STATE_ROLLBACK"]);

    // vector 4: after a restart this wallet's own owner arms it, and that does not arm the other one
    call(op::TEST_RESET_SESSION, &[]);
    let r = bare_apply(&state, &arm_for(&owner, enclave_id, &state));
    assert!(r.ok, "{:?}", r.reasons);
    let state = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    assert!(status_of(&state).boot_armed, "armed by its owner");
    assert!(!status_of(&other_state).boot_armed, "one approval names one wallet");
}

/// REQ-r23 B, issue #163 (found by the co-author, 2026-12-30). `FREEZE` checked no mark and still raised the count of
/// the blob it froze, so an older blob was frozen until its count had caught up with this load's mark, and an
/// `unfreeze` then put it back to work. It now checks both marks like every other operation.
#[test]
fn finding_issue_163_freeze_refuses_a_blob_below_the_mark() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (owner, recovery) = (p256_key(0xa1), p256_key(0xb2));
    call(op::TEST_RESET_SESSION, &[]);
    let (first, enclave_id) = no_tpm_wallet(&owner, &recovery, [0x34u8; 32], [0x56; 32]);
    let unfreeze = |nonce: u64| {
        let mut m = Message::Unfreeze { enclave_id, nonce, sig: [0; 64] };
        owner.sign(&mut m);
        m
    };
    let sealed = |r: Response| {
        assert!(r.ok, "{:?}", r.reasons);
        proto::SealedResponse::decode(&r.payload).unwrap().sealed
    };
    // the current blob freezes, and the owner lifts it: two newer states, `first` and `frozen` are now older
    let frozen = sealed(call(op::FREEZE, &first));
    let lifted = sealed(bare_apply(&frozen, &unfreeze(1)));
    // an older blob is not frozen any more, however often it is tried: its count never catches up
    for _ in 0..4 {
        assert_eq!(call(op::FREEZE, &first).reasons, vec!["STATE_ROLLBACK"], "the state from before the freeze");
        assert_eq!(
            call(op::FREEZE, &frozen).reasons,
            vec!["STATE_ROLLBACK"],
            "the frozen state from before the unfreeze"
        );
    }
    // so the old unfreeze has nothing to come back on
    assert_eq!(bare_apply(&frozen, &unfreeze(1)).reasons, vec!["STATE_ROLLBACK"]);
    // the emergency stop itself is unchanged: the current blob freezes, twice in a row as well, and the owner lifts it
    let stop = sealed(call(op::FREEZE, &lifted));
    let stop = sealed(call(op::FREEZE, &stop));
    assert!(status_of(&stop).frozen);
    let back = sealed(bare_apply(&stop, &unfreeze(2)));
    assert!(!status_of(&back).frozen);
}

/// REQ-r23 B, B2 and B3 (issues #163, #171). The operation mark and the owner-message mark stay beside B3 as a second
/// line (the auditor's answer B3-2). After a load's first seal B3 refuses, with the same code, every blob of that
/// wallet the marks would refuse, so those answers do not show whether the marks still rise; this reads them. (The
/// operation mark alone still refuses the `INSTALL` of a second wallet after an `INIT` in a running load.)
#[test]
fn finding_issue_163_the_marks_rise_at_every_seal() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (owner, recovery) = (p256_key(0xa5), p256_key(0xb6));
    call(op::TEST_RESET_SESSION, &[]);
    assert_eq!(rcore::test_support::marks(), (0, 0), "a fresh load");
    let (state, enclave_id) = no_tpm_wallet(&owner, &recovery, [0x37u8; 32], [0x59; 32]);
    let of = |blob: &[u8]| {
        let s = rcore::test_support::unseal_state(blob).expect("a state");
        (s.ops, s.nonce)
    };
    assert_eq!(rcore::test_support::marks(), of(&state), "after INSTALL");
    let frozen = proto::SealedResponse::decode(&call(op::FREEZE, &state).payload).unwrap().sealed;
    assert_eq!(of(&frozen), (of(&state).0.checked_add(1).unwrap(), 0));
    assert_eq!(rcore::test_support::marks(), of(&frozen), "after FREEZE");
    let mut m = Message::Unfreeze { enclave_id, nonce: 1, sig: [0; 64] };
    owner.sign(&mut m);
    let lifted = proto::SealedResponse::decode(&bare_apply(&frozen, &m).payload).unwrap().sealed;
    assert_eq!(of(&lifted).1, 1);
    assert_eq!(rcore::test_support::marks(), of(&lifted), "after an owner message");
}

/// REQ-r23 A, vector 5 (issue #166): a wallet created without a TPM and bound by a later `Anchor`. Its state from
/// before the `Anchor`, and a new `INSTALL` of its first blob, are states without a TPM. After a restart the `INIT`
/// of another wallet must not arm them. The threat model's row on the keys-only install (C-R13-1) rests on that.
#[test]
fn finding_issue_166_the_lineage_before_an_anchor_is_not_armed_by_another_wallet() {
    let _guard = SESSION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let secp = Secp256k1::new();
    let (owner, recovery, entropy) = (p256_key(0xa3), p256_key(0xb4), [0x35u8; 32]);
    call(op::TEST_RESET_SESSION, &[]);
    let init = proto::InitRequest { network: 3, owner_pk: owner.pk, recovery_pk: recovery.pk, genesis: None };
    let treq = proto::TestInitRequest { init, seed: entropy, identity_sk: [0x57; 32], state: vec![] };
    let ir = proto::InitResponse::decode(&call(op::TEST_INIT, &treq.encode()).payload).unwrap();
    let first_blob = ir.sealed.clone();
    let (before, enclave_id) = install_first(&owner, ir);
    // the owner binds the wallet to the TPM
    let tpm = SoftTpm::new(0xe7, 0x5D, 500);
    let st = status_of(&before);
    let mut anchor = Message::Anchor {
        enclave_id,
        nonce: 1,
        boot_challenge: st.boot_challenge,
        ak_pk: tpm.ak.pk,
        nv_name: tpm.name,
        counter: tpm.counter,
        chain: None,
        seq_seen: 0,
        ops_seen: 0,
        expected_policy: st.policy_digest,
        sig: [0; 64],
    };
    owner.sign(&mut anchor);
    let r = anchor_call(&tpm, &before, &anchor);
    assert!(r.ok, "{:?}", r.reasons);
    assert!(status_of(&proto::SealedResponse::decode(&r.payload).unwrap().sealed).tpm_bound);

    // a restart, and the host creates another wallet
    call(op::TEST_RESET_SESSION, &[]);
    let (a, b) = (p256_key(0xe2), p256_key(0xf2));
    let other = proto::InitRequest { network: 3, owner_pk: a.pk, recovery_pk: b.pk, genesis: None };
    assert!(call(op::INIT, &other.encode()).ok);
    let w = wallet(&entropy, bitcoin::Network::Regtest, 1);
    let data = payout_psbt(&secp, &w, 1, 5, 2_000_000, 900_000, 2_000).serialize();
    // the state from before the Anchor
    let pay = proto::SealedWith { sealed: before.clone(), data: data.clone(), extra: None }.encode();
    assert_eq!(call(op::JUDGE, &pay).reasons, vec!["STATE_ROLLBACK"], "B3: the load sealed another wallet's blob");
    assert!(!status_of(&before).boot_armed, "the state from before the Anchor");
    // the first blob: its status says unarmed, and what a new INSTALL makes of it is unarmed too
    assert!(!status_of(&first_blob).boot_armed, "the keys-only blob");
    let mut again = proto::InitResponse::decode(&call(op::TEST_INIT, &treq.encode()).payload).unwrap();
    again.sealed = first_blob;
    let (install, _) = install_request(&owner, again);
    call(op::TEST_RESET_SESSION, &[]); // the TEST_INIT above armed its own load: start over, then the foreign INIT
    assert!(call(op::INIT, &other.encode()).ok);
    // B3: a new INSTALL of the first blob in this load is refused outright (the load sealed the other wallet's blob)
    assert_eq!(call(op::INSTALL, &install).reasons, vec!["STATE_ROLLBACK"], "the first blob in another wallet's load");
    // and in a load of its own it starts a lineage that is unarmed (C-R13-1)
    call(op::TEST_RESET_SESSION, &[]);
    let r = call(op::INSTALL, &install);
    assert!(r.ok, "{:?}", r.reasons);
    let reinstalled = proto::SealedResponse::decode(&r.payload).unwrap().sealed;
    assert!(!status_of(&reinstalled).boot_armed, "a new INSTALL of the first blob");
    let pay = proto::SealedWith { sealed: reinstalled, data, extra: None }.encode();
    assert_eq!(call(op::JUDGE, &pay).reasons, vec!["NOT_ARMED"], "the re-installed lineage");
}
