//! The header verifier, both directions: real signet headers across a retarget (accept), tampered
//! and mislinked headers (refuse), synthetic regtest chains for forks, most-work choice, the
//! median-time rule and the deep-reorg freeze.

mod common;

use bitcoin::block::Header;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::pow::{CompactTarget, Target};
use common::*;
use signer_core::headers::{apply_headers, INTERVAL};
use signer_core::mandate::{Checkpoint, Mandate, Network};
use signer_core::reason::Reason;
use signer_core::state::State;

fn load_signet() -> Vec<[u8; 80]> {
    let text =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/headers/signet-322560-324700.hex"))
            .unwrap();
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v = hex::decode(l.trim()).unwrap();
            let mut a = [0u8; 80];
            a.copy_from_slice(&v);
            a
        })
        .collect()
}

fn header(raw: &[u8; 80]) -> Header {
    deserialize::<Header>(raw).unwrap()
}

/// A mandate whose checkpoint is the given header at `height` (must be a period boundary here).
fn signet_mandate(w: &Wallet, cold: &Wallet, raw: &[u8; 80], height: u32) -> Mandate {
    let h = header(raw);
    let mut m = base_mandate(w, cold);
    m.limits.max_reorg = 6;
    m.checkpoint = Checkpoint {
        hash: h.block_hash().to_byte_array(),
        height,
        time: h.time,
        bits: h.bits.to_consensus(),
        period_start_time: h.time,
        period_bits: h.bits.to_consensus(),
    };
    m.not_after_height = 400_000;
    m
}

fn signet_state() -> (State, Vec<[u8; 80]>) {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let hs = load_signet();
    let m = signet_mandate(&w, &cold, &hs[0], 322_560);
    let sig = owner_sig_for(&k, &m, 0);
    let s = State::new_at_init(ENCLAVE_ID, k.owner.pk, k.recovery.pk, m, sig).unwrap();
    (s, hs)
}

#[test]
fn signet_real_chain_accepts_across_retarget() {
    let (mut s, hs) = signet_state();
    assert_eq!(s.chain.best.unwrap().height, 322_560);
    // feed in batches of 100 (the daemon's shape)
    let mut height = 322_560u32;
    for chunk in hs[1..].chunks(100) {
        let n = apply_headers(&mut s, chunk).unwrap();
        assert_eq!(n as usize, chunk.len());
        height = height.checked_add(u32::try_from(chunk.len()).expect("chunk")).expect("height");
        assert_eq!(s.chain.best.unwrap().height, height);
    }
    assert_eq!(s.chain.best.unwrap().height, 324_700);
    // the retarget at 324_576 happened: the period data moved and the bits changed or stayed per the real chain
    assert_eq!(s.chain.period_start_time, header(&hs[(324_576 - 322_560) as usize]).time);
    assert_eq!(s.chain.period_bits, header(&hs[(324_576 - 322_560) as usize]).bits.to_consensus());
    // the retarget math, checked independently of acceptance: the boundary header's bits equal
    // the crate's own computation from the last header of the period and the period's first time
    let last = header(&hs[(324_575 - 322_560) as usize]);
    let first = header(&hs[0]);
    let expected = CompactTarget::from_next_work_required(
        last.bits,
        u64::from(last.time - first.time),
        bitcoin::params::Params::SIGNET,
    );
    assert_eq!(header(&hs[(324_576 - 322_560) as usize]).bits, expected);
    // recent is bounded by maxReorg + 12 and ends at best
    assert!(s.chain.recent.len() <= 6 + 12);
    assert_eq!(s.chain.recent.last().unwrap().hash, s.chain.best.unwrap().hash);
    // the state round-trips through the sealed encoding with the chain view
    assert_eq!(State::decode(&s.encode()).unwrap(), s);
    // an empty batch is a no-op; replaying the last batch is a fork with equal work → not adopted
    assert_eq!(apply_headers(&mut s, &[]).unwrap(), 0);
    let last = *hs.last().unwrap();
    assert_eq!(
        apply_headers(&mut s, &[last]).unwrap(),
        0,
        "the tip again: a fork of equal work from the tip's parent ⇒ not adopted"
    );
    assert_eq!(s.chain.best.unwrap().height, 324_700);
}

#[test]
fn signet_tampered_headers_refuse() {
    let (base, hs) = signet_state();
    // nonce changed: PoW fails
    let mut bad = hs[1];
    bad[76] ^= 0x01;
    let mut s = base.clone();
    assert_eq!(apply_headers(&mut s, &[bad]).unwrap_err().0, vec![Reason::HeaderInvalid]);
    assert_eq!(s.chain.best.unwrap().height, 322_560, "nothing adopted");
    // bits changed to an easier target with PoW re-satisfied trivially? the required-bits check fires first
    let mut h = header(&hs[1]);
    h.bits = CompactTarget::from_consensus(0x207f_ffff);
    let raw: [u8; 80] = serialize(&h).try_into().unwrap();
    let mut s = base.clone();
    assert_eq!(apply_headers(&mut s, &[raw]).unwrap_err().0, vec![Reason::HeaderInvalid]);
    // mislinked: header 3 right after the checkpoint
    let mut s = base.clone();
    assert_eq!(apply_headers(&mut s, &[hs[3]]).unwrap_err().0, vec![Reason::HeaderInvalid]);
    // a valid prefix followed by a bad header: the whole batch refuses, nothing adopted
    let mut s = base.clone();
    let mut batch = hs[1..5].to_vec();
    batch[3][76] ^= 0x01;
    assert_eq!(apply_headers(&mut s, &batch).unwrap_err().0, vec![Reason::HeaderInvalid]);
    assert_eq!(s.chain.best.unwrap().height, 322_560);
    // timestamp at or below the median time past: take a real header and push its time back
    let mut s = base.clone();
    apply_headers(&mut s, &hs[1..20]).unwrap();
    let mut h = header(&hs[20]);
    h.time = 0;
    let raw: [u8; 80] = serialize(&h).try_into().unwrap();
    assert_eq!(apply_headers(&mut s, &[raw]).unwrap_err().0, vec![Reason::HeaderInvalid]);
    // a wrong retarget at the boundary: replace the boundary header's bits with the previous bits
    let mut s = base.clone();
    let boundary = (324_576 - 322_560) as usize;
    apply_headers(&mut s, &hs[1..boundary]).unwrap();
    let mut h = header(&hs[boundary]);
    let prev_bits = header(&hs[boundary - 1]).bits;
    if h.bits != prev_bits {
        h.bits = prev_bits;
        let raw: [u8; 80] = serialize(&h).try_into().unwrap();
        assert_eq!(
            apply_headers(&mut s, &[raw]).unwrap_err().0,
            vec![Reason::HeaderInvalid],
            "boundary header must carry the retargeted bits"
        );
    }
    // the real boundary header is accepted
    assert_eq!(apply_headers(&mut s, &[hs[boundary]]).unwrap(), 1);
}

// ---------------- regtest synthetic chains: forks, most-work, deep reorg freeze ----------------

fn regtest_limit() -> Target {
    bitcoin::params::Params::REGTEST.max_attainable_target
}

/// Mine a regtest header on `prev` with the given time (PoW limit 0x207fffff: a few tries).
fn mine(prev: &Header, time: u32, salt: u32) -> Header {
    let mut h = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: prev.block_hash(),
        merkle_root: bitcoin::TxMerkleNode::from_byte_array([salt.to_le_bytes()[0]; 32]),
        time,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    loop {
        if h.validate_pow(regtest_limit()).is_ok() {
            return h;
        }
        h.nonce = h.nonce.checked_add(1).expect("a regtest header is mined within the nonce space");
    }
}

fn raw(h: &Header) -> [u8; 80] {
    serialize(h).try_into().unwrap()
}

fn hash32(h: &Header) -> [u8; 32] {
    h.block_hash().to_byte_array()
}

fn regtest_state(max_reorg: u32) -> (State, Header) {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let genesis_like = Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: bitcoin::BlockHash::all_zeros(),
        merkle_root: bitcoin::TxMerkleNode::all_zeros(),
        time: 1_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let cp = mine(&genesis_like, 1_000_000, 0); // any valid header works as a checkpoint
    let mut m = base_mandate(&w, &cold);
    m.network = Network::Regtest;
    m.limits.max_reorg = max_reorg;
    m.checkpoint = Checkpoint {
        hash: cp.block_hash().to_byte_array(),
        height: 100,
        time: cp.time,
        bits: 0x207f_ffff,
        period_start_time: cp.time,
        period_bits: 0x207f_ffff,
    };
    m.not_after_height = 10_000;
    let sig = owner_sig_for(&k, &m, 0);
    (State::new_at_init(ENCLAVE_ID, k.owner.pk, k.recovery.pk, m, sig).unwrap(), cp)
}

fn chain_from(start: &Header, n: usize, t0: u32, salt: u32) -> Vec<Header> {
    let mut v = Vec::new();
    let mut prev = *start;
    for i in 0..n {
        let k = u32::try_from(i).expect("chain length");
        let t = t0.checked_add(k.checked_add(1).and_then(|x| x.checked_mul(10)).expect("time")).expect("time");
        let h = mine(&prev, t, salt.checked_add(k).expect("salt"));
        v.push(h);
        prev = h;
    }
    v
}

#[test]
fn regtest_fork_choice_and_deep_reorg_freeze() {
    let (base, cp) = regtest_state(3);
    // main: 6 blocks
    let main = chain_from(&cp, 6, cp.time, 100);
    let mut s = base.clone();
    assert_eq!(apply_headers(&mut s, &main.iter().map(raw).collect::<Vec<_>>()).unwrap(), 6);
    assert_eq!(s.chain.best.unwrap().height, 106);
    // a fork from main[3] (height 104) with 2 blocks: tip 106, equal work → not adopted
    let fork2 = chain_from(&main[3], 2, main[3].time, 200);
    let mut s2 = s.clone();
    assert_eq!(apply_headers(&mut s2, &fork2.iter().map(raw).collect::<Vec<_>>()).unwrap(), 0);
    assert_eq!(s2.chain.best.unwrap().hash, s.chain.best.unwrap().hash);
    // a fork from main[3] with 3 blocks: more work, depth 2 ≤ maxReorg 3 → adopted
    let fork3 = chain_from(&main[3], 3, main[3].time, 300);
    let mut s3 = s.clone();
    assert_eq!(
        apply_headers(&mut s3, &fork3.iter().map(raw).collect::<Vec<_>>()).unwrap(),
        3,
        "three headers now on the main chain that were not: (107 − 106) + depth 2"
    );
    assert_eq!(s3.chain.best.unwrap().height, 107);
    assert_eq!(s3.chain.best.unwrap().hash, hash32(&fork3[2]));
    assert!(!s3.chain.frozen);
    // a fork from main[1] (height 102) with 6 blocks: depth 4 > maxReorg 3 → FREEZE, not switch
    let fork_deep = chain_from(&main[1], 6, main[1].time, 400);
    let mut s4 = s.clone();
    let e = apply_headers(&mut s4, &fork_deep.iter().map(raw).collect::<Vec<_>>()).unwrap_err();
    assert_eq!(e.0, vec![Reason::ChainReorg]);
    assert!(s4.chain.frozen, "frozen, to be sealed");
    assert_eq!(s4.chain.best.unwrap().height, 106, "best untouched");
    // frozen: further headers refuse, and the judge refuses CHAIN_REORG
    let more = chain_from(&main[5], 1, main[5].time, 500);
    assert_eq!(apply_headers(&mut s4, &[raw(&more[0])]).unwrap_err().0, vec![Reason::ChainReorg]);
    // unknown parent refuses
    let orphan = mine(&fork_deep[5], fork_deep[5].time + 10, 600);
    let mut s5 = s.clone();
    assert_eq!(apply_headers(&mut s5, &[raw(&orphan)]).unwrap_err().0, vec![Reason::HeaderInvalid]);
    // regtest has no retarget: a header with other bits refuses even if its PoW is fine
    let mut odd = mine(&main[5], main[5].time + 10, 700);
    odd.bits = CompactTarget::from_consensus(0x1d00_ffff);
    let mut s6 = s.clone();
    assert_eq!(apply_headers(&mut s6, &[raw(&odd)]).unwrap_err().0, vec![Reason::HeaderInvalid]);
    // the INTERVAL constant is the consensus one
    assert_eq!(INTERVAL, 2016);
}

#[test]
fn repin_after_freeze_through_a_mandate_update() {
    use signer_core::update::Message;
    let (base, cp) = regtest_state(2);
    let k = keys();
    let main = chain_from(&cp, 5, cp.time, 100);
    let mut s = base.clone();
    apply_headers(&mut s, &main.iter().map(raw).collect::<Vec<_>>()).unwrap();
    let deep = chain_from(&main[0], 6, main[0].time, 900);
    assert!(apply_headers(&mut s, &deep.iter().map(raw).collect::<Vec<_>>()).is_err());
    assert!(s.chain.frozen);
    // the owner re-pins to the deep fork's tip (a fresh checkpoint, allowed only while frozen);
    // the re-pin is a loosening (checkpoint moves forward → tightening on that field; but to make
    // it apply at once we also tighten nothing else, so it is a pure checkpoint move = tightening)
    let tip = deep[5];
    let mut m = s.mandate.clone();
    m.checkpoint = Checkpoint {
        hash: hash32(&tip),
        height: 101 + 6,
        time: tip.time,
        bits: 0x207f_ffff,
        period_start_time: tip.time,
        period_bits: 0x207f_ffff,
    };
    let mut msg = Message::PolicyUpdate { enclave_id: ENCLAVE_ID, nonce: 1, mandate: m.encode(), sig: [0; 64] };
    k.owner.sign(&mut msg);
    let s2 = s.apply_message(&msg).unwrap();
    assert!(!s2.chain.frozen);
    assert_eq!(s2.chain.best.unwrap().hash, hash32(&tip));
    assert_eq!(s2.chain.recent.len(), 1);
    // and the chain continues from there
    let next = mine(&tip, tip.time + 10, 1000);
    let mut s3 = s2.clone();
    assert_eq!(apply_headers(&mut s3, &[raw(&next)]).unwrap(), 1);
}

/// The re-audit of 2026-12-06, F3 (reproducer before the fix, REQ-r17): the deep-reorg freeze fired on the attachment
/// point alone, before the header was verified. One 80-byte header with no proof of work, naming a parent deeper than
/// `max_reorg`, froze the signer until the owner re-pinned. A freeze is the answer to a chain that would win, not to
/// bytes that are not a chain.
#[test]
fn f3_an_invalid_header_on_a_deep_parent_does_not_freeze() {
    let (base, cp) = regtest_state(2);
    let main = chain_from(&cp, 5, cp.time, 100);
    let mut s = base.clone();
    apply_headers(&mut s, &main.iter().map(raw).collect::<Vec<_>>()).unwrap();
    // a header on main[0] (depth 4 > 2) whose hash does not meet its target
    let mut junk = mine(&main[0], main[0].time + 10, 700);
    while junk.validate_pow(regtest_limit()).is_ok() {
        junk.nonce = junk.nonce.checked_add(1).expect("half of all nonces fail the regtest limit");
    }
    let view = s.chain.clone();
    let e = apply_headers(&mut s, &[raw(&junk)]).unwrap_err();
    assert_eq!(e.0, vec![Reason::HeaderInvalid], "bytes that are not a header are refused as such");
    assert!(!s.chain.frozen, "one unverified header must not freeze the signer");
    assert_eq!(s.chain, view, "the chain view is untouched");
}

/// F3, the other half: a deep fork that is valid but has no more work than the best chain would not be adopted at any
/// depth, so it is not a reorg and freezes nothing.
#[test]
fn f3_a_valid_deep_fork_with_less_work_does_not_freeze() {
    let (base, cp) = regtest_state(2);
    let main = chain_from(&cp, 5, cp.time, 100);
    let mut s = base.clone();
    apply_headers(&mut s, &main.iter().map(raw).collect::<Vec<_>>()).unwrap();
    let short = chain_from(&main[0], 1, main[0].time, 800); // tip 102 against 105
    let view = s.chain.clone();
    assert_eq!(apply_headers(&mut s, &[raw(&short[0])]).unwrap(), 0);
    assert!(!s.chain.frozen);
    assert_eq!(s.chain, view);
}

// ---------------- testnet4, real headers: BIP94 at a boundary, and a fork point that is a minimum-difficulty block ----------------
//
// The re-audit of 2026-12-06, L-1 and L-2 (REQ-r17 §5). `vectors/headers/testnet4-30228-30243.hex` holds the real
// testnet4 headers 30228 … 30243 and `testnet4-28224.hex` the first header of their period. The period 28224 … 30239
// has bits 0x1a0082a5; its headers 30234, 30235, 30237 and 30239 — the last one — are minimum-difficulty blocks
// (0x1d00ffff); the boundary header 30240 carries 0x1973b070, retargeted from the period's FIRST bits (BIP94).

fn load_hex(name: &str) -> Vec<[u8; 80]> {
    let text = std::fs::read_to_string(format!("{}/../vectors/headers/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    text.lines().filter(|l| !l.trim().is_empty()).map(|l| hex::decode(l.trim()).unwrap().try_into().unwrap()).collect()
}

/// A testnet4 state pinned at header 30228, with the period data of the real chain (or a lying `period_bits`).
fn testnet4_state(period_bits: Option<u32>) -> (State, Vec<[u8; 80]>) {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let hs = load_hex("testnet4-30228-30243.hex");
    let first = header(&load_hex("testnet4-28224.hex")[0]);
    let cp = header(&hs[0]);
    let mut m = base_mandate(&w, &cold);
    m.network = Network::Testnet4;
    m.limits.max_reorg = 6;
    m.checkpoint = Checkpoint {
        hash: cp.block_hash().to_byte_array(),
        height: 30_228,
        time: cp.time,
        bits: cp.bits.to_consensus(),
        period_start_time: first.time,
        period_bits: period_bits.unwrap_or(first.bits.to_consensus()),
    };
    m.not_after_height = 400_000;
    let sig = owner_sig_for(&k, &m, 0);
    (State::new_at_init(ENCLAVE_ID, k.owner.pk, k.recovery.pk, m, sig).unwrap(), hs)
}

#[test]
fn l1_testnet4_boundary_retargets_from_the_periods_first_bits() {
    let (mut s, hs) = testnet4_state(None);
    assert_eq!(
        header(&hs[11]).bits.to_consensus(),
        0x1d00_ffff,
        "30239, the period's last header, is minimum-difficulty"
    );
    assert_eq!(header(&hs[12]).bits.to_consensus(), 0x1973_b070, "30240, the boundary");
    assert_eq!(apply_headers(&mut s, &hs[1..]).unwrap(), 15, "the real chain across the boundary");
    assert_eq!(s.chain.best.unwrap().height, 30_243);
    assert_eq!(s.chain.period_bits, 0x1973_b070);
    // the control: the same headers against a period whose first bits are said to be the limit — the boundary header
    // does not carry what that period retargets to, and the batch is refused whole
    let (mut lying, hs) = testnet4_state(Some(0x1d00_ffff));
    let before = lying.clone();
    assert_eq!(apply_headers(&mut lying, &hs[1..]).unwrap_err().0, vec![Reason::HeaderInvalid]);
    assert_eq!(lying, before);
}

#[test]
fn l2_testnet4_fork_from_a_minimum_difficulty_header_of_the_previous_period() {
    let (mut s, hs) = testnet4_state(None);
    apply_headers(&mut s, &hs[1..]).unwrap();
    // the same two headers offered as a fork from 30239 — a minimum-difficulty header of the previous period: the
    // period's bits are found by walking back to 30238, the batch verifies as on the direct path and, having no more
    // work, changes nothing
    let before = s.clone();
    assert_eq!(apply_headers(&mut s, &hs[12..14]).unwrap(), 0, "verified like the direct path; not more work");
    assert_eq!(s, before);
    // the boundary header altered to minimum difficulty is refused on the fork path as on the direct one
    let mut bad = header(&hs[12]);
    bad.bits = CompactTarget::from_consensus(0x1d00_ffff);
    assert_eq!(apply_headers(&mut s, &[raw(&bad)]).unwrap_err().0, vec![Reason::HeaderInvalid]);
    // fail-closed: when `recent` no longer reaches a header that is not minimum-difficulty, the period's bits are
    // unknown and the fork is refused
    let mut short = s.clone();
    short.chain.recent.retain(|r| r.height >= 30_239);
    assert_eq!(apply_headers(&mut short, &hs[12..14]).unwrap_err().0, vec![Reason::HeaderInvalid]);
}
