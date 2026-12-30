//! A wallet without a TPM. An approved copy of the signer is given a state that another start of the enclave has
//! sealed: its counts are high enough, and almost nothing of the budget is used in it. Where two copies run at once,
//! the second one is a process of its own, this binary started once more.
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use signer_core::proto::{
    op, HeadersResponse, InitRequest, InitResponse, JudgeResponse, Response, SealedResponse, SealedWith, SignResponse,
    StatusResponse, TestInitRequest,
};
use signer_core::state::State;
use signer_core::update::Message;
use tee_signer_fuzz::fixtures::*;
use tee_signer_fuzz::{dispatch, gen, seeds};

type Call<'a> = &'a dyn Fn(u32, &[u8]) -> Response;
/// The unlisted budget of the mandate: 0.05 BTC per window, here also the limit of one payment.
const BUDGET: u64 = 5_000_000;
const ROUNDS: u64 = 10;

struct Copy {
    child: Child,
    pipes: RefCell<(ChildStdin, BufReader<ChildStdout>)>,
}
impl Copy {
    fn start() -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_other_process", "--ignored", "--nocapture", "--test-threads=1"])
            .env("OTHER_PROCESS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pipes = RefCell::new((child.stdin.take().unwrap(), BufReader::new(child.stdout.take().unwrap())));
        Copy { child, pipes }
    }
    fn call(&self, code: u32, input: &[u8]) -> Response {
        let (to, from) = &mut *self.pipes.borrow_mut();
        writeln!(to, "{code} {}", hex::encode(input)).unwrap();
        loop {
            let mut line = String::new();
            assert!(from.read_line(&mut line).unwrap() > 0, "the other process ended");
            if let Some(at) = line.find('@') {
                return Response::decode(&hex::decode(line[at + 1..].trim()).unwrap()).unwrap();
            }
        }
    }
}
impl Drop for Copy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
#[test]
#[ignore = "the second process of the tests below"]
fn the_other_process() {
    if std::env::var("OTHER_PROCESS").is_err() {
        return;
    }
    let call = dispatch::raw_session();
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (code, input) = line.split_once(' ').unwrap();
        println!("@{}", hex::encode(call(code.parse().unwrap(), &hex::decode(input).unwrap()).encode()));
    }
}

fn with(sealed: &[u8], data: Vec<u8>) -> Vec<u8> {
    SealedWith { sealed: sealed.to_vec(), data, extra: None }.encode()
}
fn sealed(r: Response) -> Vec<u8> {
    assert!(r.ok, "{:?}", r.reasons);
    SealedResponse::decode(&r.payload).unwrap().sealed
}
fn status(call: Call, blob: &[u8]) -> StatusResponse {
    StatusResponse::decode(&call(op::STATUS, blob).payload).unwrap()
}
/// A payment to an address of the attacker's, from a coin of its own (`n` picks it).
fn payment(n: u32, amount: u64) -> Vec<u8> {
    let (w, own) = (wallet(0x01), 10_000_000);
    let outs = [
        Out { spk: wallet(0x07).spk(0, n), amount, hint: None },
        Out { spk: w.spk(1, 0), amount: own - amount - 1_000, hint: Some((1, 0)) },
    ];
    build_psbt(&w, &[In::Own { branch: 0, index: n, amount: own, hint: true }], &outs, 2, false).psbt.serialize()
}
/// `INIT`: this copy is approved by it. No TPM.
fn born(call: Call) -> (Vec<u8>, State) {
    assert!(call(op::TEST_RESET_SESSION, &[]).ok);
    let mut state = seeds::honest().state.clone();
    set_best(&mut state, 250_100);
    state.mandate.destinations.unlisted.max_per_tx = BUDGET;
    state.mandate.destinations.unlisted.max_per_window = BUDGET;
    let init = InitRequest { network: 2, owner_pk: keys().owner.pk, recovery_pk: keys().recovery.pk, genesis: None };
    let req = TestInitRequest { init, seed: [0x01; 32], identity_sk: [0x55; 32], state: state.encode() };
    (InitResponse::decode(&call(op::TEST_INIT, &req.encode()).payload).unwrap().sealed, state)
}
/// The owner approves a start, seeing the current state.
fn approved(call: Call, blob: &[u8], s: &State) -> Vec<u8> {
    let st = status(call, blob);
    assert!(!st.boot_armed);
    let mut msg = Message::Arm {
        enclave_id: s.enclave_id,
        nonce: st.nonce + 1,
        boot_challenge: st.boot_challenge,
        seq_seen: st.seq,
        ops_seen: st.ops,
        expected_policy: st.policy_digest,
        sig: [0; 64],
    };
    keys().owner.sign(&mut msg);
    sealed(call(op::APPLY_MESSAGE, &with(blob, msg.encode())))
}
fn judged(call: Call, blob: &[u8], psbt: &[u8]) -> Result<Vec<u8>, Vec<String>> {
    let r = call(op::JUDGE, &with(blob, psbt.to_vec()));
    if r.ok {
        Ok(JudgeResponse::decode(&r.payload).unwrap().sealed)
    } else {
        Err(r.reasons)
    }
}
/// Judged and signed; what the attacker gets.
fn paid(call: Call, blob: &[u8], psbt: &[u8]) -> Result<Vec<u8>, Vec<String>> {
    let after = judged(call, blob, psbt)?;
    let r = call(op::SIGN, &with(&after, psbt.to_vec()));
    if !r.ok {
        return Err(r.reasons);
    }
    // each input really carries a signature by the wallet's key
    let signed = bitcoin::Psbt::deserialize(&SignResponse::decode(&r.payload).unwrap().psbt).unwrap();
    assert!(signed.inputs.iter().all(|i| i.partial_sigs.len() == 1 || i.final_script_witness.is_some()));
    SIGNED.with(|s| assert!(s.borrow_mut().insert(signed.unsigned_tx.compute_txid()), "the same payment twice"));
    Ok(after)
}
thread_local!(static SIGNED: RefCell<BTreeSet<bitcoin::Txid>> = const { RefCell::new(BTreeSet::new()) });

/// `feeder` is judged for 1,000 sat per round and signs nothing. Its state goes to `payer`, which signs a payment of
/// almost the whole budget on it. Returns what `payer` signed at one height.
fn trade(feeder: Call, fed: Vec<u8>, payer: Call) -> (u64, Vec<String>) {
    let (mut fed, mut taken) = (fed, 0);
    let big = BUDGET - ROUNDS * 1_000;
    for round in 0..ROUNDS {
        let n = u32::try_from(round).unwrap();
        fed = judged(feeder, &fed, &payment(50 + n, 1_000)).expect("the feeder's own budget covers it");
        match paid(payer, &fed, &payment(n, big)) {
            Ok(_) => taken += big,
            Err(r) => return (taken, r),
        }
    }
    (taken, vec![])
}

/// The bound of #141: two approved copies, one budget each in a window.
#[test]
fn each_copy_alone_keeps_to_one_budget() {
    let other = Copy::start();
    let there: Call = &|c, i| other.call(c, i);
    let session = dispatch::raw_session();
    let here: Call = &session;
    let (first, s) = born(there);
    assert!(here(op::TEST_RESET_SESSION, &[]).ok);
    let second = approved(here, &first, &s);
    let big = BUDGET - ROUNDS * 1_000;
    for (call, blob, n) in [(there, first, 0), (here, second, 1)] {
        let after = paid(call, &blob, &payment(n, big)).unwrap();
        assert!(paid(call, &after, &payment(10 + n, big)).is_err(), "a second budget in the same window");
    }
}

/// The copy that ran first feeds the one the owner approved last.
#[test]
fn the_newer_copy_takes_no_state_of_the_older_one() {
    let other = Copy::start();
    let there: Call = &|c, i| other.call(c, i);
    let session = dispatch::raw_session();
    let here: Call = &session;
    let (first, s) = born(there);
    assert!(here(op::TEST_RESET_SESSION, &[]).ok);
    approved(here, &first, &s);
    let (taken, end) = trade(there, first, here);
    println!(
        "signed by the newer copy at one height: {taken} sat, the budget of a window is {BUDGET}; stopped by {end:?}"
    );
    assert!(taken <= BUDGET, "{taken} sat in one window from one copy");
}

/// The other way round: the copy approved last feeds the one that ran first.
#[test]
fn the_older_copy_takes_no_state_of_the_newer_one() {
    let other = Copy::start();
    let there: Call = &|c, i| other.call(c, i);
    let session = dispatch::raw_session();
    let here: Call = &session;
    let (first, s) = born(there);
    assert!(here(op::TEST_RESET_SESSION, &[]).ok);
    let second = approved(here, &first, &s);
    let (taken, end) = trade(here, second, there);
    println!(
        "signed by the older copy at one height: {taken} sat, the budget of a window is {BUDGET}; stopped by {end:?}"
    );
    assert!(taken <= BUDGET, "{taken} sat in one window from one copy");
}

/// No second copy at any time. Before an ordinary restart root has the running signer judge ten small payments in a
/// row, signs none of them, and keeps the ten states. After the restart the owner sees the state they know and
/// approves it. The approved start then takes one kept state after the other.
#[test]
fn a_start_takes_no_state_kept_from_the_start_before() {
    let session = dispatch::raw_session();
    let call: Call = &session;
    let (known, s) = born(call);
    let (mut kept, mut last) = (vec![], known.clone());
    for n in 0..u32::try_from(ROUNDS).unwrap() {
        last = judged(call, &last, &payment(50 + n, 1_000)).unwrap();
        kept.push(last.clone());
    }
    let shown = status(call, &known);
    assert!(call(op::TEST_RESET_SESSION, &[]).ok); // the restart
    let now = status(call, &known);
    assert_eq!(
        (now.seq, now.ops, now.nonce, now.policy_digest),
        (shown.seq, shown.ops, shown.nonce, shown.policy_digest)
    );
    let approved = approved(call, &known, &s);
    let big = BUDGET - ROUNDS * 1_000;
    let (mut taken, mut end) = (0, vec![]);
    for (n, state) in std::iter::once(&approved).chain(&kept).enumerate() {
        match paid(call, state, &payment(u32::try_from(n).unwrap(), big)) {
            Ok(_) => taken += big,
            Err(r) => end = r,
        }
    }
    println!("signed after one restart at one height: {taken} sat, the budget of a window is {BUDGET}; the last answer {end:?}");
    assert!(taken <= BUDGET, "{taken} sat in one window from one copy");
}

/// The one state besides its last a copy has to take: a header update does not raise the count, and a host that could
/// not write the update's result goes on with the state it had (`signerd` does).
#[test]
fn a_header_update_that_was_not_written_does_not_stop_the_signer() {
    let session = dispatch::raw_session();
    let call: Call = &session;
    assert!(call(op::TEST_RESET_SESSION, &[]).ok);
    let (state, checkpoint) = gen::regtest_state(6);
    let init = InitRequest { network: 3, owner_pk: keys().owner.pk, recovery_pk: keys().recovery.pk, genesis: None };
    let req = TestInitRequest { init, seed: [0x01; 32], identity_sk: [0x55; 32], state: state.encode() };
    let before = InitResponse::decode(&call(op::TEST_INIT, &req.encode()).payload).unwrap().sealed;
    let one = gen::mine(&checkpoint, checkpoint.time + 600, 1);
    let two = gen::mine(&one, one.time + 600, 2);
    let update = |blob: &[u8], hs: Vec<[u8; 80]>| {
        let r = call(op::HEADERS, &with(blob, hs.concat()));
        assert!(r.ok, "{:?}", r.reasons);
        HeadersResponse::decode(&r.payload).unwrap().sealed
    };
    let lost = update(&before, vec![gen::raw(&one)]); // the host could not write this one
    let after = update(&before, vec![gen::raw(&one), gen::raw(&two)]);
    assert_eq!(call(op::FREEZE, &lost).reasons, ["STATE_ROLLBACK"], "neither the last one nor what it was made on");
    let stopped = sealed(call(op::FREEZE, &before)); // the host could not write `after` either
    assert_eq!(call(op::FREEZE, &after).reasons, ["STATE_ROLLBACK"], "once the next state is sealed only that one");
    sealed(call(op::FREEZE, &stopped));
}

/// Two messages of the owner for one number: an `unfreeze` that seemed lost, then a tightening. The two states that
/// come of them have the same number, the same count and the same `seq`.
#[test]
fn a_message_whose_number_was_used_by_another_is_void() {
    let other = Copy::start();
    let there: Call = &|c, i| other.call(c, i);
    let session = dispatch::raw_session();
    let here: Call = &session;
    let (first, s) = born(here);
    let frozen = sealed(here(op::FREEZE, &first));
    let signed = |mut m: Message| {
        keys().owner.sign(&mut m);
        m.encode()
    };
    let mut mandate = s.mandate.clone();
    mandate.destinations.unlisted.max_per_tx = 100_000;
    let (enclave_id, sig) = (s.enclave_id, [0; 64]);
    let tightening = signed(Message::PolicyUpdate { enclave_id, nonce: 1, mandate: mandate.encode(), sig });
    let unfreeze = signed(Message::Unfreeze { enclave_id, nonce: 1, sig });
    let current = sealed(here(op::APPLY_MESSAGE, &with(&frozen, tightening)));
    let twin = sealed(there(op::APPLY_MESSAGE, &with(&frozen, unfreeze))); // a start nobody approved
    let (a, b) = (status(here, &current), status(here, &twin));
    assert_eq!((a.nonce, a.ops, a.seq), (b.nonce, b.ops, b.seq));
    assert!(a.frozen && !b.frozen);
    let r = paid(here, &twin, &payment(0, BUDGET));
    assert_eq!(r, Err(vec!["STATE_ROLLBACK".to_string()]), "50 times the limit the owner has just set, and unfrozen");
}

/// REQ-r23 B3, vector 3. `INIT` needs no signature and is a seal. In a running load it makes that load's wallet
/// `STATE_ROLLBACK` at every operation, the blob its last header update was made on included (the exception ends at
/// every seal, not only at one of this wallet's), until a restart.
#[test]
fn an_init_in_a_running_load_stops_its_wallet_until_a_restart() {
    let session = dispatch::raw_session();
    let call: Call = &session;
    assert!(call(op::TEST_RESET_SESSION, &[]).ok);
    let (state, checkpoint) = gen::regtest_state(6);
    let init = InitRequest { network: 3, owner_pk: keys().owner.pk, recovery_pk: keys().recovery.pk, genesis: None };
    let req = TestInitRequest { init, seed: [0x01; 32], identity_sk: [0x55; 32], state: state.encode() };
    let before = InitResponse::decode(&call(op::TEST_INIT, &req.encode()).payload).unwrap().sealed;
    let one = gen::mine(&checkpoint, checkpoint.time + 600, 1);
    let r = call(op::HEADERS, &with(&before, gen::raw(&one).to_vec()));
    assert!(r.ok, "{:?}", r.reasons);
    let after = HeadersResponse::decode(&r.payload).unwrap().sealed;
    // both are good now: the update's result, and the blob it was made on
    let other = InitRequest { network: 3, owner_pk: keys().recovery.pk, recovery_pk: keys().owner.pk, genesis: None };
    assert!(call(op::INIT, &other.encode()).ok);
    let mut unfreeze = Message::Unfreeze { enclave_id: state.enclave_id, nonce: state.nonce + 1, sig: [0; 64] };
    keys().owner.sign(&mut unfreeze);
    let psbt = payment(0, 1_000);
    for blob in [&before, &after] {
        for (code, input) in [
            (op::FREEZE, blob.clone()),
            (op::HEADERS, with(blob, vec![])),
            (op::APPLY_MESSAGE, with(blob, unfreeze.encode())),
            (op::JUDGE, with(blob, psbt.clone())),
            (op::SIGN, with(blob, psbt.clone())),
        ] {
            assert_eq!(call(code, &input).reasons, ["STATE_ROLLBACK"], "op {code} after the INIT of another wallet");
        }
    }
    assert!(call(op::TEST_RESET_SESSION, &[]).ok); // the restart
    sealed(call(op::FREEZE, &after));
}
