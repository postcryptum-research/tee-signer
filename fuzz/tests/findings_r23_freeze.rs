//! REQ-r23 B and B2, issue #163 (found by the co-author, 2026-12-30, and again in his review of PR #168): `FREEZE`
//! raises a state's operation count without a signature, in any load. Within one load the operation mark refuses
//! the older state (part B); across two loads only the third mark does, the number of the owner's last message
//! (part B2). The vectors are the co-author's; the last one is the dev's.

use signer_core::proto::{
    op, InitRequest, InitResponse, Response, SealedResponse, SealedWith, StatusResponse, TestInitRequest,
};
use signer_core::state::State;
use signer_core::update::Message;
use tee_signer_fuzz::fixtures::*;
use tee_signer_fuzz::{dispatch, seeds};

type Call<'a> = &'a dyn Fn(u32, &[u8]) -> Response;

fn with(sealed: &[u8], data: Vec<u8>) -> Vec<u8> {
    SealedWith { sealed: sealed.to_vec(), data, extra: None }.encode()
}

fn sealed(r: Response) -> Vec<u8> {
    assert!(r.ok, "{:?}", r.reasons);
    SealedResponse::decode(&r.payload).unwrap().sealed
}

fn ops(call: Call, blob: &[u8]) -> u64 {
    StatusResponse::decode(&call(op::STATUS, blob).payload).unwrap().ops
}

/// 0.99 BTC to the cold wallet.
fn payment() -> Vec<u8> {
    let (w, own, amount) = (wallet(0x01), 200_000_000, 99_000_000);
    let outs = [
        Out { spk: wallet(0x02).spk(0, 0), amount, hint: None },
        Out { spk: w.spk(1, 0), amount: own - amount - 1_000, hint: Some((1, 0)) },
    ];
    build_psbt(&w, &[In::Own { branch: 0, index: 5, amount: own, hint: true }], &outs, 2, false).psbt.serialize()
}

/// One start of the enclave, no TPM, the base mandate: 1 BTC per payment.
fn start(call: Call) -> (Vec<u8>, State) {
    assert!(call(op::TEST_RESET_SESSION, &[]).ok);
    let mut state = seeds::honest().state.clone();
    set_best(&mut state, 250_100);
    let init = InitRequest { network: 2, owner_pk: keys().owner.pk, recovery_pk: keys().recovery.pk, genesis: None };
    let req = TestInitRequest { init, seed: [0x01; 32], identity_sk: [0x55; 32], state: state.encode() };
    (InitResponse::decode(&call(op::TEST_INIT, &req.encode()).payload).unwrap().sealed, state)
}

/// The owner's update to 0.001 BTC per payment, a tightening.
fn tightening(s: &State, nonce: u64) -> Vec<u8> {
    let mut m = s.mandate.clone();
    m.limits.max_per_tx = 100_000;
    m.destinations.trusted[0].max_per_tx = 100_000;
    m.destinations.unlisted.max_per_tx = 100_000;
    let mut msg = Message::PolicyUpdate { enclave_id: s.enclave_id, nonce, mandate: m.encode(), sig: [0; 64] };
    keys().owner.sign(&mut msg);
    msg.encode()
}

fn unfreeze(s: &State, nonce: u64) -> Vec<u8> {
    let mut msg = Message::Unfreeze { enclave_id: s.enclave_id, nonce, sig: [0; 64] };
    keys().owner.sign(&mut msg);
    msg.encode()
}

/// The owner's approval of this start, for the state they know: its counts and its policy.
fn arm(call: Call, blob: &[u8], s: &State) -> Vec<u8> {
    let st = StatusResponse::decode(&call(op::STATUS, blob).payload).unwrap();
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
    msg.encode()
}

/// The states of the scenario: the current one after a freeze, the owner's `unfreeze` (1) and a tightening (2); and
/// the older, frozen one, frozen again in a load nobody approved until its count is past the current one's.
fn current_and_lifted_older(call: Call) -> (Vec<u8>, Vec<u8>, State) {
    let (first, s) = start(call);
    let frozen = sealed(call(op::FREEZE, &first));
    let lifted = sealed(call(op::APPLY_MESSAGE, &with(&frozen, unfreeze(&s, 1))));
    let new = sealed(call(op::APPLY_MESSAGE, &with(&lifted, tightening(&s, 2))));
    assert!(call(op::TEST_RESET_SESSION, &[]).ok); // a load without an approval: its marks are zero
    let mut old = frozen;
    while ops(call, &old) <= ops(call, &new) + 1 {
        old = sealed(call(op::FREEZE, &old));
    }
    (new, old, s)
}

/// Within one load (part B): the state from before a tightening cannot be frozen, so no `unfreeze` revives it.
#[test]
fn finding_issue_163_an_older_state_is_not_frozen_in_the_same_load() {
    let session = dispatch::raw_session();
    let call: Call = &session;
    let (old, s) = start(call);
    let new = sealed(call(op::APPLY_MESSAGE, &with(&old, tightening(&s, 1))));
    assert_eq!(call(op::JUDGE, &with(&new, payment())).reasons, ["CAP_TX", "CAP_TRUSTED_TX"]);
    assert_eq!(call(op::FREEZE, &old).reasons, ["STATE_ROLLBACK"]);
}

/// The marks live in one start. Root freezes the older state in a start nobody approved, where they are zero, and
/// presents it in the next one, which the owner approves for the current state.
#[test]
fn finding_issue_163_a_state_frozen_in_another_start_stays_a_rollback() {
    let session = dispatch::raw_session();
    let call: Call = &session;
    let (new, old, s) = current_and_lifted_older(call);
    assert!(call(op::TEST_RESET_SESSION, &[]).ok); // the next start, approved for the current state
    let armed = sealed(call(op::APPLY_MESSAGE, &with(&new, arm(call, &new, &s))));
    assert_eq!(call(op::JUDGE, &with(&armed, payment())).reasons, ["CAP_TX", "CAP_TRUSTED_TX"]);
    let r = call(op::APPLY_MESSAGE, &with(&old, unfreeze(&s, 1)));
    assert_eq!(r.reasons, ["STATE_ROLLBACK"], "an old unfreeze put the older mandate back to work");
}

/// The emergency stop itself: twice in a row on the current state, and the owner lifts it.
#[test]
fn the_current_state_freezes_twice_and_the_owner_lifts_it() {
    let session = dispatch::raw_session();
    let call: Call = &session;
    let (first, s) = start(call);
    let twice = sealed(call(op::FREEZE, &sealed(call(op::FREEZE, &first))));
    assert_eq!(call(op::JUDGE, &with(&twice, payment())).reasons, ["FROZEN"]);
    let lifted = sealed(call(op::APPLY_MESSAGE, &with(&twice, unfreeze(&s, 1))));
    assert!(call(op::JUDGE, &with(&lifted, payment())).ok);
}

/// RESP-r23, conditions (a) and (c): a state that another load of the enclave froze, whatever count it gave it, is a
/// rollback at each of the five operations that work on a state, in a load the owner approved. A copy running
/// beside this one is that other load: the marks are the load's own memory and no call carries them across, so what
/// decides here is the blob it hands over and nothing else. (One process holds one load, so the other copy's work
/// is done before this load starts. That covers a copy whose blobs are from before this load's approval. A copy the
/// owner approves LATER seals blobs with a higher message number, and this mark accepts those: issue #171, closed by
/// REQ-r23 B3 — `tests/foreign_state.rs`, with a second process as the second copy.)
#[test]
fn a_state_frozen_by_another_load_is_a_rollback_at_every_operation() {
    let session = dispatch::raw_session();
    let call: Call = &session;
    let (new, old, s) = current_and_lifted_older(call);
    assert!(call(op::TEST_RESET_SESSION, &[]).ok);
    let armed = sealed(call(op::APPLY_MESSAGE, &with(&new, arm(call, &new, &s))));
    assert!(ops(call, &old) > ops(call, &armed), "the older state's count is past the approved one's");
    assert_eq!(call(op::FREEZE, &old).reasons, ["STATE_ROLLBACK"]);
    assert_eq!(call(op::APPLY_MESSAGE, &with(&old, unfreeze(&s, 1))).reasons, ["STATE_ROLLBACK"]);
    assert_eq!(call(op::HEADERS, &with(&old, Vec::new())).reasons, ["STATE_ROLLBACK"]);
    assert_eq!(call(op::JUDGE, &with(&old, payment())).reasons, ["STATE_ROLLBACK"]);
    assert_eq!(call(op::SIGN, &with(&old, payment())).reasons, ["STATE_ROLLBACK"]);
    // and the approved state goes on working
    assert_eq!(call(op::JUDGE, &with(&armed, payment())).reasons, ["CAP_TX", "CAP_TRUSTED_TX"]);
}
