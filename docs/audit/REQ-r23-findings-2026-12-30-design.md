# REQ-r23 — four findings of 2026-12-30: the restart approval names the wallet; FREEZE checks the marks; a new window length is applied once; an own input does not lift the index bound — design — 2026-12-30

**To the auditor. Design only: no line of `core/` or `enclave/` is written before a DESIGN-PASS.** Four findings by
the co-author (issues #166, #163, #164, #165), each confirmed by the dev by a run of the co-author's own test on the
build box, in a fresh clone of the public repository at `e7f14c2` (2026-12-30). The four parts are separate scopes
with their own vectors; A is the one that matters most. §6 asks about the order of this round, REQ-r22 and the full
audit of issue #150.

| Part | Issue | What is wrong | Who is affected | Run at `e7f14c2` |
|---|---|---|---|---|
| A | #166 | `INIT` of any other wallet, or an `Arm` by another wallet's owner, approves the restart for every wallet without a TPM | wallets without a TPM; wallets bound by a later `Anchor`, for their states from before it | the co-author's regression test in `enclave/rcore/tests/replay.rs` **fails**: after the foreign `INIT`, `JUDGE` on the waiting wallet returns no refusal where `NOT_ARMED` is expected |
| B | #163 | `FREEZE` checks no mark and raises the blob's count, so an older state is frozen until its count has caught up and then comes back with an `unfreeze` | wallets without a TPM | his three tests in `fuzz/tests/` **pass** (they assert the defect) |
| C | #164 | after a change of `limits.window.blocks` the remembered payments are moved on a copy at every request and never age | every wallet whose owner changes the window's length | his test in `core/tests/window_r15.rs` **fails** |
| D | #165, second effect | an own input at any index lifts the bound for own outputs to that index | every wallet | his test in `fuzz/tests/` **passes** (it asserts the defect) |

The project's T2 node: its wallet was born with the TPM's chain index, so A and B do not reach it. C and D do; its
mandate's window length has not been changed, and nothing has been signed on it yet.

## A. The restart approval names the wallet (#166)

**Today.** A load's approval is one record in the session: armed, an operation count, an anchor identity
(`enclave/rcore/src/session.rs:113-125`, `armed_for`). The identity is the TPM anchor's digest, and all zeros for a
state without one (`anchor_id`, `enclave/rcore/src/ops.rs:413-416`). `INIT` arms the load at count 0 under the
genesis anchor's identity or zeros (`:595-600`), and needs no signature. An `Arm` or `Anchor` that applies arms at
the sealed state's count and identity (`:978-989`). The wallet is in none of it. So for states without a TPM:

1. root restarts the enclave and calls `INIT` with keys of its own: the load is armed at `(0, zeros)`;
2. any state of the real wallet without a TPM has a count ≥ 0 and the identity zeros: `JUDGE` and `SIGN` accept it.

An `Arm` signed by the owner of a wallet root made up does the same, so taking the approval out of `INIT` is not
enough. Repeated restarts give a full window budget each; the co-author's run signed six times the window's budget
in one window. With an `unlisted` budget that is in the end the balance. No owner message is needed.

Also affected: a wallet bound by a first `Anchor` after its creation, for its states from before that `Anchor` and
for a new `INSTALL` of its first blob. `docs/THREAT-MODEL.md` (the row "Keys-only INSTALL in a fresh process",
C-R13-1) relies on that lineage being unarmed.

**Proposed.** One arm identity, used wherever a load is approved or checked:

    arm_identity = SHA-256(enclave_id ‖ tpm_identity)        tpm_identity = the anchor's digest, or 32 zero bytes

`enclave_id` is `SHA-256(identity_pk)`, which a state carries and a keys-only blob gives through its `identity_sk`.
Sites: `INIT` and `TEST_INIT` (`arm_at`), `INSTALL` of a blob born bound (`arm_at`), the fresh-proof path of
`open_full_fresh` (`arm_at`), `apply_message` for `Arm` and `Anchor` (`arm_at`), every `armed_for` check, and the
`boot_armed` field of `STATUS`. Nothing sealed changes: the record lives in the session only. The co-author's
change, as posted in #166, is the candidate; with it his regression test passes and every other test of `rcore`
passes (his run; the dev has run only the failing side).

What stays as it is: `INIT` arms the load for the wallet it creates. That is the attended first setup, and the
owner verifies that wallet by attestation before funding it.

**Vectors (A).**

1. A wallet without a TPM, installed; restart; `JUDGE` → `NOT_ARMED`; `INIT` with other keys succeeds; `JUDGE` and
   `SIGN` on the waiting wallet's state → `NOT_ARMED`. (The co-author's test.)
2. The same, with an `Arm` signed by the other wallet's owner applied to the other wallet's state: the waiting
   wallet stays `NOT_ARMED`; the other wallet is armed.
3. The first setup is unchanged: `INIT`, `INSTALL`, `JUDGE` in one load are armed without an `Arm`.
4. The waiting wallet's own owner `Arm` arms it, and does not arm the other wallet.
5. A wallet bound by a later `Anchor`: restart, foreign `INIT`, then its state from before the `Anchor` →
   `NOT_ARMED`; a new `INSTALL` of its first blob gives a state whose `STATUS` shows `boot_armed` false and whose
   `JUDGE` is `NOT_ARMED`.
6. Wallets born bound, with and without a chain: every existing replay test passes unchanged.
7. Five restarts, each with a foreign `INIT`: no payment is signed on the waiting wallet.
8. The fuzz dispatcher models the approval by the same rule (`fuzz/src/dispatch.rs:679-686`, `:1420`): the same
   change there, and a seed of vector 1, so that the harness can see the class.

**Question A1.** Do you want a domain tag in the hash, or is the fixed 64-byte input enough?
**Question A2.** Is there a reason to keep any approval that is not bound to a wallet (the `auto-arm` build is
compiled apart and is not touched)?

## B. FREEZE checks the marks like every other operation (#163)

**Today.** R13 refuses a blob whose operation count is below the highest this load has sealed or opened
(`check_ops`, `enclave/rcore/src/session.rs:162-165`; `STATE_ROLLBACK`). `FREEZE` is the stated exception
(`docs/ENCLAVE.md:136`: "the one op that checks no mark … and still raises it"). It also adds one to the count of
the blob it freezes. So an older blob can be frozen repeatedly until its count reaches the mark; from then on
`check_ops` passes. An `unfreeze` — the owner's new one, or an old one, since it names only the enclave and the
next nonce and the older state's nonce is old — puts the older state, old mandate included, back to work. No `Arm`
is asked for, because nothing restarted. With a TPM the proof of the counter does not fit the older state.

Bounded by: a payment signed since stops it (`SEQ_BEHIND_SESSION`, his third test); the gain is the older
mandate's limits.

RESP-r13 (`docs/audit/RESP-r13-reaudit-impl-2026-12-03.md:33`) called a frozen older state harmless because it is
itself a rollback. It did not weigh that the freeze raises that state's count.

**Proposed.** `FREEZE` compares both marks as every other sealing operation does and refuses an older blob with
`STATE_ROLLBACK`. Nothing is lost: an older blob cannot sign in this load anyway, and the daemon freezes the blob
it holds, which is the current one. `docs/ENCLAVE.md:136` changes with the code.

**Vectors (B).** His three tests, inverted: (1) `FREEZE` of the state from before a tightening → `STATE_ROLLBACK`,
and the `unfreeze` on it has nothing to apply to; (2) the replay of an old `unfreeze` on an older frozen blob →
refused at the `FREEZE`; (3) `FREEZE` of the current blob succeeds, twice in a row as well, and the owner's
`unfreeze` lifts it; (4) the TPM-bound replay tests unchanged; (5) the fuzz dispatcher's rule
(`fuzz/src/dispatch.rs:980-991`) follows.

Host side, in the same round but not waiting for it: `owner-cli unfreeze` compares the status with the wallet
record as `arm` and `anchor` do and refuses when a count is behind.

**Question B1.** After a restart both marks are 0 and the load is unarmed. Is there a case in which the emergency
stop must still be accepted on a blob below the mark, which this rule would take away?

## C. A new window length is applied once, where the mandate changes (#164)

**Today.** `roll_window` (`core/src/state.rs:658-672`) collapses the rings into one bucket at the best height when
the mandate's window length gives another geometry. `judge` calls it on a copy (`core/src/judge.rs:115-117`), and a
refusal discards the copy. `apply_message` installs a tightening without touching the window, and
`activate_pending` installs a pending mandate without touching it. So after a change of length, as long as every
request is refused, each request collapses again at a later height and the usage never ages: `CAP_WINDOW` for
good. REQ-r15 §2 asked for the move "at activation". The existing tests call `roll_window` on the state itself and
cannot see it.

Nothing can be stolen; the signer refuses too much, and the way out is a looser mandate after its timelock.

**Proposed.** The move happens once and is sealed with the change:

- a tightening that applies at once: in `apply_message`, at the best height;
- a pending mandate: in `activate_pending`, at the pending change's `activation_height`, not at the best height
  (an activation is also kept only when an operation is).

`roll_window` then never meets a geometry it has to collapse, and keeps only the advance. The co-author's change as
posted in #164 is the candidate; with it his test passes and every other test of the core passes (his run).

**Question C1 (his point 3).** Should payments that had already left the old window come back under the new
length? Today they do if nothing was accepted since. The dev's proposal: advance the window under the **old**
geometry to the height of the change first, then collapse. What had left the old window stays gone, whatever was
or was not sealed in between; what was still inside counts for one full new window. It depends on heights only.
The stricter alternative (everything remembered comes back) is the present behaviour made reliable.

**C1 is decided (2026-12-30).** The owner's answer, given to the dev in his session and relayed here: no — payments that had already left the old window do not come back. That is the rule the branch has (advance under the old geometry to the change height, then collapse), and the one the auditor recommended.

**Vectors (C).** (1) His test: after 144 → 288 at once and after 144 → 72 through the timelock, a small payment is
refused one block before a full new window has passed since the change and accepted at it, with any number of
refused requests in between. (2) The length kept: unchanged behaviour. (3) A pending change activated by the first
operation long after its activation height: the usage is counted from the activation height. (4) The answer to C1
as its own vector: four payouts, 1,000 quiet blocks, then the change. (5) The fuzz policy model
(`fuzz/src/policy.rs:1167-1178`) goes through `judge`, as the enclave does.

Documents with the fix: `docs/POLICY.md:194` (true again), `docs/FAQ.md:570-572` in both languages (the budget of
a payment returns 145 to 156 blocks after it, not "144 blocks from the window's start").

## D. An own input does not lift the index bound beyond what an own output may use (#165, second effect)

**Today.** An own output is accepted up to `ownIndexGap` above the branch's bound (`core/src/classify.rs:476-480`).
An own input is accepted at any index (`:375-390`), rightly: a store with many unpaid invoices must be able to
spend its coins. But the input also raises the bound to its own index (`core/src/judge.rs:279-288`). So somebody
pays 2,000 sat to the wallet's address 2,000,000,000, the server spends that coin, and the bound is there: a
payment of all coins to change address 2,000,000,050 is accepted, only the fee counts as outflow, and no limit
stops it. The coins still belong to the seed. Neither the monitor nor a wallet restored from the recovery file
looks there. A compromised BTCPay is enough.

RESP-r4 (`docs/audit/RESP-r4-monitor-design-2026-11-03.md:33-41`, condition C-R4-1, marked discharged) rests on
"the enclave takes a path as its own only up to `ownIndexGap` above the highest index used". That holds for
outputs only.

**Proposed.** An own input raises the bound only if its index lies within what an own output may use today, that
is at most `ownIndexGap` above the bound. A farther input is still accepted and spent; the bound stays. Then the
sentence of C-R4-1 is true for outputs, and no coin is locked.

**Vectors (D).** (1) His test, inverted: after the coin at index 2,000,000,000 is spent the bound is unchanged and
the payment to index 2,000,000,050 is refused with `CHANGE_INDEX_BEYOND_GAP`. (2) An input at `bound + gap` raises
the bound; one at `bound + gap + 1` is spent and does not. (3) A store that receives on receive index 5,000 with
a bound of 10 spends that coin and gets its change at the next change index: accepted.

The monitor's side of #165 (the range it scans, a warning when the limit cuts it, the note in
`docs/CONTINUITY.md`) is the owner's tool and the documents and comes as pull requests of their own. C-R4-1 should
be looked at again with it.

**Question D1.** Is "within the output range" the right bound for an input, or do you want inputs to raise the
bound never (outputs alone do)?

## 6. Order

The dev's proposal, for you to correct: this request and REQ-r22 (#159) are one fix round with one new
measurement, built **before** the full audit that issue #150 asks for, because part A is what a wallet without a
TPM rests on. The full audit then reads the range up to that commit, and the code of REQ-r21 comes after it.
`docs/RELEASES.md` keeps a fix cycle's measurement in the generation that was audited, so the round does not start
a second audit. The host-side stopgaps (`owner-cli unfreeze`, the monitor's range) do not wait.

## 6a. After the co-author's review of the same day: parts B and D change, and need your word again

His review of PR #168 (2026-12-30, 11:26 UTC) is the source of both points. Your DESIGN-PASS of parts A and C is
not touched. Parts B and D as passed are in the branch of PR #169; what follows would replace them.

### B2. A third mark: the number of the owner's last message (#163, across two starts)

**The gap in part B.** The marks live in one load. In a load nobody has approved they are 0, and `FREEZE` needs no
approval. Root freezes the older state there until its count is past the current state's, and presents it in the
next load, which the owner approves for the current state. An old `unfreeze` then applies to it.

**Confirmed by a run** (build box, the code of PR #169 at `1cae074`, no TPM, his vector as a file in `fuzz/tests/`):
`a_state_frozen_in_another_start_stays_a_rollback` fails with `left: []`, `right: ["STATE_ROLLBACK"]`; with three
prints of mine added, the old `unfreeze` is accepted, the 0.99 BTC payment is judged, and it is signed. The bound of
#163 holds: the gain is the older mandate's limits.

Read in the code, not run: `HEADERS` does not open a second way, because it is the one seal that does not advance
the operation count (`enclave/rcore/src/ops.rs`, `seal_or(&mut env, false)`); `JUDGE` and `SIGN` ask for the
approval; every other seal that advances the count applies a signed message. So `FREEZE` is the only operation
that raises a count without a signature and without an approval.

**Proposed (his rule).** The load keeps a third mark beside the two it has: the highest `nonce` of any state it
has sealed. A state whose `nonce` is below it is `STATE_ROLLBACK`, checked wherever the operation mark is checked
(`APPLY_MESSAGE`, `FREEZE`, `HEADERS`, `JUDGE`, `SIGN`); `INSTALL` presents 0. Why it holds where the count does
not: `nonce` moves only in `core/src/state.rs` and only with a verified signature of the owner's key or of the
recovery key, and an `Arm` uses one up (`apply_arm`, `s.nonce = next`). So in a load the owner approved, the mark
is one past every state from before that approval, whatever was done to those states' counts elsewhere. An honest
server never meets the mark, because every message that raises `nonce` raises the count too.

**What it does not cover, and what does.** (1) An `unfreeze` the owner signs anew for the older state brings it
level with the current one: the comparison in `owner-cli unfreeze` (status against the wallet record) is the guard,
and it comes as a host pull request first. (2) Two states with the same `nonce` that differ only in payments are
the sequence mark's and the `Arm`'s bindings (`seq_seen`, `ops_seen`), as today. (3) A wallet bound to a TPM is
not reached, as before.

**Vectors (B2).** (1) His vector: an older state frozen in an unapproved load, the next load approved for the
current state, the old `unfreeze` on the older state → `STATE_ROLLBACK`. (2) The current state freezes twice in a
row and the owner lifts it. (3) The unit test of the marks: a count raised without a message does not pass
(`check_ops(9, 0)` after `raise_ops(5, 1)` is false). (4) A harness property of its own, since the model follows
the same rule and could not have seen this: in an approved load nothing is signed on a state whose `nonce` is
below the `Arm`'s. (5) Cases for `fuzz/injected-defects.sh`: the sequence check in `FREEZE` removed, the `nonce`
half of the mark removed; the existing case at its line 189 follows the new signature. (6) Not run by anyone yet:
a second copy of the enclave beside the running one in place of the unapproved load. The rule is the same; I will
state in the implementation request whether a test covers it.

**Question B2.** Is the `nonce` mark the right third mark, and is "every place that checks the operation mark"
the right set of places?

### D2. An input beyond the range raises the bound by at most `ownIndexGap` per signing (#165)

**What part D takes away.** D-5 of the first round was on purpose (`docs/audit/REQ-r1-signer-core-2026-11-03.md:63`,
accepted in `docs/audit/RESP-r1-signer-core-2026-11-03.md:29`): the enclave learns receive indices only from
spends, and without it a payment to the wallet's own recent receive address is refused. With part D as passed, a
store that spends coins at receive indices 150, 300, 450 and 600 keeps the bound 0, and a payment to its own
address 602 is `CHANGE_INDEX_BEYOND_GAP`; no mandate helps, because `ownIndexGap` is at most 100
(`core/src/mandate.rs:36`). His run; I have read the rule and agree, and have not run it.

**Proposed (his rule).** An own input at any index raises the bound, but to no more than the bound the state held
at entry plus `ownIndexGap`: `new = max(old, min(index + 1, entry + gap))`. An own output can already move the
bound that far in one signing, so root gains nothing over today's outputs, and the single far coin of #165 moves
the bound by one gap, not by two billion. Still measured against the bound at entry, as your D1 asks.

**Stays as a documented limit:** a store that takes more than `ownIndexGap` new receive addresses per payout falls
behind; a payment to its own far address is refused, and change goes to a change address. This goes into
`docs/POLICY.md` and the FAQ with the code, and `docs/DESIGN.md:192` is corrected to the rule that is built.

**Vectors (D2).** (1) The coin at index 2,000,000,000: after the spend the bound is `gap`, and the payment to
index 2,000,000,050 is refused. (2) The store at 150, 300, 450, 600: the bound rises by one gap per signing and
the payment to 602 is accepted once it is within range (his run: caught up after ten payouts from 600). (3) Many
far inputs in one transaction raise the bound by one gap, not by one gap each.

**Question D2.** Do you accept the softer rule in place of part D as passed?

### Order (addition to section 6)

The co-author agrees with the order and asks that it be named for what it is: an exception to
`docs/RELEASES.md:65-66`, where a full audit comes before the next round of changes to `core/` or `enclave/`. The
reason is part A. The build of this round is deployed on the node before the audit reads it, since the audit reads
code that has run. I will write the exception into `docs/RELEASES.md` with the implementation, if you agree.

## 7. The reproducers

The four test files are in the issues, word for word, and were run unchanged. They are not committed here: two
assert the defect. Each part's vectors name its test.
