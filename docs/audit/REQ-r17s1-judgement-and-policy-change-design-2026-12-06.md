# REQ-r17-S1 — supplement to REQ-r17: a judgement does not survive a change of policy — DESIGN — 2026-12-06

**Status:** sent to the auditor 2026-12-06. A supplement to `REQ-r17-post-audit-fixes-design-2026-12-06.md` §2 (F1), on
the same branch and pull request (#50). **No code of the fix is written**; the reproducer is committed (red).

**Where it comes from.** The co-author's review of REQ-r17 on pull request #50 (2026-12-06, a reading of the code,
nothing run). The dev verified it by running it: `enclave/rcore/tests/replay.rs`
`reaudit_1206_f1_a_judgement_does_not_survive_a_change_of_policy`, two cases, both red at `1b33057`.

## 1. The defect

F1 made SIGN read the liveness gates JUDGE reads. One thing JUDGE relies on is still not re-read: **the policy the
judgement was made under.**

- `Envelope.last_judged` is written by a successful JUDGE (`ops.rs`, `judge_op`) and cleared by nothing. Every other
  operation re-seals the same envelope, so the judged PSBT's hash stays in the blob.
- SIGN accepts when `last_judged.psbt_hash` is the PSBT's and `last_judged.seq == state.seq`. APPLY, FREEZE and
  HEADERS do not move `seq`.
- SIGN then classifies against the mandate in force and signs. It checks no cap — the caps were JUDGE's.

So a payment judged under one mandate is signed under another, in two ways:

1. **The owner's tightening between JUDGE and SIGN.** JUDGE 5 000 sat with the unlisted per-transaction cap at
   10 000; APPLY a tightening of the cap to 1 000 (in force at once); SIGN on the post-APPLY blob signs. A new JUDGE
   of the same payment on that blob refuses `CAP_UNLISTED_TX`.
2. **A pending change that matures between JUDGE and SIGN.** With H-1 fixed, the removal of a trusted entry waits
   for the timelock. JUDGE 900 sat under the entry's cap; HEADERS past the activation height; SIGN's own
   `activate_pending` installs the mandate in which the address is unlisted (cap 500) and SIGN signs.

**What it is worth to an attacker.** The host holds one judged, unsigned payment (the window is already charged for
it, and a second JUDGE replaces the first). It is signed after the owner's tightening instead of before. The amount
is within the policy that was in force at JUDGE. It is `POLICY.md`'s "a tightening applies at once" that is untrue
for that one payment, and the same class as F1: SIGN not repeating what JUDGE relies on.

**Liveness.** `signerd` runs JUDGE and SIGN back to back under one lock; an honest host puts nothing between them.

## 2. The fix proposed (no new field, no wire change, no new reason)

1. **APPLY clears the judgement.** `apply_message`, on the accepted path, sets `env.last_judged = None` before the
   seal. Every owner message — update, cancel, freeze-by-message, unfreeze, rotation, recover, arm, anchor — ends the
   judgement; SIGN on that blob is `PSBT_PARSE`, as for a blob that judged nothing. The host judges again, under the
   policy in force.
2. **SIGN refuses when its own activation changed the mandate.** `sign_op` keeps the mandate it opened, calls
   `activate_pending`, and refuses `PSBT_PARSE` with no state change when the mandate is no longer equal. (A due
   owner rotation changes the owner key, not what a payment is judged by, and does not refuse.)

`FREEZE` (the host's own op) and `HEADERS` do not clear: after FREEZE the liveness gate refuses; after HEADERS the
gate re-reads the chain, and the only way headers change the policy is a matured pending change, which is rule 2.

**The alternative, not proposed:** `LastJudged` carries the policy digest seen at JUDGE and SIGN compares it. It
covers any future policy-changing operation by construction, but it changes the envelope's format; rule 1 + rule 2
cover every operation that exists, and the injected defects below hold a future one to the same property through
the dispatcher's model.

## 3. Proof

- The reproducer above, both cases, each followed by a JUDGE on the same blob that refuses by the new cap, and a
  control (JUDGE then SIGN with nothing between signs).
- The fuzz dispatcher's model (F10): APPLY drops the model's judged record; SIGN refuses when the model's activation
  changes the mandate. A dispatcher seed: JUDGE, APPLY (a tightening), SIGN.
- Two injected defects: rule 1 removed; rule 2 removed. Each must be caught by the replay gate.
- `ENCLAVE.md` §4 (the two-phase rule) and `POLICY.md` §5 say that a judgement ends with any owner message and with
  a matured change.

## 4. Questions for the auditor

1. Is rule 1 + rule 2 accepted, or is the digest in `LastJudged` required?
2. The reason: `PSBT_PARSE` for both (what SIGN already answers when the blob holds no judgement for this PSBT), or
   another existing reason?
3. Should a successful `HEADERS` clear the judgement too (uniform: "a judgement lives until the next sealed blob")?
   The dev proposes not: it would make rule 2 unreachable, and a guard no test can reach is a hollow one.

## 5. Two more points from the same review, for a ruling (no code proposed here)

- **F3, the median-time rule on a deep candidate.** A fork point among the oldest ten headers of `recent` leaves the
  candidate's first headers fewer than eleven ancestors for the median, so the check is laxer than consensus there.
  A header Core would reject for its time could then count towards a freeze. It still needs valid proof of work and
  more work than the best chain, and the outcome is the fail-closed one (a freeze, the owner re-pins). The dev
  proposes a sentence in `THREAT-MODEL.md` (the header feed) and no code. On signet the work is signet's: the fix
  raises the cost of a freeze from nothing to signet work, which the threat model's cheap-work row already names;
  the F3 entry will point to it.
- **F2's neighbour (owner-cli, pull request #51).** In the normal path the `Arm`/`Anchor` message binds the
  *record's* counts from before the status was read, not the attested counts just read (`override_check`,
  `seq_seen`/`ops_seen`). Binding the larger of the two would close the window between the owner's two readings at
  the enclave as F2 closed it in the record. It is not a finding of the audit. The dev asks: is it part of F2 (fixed
  in #51), or an issue for after the release?
