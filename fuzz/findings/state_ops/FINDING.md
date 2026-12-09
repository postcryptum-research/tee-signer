# Open findings — `state_ops`

A finding is a committed reproducer that fires an agreed oracle (REQ-r10 §3 "findings path"). It stays here, and
the replay test asserts it **still fires**, until the fix or the auditor's ruling lands; then the file moves to
`regressions/state_ops/` and the entry below gets its RESP reference. Nothing is fixed quietly.

## F-2026-11-21-01 — `apply_arm` / `apply_anchor` verify the owner's signature against the owner **before** a due rotation activates (F4)

**Status:** RESOLVED on branch `r10-f02-owner-at-activation` (`REQ-r10-f02-owner-at-activation-timelock-cap-2026-11-21.md`;
**IMPL-PASS** `docs/audit/RESP-r10-f02-owner-at-activation-impl-2026-11-21.md` at `fc6c709`, merged via PR #5; **deployed 2026-11-21 17:11Z** as MRENCLAVE `9a18d5a8…`). The reproducer now lives in
`regressions/state_ops/` and passes. Originally: OPEN — **ruled a DEFECT by the auditor, 2026-11-21, severity LOW** (`RESP-r10-fuzzing-p2i-impl-2026-11-21.md` §2:
`Anchor` re-pins the rollback-protection root — AK, NV name, expected counter — so one more `Anchor` for the key being
retired is a one-shot re-rooting of rollback trust, bounded by the new owner's next `Anchor`; the direction is backwards
for what rotation is for). Fix authorized as drafted (activate first, verify against `s.owner_pk`), break-tested both
ways, in the next core round (`REQ-r10-f02-owner-at-activation-timelock-cap-2026-11-21.md`); the reproducer moves to
`regressions/` when that fix lands with its IMPL-PASS. Found by the `state_ops` target in the post-fix shakeout of phase 2
pass (i) (2026-11-21, two workers, within ten minutes). **Reproducer:**
`F-2026-11-21-01-arm-anchor-pre-activation-owner` — four scripted steps: `RotateOwner` to the witness key (pending
owner at `best + timelock`), the chain advanced 561 blocks (the rotation is due), then an `Anchor` signed by the
**new** owner ⇒ `POLICY_SIG`. `cargo run --no-default-features --example explain -- state_ops <file>` is not wired
for this target; the records decode as `[kind, flags, a, b, e, …]` per `src/structured.rs` (`4 0 0 bb`, `9 bb 46 …`,
`7 0 0 07`, `0 …`).

**What fires.** The harness's rule "the owner who may sign an operation is the owner at that operation" — i.e. after
a due pending rotation has activated — holds for every `apply_message` arm (`state.rs:401–408`: `s =
self.clone(); s.activate_pending(); … msg.verify(&s.owner_pk)`) but **not** for `apply_arm` (`state.rs:557`) and
`apply_anchor` (`state.rs:611`), which verify `msg.verify(&self.owner_pk)` — the owner **before** `activate_pending`
runs on the clone three lines later.

**Effect, as the dev reads it (for the auditor's ruling, not a verdict).** During the window between a rotation's
activation height and the next accepted operation (activation is lazy, by design):
1. the **new** owner's `Arm` or `Anchor` is refused `POLICY_SIG` — a liveness nit; any other owner message (even a
   harmless `Cancel`, verified against the post-activation owner) activates the rotation, after which the new
   owner's `Arm`/`Anchor` is accepted;
2. the **old** owner key still signs one accepted `Arm` or `Anchor` past the activation height — the operation that
   itself activates the rotation. `Arm` makes this load operational within the installed mandate; `Anchor` (first
   anchor, or re-anchor on the same objects) pins the TPM counter. Neither changes what may be signed (judge's
   boundary is the installed mandate), so this is an inconsistency in **who** may perform two liveness operations
   at the rotation boundary, not a signing-boundary change. The rotation itself is owner-signed and timelocked; the
   old key was the owner's own until the activation height.

**Against the design of record.** `POLICY.md` / REQ-r7: `Arm` and `Anchor` are "verified like every owner message —
signature, enclave id, next nonce" — "like every owner message" is exactly what differs here: every other owner
message is verified against the owner after activation.

**Possible fix (a proposal, not a change — hard rule 1):** in `apply_arm` and `apply_anchor`, clone and
`activate_pending()` first, then verify against `s.owner_pk` (two lines moved in each); vectors: the new owner's
`Arm`/`Anchor` accepted right after the activation height, the old owner's refused `POLICY_SIG`. One
`signer-core` change ⇒ an impl REQ, IMPL-PASS, a new MRENCLAVE with the next ceremony build — a candidate to ride
the same core round as the O01 deploy and the `timelock_blocks` cap question (REQ-r10 pass (i) §4).

## F-2026-12-09-01 — a due pending mandate stays pending on an accepted operation while the chain is frozen: the harness's rule and REQ-r17 §4 disagree (F4)

**Status:** RESOLVED — **ruled a stale oracle by the auditor, 2026-12-09, benign, not a defect in `core/`** (the
ruling's text is quoted at the end of this entry; verified by him at `62b27fb`: `activate_pending`'s `!self.chain.frozen` guard is the
deliberate REQ-r17 §4 rule he passed on 2026-12-06, and `liveness_gate` refuses to sign while the chain is frozen).
The oracle now asserts that rule positively (`state_invariants`: while `before.chain.frozen`, the pending mandate and
the installed mandate are unchanged and the freeze stays, on every accepted operation but a cancel or a recovery; no
policy update is accepted; the pending-owner assertions are unchanged). The reproducer lives in
`regressions/state_ops/REG-2026-12-09-01-harness-due-pending-held-while-chain-frozen` and passes. **Injected defect**
(the guard removed from `activate_pending`): the refined oracle fires on this same reproducer. Originally: OPEN —
reported to the auditor; nothing changed in `core/` or in the harness. Found by the `state_ops`
target in CI's 60-second smoke on PR #60 (2026-12-09, run 48183043233, one worker; the PR changes `fuzz/run.sh` and
its test only, and its previous commit passed the same job — the run is not deterministic).
**Reproducer:** `F-2026-12-09-01-due-pending-held-while-chain-frozen` at the time (32 bytes, sha1 `ed3e17af…`, the artifact the
smoke wrote). Four records of `[kind, flags, a, b, …]` per `src/structured.rs`:

| Record | Step | What it does |
|---|---|---|
| `00 20 fd ff …` | kind 0, flag 32 | the owner's loosening update: accepted, pending at `best + timelock` |
| `09 00 14 …` | kind 9, a = 20 | the verified chain advances 161 blocks: the pending is due |
| `0a …` | kind 10 | the chain view is frozen (as after a deep reorg) |
| `ff 00 0a …` | kind 3 (255 mod 12), no flags | the owner's honest `Rearm`: accepted |

**What fires.** `state_invariants` (`src/structured.rs:567`): "F4: a due pending mandate did not activate on an
accepted operation". The harness's timelock model, in its own words there: "a pending is due iff `best >=
activation_height`, and nothing else may install it early or hold it back".

**Against the design of record.** REQ-r17 §4 (DESIGN-PASS of 2026-12-06, in `core/` since R17): "While
`chain.frozen`, the pending **mandate** does not activate … The freeze ends only by the owner's signed re-pin". The
code does what that text says (`State::activate_pending`, `core/src/state.rs`: the pending mandate is filtered by
`!self.chain.frozen`; the pending owner rotation still activates). So in this sequence the core holds the pending
back **by design**, and the harness's rule "nothing may hold it back" predates that design: the R17 commit updated
the projection the harness signs against (it calls `activate_pending` itself) but not this invariant, which never
reads `chain.frozen`. The last assertion of the same function ("a pending update stayed pending past its activation
height after an accepted operation") has the same gap and would fire next.

**The dev's reading (for the auditor's ruling, not a verdict):** an oracle that the design has outgrown, not a defect
in `core/`. Nothing here lets a mandate install early, and nothing signs: the direction is the held-back, fail-closed
one, and it is the behaviour R17's own vector asserts (frozen with a matured pending → `POLICY_PENDING` on the re-pin,
cancel, then re-pin).

**Why it did not show earlier (the co-author's check, review of PR #61).** The freeze step has been in the harness
since 2026-11-21 (`c4701e3`) and the core rule since 2026-12-06 (`d052103`), so every smoke since R17 could have hit
it; it passed on six pushes to `main` and on #60's first two commits. The sequence needs four specific steps in order
(queue, advance past the timelock, freeze the chain, an accepted plain operation): rare per 60 seconds, not new.
Whether an hour-long run of `state_ops` was made after R17 I have not checked.

**Possible refinement (a proposal — an oracle change is the auditor's ruling):** in `state_invariants`, when
`before.chain.frozen`, replace both "must have activated" assertions for the pending **mandate** by the R17 rule
stated positively: the pending mandate is unchanged and the installed mandate is unchanged on every accepted
operation except a cancel or recovery (`Effect::Clears`); the pending-owner assertions stay as they are. With it this
reproducer moves to `regressions/state_ops/` and passes; **injected defect** to prove the refined oracle still bites:
the frozen check removed from `activate_pending` (R17's own) must fire it.


**The ruling, as the auditor sent it to the dev session on 2026-12-09 (quoted; there is no separate RESP file — the
round changed no `core/` or enclave code):**

> RULING — F-2026-12-09-01 is a STALE ORACLE, benign. Core holds the due pending mandate back while frozen by a
> deliberate R17 §4 guard (verified at ref); state_invariants still encodes the pre-R17 model ("nothing may hold it
> back") and fires a false positive against correct behavior. NOT a core defect. […] it's a harness fix matching an
> already-passed rule.
>
> PROCESS — do the REFINEMENT in the same PR (#61) […] assert R17's rule positively when before.chain.frozen
> (pending mandate held; pending-owner assertions unchanged — the frozen filter is mandate-only, confirmed at ref);
> injected-defect = remove the `!self.chain.frozen` filter from activate_pending so the oracle goes red without the
> guard (non-vacuity); reproducer → regressions/ as a positive "frozen-holds-back-due-pending is correct" test.

**Evidence for the refinement** (build box, `d86204b`, stable 1.92.0): the replay gate passes on the clean tree (8
tests); with the guard removed it fails on this reproducer at the new assertion, "F4: a pending mandate activated or
changed while the chain was frozen (REQ-r17 §4)" (left `None`, right the queued loosening). The co-author ran both
directions independently on `state_ops` alone, with the same result, and noted a smaller form of the same rule
(treat a due pending as not due while frozen); the auditor ruled for the form with its own assertion text.
