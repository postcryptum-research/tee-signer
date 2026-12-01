# REQ-r12 — the attended override must see every operation, not only signings (DESIGN) — 2026-12-01

**Round:** R12, design. **Asked of the auditor:** DESIGN-PASS before any `core/` or `enclave/` code (hard rule 1).
**Origin:** the auditor's finding of 2026-12-01 (MEDIUM at baseline, the `FREEZE` instance a HIGH-impact ceiling),
made while ruling on a question from the paper work and confirmed firsthand by the dev the same day; the owner's
go «открывай R12, статья параллельно» (2026-12-01). **Finding id:** F-2026-12-01-01 (`THREAT-MODEL.md §5`,
`CONDITIONS.md` C-R12-1). **Builds on:** REQ-r7 (the owner arms every load; `seq_seen`), REQ-r9/r9a (the TPM
counter; the `Anchor` override opens the stale blob by design).

## 1. The problem, as the attacker states it

"I am root in the VM on the production tier. I cannot read the seed, forge the owner's signature or turn the TPM's
counter back. But I can make the enclave refuse `STATE_STALE` whenever I like — a spurious `TPM2_NV_Increment`, or
the hybrid index's forward jump after a hard reset — and then the owner's `Anchor` is the only way forward. The
owner's tool guards that path with one number: the enclave's `seq` against the last `seq` the owner saw. `seq`
counts **signings**. The owner's tightening of the mandate moved the nonce, not `seq`; the owner's `Freeze` moved
neither. So I keep the blob sealed just *before* the tightening, or just before the freeze, make the state stale,
and present that blob. Its `seq` equals the owner's record; its nonce I serve to the owner's tool myself through
`/v1/status`. The tool shows no rollback signature; the owner, who believes they are resolving a crash, signs an
`Anchor` over this load's challenge; the enclave re-anchors the old blob to the live counter — and the mandate is
the looser one again, or the signer is unfrozen, with nobody told. The window is from the tightening to the next
signing; a freeze meant to stop me has no next signing, so it stays open."

Confirmed firsthand (dev, 2026-12-01, `main` @ `94b536a`): `s.seq` advances in exactly two places —
`core/src/judge.rs:340` (a signing's commit) and `core/src/state.rs:504` (`Rearm`) — while `PolicyUpdate` moves
the nonce only, `State::freeze()` (`state.rs:392`) sets `frozen` and nothing else, and `Message::Arm` /
`Message::Anchor` carry `seq_seen` alone (`state.rs:571`, `:627`). `owner-cli` compares `seq` against the record
(`main.rs:2177` for `Arm`, `:2231` for `Anchor`, two copies) and takes the message nonce from the host's status
(`main.rs:1050-1055`). Nothing in `THREAT-MODEL.md`, `CONDITIONS.md`, `DESIGN.md`, REQ/RESP-r7, -r9 or -r9a names a
policy rollback through the override; REQ-r7 §3 names the budget case only, and the record's word "operations" for
`seq` is where the gap hides: the record covers signings. What the attack cannot do is unchanged: read the seed,
sign outside the (reverted) mandate, forge the owner or the TPM, or roll back while the owner is absent — the
enclave stays unarmed until the owner signs.

**Severity (auditor, 2026-12-01):** MEDIUM at baseline — root in the VM, an induced stale, the window between a
tightening and the next signing, the owner in the loop but given no signal, the loss bounded by the reverted
mandate's caps; the `FREEZE` instance a HIGH-impact ceiling — the owner's emergency stop is cleared with no counter
friction at all, because a pre-freeze blob equals the frozen one in both `seq` and nonce.

## 2. The rule

**Every sealed state carries a count of the operations that produced it, and the owner's record compares that
count, the policy and the freeze flag, not the signing count alone.**

1. **`ops` in the sealed state.** A new field `ops: u64`, the operation counter. It advances by exactly one on
   every seal whose state differs from its parent in anything but the chain view and the TPM's expected value:
   `INIT` (the first blob: `ops = 1`), `INSTALL`, every `APPLY_MESSAGE` arm (`PolicyUpdate` — a tightening or a
   pending loosening alike — `Cancel`, `Unfreeze`, `Rearm`, `RotateOwner`, `Recover`, `Arm`, `Anchor`), `FREEZE`,
   and `JUDGE` (which also advances `seq`; two counters moving together is the price of one rule). `HEADERS` does
   not advance it: it changes the chain view only, it seals at every block, and the chain view converges on the
   real proof-of-work tip for every same-`ops` blob (the auditor's reading of `roll_window`, 2026-12-01). Pending
   activations (`activate_pending`) run only inside `JUDGE`, `APPLY_MESSAGE`, `Arm` and `Anchor` — never inside
   `HEADERS` — so an activation is always carried by a seal that advances `ops`. The increment lives in **one
   place**, the enclave shell's seal helper, with a per-op flag the dispatcher sets from the freshness-style table
   (`ops_advances: bool` next to `Freshness`), so that no path can forget it (the C-R7-4 lesson, the REQ-r9
   `expected` lesson).
2. **The invariant, as a test.** For every transition in the replay corpus and the vectors, with `parent` the
   state opened and `child` the state sealed: `child.ops == parent.ops + 1` if `child` differs from `parent` in any
   field other than `chain` and `tpm.expected`, and `child.ops == parent.ops` otherwise. This is the completeness
   proof the auditor named: not a list of operations somebody enumerated, but a property every transition is
   checked against. A missed sealing path fails the test by construction.
3. **`ops_seen` in the override.** `Message::Arm` and `Message::Anchor` gain `ops_seen: u64` next to `seq_seen`
   (new encodings under new domain strings `tee-signer/arm/v2`, `tee-signer/anchor/v2`; the v1 forms are refused
   `POLICY_INVALID` — an old owner-cli must be updated, and says so). The enclave refuses `ops_seen > s.ops` with a
   new reason **`ARM_OPS_BEHIND`** ("the enclave remembers fewer operations than the owner saw"), in **one shared
   helper** used by `apply_arm` and `apply_anchor` for both `seq_seen` and `ops_seen`, with a parity test asserting
   the two paths refuse identically on the same inputs (the auditor's (B): four copies today, none shared).
4. **The owner's record and its diff.** `wallet.json` gains `last_seen_ops`, `last_seen_nonce`,
   `last_seen_mandate_hash`, `last_seen_frozen`, `last_seen_pending` (hash and activation height) and
   `last_seen_pending_owner` (activation height), raised or replaced on every status-returning call exactly as
   `last_seen_seq` is today (never lowered, except by the logged `--i-have-investigated` override). Before an `Arm`
   or an `Anchor` the tool, in **one shared function** with a parity test, compares the enclave's status with the
   record and (a) **refuses** when `ops < last_seen_ops`, `seq < last_seen_seq` or `nonce < last_seen_nonce` — three
   rollback signatures, any one suffices — unless overridden; (b) **prints a diff** of the policy the owner last saw
   against the one the enclave holds — mandate hash (same / DIFFERENT), frozen (record / enclave), pending and
   pending owner (same / DIFFERENT) — before the PIN prompt, in capitals when anything differs, so the attended
   override lets the owner attend to a policy revert and not to a count; (c) writes the record only after the
   message is built. The two halves fail independently: `ops` is the enclave's hard refusal, the diff is what the
   owner sees.
5. **`STATUS` and the receipt.** `StatusResponse.ops`; `Receipt.ops` next to `seq` (the monitor can then alarm on
   an `ops` regression across receipts as it does on duplicate `seq`; receipt encoding bumps its version).
6. **State encoding version 3.** `STATE_VERSION_OPS = 3`: version 2's fields followed by `ops`. `decode` accepts 1,
   2 and 3; a version-1 or -2 blob decodes with `ops = 0` and is re-sealed as version 3 at its next seal. On the
   production tier sealing is bound to the measurement, so a new build is a new wallet and `ops` starts at `INIT`;
   the owner's record is created by `init` with `last_seen_ops = 1`. On a signer-bound sealing path (the operator's
   own hardware, later) an old blob opens with `ops = 0` and a record without `last_seen_ops` reads as 0, so the
   first post-upgrade override neither trips `ARM_OPS_BEHIND` nor under-protects beyond that one attended step,
   after which the count runs. The migration procedure seeds the record from the first status of the new build
   (the auditor's point).
7. **The nonce stays as it is.** It never was the backstop; the record's `last_seen_nonce` check is the cheap
   extra, not the mechanism.

## 3. Attacker scenarios against the rule

| # | Root in the VM does | Result |
|---|---|---|
| 1 | induces `STATE_STALE`, presents the blob from before a tightening (same `seq`), hands the owner the matching status | `ops` is lower than the record → owner-cli refuses "ROLLBACK SIGNATURE: the enclave remembers *X* operations, you last saw *Y*"; the enclave refuses `ARM_OPS_BEHIND` if the owner overrides the tool with a stale `ops_seen`; the diff shows "mandate DIFFERENT, frozen …" |
| 2 | the same with the blob from before a `Freeze` (same `seq`, same nonce) | `ops` lower → refused as in 1; the diff shows "frozen: you last saw true, the enclave says false" |
| 3 | the same with the blob from before a `RotateOwner` or inside its timelock | `ops` lower → refused; the diff shows the pending owner missing |
| 4 | rolls back to a blob sealed **after** the owner's last look (`ops_rolled ≥ last_seen_ops`) | passes every check, as under R7 for `seq`; the owner sees a restart they did not cause and a diff that shows nothing; the loss, if they anchor, is bounded by whatever the owner did in that interval — the residual, named below |
| 5 | serves a forged status (higher `ops`, the owner's mandate hash) to the owner's tool | the tool builds `ops_seen` from the forged value; the enclave's `s.ops` is lower → `ARM_OPS_BEHIND`; the host gains a refusal |
| 6 | serves a forged status with a **lower** `ops` than the enclave's | the tool refuses (rollback signature) unless overridden; an override then builds `ops_seen ≤ s.ops`, which the enclave accepts — the owner has been talked into an override by a lie about the enclave, and sees the true blob's diff against their record: a policy that agrees with the record passes, a reverted one shows DIFFERENT |
| 7 | replays an old `Arm`/`Anchor` | `ARM_CHALLENGE` / `POLICY_NONCE`, unchanged |
| 8 | restarts repeatedly without rolling back | unchanged: a denial of service the owner sees |
| 9 | withholds headers so a pending loosening never activates, or feeds them so it does | unchanged: activation is the owner's own timelocked decision; a rollback across an activation is scenario 1 or 4 |

What R12 does not change: the mandate is still the shape bound; the enclave stays unarmed while the owner is
absent; root cannot read the seed, forge a signature or decrement the counter; a BTCPay admin gets at most the
window's unlisted budget.

## 4. What this is not

- **Not a content hash of the blob in the record.** The record keeps the policy-relevant fields the owner can read
  (mandate hash, frozen, pending), not a hash of the whole blob: the chain view and the window change at every
  block and would make every honest override look like a revert. `ops` is the hard bound; the diff is the owner's
  eyes.
- **Not a change to what `seq` means.** Receipts and the monitor keep `seq` as the signing count; `ops` is beside
  it, and `ops ≥ seq` always.
- **Not a fix for scenario 4.** A rollback to a point after the owner's last look passes, as it does for `seq`
  under R7. The window is the owner's own: every status read raises the record. Labelled, as before.
- **Not a change to the TPM design.** The anchor, the certify, the live counter at apply, the sealed identity and
  `ANCHOR_COUNTER_BEHIND` / `ANCHOR_TPM_MISMATCH` are untouched; R12 adds one count and one comparison.
- **No new crate, no new dependency.** One `u64` in the state, one field in two messages and in the status and
  the receipt, one reason, one helper.

## 5. Changes (for the IMPL REQ; each a line so the auditor can gate it)

`core/` (pure, `no_std`):
1. `state.rs`: `State.ops: u64`; `STATE_VERSION_OPS = 3`, `encode` writes 3, `decode` accepts 1/2/3 (`ops = 0` for
   the old versions); `State::new_at_init` sets `ops = 1`.
2. `state.rs`: `fn behind(seen: u64, have: u64, reason: Reason) -> Result<(), Refusal>` — the one helper;
   `apply_arm` and `apply_anchor` call it for `seq_seen`/`ArmSeqBehind` and `ops_seen`/`ArmOpsBehind`.
3. `update.rs`: `Message::Arm { …, ops_seen }`, `Message::Anchor { …, ops_seen }`; domains `tee-signer/arm/v2`,
   `tee-signer/anchor/v2`; the v1 payload shape is refused `POLICY_INVALID` by the decoder.
4. `reason.rs`: `ArmOpsBehind` → `ARM_OPS_BEHIND`, with the host-side hint naming the sanctioned path ("do not
   override before you have compared the policy the tool printed with what you installed").
5. `proto.rs`: `StatusResponse.ops`; `receipt.rs`: `Receipt.ops`, receipt encoding version bumped.

`enclave/rcore`:
6. `ops.rs`: the dispatcher's table gains `ops_advances` per op (`INIT`, `INSTALL`, `APPLY_MESSAGE`, `FREEZE`,
   `JUDGE`: true; `HEADERS`: false; read-only ops: n/a); the seal helper takes the flag and increments `s.ops` in
   that one place; a test `ops_table_is_complete` next to `freshness_table_is_complete` asserts every op code that
   seals has an entry.
7. `tests/replay.rs`: the invariant of §2.2 over every transition the replay performs (parent vs child, the two
   excluded fields), plus the vectors of §6.

`host/signerd` (untrusted): `ops` passed through in status and receipts; nothing else.

`owner/owner-cli`:
8. The record's six new fields; `raise_record(&status)` updates them with the same never-lower rule; one
   `fn override_check(record, status) -> Result<PolicyDiff, Refusal>` used by `Cmd::Arm` and `Cmd::Anchor`; the diff
   printed before the PIN prompt; the refusal text; `--i-have-investigated` logs the diff it overrode.
9. `monitor`: an `ops` regression across receipts alarms like a duplicate `seq`.

`fuzz/` (harness, exempt from rule 9; never changes core): the dispatch oracle predicts `ops` per op; a knob for
`ops_seen` in the Arm/Anchor messages; an injected-defect case that drops the increment for one op and must be
caught.

Docs: `THREAT-MODEL.md §5` (the F-2026-12-01-01 row → fixed in R12), `DESIGN.md` §2/§10, `POLICY.md §6`
(`ARM_OPS_BEHIND`), `FAQ` EN/RU ("what the tool shows before I re-anchor, and why it refuses"), `deploy/README.md`
(the migration seeds the record), `CONDITIONS.md` C-R12-1.

TCB: no new crate; one `u64`, one field in two messages, one reason, one helper. A new MRENCLAVE → the ceremony →
a new T2 wallet (unfunded today, so cheap) with the owner's procedure of 2026-11-25 plus the record seeding.

## 6. Vectors (T0; `enclave/rcore/tests/replay.rs`, `core/tests/`, `vectors/r12/`)

1. Install, tighten (nonce +1, `seq` unchanged, `ops` +1); roll back to the pre-tightening blob; `Anchor` with
   `seq_seen` = record and `ops_seen` = record → `ARM_OPS_BEHIND`, state unchanged, proof consumed; the honest
   `Anchor` on the current blob → applied.
2. Install, `FREEZE` (`seq` and nonce unchanged, `ops` +1); roll back to the pre-freeze blob; `Anchor` → `ARM_OPS_BEHIND`.
3. `RotateOwner` pending; roll back inside the timelock → `ARM_OPS_BEHIND`; across the activation → the same.
4. `HEADERS` ×k: `ops` unchanged, `tpm.expected` +k; `JUDGE`: `ops` +1 and `seq` +1; every `APPLY_MESSAGE` arm: `ops` +1.
5. The invariant of §2.2 over the whole replay (the test fails if any transition's `ops` disagrees with its diff).
6. Parity: `apply_arm` and `apply_anchor` refuse identically for every (`seq_seen`, `ops_seen`) pair around the
   boundary; owner-cli's `Arm` and `Anchor` paths refuse and print identically for the same record and status.
7. v1-encoded `Arm`/`Anchor` → `POLICY_INVALID`; a version-2 blob decodes with `ops = 0` and re-seals as version 3.
8. owner-cli: a status with `ops` below the record → refused; with a different mandate hash and equal counts →
   printed "DIFFERENT" and the PIN prompt still offered (the owner decides); the override logs the diff.
9. e2e-local / e2e-tss-local: the 2026-12-01 case — tighten, induce stale (the software transport's counter
   knob), roll back, `anchor` → refused by the tool, refused by the enclave on override with the stale value,
   applied on the current blob; the same with `freeze`.

## 7. Honest label after this round (what the docs will say)

"Before the owner re-arms or re-anchors a restarted signer, their tool compares three counts the enclave cannot
lower without the owner noticing — operations, signings and owner messages — and shows the policy the enclave
holds against the one the owner last saw: the mandate, the freeze, anything pending. An enclave that remembers
fewer operations than the owner saw is refused by the tool and, if the owner overrides the tool with the stale
count, by the enclave. What remains is a rollback to a point after the owner's last look: the owner sees a restart
they did not cause and a policy that matches their record, and whatever they did in between is what the attacker
can undo — so read the status after every operation that matters, which the tool does for you."

## 8. Questions for the auditor

1. **The invariant as the completeness proof** (§2.2): is "differs in any field but `chain` and `tpm.expected`" the
   right exclusion set, and do you accept the differential test over the replay corpus as the gate, in place of an
   enumerated list?
2. **`JUDGE` advances `ops`** (redundant with `seq`, kept for the single rule) — keep, or exclude `JUDGE` so that
   `ops` counts owner and control operations only?
3. **`ops` in the receipt** (a receipt encoding change, the monitor updated) — worth it for the on-chain monitor,
   or keep the receipt as is and give the monitor `ops` from status only?
4. **The record's `last_seen_nonce` check** in addition to `ops` and `seq` — cheap and independent, or noise?
5. **Version 3 and the old-blob decode** (`ops = 0`) for a signer-bound sealing path — acceptable with the
   migration's record seeding, or must an old blob be refused until an attended re-anchor sets `ops`?
6. **Reason name** `ARM_OPS_BEHIND`, and the message domains `arm/v2` / `anchor/v2` with v1 refused.
7. Anything that lets root obtain the owner's `Anchor` over a reverted policy without the diff showing it?
