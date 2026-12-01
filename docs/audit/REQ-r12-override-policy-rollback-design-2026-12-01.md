# REQ-r12 — the attended override must see every operation, not only signings (DESIGN) — 2026-12-01

**Round:** R12, design. **Asked of the auditor:** DESIGN-PASS before any `core/` or `enclave/` code (hard rule 1).
**Status:** **CONDITIONAL DESIGN-PASS** (auditor, 2026-12-01, firsthand at `0849e65`): the `ops` mechanism accepted; one
required change — scenario 6 (the §2.4b diff compared the record against status fields root chooses) — answered in
**revision 2 (2026-12-01, §2.4, §2.8, §2.9, §3, §5, §6, §8)**: the status is attested by the enclave's identity key, and
the owner's expected policy is bound into the signed `Arm`/`Anchor` and checked by the enclave (`ARM_POLICY_MISMATCH`);
re-sent for the gate.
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
4. **The owner's record, its diff, and what the enclave checks (revision 2).** `wallet.json` gains `last_seen_ops`,
   `last_seen_nonce` and an **expected policy**: `mandate_hash`, `frozen`, `pending` (hash and activation height),
   `pending_owner` (key and activation height), `owner_pk`, `recovery_pk`. The counts are raised on every
   status-returning call as `last_seen_seq` is today (never lowered, except by the logged override). The **expected
   policy is maintained from the owner's own signed operations and from safe-direction observations only**, never
   lowered from a status: `policy-sign` sets `mandate_hash` (an install or a tightening) or `pending` (a loosening);
   a pending activation whose height the owner's own loosening fixed moves `pending` into `mandate_hash`; `cancel`
   clears `pending`; `unfreeze` (owner-signed) sets `frozen = false`; `rotate-owner` / `recover` set the keys. An
   observed `frozen = true` is accepted into the record from an **attested** status (§2.8) because a freeze is
   fail-closed; an observed `frozen = false`, a different mandate hash or a vanished pending item are **never**
   accepted from a status — they are the signature of a revert, and only the owner's own signed operation or the
   explicit, logged `--accept-policy <digest>` (typed from the attested display, §2.9) changes the record. Before an
   `Arm` or an `Anchor` the tool, in **one shared function** with a parity test, (a) **refuses** when `ops <
   last_seen_ops`, `seq < last_seen_seq` or `nonce < last_seen_nonce` unless overridden; (b) **prints the diff** of
   the record's expected policy against the **attested** policy of the blob the enclave has loaded (§2.8), in
   capitals when anything differs — the owner's eyes; (c) **binds the record's expected policy into the signed
   message** (§2.9) — the enclave's hard gate, which no diff reading can weaken. The three fail independently.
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
   extra, not the mechanism (the auditor: every nonce-advancing op advances `ops`, so it adds nothing load-bearing).
8. **The status is attested (revision 2, the auditor's fix A).** `STATUS` is relayed by the untrusted daemon and
   carries no signature today (`proto.rs` `StatusResponse`, `ops.rs:482`); owner-cli reads what root serves. From
   R12 the enclave signs, with its **identity key** (the key the owner attested at `init` through the identity card
   and that already signs every receipt), a **status attestation** over `policy_digest ‖ ops ‖ seq ‖ nonce ‖
   session_id ‖ boot_challenge ‖ tpm_bound ‖ tpm_expected`, where `policy_digest = SHA-256(domain
   "tee-signer/policy-digest/v1" ‖ mandate_hash ‖ frozen ‖ pending (hash ‖ height, or zeros) ‖ pending_owner (key ‖
   height, or zeros) ‖ owner_pk ‖ recovery_pk)` is computed by `signer-core` from the **loaded** blob. The response
   carries the digest's components, the digest and the signature; owner-cli verifies the signature under the
   record's `identity_pk` before it shows anything or raises anything, and refuses an unsigned or mis-signed status
   (`STATUS_UNATTESTED`). The attestation proves what the loaded blob says, not that the blob is the latest — that is
   what `ops` and §2.9 are for. `REPORT` (the DCAP card) is unchanged.
9. **The owner's expected policy is bound into the override (revision 2, the auditor's fix B — the hard gate).**
   `Message::Arm` and `Message::Anchor` carry `expected_policy: [u8; 32]`, the `policy_digest` of the record's
   expected policy (§2.4), under the owner's signature. The enclave computes `policy_digest` of the blob it loaded
   and refuses **`ARM_POLICY_MISMATCH`** when the two differ, before any other effect and whatever the counts say.
   A reverted blob — a looser mandate, a cleared freeze, a vanished pending item or rotation, an older owner key —
   therefore cannot be armed or anchored by an owner whose record holds the tighter state, however the host paints
   the status: the owner's signature commits to the policy they believe is installed, and the enclave compares
   against what it actually holds. No human reading is the last link. **The legitimate divergence:** a state the
   owner's record has not seen (a host-induced `Freeze`, which needs no signature; an activation the owner's record
   computed differently) mismatches too. Its path: the owner reads the **attested** status (§2.8), sees the loaded
   blob's policy against their record with the direction of every difference, and, if they accept it, passes
   `--accept-policy <digest>` typed from that display together with `--i-have-investigated`; the tool logs both the
   record's and the accepted digest and only then builds the message with the accepted digest. A forged status
   cannot produce an attested digest of a blob the enclave did not load, so the override cannot be driven by a
   forged-clean signal; and the safe direction (`frozen` false → true) needs no override at all.

## 3. Attacker scenarios against the rule

| # | Root in the VM does | Result |
|---|---|---|
| 1 | induces `STATE_STALE`, presents the blob from before a tightening (same `seq`), hands the owner the matching status | `ops` is lower than the record → owner-cli refuses "ROLLBACK SIGNATURE: the enclave remembers *X* operations, you last saw *Y*"; the enclave refuses `ARM_OPS_BEHIND` if the owner overrides the tool with a stale `ops_seen`; the diff shows "mandate DIFFERENT, frozen …" |
| 2 | the same with the blob from before a `Freeze` (same `seq`, same nonce) | `ops` lower → refused as in 1; the diff shows "frozen: you last saw true, the enclave says false" |
| 3 | the same with the blob from before a `RotateOwner` or inside its timelock | `ops` lower → refused; the diff shows the pending owner missing |
| 4 | rolls back to a blob sealed **after** the owner's last look (`ops_rolled ≥ last_seen_ops`) | passes every check, as under R7 for `seq`; the owner sees a restart they did not cause and a diff that shows nothing; the loss, if they anchor, is bounded by whatever the owner did in that interval — the residual, named below |
| 5 | serves a forged status (higher `ops`, the owner's mandate hash) to the owner's tool | the status is unattested or its signature fails → `STATUS_UNATTESTED`, the tool stops; a status the enclave did sign carries the loaded blob's true `ops`, so a forged-high value is impossible — and had it been built in, the enclave's `s.ops` is lower → `ARM_OPS_BEHIND` |
| 6 (revision 2) | presents the pre-tightening or pre-freeze blob **and** serves a forged-clean status (the record's mandate hash and freeze flag, a low `ops` to trip the rollback prompt) so that the owner overrides with a stale `ops_seen` | the forged status fails the identity-key check → `STATUS_UNATTESTED`, nothing is shown; with the honest attested status the diff shows the loaded blob's looser policy in capitals; and whatever the owner is talked into, the `Arm`/`Anchor` they sign carries the **record's** `expected_policy` — the enclave compares it with the reverted blob's digest and refuses `ARM_POLICY_MISMATCH`. The only way through is the owner typing the reverted blob's attested digest into `--accept-policy`, logged with the record's digest beside it |
| 6b | the same, but root talks the owner into `--accept-policy` by presenting the revert as a legitimate divergence | the attested display names the direction of every difference ("mandate: you installed *T*, the enclave holds *L*, which you installed before *T*"; "frozen: you froze, the enclave is not frozen"); the tool refuses to build `--accept-policy` for a difference whose direction is a revert of the owner's own operation unless `--i-have-investigated` is also given; both digests are logged. Residual: an owner who overrides a logged, spelled-out revert — the same residual as every attended override, now with the facts in front of them |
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
5. `proto.rs`: `StatusResponse.ops`, `StatusResponse.policy_digest`, `StatusResponse.attest_sig: [u8; 64]` (identity key, over the §2.8 tuple); `receipt.rs`: `Receipt.ops`, receipt encoding version bumped (the receipt is the signed channel the monitor reads `ops` from, never the status).
5a. `state.rs`: `State::policy_digest(&self) -> [u8; 32]` (domain `tee-signer/policy-digest/v1`); `update.rs`: `Message::Arm { …, ops_seen, expected_policy }`, `Message::Anchor { …, ops_seen, expected_policy }`; `apply_arm`/`apply_anchor` compare `expected_policy` with `self.policy_digest()` **first** and refuse `ArmPolicyMismatch` → `ARM_POLICY_MISMATCH`; `reason.rs` adds it and `StatusUnattested` (host-side use).

`enclave/rcore`:
6. `ops.rs`: `status()` signs the §2.8 tuple with the identity key (`sign_digest_secp`, as for receipts and the card) and fills `policy_digest`; the dispatcher's table gains `ops_advances` per op (`INIT`, `INSTALL`, `APPLY_MESSAGE`, `FREEZE`,
   `JUDGE`: true; `HEADERS`: false; read-only ops: n/a); the seal helper takes the flag and increments `s.ops` in
   that one place; a test `ops_table_is_complete` next to `freshness_table_is_complete` asserts every op code that
   seals has an entry.
7. `tests/replay.rs`: the invariant of §2.2 over every transition the replay performs (parent vs child, the two
   excluded fields), plus the vectors of §6.

`host/signerd` (untrusted): `ops` passed through in status and receipts; nothing else.

`owner/owner-cli`:
8. The record's counts and expected policy (§2.4); every status read verifies `attest_sig` under the record's
   `identity_pk` first (`STATUS_UNATTESTED` otherwise) and raises the counts and the safe-direction observations only;
   `policy-sign`, `cancel`, `unfreeze`, `rotate-owner`, `recover` update the expected policy from the owner's own
   operation; one `fn override_check(record, attested_status) -> Result<PolicyDiff, Refusal>` used by `Cmd::Arm` and
   `Cmd::Anchor`, parity-tested; the diff with directions printed before the PIN prompt; the message built with the
   record's `expected_policy` (or the `--accept-policy` digest, with `--i-have-investigated`, both logged).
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
10. **Scenario 6, adversarial (revision 2):** install, tighten; the harness presents the pre-tightening blob and a
    forged status carrying the record's mandate hash and a low `ops`: owner-cli refuses `STATUS_UNATTESTED` (the
    signature is the enclave's and the forger has no identity key); with the honest attested status the diff shows
    the looser mandate in capitals; the owner's `Anchor` built from the record (`expected_policy` = the tightened
    digest) → the enclave refuses `ARM_POLICY_MISMATCH` on the reverted blob, state unchanged, proof consumed; the
    same on the current blob → applied. The same for a pre-freeze blob with a forged `frozen: true`.
11. **The legitimate divergence:** a host-induced `FREEZE` the record has not seen → the attested status shows
    `frozen: true`, the tool accepts it into the record (safe direction) and the `Arm` carries the frozen digest →
    applied; a vanished pending item → the tool refuses to build without `--accept-policy <attested digest>` +
    `--i-have-investigated`, and with them builds the message that the enclave accepts; an `--accept-policy` digest
    that is not the attested one → the enclave refuses `ARM_POLICY_MISMATCH`.
12. `policy_digest` covers every field it names: a vector per field (mandate, frozen, pending, pending_owner,
    owner_pk, recovery_pk) flips one and the digest changes; the differential invariant test is implemented
    structurally (clone the parent, copy the child's `chain` and `tpm.expected` onto it, assert equality) so a future
    `State` field is covered without editing the test (auditor, Q1).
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

## 8. Questions for the auditor — Q1–Q7 answered 2026-12-01 (CONDITIONAL PASS); Q8–Q9 new with revision 2

*Answers recorded:* Q1 accept, the test implemented structurally; Q2 keep `JUDGE` advancing `ops` (the minimal
exclusion set is the safety win); Q3 keep `ops` in the receipt — the signed channel the monitor reads; Q4 keep
`last_seen_nonce`, not load-bearing; Q5 accept, the one attended under-protected step on a signer-bound path is
covered by the attested policy; Q6 accept, the v1-refused downgrade block matters; Q7 **the required change** —
scenario 6 was open because the diff's inputs were forgeable; revision 2 answers it with A (attested status) and B
(the expected policy bound into the signed override, the enclave refusing a mismatch).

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
7. Anything that lets root obtain the owner's `Anchor` over a reverted policy without the diff showing it? —
   *answered: yes as of revision 1 (forged status); closed in revision 2 by §2.8 + §2.9.*
8. **The record's update rule** (§2.4): the expected policy moves only on the owner's own signed operations, plus
   `frozen` false → true from an attested status; everything else needs `--accept-policy` + `--i-have-investigated`.
   Is that the complete list of safe-direction observations, and is the pending activation (whose height the owner's
   own loosening fixed, but whose occurrence the record infers from the chain height in the attested status) safe to
   accept from the attested status, or must the owner acknowledge it?
9. **The digest's field set** (§2.8): `mandate_hash`, `frozen`, `pending`, `pending_owner`, `owner_pk`,
   `recovery_pk`. Anything else in `State` that a rollback could revert and an owner would want the override to
   refuse on (the TPM anchor identity is already guarded by `ANCHOR_TPM_MISMATCH`; the chain view is excluded on
   purpose)?
