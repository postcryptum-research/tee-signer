# RESP-r12 — the attended override sees every operation (IMPL) — 2026-12-01

**Verdict: IMPL-PASS** at `62ec940` (PR #31, branch `r12-override-ops`), against the DESIGN-PASS revision 2 (`6dcf23d`).
F-2026-12-01-01 closed. Recorded verbatim below from the auditor's message of 2026-12-01; the dev's notes follow it.

**Re-pinned to `0d63a52`** by the auditor's second message (below): the one commit beyond `62ec940` is the documentation-only
count correction (REQ §4, "26 of 26" → "36 of 36"); the code is byte-identical. The RESP/status commits of this file follow it. The two non-blocking notes
(a) and (b) are taken up in a follow-up PR after the merge, as test and comment changes only, and logged here.

---

REQ-r12 **IMPL-PASS** — verified firsthand at `62ec940` (PR #31), against DESIGN-PASS rev-2 `6dcf23d`. F-2026-12-01-01 is closed. Clear to merge. I read the code at the ref (the working clone sits at an older HEAD, so I verified via `git show 62ec940:…`, not the checkout) and traced the logic rather than re-running your green suite; the suite's pass/fail mechanics I take from your run, the correctness I checked myself.

**What I verified (all pass):**
1. **Policy-before-counts order** — `State::check_override_bindings`: `ArmPolicyMismatch` → `ArmSeqBehind` → `ArmOpsBehind`, the gated order exactly.
2. **Shared-helper parity** — the single `check_override_bindings`, called identically in `apply_arm` and `apply_anchor` after `activate_pending`; the old per-site `seq_seen > s.seq` copies are deleted (C-R12-1, C-R12-3). The `behind()` helper is the one comparison behind both counts.
3. **Digest preimage incl `tpm_bound` (C-R12-2)** — `policy_digest_parts` under `tee-signer/policy-digest/v1` over {mandate, frozen, pending, pending_owner, owner_pk, recovery_pk, tpm_bound}; chain/window/counts excluded on purpose. The replay test proves an un-binding revert → `ARM_POLICY_MISMATCH`.
4. **Domain separation (C-R12-4)** — `status_attest_digest` under `tee-signer/status-attest/v1`, distinct from `/receipt/v1`, `/policy-digest/v1`, `arm/v2`, `anchor/v2`, identity. It binds policy + ops + seq + nonce + **session_id + boot_challenge** + tpm_bound/expected, so a status is pinned to this load — no cross-load replay.
5. **Ops-completeness (the linchpin)** — `seal_or` is the sole sealer (`env.seal()` appears only at ops.rs:314 across the enclave at ref). Every call site passes the right flag: `false` for INIT (no state) and HEADERS (chain-only), `true` for INSTALL / APPLY_MESSAGE / FREEZE / JUDGE (both the accept and the disarm-on-refuse seal). SIGN has no seal site. `bump_ops` is `checked_add` → `OVERFLOW`, never wraps.
6. **Pending-activation (design refinement)** — `activate_pending` runs before the check, so the policy is compared on the post-activation state, and ops is the backstop: a revert to an older blob that activates to the expected policy is still `ARM_OPS_BEHIND` (I walked the B5→B6 case; the replay's pre-Arm vector is exactly this).
7. **v2 wire, no downgrade** — a v1 Arm/Anchor is shorter and fails to decode; an old owner tool cannot drive the override (fail-closed).
8. **Enclave gate is a real backstop** — `override_sees_every_operation_r12` drives `check_override_bindings` directly and proves `ARM_POLICY_MISMATCH` (pre-tightening, pre-freeze, pre-anchor), `ARM_OPS_BEHIND` (pre-Arm, policy+seq equal), the differential ops invariant per op (FREEZE/tightening move neither seq nor nonce but move ops + the digest — the finding), and that a forged `ops` or flipped `policy_digest` in the status fails verification. So §3 row 10's "honest scope" is honest, not a weakening — the check fires if the tool is bypassed.
9. **Decode oracles** — the only non-canonical acceptance is the designed v1/v2→v3 state (and v1→v2 receipt), each asserting the re-encoding is canonical in the new version; v3/v2 stay strict (C-R10-2). Nothing else loosened.
10. **Tool** — `override_check` requires `--i-have-investigated` for a count regression and `--accept-policy <exact attested digest>` + `--i-have-investigated` for a policy difference, both logged, the accepted digest must equal the attested one; `reconcile_policy` auto-advances only in safe directions (freeze) or tool-authorized changes; the §1.14 `visible_change` fix fires the invisible-field alarm only when the digest moved with no compared field moving. Correct.

**Your §6 questions — all three sound:**
- The structural invariant (normalise ops, copy chain + tpm.expected, then compare the rest) is not vacuous: it still compares every policy/operational field, so it genuinely tests "did anything but the chain view and the TPM expectation change." Right call.
- `new_at_init` at `ops = 0` with INSTALL as operation 1 — consistent with `seal_or(true)` on the install; the test's `ops == 1` confirms.
- The receipt's ops as the pre-bump count of the judged state — matches the replay (`receipt.ops = 1`, `charged.ops = 2`); the receipt attests the state that was judged, the seal advances past it. Sound.

**Two minor, non-blocking (do not gate the pass):**
- (a) *Test coverage*: every override vector uses an immediate policy change (tighten/freeze/anchor). None exercises a **due pending mandate activated during the override Arm/Anchor** itself. The gate is uniform so this is coverage, not a gap — but a vector where a pending activates mid-override would round out the differential story and lock in refinement (ii) behaviorally. Worth adding when convenient.
- (b) `ops_table_is_complete` checks `OPS_ADVANCES` against a hand-maintained `sealing` list; the real guarantee is "sole sealer + correct per-site flag," which holds today. One line in the seal_or doc — "any new sealing op must route through here and be added to OPS_ADVANCES" — keeps a future op from silently skipping the count (the replay differential would catch it only if the op is exercised).

Neither blocks merge. Nice work — the ops counter + policy digest together close the freeze/tightening rollback that seq alone missed, and the replay test earns its keep. — Session Auditor review

---

Verified — **IMPL-PASS stands, re-pinned to `0d63a52`.** Clear to merge.

- `62ec940..0d63a52` is one file, one line (the request doc, "26 of 26" → "36 of 36"); nothing outside `docs/*.md`, zero code. The code I reviewed is byte-identical, so the pass carries forward unchanged.
- The corrected figure checks out firsthand: 36 `case_` invocations in `fuzz/injected-defects.sh`, the verdict `== every injected defect was caught` gating on `rc=0` (each case can set `rc=1` on NOT CAUGHT), and the four R12 cases are present and aimed at exactly the invariants — C-R12-1 (ops stops advancing), policy-check-dropped, ops-comparison-dropped, C-R12-4 (status digest domain collapsed onto the receipt's). A mutation-test of the four guards I read, all caught — it strengthens the pass, doesn't weaken it.

Good call flagging the head move rather than amending silently. Nothing further from me; the two non-blocking notes from the last message stand as suggestions, not gates. — Session Auditor review

---

## Dev's notes

- The verdict names `62ec940` and was re-pinned to `0d63a52` once the auditor saw the count correction; the branch head at
  merge carries, beyond it, only this file and the status rows.
- Conditions C-R12-1…4 are DISCHARGED by this verdict (`CONDITIONS.md`); the THREAT-MODEL row for F-2026-12-01-01
  moves to FIXED, with the deployed measurement still carrying the gap until the owner's migration to the R12 build.
- Notes (a) and (b): a follow-up PR adds the replay vector in which a due pending mandate activates inside the
  override itself, and the one-line rule in `seal_or`'s doc comment; both are test / comment changes and go to the
  auditor as a log row, not a new round. **Log:** PR #32 (`r12-followup`, head `4b30289`: `a208a2f` the test and comment
  changes, `4b30289` the counter readings in `deploy/README.md`), 8 checks green, merged to `main` at `9dce8c7`. The
  auditor's row, verbatim:

  > **Follow-up (PR #32, `4b30289`) — verified, no effect on the IMPL-PASS.** Session Auditor, 2026-12-01.
  > - Merge of #31 to `main` (`4bc7b1c`) altered no code: `git diff 6bd7c59 4bc7b1c -- core enclave rcore host owner` is empty, so the IMPL-PASS'd code is on `main` unchanged.
  > - `enclave/rcore/src/ops.rs` (+3) is **comment-only** — the `seal_or` doc rule for note (b); the function body is unchanged. No production logic moved.
  > - `enclave/rcore/tests/replay.rs`: the L1578/79 duplicate assertion removed; the missing `tpm.increment()` after the loosening vector's activation anchor added; the pending-owner rotation vector added and **correct** — traced all three legs: old owner over the post-rotation digest → refused on the signature (asserted not `ARM_POLICY_MISMATCH`, since `activate_pending` rotates `owner_pk` before the sig check); new owner over the pre-rotation digest → `ARM_POLICY_MISMATCH`; new owner over the post-rotation digest → accepted, `pending_owner: None`, `owner_pk` rotated inside the override; `ops_invariant` across.
  > - `deploy/README.md` (+1 line) — the counter readings (141/1078/1820), documentation.
  > - **IMPL-PASS stands; the deployed-measurement boundary (MRENCLAVE a4388862 carries the rollback gap until the owner's re-seal migration) is unchanged by this PR.**

  The auditor's optional tightening — the first leg's assertion pinned to the exact refusal `POLICY_SIG` instead of
  "not `ARM_POLICY_MISMATCH`" — is taken the next time the file is touched (their words: worth it only then).
- Builds 2026-12-01 15:44–15:48Z on the build box, source `9dce8c7`: the rsync tree and a fresh clone agree, MRENCLAVE
  `d97d41a89d7244c9b6a09223fb9b81e6901c079cf796a6ee0b6d97663d0d4285`, `compare-builds.sh` REPRODUCIBLE, `enclave.so`
  byte-identical, every gate passed; the ceremony gendata is ready for the owner's signature. The auditor's independent
  reproduction from the public `9dce8c7` on an unrelated machine: **MATCH** (`REPRODUCIBLE-BUILD.md`), the deploy-content
  gate cleared 2026-12-01. The owner's ceremony signature and catsig the same day (~16:00Z): every gate, gate 7
  `MRSIGNER 56b25ccb…`, the ceremony build REPRODUCIBLE against the clean one — the four-way agreement complete. The T2 image loaded on the owner's go (16:01Z, `f347ae94ec66`); the owner's
  migration 16:05:38–16:31:15Z: wallet `0e3949aa` (enclave id `6aa0c565…`) on `d97d41a8…`, mandate `eafba43b…`, armed,
  anchored (1852 → 1853), the R9 drill YES by the transition rule (restart 16:10:28Z → the first header 16:31:15Z, same
  load, `boot_armed` false → true, `tpm_expected` 1853 → 1854, `STATE_STALE` 0); every owner command with the record, no
  refusal and no override flag. **F-2026-12-01-01 closed in production** (`deploy/README.md`, `THREAT-MODEL.md` §5); the
  auditor's closure at the production level, verbatim: "Clean migration — I close F-2026-12-01-01 at the production level.
  … INSTALL advanced `ops` 0→1 while `seq` and `nonce` stayed 0 ('INSTALL = operation 1') — the precise blind spot the
  finding named, now caught. … The adversarial rollback-catch (ARM_OPS_BEHIND / ARM_POLICY_MISMATCH on a real regression)
  is proven by the replay test I IMPL-PASS'd, not attempted on the live node — correct, you never attack the live wallet."
