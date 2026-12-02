# REQ-r13 — the full re-audit of 2026-12-02: the fixes (DESIGN) — 2026-12-02

**Round:** R13, design. **Source:** the auditor's full adversarial re-audit of `main` at `ea02248` with an independent
second-model pass (the audits repository, `audits/tee-signer/2026-12-02/`: `REPORT.md`, `REPORT_REAUDIT_kimi.md`,
`poc_keys_only_reinstall.rs`). **Public plan:** issue #33. **Asked of the auditor:** DESIGN-PASS on the fixes below,
with the questions of §8 answered; the reproducers of §7 are committed on the branch before any fix. **Status:** **DESIGN-PASS** 2026-12-02 at `6db0246` (`RESP-r13-reaudit-design-2026-12-02.md`; C-R13-1…4).
**Owner's go:** 2026-12-02 («приступи к фиксам вместе с аудитором»).

The findings are recorded OPEN in `THREAT-MODEL.md` §5 as F-2026-12-02-01…05 and the Low group; the deployed measurement
`d97d41a8…` carries them until the R13 migration (the T2 wallet is unfunded, signet). This request takes them in the
auditor's priority order.

## 1. F-01 — `recovery_pk` (and `owner_pk`) into the attested identity (Critical)

**Mechanism (the auditor's).** `InitRequest` is host-supplied and unsigned; `init` only point-validates `recovery_pk`;
the signed `IdentityCard` carries neither `recovery_pk` nor `owner_pk`; the recovery blob is not enclave-signed. Root
substitutes its own recovery key at the one INIT ceremony, decrypts the blob, re-encrypts the same seed to the owner's
real key, and `recovery-verify` passes.

**Design.**
1. `IdentityCard` version 2 adds `owner_pk` (33 bytes) and `recovery_pk` (33 bytes); the card signature (the identity
   key) and the quote's `report_data` (`SHA-256(domain ‖ nonce ‖ card)`) cover them. Version 1 cards are refused by the
   owner's tool from R13 on (there is no v1 wallet to keep: a new measurement is a new wallet).
2. Owner-cli `init`: after the quote and card verify, the tool compares `card.owner_pk` with the key it holds and
   `card.recovery_pk` with the recovery public key it sent; any mismatch refuses `CARD_KEYS_MISMATCH` before anything
   is recorded or printed as a wallet. The record stores the attested keys.
3. `recovery-verify`: as today (the blob decrypts under the owner's recovery secret to the attested xpub and
   fingerprint) **and** the record's attested `recovery_pk` must equal the public key of the secret used. The
   re-encryption trick then fails at step 2 already (the card names the key the enclave used); step 3 is the belt.
4. The status attestation of §4 covers `owner_pk` and `recovery_pk` through the full response, so a later substitution
   in a relayed status is refused too.

**Vectors.** A card with a substituted `recovery_pk` refused by `init` (the reproducer inverted); a v1 card refused;
the attested keys equal the sent keys on the honest path (`e2e-local`); `recovery-verify` refusing a blob whose key is
not the attested one.

## 2. F-02 — the keys-only re-INSTALL and the process-wide arm (Critical)

**Mechanism (the auditor's, reproduced by the PoC).** (a) `install()` opens the retained keys-only INIT blob with no
session check, no armed check, no proof; (b) `open_full_fresh` skips proof and arm when `tpm == None`; (c) one genuine
fresh proof on the real anchored blob arms the whole process; (d) HEADERS never raises the session mark, which is on
`seq`. After a restart: self-arm on the real blob, re-INSTALL the keys-only blob, proof-less HEADERS/JUDGE/SIGN on it.

**Design — four rules, each closing one link; together they close the in-process chain, and the owner's record plus the
PAUSE closes the cross-restart one.**
1. **The arm is bound to the blob that armed it.** `session` keeps, with the armed flag, `armed_at = (ops, anchor)` of
   the blob the arm was granted on (`Arm`, `Anchor`, `INIT`, or the lazy auto-arm's fresh proof). A blob is treated as
   armed only if `blob.ops ≥ armed_at.ops` **and** its anchor identity equals `armed_at.anchor` (a blob with no anchor
   where the arm was granted on an anchored one is not armed). Otherwise JUDGE/SIGN refuse `NOT_ARMED` as on an
   unarmed load. The arm no longer leaks from one lineage to another.
2. **The session mark moves to the operation count and is raised at every accepted open.** `check_seq(seq ≥ HWM)`
   becomes `check_ops(ops ≥ HWM_ops)`, raised by every op that opens a blob and seals (HEADERS included, which today
   checks but never raises); a blob behind the mark is refused `STATE_ROLLBACK` (new code; `ARM_SEQ_BEHIND` stays for
   the owner's message). This closes L-01 as well: every state-changing seal advances `ops`, so a pre-op blob at the
   same `seq` is now behind the mark. The `seq` mark is kept beside it for the signing-specific invariant (C-R7-3).
3. **INSTALL is a session-checked, once-per-process-after-anchor operation.** `install()` opens through the same
   `check_ops`; and a process that has opened an anchored blob (a volatile `anchored_seen` flag set by any successful
   proof verification) refuses INSTALL with `INSTALL_AFTER_ANCHOR`. A keys-only blob has `ops = 0`, so in a process
   that has seen any later blob it is behind the mark anyway.
4. **A tpm-less blob in a process that has seen an anchored one is refused `TPM_REQUIRED`** by `open_full_fresh`
   (instead of skipping the proof). An anchored lineage cannot be followed by an unanchored one in the same load.

**Across restarts.** A fresh process that never opens the anchored blob can still INSTALL the keys-only blob (nothing in
enclave memory says a lineage ever existed; that is the sealed-state limit the paper states). On the PAUSE build the
new lineage is unarmed: JUDGE/SIGN refuse `NOT_ARMED` until the owner's `Arm`, and the owner's tool (R12) sees `ops 1`
against a record of hundreds, `tpm_bound false` against `true`, and the policy digest differing: a count regression and
a policy difference, refused unless the owner accepts both explicitly. On the `AUTO_ARM` build the bound is the hot
float by its label, as before. §8 Q2 asks whether the auditor wants more than this for the cross-restart case.

**Vectors.** The auditor's PoC inverted (the proof-less JUDGE on the reinstalled blob refuses `NOT_ARMED`, the INSTALL
in the armed process refuses `INSTALL_AFTER_ANCHOR`, the tpm-less HEADERS refuses `TPM_REQUIRED`); the arm granted on
blob B not covering a blob with fewer ops or another anchor; HEADERS raising the mark (a pre-HEADERS blob refused
`STATE_ROLLBACK` afterwards); the honest flows unchanged (`e2e-local`, `e2e-tss-local`, the replay corpus); the
differential invariant extended with the session mark; injected-defect cases for each of the four rules.

## 3. F-03 — activation before classification (High)

**Mechanism.** `judge_op` classifies the PSBT against the opened (pre-activation) mandate; `judge_inner` activates the
pending mandate before reading the caps; a `Trusted{dest}` index resolves against the new list.

**Design.** `judge_op` activates the pending items on the opened state **before** classification, so the mandate of
record classifies and judges (one mandate for both); `judge_checks` refuses `TRUSTED_INDEX` fail-closed if a trusted
index is out of range (no `unwrap_or_default`). The same ordering for SIGN's re-verification of the charged blob.

**Vectors.** The reproducer inverted: a pending loosening that reorders and shortens the trusted list, due at the
judged height, charges the right label's cap and refuses an output that the old index would have let through; the
out-of-range refusal; the activation inside JUDGE visible in the receipt's mandate hash.

## 4. F-04 — the status attestation over the canonical response; the tool reads only attested bytes (High)

**Mechanism.** The digest signs a subset; the displayed `mandate_hash/frozen/pending/pending_owner` are read from the
daemon's JSON unverified; `reconcile_policy` adopts the old digest as the owner's own change; `initialised:false` skips
the signature while `installed:true` updates the record.

**Design.**
1. **Domain v2, the whole response.** The enclave signs `SHA-256("tee-signer/status-attest/v2" ‖ StatusResponse.encode()
   without `attest_sig`)`. Every field the owner's tool shows, records or compares is under the signature, the keys
   (`owner_pk`, `recovery_pk`), `installed`, `initialised`, `mandate_hash`, `frozen`, the full `pending` and
   `pending_owner` included.
2. **The daemon relays the attested bytes.** `/v1/status` carries `attested_hex`, the enclave's encoded response as
   is; the JSON fields stay for humans and scripts. The owner's tool, whenever a record exists, decodes `attested_hex`,
   verifies the signature under the record's identity key, and uses **only the decoded structure** for every display,
   record update and comparison; the JSON is not read. Without a record (the `init` path) the tool prints the JSON as
   today with the UNVERIFIED banner.
3. **No unattested status once a record exists.** The `initialised:false` shortcut is removed: with a record, a status
   that does not verify is `STATUS_UNATTESTED`, and a decoded `initialised == false` is itself an alarm line ("the
   enclave reports itself uninitialised; the record says otherwise") that updates nothing.
4. `reconcile_policy` recomputes `policy_digest_parts` from the decoded fields and refuses `STATUS_DIGEST_MISMATCH` if
   it differs from the decoded `policy_digest` (belt and braces: the signature already binds both).
5. Negative tests at the JSON boundary: each displayed field altered with the signature intact → ignored (the tool
   reads the attested bytes); `attested_hex` altered → `STATUS_UNATTESTED`; `initialised:false, installed:true`
   without a signature → refused, the record unchanged.

## 5. F-05 — `OPS_REGRESSION` is an alarm (Medium)

`OPS_REGRESSION` joins `RECEIPT_SIG | SEQ_FORK | SEQ_REGRESSION` in the alarm set; the end-to-end test asserts the
verdict ALARM, exit code 2, exactly one `/v1/freeze` and the journal line on two signed receipts `(seq 1, ops 10)`,
`(seq 2, ops 9)`.

## 6. The Low findings

- **L-01** closed by §2 rule 2. **L-02:** `docker/Dockerfile.enclave-build` pins the base by digest
  (`ubuntu:22.04@sha256:…`) and every apt package by version; the next ceremony's four-way agreement is made from an
  image rebuilt without cache, and `REPRODUCIBLE-BUILD.md` records the digest and the no-cache rule. **L-03:** bounds
  check before every slice in `host/signerd/src/tpm_tss.rs`, with a test on an oversized size field. **L-04:** the
  tumbling window is documented as such (`POLICY.md`: at most 2× the window's outflow across one boundary); a sliding
  window changes the mandate's semantics and is the owner's decision (§8 Q3). **L-05:** the `Keys` drop zeroises the
  originals (the fields, not a copy). **L-06:** `TPM_PROOF_MAX` accepts the full 512 bytes, with a test at 508–512.
- **I-01/I-02** (piv_attest conformance): the inner `tbsCertificate.signature` algorithm compared with the outer; a
  2048-bit RSA floor; `pathLenConstraint` honoured. Host side, in the same branch.

## 7. Reproducers (committed before any fix, as the project's rule says)

`enclave/rcore/tests/replay.rs`: the auditor's PoC as `finding_2026_12_02_02_keys_only_reinstall_strips_the_anchor`
(asserting today's behaviour; inverted by §2); `finding_2026_12_02_03_classify_against_pre_activation_mandate`.
`core/tests`: `finding_2026_12_02_01_substituted_recovery_pk_passes_recovery_verify` (the card without the key, the
re-encrypted blob verifying). `owner/owner-cli`: `finding_2026_12_02_04_spoofed_display_binds_the_old_digest`,
`finding_2026_12_02_04b_initialised_false_bypasses_the_signature`, `finding_2026_12_02_05_ops_regression_is_a_warning`.
Each test's doc comment names the finding and says it passes while the finding is open.

## 8. Questions for the auditor

1. **The session mark on `ops`.** Replacing the `seq` mark with an `ops` mark raised at every accepted open (HEADERS
   included) — acceptable, or do you want both marks kept and checked (`seq` for C-R7-3's signing invariant, `ops` for
   the general one)? The design keeps both.
2. **INSTALL across restarts.** Within a process the four rules close the chain; across restarts the keys-only INSTALL
   remains possible by construction (no persistent enclave memory), and the PAUSE plus the owner's record is the
   answer we propose. Your report offered an alternative: a fresh counter proof pinned to a genesis expectation on a
   keys-only INSTALL in TPM builds. That needs the TPM objects to exist before INSTALL and an anchor message at
   install time (a protocol change for the migration). Do you want it in R13, or is the proposed answer the bound you
   accept for the PAUSE build (with `AUTO_ARM` labelled as before)?
3. **L-04.** Document the tumbling window now and leave the sliding window to the owner — acceptable?
4. **The attested bytes.** The owner's tool reading only the enclave's encoded response (relayed as hex) and ignoring
   the JSON once a record exists — acceptable as the boundary fix, or do you want the JSON itself signed as well?
5. **One branch, one IMPL round** for all of R13 (enclave, core, host, owner), reviewed as one diff with the
   reproducers inverted — or two PRs (enclave/core first, host/owner second)?
