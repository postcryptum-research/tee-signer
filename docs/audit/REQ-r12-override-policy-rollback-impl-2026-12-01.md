# REQ-r12 — the attended override sees every operation (IMPL) — 2026-12-01

**Round:** R12, implementation. **Branch:** `r12-override-ops` (PR #TBD; the head named in the PR). **Design:**
`REQ-r12-override-policy-rollback-design-2026-12-01.md` revision 2, **DESIGN-PASS** `RESP-r12-override-policy-rollback-design-2026-12-01.md`
(gate cleared at `6dcf23d`). **Asked of the auditor:** IMPL-PASS before the merge, checking what the DESIGN-PASS named —
the policy-check-before-counts ordering, the digest preimage including `tpm_bound` (C-R12-2), the shared-helper parity
(C-R12-1), the domain separation of the status attestation (C-R12-4), the pending-activation rule (C-R12-3) — and the
differential invariant as the completeness gate. **Status:** SENT.

## 1. What was built, against the design's §5

### `core/` (pure, `no_std`; `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` green)

1. `state.rs`: `State.ops: u64`; `STATE_VERSION_OPS = 3` — the encoding writes version 3 always, with the TPM anchor
   as an explicit option followed by `ops`; `decode` accepts 1, 2 and 3 (`ops = 0` for the old versions, which re-seal
   as 3). `new_at_init` starts at `ops = 0`: the shell's INSTALL seal makes the installed blob operation 1.
   `bump_ops()` is **checked**: `None` at `u64::MAX`, which the shell turns into an `OVERFLOW` refusal of the seal —
   never wrapped, never saturated (a saturated count could not show a rollback again).
2. `state.rs`: `policy_digest_parts(mandate_hash, frozen, pending, pending_owner, owner_pk, recovery_pk, tpm_bound)`
   under the domain `tee-signer/policy-digest/v1` — the one function the enclave (`State::policy_digest`) and the
   owner's tool compute; `tpm_bound` is in the preimage (**C-R12-2**).
3. `state.rs`: `behind(seen, have, reason)` — the one comparison; `check_override_bindings(expected_policy, seq_seen,
   ops_seen)` — the policy FIRST (`ARM_POLICY_MISMATCH`), then `seq` (`ARM_SEQ_BEHIND`), then `ops` (`ARM_OPS_BEHIND`);
   called by `apply_arm` and `apply_anchor` after the signature, the enclave id, the nonce and this load's challenge,
   and in both after `activate_pending()` (so the digest is of the state as it will be — the owner's record holds
   their own authorized activation, **C-R12-3**).
4. `update.rs`: `Message::Arm { …, ops_seen, expected_policy }`, `Message::Anchor { …, ops_seen, expected_policy }`;
   domains `tee-signer/arm/v2`, `tee-signer/anchor/v2`; the v1 wire shape is shorter and fails `decode` → the
   dispatcher refuses it `POLICY_INVALID` (no downgrade; an old owner tool cannot drive the override).
5. `reason.rs`: `ArmOpsBehind` → `ARM_OPS_BEHIND`, `ArmPolicyMismatch` → `ARM_POLICY_MISMATCH`, `StatusUnattested` →
   `STATUS_UNATTESTED` (host side), each with a `hint_for_code` naming the sanctioned path.
6. `judge.rs` / `receipt.rs`: `Summary.ops` and `Receipt.ops` — the operation count of the state the signing was
   judged from (the sealed result carries `ops + 1`); `RECEIPT_VERSION = 2`, version 1 still decodes with `ops = 0`.
   The receipt is the signed channel the monitor reads `ops` from.
7. `proto.rs`: `StatusResponse { …, ops, policy_digest, attest_sig }`; `status_attest_digest(policy_digest, ops, seq,
   nonce, session_id, boot_challenge, tpm_bound, tpm_expected)` under its **own domain** `tee-signer/status-attest/v1`
   (**C-R12-4**: distinct from the receipt's `tee-signer/receipt/v1` and the card's), and `StatusResponse::attest_digest()`
   over it.

### `enclave/rcore` (`--features nosgx,test-init`: fmt, clippy, tests green)

8. `ops.rs`: `seal_or(env, advance_ops)` — the ONE place the count moves: every sealing op passes `true` (INSTALL,
   APPLY_MESSAGE, FREEZE, JUDGE on both its seal paths) except HEADERS (`false`) and INIT (no state yet);
   `OPS_ADVANCES` table + `ops_table_is_complete` (every sealing op classified; exactly HEADERS and INIT leave the
   count); `status()` fills `ops`, `policy_digest` and signs the attestation with the identity key (`attest_status`).
9. `lib.rs`: `test_support::unseal_state` under `#[cfg(feature = "test-init")]` only (never in a release enclave —
   gate 2), for the differential invariant.
10. `tests/replay.rs`: `override_sees_every_operation_r12` — see §3. Every existing test builds its `Arm`/`Anchor`
    with the attested digest of the blob it targets and `ops_seen 0`.

### `host/signerd` (untrusted; fmt, clippy, tests green)

11. The status JSON relays `ops`, `policy_digest`, `attest_sig`; receipts already carry the receipt bytes. Nothing
    is verified on the host, by design.

### `owner/owner-cli` (fmt, clippy, 30 tests green)

12. `WalletRecord { last_seen_ops, last_seen_nonce, policy: PolicyRecord }`; `PolicyRecord { mandate_hash, frozen,
    pending, pending_owner, tpm_bound, digest, authorized_mandates, authorized_unfreeze, authorized_cancel,
    authorized_owner_pk, authorized_anchor }`.
13. `Signerd::get("/v1/status")`: with a record, `verify_status_attestation` FIRST (`STATUS_UNATTESTED` on a missing
    or failing identity-key signature; a pre-`init` status passes through), then `note_status` raises the three counts
    (never lowered) and runs `reconcile_policy`; without a record the status is printed with "UNVERIFIED STATUS".
14. `reconcile_policy` (**C-R12-3**): accepts only `frozen false → true` from observation, and the changes this tool
    authorized — a mandate it signed appearing installed (tightening) or pending (loosening), the pending activating
    **only** into the owner's own authorized hash, a cancel, an unfreeze, a rotation or recovery to the key it named,
    an anchor; every other difference is returned with its direction spelled out ("you installed X, the enclave
    holds Y — a REVERT", "frozen: you froze the signer, the enclave is NOT frozen — a REVERT of your freeze", "TPM
    binding REMOVED (C-R12-2)", "your rotation VANISHED", "an invisible field changed").
15. `override_check` — the one check behind `arm` and `anchor`: refuses a regression of any of seq/ops/nonce unless
    `--i-have-investigated` (logged); prints the policy differences in capitals and refuses to build over them
    unless `--accept-policy <attested digest>` names exactly the enclave's AND `--i-have-investigated` is given (both
    digests logged in `rollback_acceptances`); returns `seq_seen`, `ops_seen`, `expected_policy` for the message.
16. `policy-sign`, `cancel`, `unfreeze`, `rotate-owner`, `recover`, `anchor` record their effect as authorized
    before submitting; `init` writes `last_seen_ops 0`, `last_seen_nonce 0`, `policy None` (the install this tool
    signs is accepted at the next attested status). `status` prints whether the attestation was verified.
17. `monitor.rs`: `OPS_REGRESSION` when, across the verified receipts, a higher seq carries an operation count not
    above a lower seq's (version-1 receipts with `ops = 0` skipped).

### `fuzz/` (harness; `cargo clippy --no-default-features --all-targets` green; the replay gate run in §4)

18. The dispatch model's `seal_env(env, advance_ops)` mirrors `OPS_ADVANCES`; its expected status carries `ops`,
    `policy_digest` and the identity-key signature (deterministic ECDSA, predicted byte for byte) and asserts the
    enclave's status verifies; the `Arm`/`Anchor` builders carry `ops_seen` and an honest or wrong (`d & 16`)
    `expected_policy`; the structured oracle predicts `ARM_POLICY_MISMATCH` before `ARM_SEQ_BEHIND` before
    `ARM_OPS_BEHIND`; the message_decode mutation patterns flip the two new fields; the seeds carry them.

## 2. Conditions

| | Where |
|---|---|
| C-R12-1 (ops; one helper; parity; differential invariant) | core 1–3; rcore 8–10; `core/tests/override_r12.rs` parity test; the replay invariant |
| C-R12-2 (`tpm_bound` in the digest; the retired-identity vector) | core 2; replay: the pre-anchor blob refused against the anchored record; the retired-identity case is the R9a vector 7 (`ANCHOR_TPM_MISMATCH` for any identity but the sealed one — a superseded genuine TPM included, since the state binds one identity for the wallet's life) plus the Anchor's `ops` advance |
| C-R12-3 (safe-direction list; activation only into the owner's authorized pending) | owner-cli 14; replay: the activated digest accepted, the pre-activation one refused once due |
| C-R12-4 (domain-separated status attestation) | core 7 (`tee-signer/status-attest/v1`); rcore 8; owner-cli 13 verifies under it |

## 3. Vectors (the design's §6 → where each lives)

| Design §6 | Test |
|---|---|
| 1 pre-tightening blob → `ARM_POLICY_MISMATCH` (the counts agree; the policy is first) | `enclave/rcore/tests/replay.rs::override_sees_every_operation_r12`, vector 1 |
| 2 pre-freeze blob (same seq AND nonce) → `ARM_POLICY_MISMATCH`; the owner whose record never saw the freeze arms it | the same, vector 2 |
| 3 rotation inside its timelock / across activation | the activation case: the pre-activation digest refused once due, the activated one accepted (C-R12-3) |
| 4 HEADERS ×k leave `ops`; JUDGE +1 and seq +1; every message +1 | `ops_invariant` after every step; the receipt's `ops` |
| 5 the invariant over the replay | `ops_invariant`, structural (parent cloned, the child's `chain` and `tpm.expected` copied, equality) |
| 6 parity arm/anchor | `core/tests/override_r12.rs::arm_and_anchor_refuse_identically_on_the_same_bindings` |
| 7 v1 messages refused; v2 blobs decode with `ops = 0` | `override_r12.rs::v1_override_messages_do_not_decode`, `state_encoding_v3_roundtrips_and_old_versions_decode_with_ops_zero` |
| 8 owner-cli refusals and the DIFFERENT display | `e2e-local` (§4) exercises the attested status, the record and the arm; the forged status is covered by the enclave side (10) |
| 10 the adversarial forge | the enclave side: an Arm/Anchor built from the record's expected digest on a reverted blob → `ARM_POLICY_MISMATCH` (vectors 1, 2, the pre-anchor blob); the host side: `verify_status_attestation` refuses a status without the identity key's signature |
| 11 the legitimate divergence | owner-cli 14 (`frozen false → true` accepted; the rest refused without `--accept-policy`) |
| 12 per-field digest | `override_r12.rs::policy_digest_moves_with_every_named_field_and_no_other` (incl. `tpm_bound`; the excluded fields do not move it) |
| the ops-only rollback (the pre-Arm blob) → `ARM_OPS_BEHIND` | replay, after the honest Arm |
| the attested status verifies; a tampered `ops` or `policy_digest` fails | replay |

## 4. Runs (2026-12-01, laptop)

`core`: fmt, clippy `-D warnings` (the three rule-9 lints), tests OK (7 new in `override_r12.rs`). `enclave/rcore
--features nosgx,test-init`: fmt, clippy, 3 unit + 7 replay tests OK (the R12 test included). `host/signerd --features
nosgx`: tests 8/8, clippy (`nosgx,tss`) OK. `owner/owner-cli`: clippy, 30 tests OK. `fuzz`: clippy OK; the replay gate
and `e2e-local` — `[to fill from the runs started at the time of writing]`.

## 5. What is not in this branch

The enclave build on real SGX (a new MRENCLAVE), the ceremony signature, the T2 image and the T2 migration — owner-run,
after the IMPL-PASS. The migration's record seeding on the production tier is the ordinary new-wallet path (`init`
writes the counts at 0, `policy-sign` authorizes the install, the first attested status sets the record's policy);
the signer-bound-sealing path's `ops = 0` decode is covered by the core test and by §2.6 of the design.

## 6. Questions for the auditor

1. The structural invariant copies two fields (`chain`, `tpm.expected`) and normalises `ops` before the equality —
   is the normalisation acceptable, or do you want the equality on a struct that has `ops` excluded by construction?
2. `new_at_init` at `ops = 0` with the INSTALL seal making the installed blob operation 1 (the design said "INIT:
   ops = 1" with the keys-only blob in mind) — acceptable as the single-rule consequence?
3. The receipt's `ops` is the pre-bump count of the judged state (the sealed result is `ops + 1`), documented so;
   the monitor's rule is "a higher seq carries a strictly higher ops". Acceptable, or do you want the post-bump value
   in the receipt (which would need the count moved into the judge commit, a second place)?
