# RESP-r18 — the TPM chain index (issue #63) — IMPL — 2026-12-10

**Relayed by the dev session** from the auditor's message of 2026-12-10, in answer to
`REQ-r18-impl-signed-extend-2026-12-10.md`. Read firsthand at `08df0be` against `main` `3623baa`.

## 1. Verdict

**CODE-PASS** for the core and enclave diff. **The IMPL-PASS binds at `08df0be`** when: CI is green — the `core` and
`enclave/rcore` suites, and `policy_names_and_cphash_match_a_physical_tpm` in particular; probe row 8 is resolved;
and the output of the real-TPM runs is recorded on the pull request. The pass is on the code and does not stand in
for the co-author's own sign-off on #67. The T2 migration waits for the deploy gate and the owner's direct go.

## 2. What the auditor verified in the code

- K is private, derived from the seed, and signs only the fixed 68-byte structure over an `NV_Extend` command hash
  (two callers, no signing oracle).
- Every Name, the policy and the command hash are computed inside from (handle, K): a handle chosen by the host
  cannot obtain a signature valid on an index of the attacker's shape.
- `certified_pair` / `verify_bound` fail closed on both attestations (`TPM_PARSE`, `TPM_REQUIRED`, `STATE_STALE` as
  the request lists them); `bump_tpm` moves counter and chain together or refuses; the chain is sealed in the blob
  and its handle is in the identity digest.
- The first-extend authorisation is `INIT`'s alone, over the unwritten Name. `seal_or` draws one r inside the
  enclave, signs one extend, and keeps the single-take authorisation only after the seal succeeds.
- The session nonce is single-use. An `Anchor` cannot start or drop a chain (`ANCHOR_TPM_MISMATCH`).
- `r18_of_eight_siblings_one_signs` is a full-capture break-test: the adversary holds all eight authorisations; the
  counter alone opens none; one spent authorisation opens exactly that sibling; the other seven open nothing.

## 3. Rulings on the request's questions

| Question | Ruling |
|---|---|
| §3.1 — the sibling rule reads "equal counts" with the counter expectation | **Sound, no change.** Every seal raises the counter expectation, so the same counts, the same expectation and another chain value is by definition a second seal of one parent. It is a diagnostic over the enclave's hard `STATE_STALE`: a miss is a missing warning, never an opened sibling |
| The session nonce serves one call; the refusal at the door | **Approved.** No new value path, no liveness regression |
| c4 on a physical TPM | **Not a condition of the code merge; a condition of the deploy gate.** The migration's go waits until `probe-reset-retains` passes on the node's vTPM, and the auditor sees that result |
| A chain model in the fuzzer | **Not a condition of the merge.** The next change, tracked (issue #68); to land before the chain is relied on in the migration if possible |
| Probe row 8 on the emulator | to be resolved before the pass binds — see §5 |

## 4. Recorded, not a blocker

`policy_signed_digest` hashes twice. The auditor's reading of `PolicySigned` with an empty `policyRef` was one
extend; the pass leans on the physical-TPM vector and on the real-TPM runs, which pass only if the digest is the
TPM's own. **Dev's note:** the two hashes are the specification's `PolicyUpdate()` (TPM 2.0 Part 3, `TPM2_PolicySigned`
and the policy-update routine): policyDigest′ = H(policyDigest ‖ commandCode ‖ authObject Name), then
policyDigest″ = H(policyDigest′ ‖ policyRef) — the second step is taken with an empty `policyRef` as well.

## 5. The conditions, as discharged by the dev (for the auditor to confirm)

- **CI at `08df0be`:** `signer-core`, `rcore`, `signerd`, `owner-cli`, the fuzz replay gate, the C surface, the
  plugin checks, the release-tag check and gitleaks pass; the nightly libFuzzer job was still running when this
  was written.
- **Probe row 8** asserts: an index deleted and re-created with a policy the attacker can satisfy has another Name,
  so an enclave that computes the Name refuses its attestations — a falsification probe of the design. Rerun on
  swtpm 2026-12-10 (`probe-signed-extend.sh` from PR #66 at `ec92805`, throwaway container on the build box):
  rows 1–8 **PASS**, row 8 included. Rows 9 and 10 need two live sessions and a loaded key at once; without a
  resource manager the tools fail on the emulator (`out of memory for object contexts`), so those two rows are
  **not measured on the emulator** — their results stand as measured on the physical TPM (REQ-r18a §3a).
- **The real-TPM runs** are recorded on PR #67.

## 6. The pass is bound (relayed, 2026-12-10)

**IMPL-PASS BOUND at `08df0be`.** The auditor confirmed the three conditions firsthand: CI run 48438469403 at
`08df0be` green, with `policy_names_and_cphash_match_a_physical_tpm`, `key_name_matches_a_physical_tpm` and
`r18_of_eight_siblings_one_signs` in its log; probe rows 1–8 on the emulator, rows 9 and 10 standing on the
physical TPM; the real-TPM output on PR #67. On §4 the auditor withdrew his reading: `PolicyUpdate()` takes the
`policyRef` step unconditionally, so the double hash is the specification's.

**A watch item, not a reopening:** the nightly libFuzzer job must finish green before the merge. A decode panic
found there would be a separate fix of its own class (an abort on host-supplied bytes), not a question about the chain.

**c4, later the same day (relayed):** the auditor ruled that a run on a throwaway VM with the product's own
binaries, plus a comparison of the vTPM's fixed properties with the node's, discharges c4 in place of a reset test
on the node; the run, the comparison and his confirmation are in `r18-c4-vtpm-retention-2026-12-10.md` — c4 is
discharged in full. Unchanged: the pass is not the
co-author's sign-off on #67; the T2 migration waits for the owner's direct go after the deploy gate.

