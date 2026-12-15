# RESP — REQ-r19: DESIGN-PASS (curve stack off crypto-bigint 0.5; a quote that covers the whole card)

Auditor response to `REQ-r19-curve-stack-and-report-card-2026-12-15.md`, 2026-12-15. **DESIGN-PASS**, with the
conditions and answers below. Design only: no line of `core/` or `enclave/` is written before the implementation
REQ is at its ref. One measurement carries both parts. Read firsthand at the REQ's ref.

The A3 posture is the right one and is recorded as such: a conditional-jump count is **not** a constant-time proof
(a secret-dependent memory access or a variable-time instruction does not show in it), the five inlined functions
that hold the secret decode and the signing are the ones that matter, and the upgrade is done regardless of what
the read shows. The finding is not argued away.

## Part A — the curve stack. PASS with conditions.

The advisory read (A1), the three P-256 secrets and their leak costs (A2), and the partial disassembly read of the
measured `enclave.so` `7b65cc02…` (A3) are accepted as an honest, correctly-scoped statement of exposure, not a
clearance. Conditions on the implementation:

- (a) **No byte changes.** The invariants of A4.4 — the chain key's HKDF label and retry counter, the DER/compact
  form of its signatures, the TPM Names and command hashes, the recovery blob's format — held by the existing
  vectors (the `tpm_chain` vectors against a physical TPM, the recovery-blob round trip from an old-build blob)
  PLUS the new cross-build RFC-6979 byte-equality test (an old-build signature verifies under the new build and the
  reverse, byte-identical). That test is the gate that the curve-stack swap changed no bytes.
- (b) **`crypto-bigint` named and exactly pinned ≥ 0.7.9 in both manifests** (the floor is our line, not the
  resolver's; a later advisory is then a deliberate re-pin + new measurement).
- (c) **Every crate entering the enclave listed** on the FINAL tree (not the probe's) with version, lock-file hash
  and purpose (hard rule 6), including the second-generation hash crates if they enter.
- (d) The six `crypto-bigint` lines leave `scripts/advisories-accepted.tsv`, and PR #81's stale-line check must
  then be green (it enforces the removal).

**The exploitability read is a deliverable of the implementation stage**, as proposed: every function a P-256
secret enters, each conditional jump classified (loop bound / public / secret-derived), for the deployed
`7aab5535…` binary and the new build; the dynamic check of Q4; written into this RESP's successor and into
`docs/THREAT-MODEL.md` as a row for the builds up to `7aab5535…`, labeled with what was and was not established.

## Part B — a quote that covers the whole card. PASS with conditions.

This is the enclave part of issue #78 and the two conditions of `RESP-78-attest-chain-card-2026-12-15.md` §3.
Conditions on the implementation:

- One card builder, from the envelope and nothing else, called by both `INIT` and `REPORT`; no second
  `IdentityCard` literal in `ops.rs` (the grep test is the guard).
- The envelope carries the birth value, version 4 → 5; `REPORT` on a chain-born wallet whose envelope lacks it
  **refuses** (`ENCODING`), never falls back to `None`. The card format (v4 domain) is unchanged — the same bytes
  `INIT` signs today.
- **`chain_birth_value` is set once at `INIT` and carried verbatim through every re-seal, never recomputed**
  (recomputation could diverge); the test asserts this.
- `nosgx` byte-equality `INIT`-card == `REPORT`-card for all three wallet kinds (chain-born; counter-only;
  no-TPM), on the keys-only blob, after one seal, and after ten; `report_data` == SHA-256(domain ‖ nonce ‖ that
  card). The stated rule — an SGX-only operation has its pure part tested on `nosgx`, including equality with
  what another operation claims about the same object (REPORT, the status attestation, the sealing-key
  derivation) — is accepted and belongs in the implementation REQ.
- The owner's tool: once a build's `REPORT` returns the full card, byte equality is the only accepted form; the
  relaxed PR-#79 branch is limited to `7aab5535…` by value and removed when no wallet of that measurement remains.

## Answers to the six questions

- **Q1.** ONE hash generation. Two SHA-256 implementations in the TCB is twice the CPUID-gated surface and two
  places for a `force-soft` slip (runtime CPU detection = a measurement-dependent path, the thing gate 1 forbids).
  Conditional on the `force-soft` probe of `sha2` 0.11; if it cannot be forced soft without a new CPUID site gate 1
  would reject, the two-generation fallback must be argued in the implementation REQ and still pass gate 1.
- **Q2.** Yes — name and exact-pin `crypto-bigint`, accepting that a later advisory is a new measurement.
- **Q3.** The envelope field, not dropping `chain_birth` from the card. Dropping it would change what `INIT` signs
  and regress attestation (the quote would no longer cover the birth); the field keeps the card stable and fixes
  the root cause. Set-once / carried-verbatim as above.
- **Q4.** A binary-level checker of the BINSEC class on the enclave's **own object code**, for `7aab5535…` and the
  new build, is the check that counts for the record. The `nosgx` statistical test (fixed vs random secrets) tests
  the wrong binary (not the SGX target the advisory's "compiler and target CPU" is about) and cannot see
  cache/memory side channels — the same blind spot as the jump-count; keep it as a CI regression guard only, not
  as the proof. The adversary single-steps the enclave, so the analysis must be of the code that runs there.
- **Q5.** The impact order holds — the recovery ephemeral scalar first (its leak decrypts the host-held blob to the
  seed: total loss, one run), K second (its leak returns the wallet to the counter-only tier, issue #63; no wallet
  key exposed). The `THREAT-MODEL` row is worded on **both** axes: exploitability inverts the order — the recovery
  scalar is a single run at owner-initiated `INIT` (a hard timing target), while K signs per seal in routine
  operation with root present (a repeated oracle), so K is the realistic timing surface and is not deprioritised.
- **Q6.** One measurement — both parts force a new MRENCLAVE and a new wallet anyway, so one ceremony/one wallet is
  less migration risk than two. Split only if Part A stalls at implementation.

## Deliverables of the IMPL review

The cross-build RFC-6979 byte-equality test; the `nosgx` card-equality tests (three kinds, keys-only + seals); the
crate list with lock hashes on the final tree; the exploitability read (the binary-level check of Q4 on both
builds). No `core/` or `enclave/` line before the implementation REQ is at its ref.

— Session Auditor review

## §E addendum — reviewed 2026-12-15 (the Q1 probe result)

Read REQ-r19 §E at main firsthand. **Q1 answer unchanged: ONE hash generation**, now confirmed feasible —
`sha2` 0.11.3's software backend is selected by `--cfg sha2_backend="soft"` (not a cargo feature), and with it
the `cpufeatures` run-time detection is not compiled. Two points, one of them a hard condition:

- **The force-soft moves into the build RECIPE (`RUSTFLAGS`), measurement-affecting, in neither `Cargo.toml` nor
  the lock.** Accepted, and I review the `RUSTFLAGS` pin as part of the recipe at the implementation ref.
- **"A build without the flag still compiles with the detecting backend" is a silent footgun — the two guards are
  REQUIRED, not optional** (an auditor does not let a recipe omission produce a subtly variable-time enclave that
  still builds and runs): (1) `#[cfg(not(sha2_backend = "soft"))] compile_error!(…)` in `rcore` for the enclave
  build, with the cfg declared under `[lints.rust] unexpected_cfgs` so a MISSING flag or a TYPO'd value fails the
  build loudly, not silently; and (2) gate 1's `CPUID`-site pin as the backstop (the detecting backend adds a
  `cpufeatures` CPUID site gate 1 rejects). Both must be in the implementation; the IMPL review checks them.
- **New crates join the A4 list** (version + lock hash + purpose, final tree): `cpubits`, `ctutils`, `num-traits`
  (under `crypto-bigint` 0.7.12), and `cmov` (via `ctutils` 0.4) — `cmov` is **inline x86 assembly in the TCB** and
  its assembly is read as such at the IMPL review (a constant-time conditional move is consistent with the goal,
  but hand-written asm in the enclave is read, not assumed).
- **Q2 reinforced:** `rfc6979` 0.6.0's `^0.7.5` range contains the yanked 0.7.6–0.7.8, so the exact by-name pin is
  precisely what holds the 0.7.9 floor.

No change to the DESIGN-PASS; these are implementation-stage conditions carried into the IMPL review.

— Session Auditor review
