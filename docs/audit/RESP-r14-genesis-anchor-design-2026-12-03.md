# RESP-r14 — the genesis anchor and the TPM's provenance (DESIGN) — 2026-12-03

**Verdict: DESIGN-PASS** on parts A, B and D of `REQ-r14-genesis-anchor-design-2026-12-03.md` (read firsthand at `732cb13`);
part C (L-04's sliding window) split out as **R15** (Q4). Recorded from the auditor's two messages of 2026-12-03 (the
partial rulings, then the final); the dev's notes follow.

---

**Partial (Q3, Q4, Q6).** Q3 — the crash between INIT's seal and its increment resolved by `init` again: ACCEPTABLE; a
keys-only INIT blob holds no owner value, so re-init is clean, and an Anchor/owner-message path on keys-only blobs would
widen the surface for no gain — keep keys-only blobs owner-message-free. Q4 — part C as **R15**: A and B are coupled (B is
used in A's init) and D is cheap; C is independent (judge/state, state v4, a POLICY semantics change); bundling it would
couple its risk to the anti-rollback migration and the re-audit would have to cover both. The 2× → (1 + 1/12)× semantics is
the owner's call regardless. Q6 — AGREE: the INSTALL-requires-proof rule applies to every build, the `AUTO_ARM` label stays;
the two mechanisms are orthogonal.

**Final (Q1, Q2, Q5).**

- **Q1 — APPROVED (two-location anchor).** `open_full_fresh` already verifies `state.tpm` against the single-use
  live-nonce proof on every load and arms bound to `anchor.identity_digest()`, and envelope and state are co-sealed under
  ONE MAC (`Envelope::unseal`) — that co-seal is the primary defence against a host pairing envelope X with state Y. The
  re-verify on every load (`envelope.genesis.identity_digest() == state.tpm` identity on `open_full_fresh`/`INSTALL`) is a
  sound belt against internal drift (a `new_at_init` copy bug), not the primary host defence — keep it, as the REQ's
  condition. The co-seal binds them; the re-verify asserts the invariant.
- **Q2 — APPROVED, NO enclave floor.** Confirmed firsthand: `certified_counter` binds the attest's `extraData` to the
  enclave-issued nonce (`TpmNonce` otherwise), the proof is single-use (`tpm_proof_take`), the nonce is issued enclave-side
  — so the genesis C is live and non-replayable (the `anchor_live_counter`/REQ-r9a pattern). `init()` decodes the
  `InitRequest` with no owner signature (the daemon relays bytes), so a floor in it would be host-settable — weaker than the
  F-01 tool check. `GENESIS_COUNTER_BEHIND` (the owner's attested read against the card) is the mechanism; a software TPM
  presenting a fake counter is part B's job; a backward counter is caught.
- **Q5 — APPROVED with the stated boundary, two notes.** Independently confirmed (Microsoft's design document,
  az-cvm-vtpm): the AK at `0x81000003`, its certificate at NV `0x01C101D0`, Azure-issued, used to verify the quote. The
  AK-certificate-under-Microsoft-CA chain with a pinned root, the owner's override, validity at the owner's clock, the
  optional AIA, public-key equality and the attest Name checks is the right boundary for a Trusted Launch vTPM. (i) Do NOT
  require an EK certificate: an Azure vTPM exposes the EK only as `HCLEkPub` in the HCL report, not a separately certified
  EK chain — optional, where exposed. (ii) The exact root name could not be confirmed from public sources — **pin the root's
  fingerprint by reading the real chain once on the node at the IMPL review** and record it in `deploy/README.md`. (iii)
  Informational: a SEV-SNP/TDX confidential VM would offer a hardware-rooted AK (bound into the VCEK/PCK report) — not
  applicable to SGX on DCsv3; note it if the platform changes. "Narrows to Microsoft's CA + hypervisor (V7), not closed" is
  the honest framing for the current platform.

The IMPL review will verify at the ref: the Q1 identity re-verify on `open_full_fresh`/`INSTALL`; INIT and INSTALL as Fresh
ops with `STATE_STALE`; card v3 with `CARD_ANCHOR_MISMATCH`/`GENESIS_COUNTER_BEHIND`; the rule-4 envelope extension; part
B's `tpm-certify-ak`/`tpm-verify-ak` with the named refusals; the C-R13-5/6 vectors.

---

## Dev's notes

- Conditions: **C-R14-1** the envelope's genesis identity re-checked against the state's anchor on every `open_full_fresh`
  and `INSTALL` (`ANCHOR_TPM_MISMATCH`), with an injected-defect case; **C-R14-2** no EK certificate required, used where
  exposed; **C-R14-3** the Microsoft root pinned by the fingerprint read from the node's real chain at the IMPL review, the
  issuer names and the fingerprint recorded in `deploy/README.md`. Part C is **R15**, its semantics the owner's decision.
- Branch `r14-genesis-anchor`: the reproducer, C-R13-5, C-R13-6 and the #23 items at `92169e5` before any core/enclave code.
