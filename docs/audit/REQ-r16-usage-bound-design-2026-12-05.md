# REQ-r16 — the usage-list bound, one state version per build, the window's counting tail — DESIGN — 2026-12-05

**Status:** sent to the auditor 2026-12-05 for a DESIGN review. No `core/` or `enclave/` code is written; the branch
`r16-usage-bound` holds this file and the reproducer of §1 (a test, red on `main`).

**Source.** The co-author's review of `main` at `54e4000`: issues #39, #40, #41 (2026-12-04). The dev read every
site and reproduced #40. Nothing of R14 + R15 is deployed: three builds of `a2efbef` agree (MRENCLAVE `d07a6e13…8a20`,
`enclave.so` byte-identical, the ceremony's signing material carries the measurement), and neither the decorrelated
rebuild nor the ceremony has started.

**The dev's proposal on order:** R16 changes `core/`, so it changes the measurement. It is small, and a migration is a new
wallet and an owner ceremony each time; so R16 joins R14 + R15 in the one measurement, and `d07a6e13…` is not rebuilt by
the auditor nor signed. The owner is told and may overrule (ship `d07a6e13…` now, R16 later).

## 1. #40 — the trusted-label usage list is unbounded at judge time (core)

**Confirmed.** `judge.rs:326` pushes a ring for a label not yet in `window.trusted` with no bound; `State::decode`
refuses more than `MAX_TRUSTED_USAGE` = 64 entries (`state.rs:525`). Usage of a label a tightening removed stays until it
expires (by design: a loosening that re-adds the label inside the window must not reset it). A mandate with 64 trusted
entries, all spent in the window, one tightening that removes an entry and one loosening that adds another, taking
effect before the removed entry's usage has expired, then one payment to the new label: 65 entries. The enclave seals
the state; the next open does not decode it; the wallet signs nothing until recovery. Only the owner's signed updates
reach this, so it is a self-inflicted loss of service and no loss of funds — but the failure mode is wrong: one payment
should be refused, not the wallet lost.

**Reproducer:** `core/tests/issue_40.rs::the_65th_label_with_usage_is_refused_and_the_state_still_decodes` — on `main`:
"accepted with 65 usage entries; the committed state decodes: false".

**Design.**

- In the judge step, before a ring is pushed for a new label: if the list already holds `MAX_TRUSTED_USAGE` entries,
  refuse with a new named reason `TRUSTED_USAGE_FULL` (`Reason::TrustedUsageFull`, appended; no existing reason changes
  its name). An ordinary refusal: no state change, no disarm. A label already in the list is charged as before.
- The refusal heals by itself: the removed labels' usage expires within `(N + 1)·b` blocks (§3) and `advance_to` drops
  them. The owner's tool prints that with the reason.
- `MAX_TRUSTED_USAGE` becomes `pub` in `state.rs` so the judge and the decode use one constant.
- Rejected: a larger decode bound (moves the cliff, bounds nothing); dropping a removed label's usage at the update
  (re-adding the label would reset its window usage — the reason the label is copied).

**Vectors (negative first).** The 65th label refused with `TRUSTED_USAGE_FULL`, the state unchanged and decodable; at 64
entries a label in the list is still charged; after the expiry of one old label the new label is accepted. **Fuzz:** a
new oracle in the judge/dispatch targets — every state an accepted verdict returns round-trips through
`encode`/`decode` — and one injected defect (the guard removed) that the oracle and the vector must catch.

## 2. #41.3 — one state version per build (core)

**Confirmed.** `sgx.rs:122` seals under `KEYPOLICY_MRENCLAVE`, so no build opens another build's blobs; every core
change ships as a new wallet. `State::decode` is called only on bytes out of this build's own sealed envelope
(`envelope.rs:95`) and on the JUDGE request's state in `ops.rs:1045`, which is that same state. The v1–v3 decode
branches (REQ-r12 §2.6, REQ-r15 Q3) are unreachable in the enclave, yet they are trusted code that vectors and the
fuzzer must keep covering.

**Design.** `State::decode` refuses every version other than the current one (`DecodeError::Version`). The branches for
versions 1–3, their collapse-into-slot-0 migration, and the tests and fuzz oracles that exist only for them are removed;
the constants stay as a comment recording which numbers are spent. The version still increments with every change of
the encoding. This withdraws the migration half of REQ-r15 Q3 and of REQ-r12 §2.6; a refusal vector per old version
replaces the round-trip vectors.

**Question to the auditor:** is there a path where an older build's state must be read by a newer build that the dev
does not see (a future MRSIGNER-sealed migration is not designed and would be its own REQ)?

## 3. #41.2 — the counting tail is stated one block short, and `b ∤ W` is not covered (docs, one core comment)

**Confirmed; the enforcement is unchanged and stays on the conservative side.** A spend at height `h` in bucket `i` is
counted until the head reaches bucket `i + N + 1`, so a further spend is accepted again `N·b + 1 … (N + 1)·b` blocks
after `h`. With `W = 144`: 145 … 156 (the texts say 144 … 155). With `W = 133` (`b = 12`, `N = 12`): also 145 … 156,
that is `W + 12 … W + 23`. In general `W ≤ N·b ≤ W + b − 1`, so the budget returns between 1 and `2b` blocks later than
a pure sliding window would return it (at most about one sixth of a window, not one twelfth). The cap itself — never
more than the cap signed inside any `W` consecutive heights — holds as proven.

**Change.** `[N·b + 1, (N + 1)·b]` in `docs/POLICY.md`, `docs/DESIGN.md` §10, `docs/ENCLAVE.md`, the doc comment at
`core/src/state.rs:122` and the header of `core/tests/window_r15.rs`; an edge vector for `W = 133` beside the `W = 144`
one. REQ-r15's own files are records and stay; this REQ is the correction of record.

## 4. Outside `core/` and `enclave/` — for the auditor's review, not gated by rule 1

- **#39 (owner tool and host; confirmed).** `tpm-verify-ak` parses our key's `objectAttributes` and drops them
  (`tpm_provenance.rs:89`); nobody parses the counter index's public area. Root before the first anchor can therefore
  create, inside the genuine vTPM, an unrestricted signing key (and sign a forged `TPMS_ATTEST`) or an ordinary NV index
  (and write it backwards); part B passes in both cases. Fix on the owner's side as the issue proposes: (a) require
  `fixedTPM | fixedParent | sensitiveDataOrigin | restricted | sign` set and `decrypt` clear in our key's public area —
  the bits are inside the Name the platform key certified; (b) `signerd tpm-info` carries the index's
  `TPMS_NV_PUBLIC`; the owner's tool requires nameAlg SHA-256, `TPM_NT_COUNTER`, data size 8, and
  `Name(public) == nv_name` it pins. Refusal vectors for both. No enclave change: the enclave keeps comparing the
  certified `indexName` with the pinned Name, and the Name now binds a public area the owner has checked. `signerd`
  is in the T2 image, which is not built yet. Sent as its own PR.
- **#41.1 (docs).** `docs/POLICY.md` says "can leave"; the enclave bounds what it **signs**, counted on heights of
  the highest chain it has verified. A host can hold signed transactions and broadcast them later; the owner's monitor
  counts by confirmation height and detects that, it does not prevent it. The row is reworded and the held-transaction
  sentence added (POLICY, THREAT-MODEL L-04 note).
