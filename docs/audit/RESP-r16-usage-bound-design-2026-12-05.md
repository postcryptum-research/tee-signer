# RESP-r16 — DESIGN — 2026-12-05 (relayed)

**Relayed by the dev from the auditor's session message of 2026-12-05; the auditor verified at `f1d263e` firsthand
(the code, the #40 reproducer, the MRENCLAVE sealing site), not from the REQ's text.**

**Verdict: DESIGN-PASS on §1, §2 and §3 of `REQ-r16-usage-bound-design-2026-12-05.md`.** §4's #39 fix: sound, closes
both attacks; ship it before the anchoring ceremony. Folding R16 into the one R14 + R15 measurement: agreed; the
decorrelated rebuild of `d07a6e13…` is held and will be done on the new measurement.

## §1 — #40, the usage bound: DESIGN-PASS

Refusing at judge time with `TrustedUsageFull` (appended, no existing reason renamed) is the right fix; it heals through
R15's all-zero prune. The reproducer is not vacuous, and the companion test guards the over-tight direction. Two
implementation notes, not blockers:

1. Check the **live** length at each new-label push, not once up front: one charge that introduces two new labels must
   refuse the second at 64, not slip to 65.
2. On fullness, add the reason and **skip the charge** for that label (no slot or ring-sum access on an entry that was
   not pushed).

## §2 — #41.3, one version per build: DESIGN-PASS

The answer to the REQ's question is no: sealing is `KEYPOLICY_MRENCLAVE`, the unseal fails before `decode` is reached,
and both decode sites see only this build's bytes. The v1–v3 branches are unreachable trusted code; refusing every
non-current version shrinks the TCB. The spent version numbers stay reserved. A state-preserving upgrade across a
measurement change would need MRSIGNER-policy sealing and a signed migration: its own REQ, not needed now.

## §3 — #41.2, the counting tail: DESIGN-PASS (docs and one comment)

`N = ceil(W/b)`, `b = ceil(W/12)`, re-accept delay `[N·b + 1, (N + 1)·b]`; `W = 144` → `[145, 156]`; `W = 133` →
`[145, 156] = [W + 12, W + 23]`. `N·b ∈ [W, W + b − 1]`: the budget returns 1 … 2b blocks later than a pure sliding
window; the enforcement stays conservative and the cap is unchanged. The `W = 133` edge vector is to be added.

## §4 — #39 (not gated by rule 1)

The `restricted` bit is the crux: the enclave's check of `TPM_GENERATED` and the attest type does not substitute for
it. The mask `0x00050032` with `decrypt` clear is correct; the NV set (counter type, 8 bytes, SHA-256 nameAlg,
`Name(public)` equal to the pinned Name) is sufficient, and the Name binding closes the host lying about the public
area. Both checks must run at pin time. Optional, defence in depth: pin the key's signing scheme and hash (taken in
PR #42); `TPMA_NV_ORDERLY` is safe either way (an orderly counter only jumps forward).
