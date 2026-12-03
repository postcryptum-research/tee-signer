# RESP-r14 — the genesis anchor and the TPM's provenance — IMPL — 2026-12-03

**Recorded by the dev from the auditor's messages of 2026-12-03** (the auditor session, firsthand at `94542c5`, its own
clone). **Verdict: IMPL-PASS on the enclave/core** of `REQ-r14-genesis-anchor-impl-2026-12-03.md`. Deferred, by the
auditor's decision, to the combined review with R15 (one measurement, one migration — the owner's decision): the owner-cli
part B (the chain negatives), the host-side fix `ccbddfb`, the e2e trace, and the re-pointed injected case `67ddd6c`.

## Mutation gate (decorrelated run of `fuzz/injected-defects.sh` at 94542c5)

47/48 caught, 0 hollow oracles; the script exited rc=3 (an edit did not apply), not rc=1. The non-applying case is R13
rule 3, F-2026-12-02-02 (a): R14's born-bound INSTALL moved the `anchored_seen()` refusal into the genesis-less arm
(`ops.rs:563`, 12-space indent) and the 4-space pattern matched nothing. The guard read by source: intact, reachable,
fires; the `Some(g)` arm is a correct exemption (the install is proven at birth + 1 and armed at count 0 bound to the
genesis identity). No security regression; a test gap — re-pointed by the dev in `67ddd6c` (red by hand: F10 INSTALL,
dispatch seed-38), to be re-confirmed red by the auditor in the combined run.

## Host-side finding (tracked, deploy-blocking, fixed in `ccbddfb`)

Found by the dev's real-TPM e2e: `owner-cli` started a born-bound wallet's install record unbound, so the first status read
as POLICY DIFFERS and arm/anchor refused — over-refusal (liveness), fail-closed, not a hole. The fix binds the record only
when the wallet has a genesis; an unbound wallet stays unbound; an unbound status after a born-bound record stays a REVERT.

## §6 answers (checked against the code at 94542c5)

1. **Entry consumption — acceptable, keep.** `init()` takes the deposit before `InitRequest::decode`; a proof surviving a
   failed attempt is a proof a retry could reuse. The single-use invariant (REQ-r9 Q5) wins over a malformed caller's
   liveness (the caller is the host that built the request).
2. **`genesis_matches` on stale full opens too — keep.** A pure local digest compare at every open and every seal; it
   guards internal drift, which can show on any op; the MAC stops the host re-pairing, this stops drift.
3. **`qualifiedSigner` not read — agree.** It is the signer's Qualified Name, not recomputable; the AK is pinned by value,
   the signature, the nonce and the index Name bind the rest; its bytes sit inside the signed attest.

Deviations 1–5 of the IMPL request affirmed (the chain parser outside the TCB; RSASSA / PKCS#1 v1.5, extended at C-R14-3
with a vector if the node differs; no root compiled in, `--accept-root` required until pinned; `INSTALL_AFTER_ANCHOR` for
the rule-4 envelope extension).

## C-R14-3 — the plan (owner-gated)

(1) The owner, or the dev with the owner's go, runs `tpm-certify-ak` once on the T2 node (read-only but for one certify
signature); (2) `tpm-verify-ak` against Microsoft's downloaded root → root SHA-256 and issuer names. The auditor then
verifies, decorrelated: downloads the root independently and compares the fingerprint to be pinned; the chain verifies leaf →
intermediate → root; its algorithms are within the supported set (else a real-chain vector and the set extended); the AK
that lands in the genesis is the one the chain certifies. The fingerprint and issuer go into `deploy/README.md` and
`AZURE_VTPM_ROOT_SHA256`.
