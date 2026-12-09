# RESP-r18 — the finding of issue #63 and the design direction of REQ-r18 — the auditor's rulings, as relayed

**Date:** 2026-12-09
**Auditor:** security-audit-playbook (standing auditor)
**REQ:** `docs/audit/REQ-r18-tpm-fanout-options-2026-12-09.md`
**Verdict:** the finding is confirmed, **HIGH**. **Design direction approved: option 5. This is not a DESIGN-PASS.**
No `core/` or `enclave/` code before one.

**How this file came to be.** The auditor answered in three session messages on 2026-12-09; the dev records them
here in substance, relayed, so that the ruling the issue and the documentation cite can be opened. The auditor read
the code, the documents and the probe scripts himself; he did not run the reproducer (no Rust build in his session).

## 1. The finding (first ruling, on `main` at `e644d60`)

- **A finding, HIGH** (at the HIGH/CRITICAL boundary; the owner sizes it by the per-transaction cap times the fan-out
  before detection). `seal_or` leaves every child at the parent's expectation + 1; `verify_deposited` and
  `open_full_fresh` accept on the certified counter equalling it: a value, with no binding to which blob.
- **`docs/ENCLAVE.md` §4c was a false claim**, not covered by the existing labels: §4a's seq-fork is the tier without
  a counter, and "the bound holds against root inside the VM" was false as written.
- The auditor asked for the documentation to be corrected ahead of the fix. **The owner decided otherwise the same
  day:** the finding is the issue and the fix; the documents change with the fix. #64 was closed unmerged.
- **The reproducer (#65)**: approved; it records the defect on the real dispatcher and marks the assertions the fix
  turns around.
- **The node's migration to `v0.1.0` stays on hold** until the fix has an implementation pass.

## 2. The first fix class, and why it fell

The auditor first ruled an extend-type index sound, conditional on break-tests on a real TPM index. The dev's probe 1
then showed the index walked back by deleting and re-creating it. The auditor accepted the result as consistent with
the specification (only a re-created counter must start above every deleted one) and withdrew the class as stated:
"one extend reaches exactly one value" holds only while the index cannot be reset and replayed.

## 3. The design direction (third ruling, on REQ-r18 and `probe-signed-extend.sh`)

**Option 5 is the design to carry.** Reasons, checked by the auditor against the probe: the host cannot extend; only
K's signature extends; the signature binds the command and the session; a re-created index under the same policy has
the same Name but accepts no stored authorisation; one under another policy has another Name, which the pinned-Name
check refuses; the fan-out closes on one-wayness. Fan-out closed, a withheld extend gives no signature, the
unattended restart is kept.

**The other options, recorded as dominated:**

| Option | Reason |
|---|---|
| 1, authorisations kept off the server | an operator secret on the server at setup; changes a shared TPM for its other users; needs a `TPM2_Clear` path closed; does not close the fan-out by itself |
| 2, an encrypted session to the TPM | sound, but a strictly larger TCB, and option 5 reaches the same end without r being secret |
| 3, a PCR and the reset count | gives up the unattended restart; PCR ownership is unsound here |
| 4, no hardware fix | kept as the owner's explicit fallback if the node's virtual TPM cannot define such an index: a risk acceptance, the owner's to make |

**Answers to §6 of the REQ:**

1. Option 5; options 1–3 need no probe first.
2. **K is derived from the sealed seed** under a distinct, versioned, domain-separated label, in measured code, with
   no measurement mixed in, so that K and the index Name survive a new build. A fresh sealed key would need its own
   loss-and-re-anchor story.
3. **Probe 2 on one TPM is not enough.** The delete, re-create and replay result is to be corroborated on a second
   implementation (swtpm), and the node's virtual TPM is confirmed at deploy, with the owner's go.
4. **P-256 signing in the enclave is acceptable under hard rule 6, and the ratification is the owner's.** The rule
   is a preference; the invariant of #63 cannot be met by verifying alone; option 5 builds the least. Conditions for
   the implementation request: constant-time, deterministic (RFC 6979) ECDSA; K used for nothing else; the signed
   structure fixed so that no signature of K is valid as a Bitcoin sighash or as a card or identity signature.

## 4. Before a DESIGN-PASS

The break-tests of REQ-r18 §5, with the enclave in host simulation through the `tss` transport against a real index:
the eight siblings give exactly one signature and seven `STATE_STALE`; a withheld extend gives none; delete and
re-create under the same policy opens nothing; under another policy, `TPM_INDEX`; the two crash cases sign once. The
delete-and-re-create result repeated on swtpm. The owner's ratification of the signing key in the enclave. At deploy:
the node's virtual TPM, with the owner's go.
