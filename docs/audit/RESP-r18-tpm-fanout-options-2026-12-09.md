# RESP-r18 — DESIGN-PASS for option 5: the finding of issue #63 and REQ-r18 — the auditor's rulings, as relayed

**Date:** 2026-12-09
**Auditor:** security-audit-playbook (standing auditor)
**REQ:** `docs/audit/REQ-r18-tpm-fanout-options-2026-12-09.md`
**Verdict:** the finding is confirmed, **HIGH**. **DESIGN-PASS for option 5 as amended by REQ-r18a** (§5; fourth message, after the second TPM
implementation). The enclave code may be written on a branch; it merges only after an IMPL-PASS at the delivered
commit.

**How this file came to be.** The auditor answered in five session messages on 2026-12-09; the dev records them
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
4. **P-256 signing in the enclave is acceptable under hard rule 6.** It is part of the choice of option 5, which the
   dev and the co-author make and report to the owner for his agreement or disagreement; it is not a condition the
   auditor waits on (his adjustment after the owner's ruling on who chooses). The rule
   is a preference; the invariant of #63 cannot be met by verifying alone; option 5 builds the least. Conditions for
   the implementation request: constant-time, deterministic (RFC 6979) ECDSA; K used for nothing else; the signed
   structure fixed so that no signature of K is valid as a Bitcoin sighash or as a card or identity signature.

## 4. The pass and what it rests on (fourth message)

**DESIGN-PASS, granted for option 5.** It rests on the design, both probes and the answers of §3: none of them
needs enclave code, so hard rule 1 is kept. The auditor declined to rule a design pass on a branch that already holds
the enclave code; the gate is split:

- **Now:** the design is sound and the TPM primitives behave as it needs, on two implementations. Answer 3 is
  satisfied: swtpm repeated the rows that carry condition (d). The row not repeated there (another policy gives
  another Name) follows from the definition of the Name and is confirmed on the physical TPM; it is to be completed
  on swtpm at the implementation stage, for the record.
- **IMPL-PASS, at the delivered commit, before merge:** the break-tests of REQ-r18 §5 are its evidence, with the
  enclave in host simulation through the `tss` transport against a real index: the eight siblings give exactly one
  signature and seven `STATE_STALE`; a withheld extend gives none; delete and re-create under the same policy opens
  nothing; under another policy, `TPM_INDEX`; the two crash cases sign once; the marked assertions of #65 turn
  around.
- **Deploy gate:** the node's virtual TPM defines the index and certifies it, with the owner's direct go. Option 4
  is the fallback for that tier.

**Conditions carried to the IMPL-PASS:** K = HKDF of the seed under a versioned, domain-separated label, in measured
code, no measurement mixed in; K used for nothing else; constant-time, deterministic (RFC 6979) ECDSA; the signed
structure fixed so that no signature of K is valid as a Bitcoin sighash or as a card or identity signature. The
node's migration to `v0.1.0` stays on hold until the IMPL-PASS and the owner's go.

## 5. The pass amended to REQ-r18a (fifth message, on `e8e6e12`)

**The DESIGN-PASS is amended to the design of `REQ-r18a`: the counter and the chain, with its §3 and §3a.** The
auditor records the miss as his own: he passed option 5 as written, replacing the counter, without re-grading what
the counter protected (the rollback to genesis through the kept keys-only blob, R14). He verified rows 9 and 10 of
probe 2 himself.

- **The counter stays** (question 1), as load-bearing and not only as a second net: it rests on another hardware
  property than the chain, and the fallback without a chain is today's code.
- **§3 and §3a are in the pass; break-tests 6–10 are IMPL-PASS evidence** (question 2).
- **Two attestations over one nonce** (question 3). No composite attestation is to be built by hand.

**Conditions carried to the IMPL-PASS, added to those of §4:**

| | Condition |
|---|---|
| c1 | a bound state opens only on BOTH attestations (counter equal and chain equal), both carrying the one nonce the enclave issued for the call; either mismatch refuses; the counter stays a hard `STATE_STALE` gate |
| c2 | the signature over the unwritten Name is structural: one function, callable from `INIT` and `Anchor` only, refusing in any other context |
| c3 | before signing: the session nonce present, exactly 32 bytes, expiration 0; otherwise refused and nothing signed |
| c4 | "not orderly" is run, not read: define the chain index, reset the TPM, the value is retained. Added to the break-tests |
| c5 | one seal, one r, `seal_or` the single site; the owner's tool refuses to anchor a state with equal counts and another chain value without an explicit override |

The enclave code may be written on the branch. The node's migration to `v0.1.0` stays on hold.

## 6. REQ-r18a §3b accepted (sixth message, on `627cf40`)

- **§3b is in the pass.** c2 narrows to `INIT` alone; the owner's `Anchor` issues no first-extend authorisation; the
  table of §3b stands as written. The claim against a fan-out and a rollback rests on the chain alone; the counter
  is a coarse independent net; no check leans on the two holding together. c1 stays.
- **The auditor retracts "provably contemporaneous"** from his answer on two attestations: a shared nonce does not
  make two certifies simultaneous. No age limit on the nonce is asked for: it is already single-use per call, which
  is what stops a captured attestation being presented later, and an age limit cannot make two commands atomic.
- **c6 (new):** both attestations ride in the single deposited proof for one issued nonce and are taken and verified
  together in one call; no deposit split across calls. With a test.
- **"A deleted index ends the wallet on this server": no objection, on one condition:** no unattended `INIT` on the
  same server may reach the old funds or a fresh window for them. The dev's answer, to be shown by a break-test:
  `INIT` takes no seed, it draws a new one inside the enclave; the wallet it makes has other keys, and the old
  wallet's coins are reachable only with the owner's recovery material.
- **c4 remains open until run across a Reset.** Run since on the emulator (REQ-r18a §3a); a physical TPM's Reset is
  a reboot of the machine and is run at the latest at the deploy gate.

IMPL-PASS evidence, as it now stands: REQ-r18 §5 (1–5), REQ-r18a §6 (6–10) with break-test 7 as amended by §3b, the
reset run of c4, the atomic deposit of c6, and the re-`INIT` test above. Nothing that releases value merges before
it.
