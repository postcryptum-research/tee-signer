# REQ-r18a — option 5 keeps the counter: an amendment to REQ-r18, and the shape of the implementation — DESIGN — 2026-12-09

**Status:** DESIGN-PASS (`RESP-r18` §5): the pass of option 5 is amended to this design, with conditions c1–c5.
Working out the implementation of REQ-r18's option 5 showed one hole in it as written, closed here.

## 1. The hole in option 5 as passed: a return to birth

REQ-r18 §4 replaced the counter by the signed-extend index. Then nothing in the hardware is monotonic, and the one
state every such index can be brought back to is **unwritten**: delete it, define it again.

A wallet born bound (R14) is installed from the keys-only blob, which the host keeps, with the owner's install
message, which the host also keeps. Today a second `INSTALL` in a fresh process is refused for ever because the
counter has moved on (`STATE_STALE`, R14's belt). With the index alone: root deletes the index, defines it again
under the same policy, runs `INSTALL` on the kept blob in a fresh process, and the enclave authorises the first
extension of a new lineage with an empty window. That is the rollback to genesis of F-2026-12-02-02 again.

**A re-created counter cannot return to a value; a re-created extend index returns to exactly one state, the first.**
Each closes what the other leaves open.

## 2. The amended design: both

| Hardware object | Stays or new | What it gives |
|---|---|---|
| The counter index (`TPMA_NV_COUNTER`) | stays, unchanged | no blob older than the current one opens, the keys-only blob included |
| The chain index (extend type, `POLICYWRITE` only, `PolicySigned(K)`) | new | of the blobs sealed at one counter value, at most one opens |

A blob of a bound state expects a pair **(counter c, chain value v)**. A seal makes the child expect (c + 1,
SHA-256(v ‖ r)). The host persists, extends with the enclave's authorisation, increments. The next call opens the
child against two attestations over one nonce.

**Why each attack fails with both:**

| Attack | Stopped by |
|---|---|
| An older blob (rollback) | the counter, as today |
| The keys-only blob installed again | the counter, as today (R14) |
| Siblings of one parent (#63) | the chain: after extending with r_A the index is at v_A, and B expects SHA-256(v ‖ r_B) |
| Delete and re-create the chain index, then walk it to a sibling | no stored authorisation is accepted (probe 2); the enclave signs only inside a seal on a blob proven fresh on both objects |
| Delete and re-create, then a sibling of the **first** bound blob | see §3 |

## 3. The first extension: issued in two places only (the co-author's rule)

The co-author's review of #66 found the same gap independently and gave the tighter closure; it replaces this
section's first draft, which let `INSTALL` issue the first authorisation and then leaned on the counter.

**Measured (probe 2, row 9, physical TPM):** two authorisations for the first extend, r_A and r_B, in two live
sessions; r_A used; the index deleted and re-created; **the unspent authorisation for r_B is accepted.** An unwritten
index has its own Name, the same after re-creation, so the command hash still matches. Hence: every authorisation
over the unwritten Name that exists unspent is a way to start the index again.

**The rule** (as first amended; §3b narrows it to `INIT` alone). The enclave signs over the unwritten Name in:

| Operation | Why one authorisation |
|---|---|
| `INIT` of a wallet born bound, with the session nonce handed in | `INIT` creates the seed, so K: one authorisation per K by construction. The keys-only blob is sealed expecting v₀ = SHA-256(0³² ‖ r₀); `INSTALL` opens it only against an attestation of v₀ and issues an ordinary (written-Name) authorisation |
| ~~the owner's `Anchor`~~ | **withdrawn, §3b** |

`tpm-setup` changes order: the index is defined after `INIT`, since its policy names K.

**Why the counter still stays.** With this rule the chain alone has the whole property on paper. The counter is kept
as the second, independent net, for three reasons: it is the code that exists and is audited, so the fix adds to it
instead of replacing it; it rests on another hardware property (a re-created counter starts above every deleted one)
than the chain does (a session nonce is used once); and the fallback for a TPM that cannot define the chain index is
then the same code with the chain absent, not a second code path. Its price: one more NV write and attestation per
operation, and one more point where a crash leaves the state for the owner's `Anchor`. Question 1 below.

## 3b. Correction after the co-author's second review: `INIT` only, and what the pair is not

**The two attestations are not one reading.** The nonce shows each is younger than the nonce, not that both values
held at one moment: the enclave's nonce has no age limit, and a waiting enclave process can hold one, with one
attestation taken early and the other late. The co-author's review shows the first draft of §3 signing twice that
way with the counter in place. So: **the claim against a fan-out and against a rollback rests on the chain alone.
The counter is kept as a coarse net for the case the chain fails outright (K extracted, a TPM that does not enforce
the policy) against a root who did not prepare; no check may lean on the two values holding together.**

**The owner's `Anchor` issues no first-extend authorisation.** With the above, the table of §3 loses its second row.
The sequence that breaks it, found while working out the message format:

1. root tells the owner the index is unwritten while it is written at v (**an unwritten index cannot be attested**:
   `probe-unwritten-attest.sh`, physical TPM, both the 32-byte and the size-0 certify are refused with
   `TPM_RC_NV_UNINITIALIZED`; so the owner has only the host's word);
2. the owner's `Anchor` on blob S yields child A expecting (c + 1, SHA-256(0³² ‖ r_A)), its authorisation unspent;
3. in a second process S is judged: child C expects (c + 1, SHA-256(v ‖ r_C)); extend, increment, **signature 1**;
4. root re-creates the index and spends A's authorisation: the index is at A's value and the counter at A's count;
   A opens, is judged and signed: **signature 2**. The counter does not tell the two apart.

**So the first-extend authorisation is issued by `INIT` alone**, and what follows from it:

| Case | Behaviour |
|---|---|
| A wallet born bound with a chain | the only kind that has one |
| `Anchor` on a state with a chain | needs the chain's attestation (the index is written); the child expects SHA-256(attested value ‖ r), an ordinary authorisation. An `Anchor` that names no chain is refused (no downgrade) |
| `Anchor` on an unbound or counter-only state | as today: binds or re-pins the counter; adds no chain |
| The chain index deleted | no authorisation can ever write the new one: the wallet does not open on this server again. Funds are recovered from the seed, as when the server is lost. Root can already do as much by deleting the blob |
| A counter-only binding | exists only as the owner's stated choice (the co-author's condition): the attested card and the status say which binding the wallet has, and the owner's tool refuses a card without a chain unless that tier is asked for in writing, with a standing warning |

**Two notes from the co-author's review of the implementation:**

- **"One per K" has a second configuration.** A build with the `test-init` feature takes a seed from the request,
  so there one K gets a first authorisation at every call. The release build has the feature off, under the `nm`
  gate of the enclave build (`docs/ENCLAVE.md`); that gate now carries "one per K" too.
- **The cost of the fourth row is a product cost, and the owner's to accept.** It is also the outcome without an
  attacker when the chain index is lost: re-provisioned on the same TPM, or the TPM cleared. (A replaced TPM was
  already a recovery before this change: a bound state accepts no `Anchor` that names another attestation key.)
  It gets a row in the failure table when the documents change with the fix.
  **Narrowed by the co-author (review of #67, 2026-12-09):** a cleared TPM was a recovery already as well —
  the attestation key `tpm-setup` makes is a primary of the owner hierarchy, and a clear changes that hierarchy's
  seed. The new cost is one case: the chain index is lost while the attestation key and the counter stand.
  **Accepted by the owner (relayed, 2026-12-10):** the cost is accepted — root reaches the same outcome today by
  deleting the state file, so the lost index adds no power to root; it is a loss of availability on this server,
  answered by recovery from the seed.

Condition c2 of `RESP-r18` §5 narrows accordingly: one function signs over the unwritten Name, callable from `INIT`
only. Break-test 7 becomes: no call but `INIT` returns a signature over the unwritten Name; the sequence above is
run and gives one signature.

## 3a. Rules the implementation must state and test (from the same review)

| Rule | Why |
|---|---|
| **The session nonce the enclave signs is exactly 32 bytes; anything else is refused** | **Measured (row 10):** a signature made without the nonce (36 signed bytes) authorised the same extend in a second session. The nonce comes from the host |
| **The Name is computed inside from K and a fixed attribute set; never an input** (§4) | a Name with one more write attribute is an index root extends freely |
| **The index is not orderly** | **Measured (`probe-reset-retains.sh`, swtpm 0.7.1):** across a TPM Reset, with and without a shutdown command, the extend index that is not orderly kept its value, and the orderly one of the same kind came back unwritten. Not yet run on a physical TPM (its Reset is a reboot) |
| **One seal, one r** | two blobs with one expectation would both open; `seal_or` stays the single site, with a test |

**The crash case of REQ-r18 §4, corrected:** after a crash between persisting the child and the extend, the daemon
no longer has the parent (the child is renamed over it), so the state waits for the owner's `Anchor`, as the same
crash does today. Safety is not touched: a child whose extend never happened cannot open. Keeping the parent until
the child's value is attested is a host-side improvement, not part of this round.

**The owner's tool** records the last attested chain value: two states with equal counts and different chain values
are siblings, and anchoring the second is refused without an explicit override.

## 4. Names are computed, not supplied

The enclave knows K, hence the policy; the chain index's attributes and size are fixed by this design. So the sealed
state pins the index **handle** (4 bytes), and the enclave computes both Names itself: SHA-256 over handle, name
algorithm, attributes, policy and size, once without and once with `TPMA_NV_WRITTEN`. The unwritten Name is used in
the command hash of the first extension only. Nobody has to check that the pinned index has the right kind and policy
(the class of issue #39): an index of any other kind or policy has another Name and its attestations are refused.

Checked against the physical TPM: the Name and the command hash computed outside from these formulas equal the
tool's (one captured authorisation; it becomes a test vector in `core/`).

## 5. What changes, by component

| Component | Change |
|---|---|
| `core/tpm_attest` | the anchor gains `chain_index: u32` and `chain: Option<[u8; 32]>` (`None` only inside the binding operation); a parser for a 32-byte NV content beside the 8-byte one; the Name, policy and command-hash builders; the child value |
| `core` (new, small) | K = HKDF-SHA256(seed, label `tee-signer/tpm-extend-auth/v1`) reduced to a P-256 scalar; deterministic ECDSA over the 68-byte structure. K signs nothing else, and the structure's length and layout match no Bitcoin sighash input, receipt, card or owner message |
| `core/state`, `proto`, `update` | state version 4; `GenesisId` and the `Anchor` message gain the chain index handle; the status reports K's public key and the chain value; the proof deposit carries two attestations |
| `enclave/rcore/session` | a deposit for the policy session's nonce, single use; an outbox holding the authorisation (r, signature) of the last seal, single take |
| `enclave/rcore/ops` | `open_full_fresh` checks both attestations; `seal_or` requires the 32-byte session nonce on a bound state, draws r, moves the pair, signs over the written Name; `INIT` and `Anchor` alone sign over the unwritten one; two new ops: deposit the session nonce, take the authorisation. No existing request or response changes shape |
| `host/signerd` | `tpm-setup` defines the chain index from K's public key; every fresh call: start a policy session, deposit its nonce, call, persist, present the signature, extend, increment; the three transports (`software`, `remote`, `tss`) |
| `owner/owner-cli` | the anchor carries the handle; the tool recomputes the Names from the card's K, checks the attested value and records it (a sibling is refused) |
| `fuzz`, tests, vectors | the model of the host's TPM gains the chain; #65's marked assertions turn around |
| docs | with the fix, as the owner ruled |

**Order of work:** core's pure parts with vectors first; then the enclave shell; then `signerd` and the software
transport, which carries the break-tests in CI; then `tss` and the runs on the physical TPM; then the owner's tool
and the documents.

## 6. Break-tests added to REQ-r18 §5

6. **Return to birth:** after the wallet has signed once, delete and re-create the chain index and `INSTALL` the
   kept keys-only blob in a fresh process: refused.
7. **One first authorisation per K:** no call but `INIT` and `Anchor` returns a signature over the unwritten Name;
   `INSTALL`, repeated across restarts on a re-created index, returns none. One `Anchor` message applied twice in
   one load gives one.
8. **The chain index missing or of another kind:** `TPM_INDEX`.
9. **A session nonce of any length but 32:** refused, nothing signed.
10. **One seal, one r:** two seals of one state never share an expectation.

## 7. Questions to the auditor

1. With the rule of §3 the chain alone closes rollback and fan-out on paper. Does the counter stay beside it (my
   choice, reasons in §3) or go?
2. §3 and §3a are design, not implementation: are they accepted into the DESIGN-PASS, with break-tests 6–10 added to
   the IMPL-PASS evidence?
3. Two NV indices and two attestations per call: acceptable, or one attestation to cover both?
