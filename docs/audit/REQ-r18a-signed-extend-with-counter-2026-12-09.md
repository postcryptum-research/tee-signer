# REQ-r18a — option 5 keeps the counter: an amendment to REQ-r18, and the shape of the implementation — DESIGN — 2026-12-09

**Status:** sent to the auditor for a DESIGN review of the amendment. REQ-r18's option 5 has a DESIGN-PASS
(`RESP-r18`); working out its implementation showed one hole in it as written, closed here. No `core/` or `enclave/`
code is written.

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

## 3. The first extension

The index must be written once before it can be certified, and only K can write it. The first authorisation is
emitted by **the operation that binds the state**: the owner's `Anchor`, or the `INSTALL` of a wallet born bound. Its
child expects v₁ = SHA-256(0³² ‖ r₀). No sealed bound state ever expects "unwritten".

**A constant first extension was considered and rejected:** if the enclave signed a fixed first value on request,
root could re-create the index, write that value again, and then use a sibling's still-live authorisation: the first
bound blob would fan out.

**Uniqueness of the binding operation's child:**

- **`Anchor`** carries this load's boot challenge and passes the operation mark once: one child per load, and a
  later load has another challenge.
- **`INSTALL` of a born-bound wallet** can be repeated across restarts while the counter stands at birth + 1, giving
  lineages A, B with r₀ᴬ, r₀ᴮ and live authorisations for both. Root extends with r₀ᴬ, later re-creates the index and
  extends with r₀ᴮ. Both lineages open in turn, **but only one can ever sign**: a judgement's child expects counter
  birth + 3, signing it needs the index at that child's value, and reaching it for a second lineage needs that
  lineage's r₀ authorisation a second time, which died with its session when it was first used. The break-test of §6
  is written for exactly this sequence; if it signs twice, this design fails.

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
| `enclave/rcore/ops` | `open_full_fresh` checks both attestations; `seal_or` requires the session nonce on a bound state, draws r, moves the pair, signs; two new ops: deposit the session nonce, take the authorisation. No existing request or response changes shape |
| `host/signerd` | `tpm-setup` defines the chain index from K's public key; every fresh call: start a policy session, deposit its nonce, call, persist, present the signature, extend, increment; the three transports (`software`, `remote`, `tss`) |
| `owner/owner-cli` | the anchor carries the handle; the tool recomputes the Names from the card's K and checks the attested value |
| `fuzz`, tests, vectors | the model of the host's TPM gains the chain; #65's marked assertions turn around |
| docs | with the fix, as the owner ruled |

**Order of work:** core's pure parts with vectors first; then the enclave shell; then `signerd` and the software
transport, which carries the break-tests in CI; then `tss` and the runs on the physical TPM; then the owner's tool
and the documents.

## 6. Break-tests added to REQ-r18 §5

6. **Return to birth:** after the wallet has signed once, delete and re-create the chain index and `INSTALL` the
   kept keys-only blob in a fresh process: refused `STATE_STALE` on the counter.
7. **Sibling lineages at birth (§3):** two `INSTALL`s of one keys-only blob across a restart, both authorisations
   kept alive, the index re-created between them: at most one lineage ever returns a signature.
8. **The chain index missing or of another kind:** `TPM_INDEX`.

## 7. Questions to the auditor

1. Is the amendment (the counter stays, the chain is added) accepted as the design that carries the DESIGN-PASS?
2. §3's argument for sibling lineages at birth: do you see a sequence that signs twice? It is the part I trust
   least, and break-test 7 exists because of that.
3. Two NV indices and two certifies per call: acceptable, or do you want one attestation to cover both?
