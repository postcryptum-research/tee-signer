# REQ-r18 — the fan-out at one counter value (issue #63): five ways out, compared — DESIGN, options — 2026-12-09

**Status:** for the auditor's DESIGN review; the choice among the options is made by the dev, the co-author and the
auditor and reported to the owner (his word, 2026-12-09). No `core/` or `enclave/` code is written. The
finding is issue #63 (HIGH); the documentation changes with the fix (the owner, 2026-12-09); the reproducer is #65
(`finding_issue_63_fan_out_from_one_blob_at_one_counter_value`, green while the defect is present).

**Answered 2026-12-09:** `RESP-r18-tpm-fanout-options-2026-12-09.md` — direction approved (option 5), not yet a
DESIGN-PASS; K derived from the seed; the delete-and-re-create probe to be repeated on a second TPM implementation;
the signing key in the enclave is for the owner to ratify.

**What is asked.** The owner asked for the options set against each other. The dev chooses option 5 and asks the
auditor to rule on it as the design; options 1–4 are recorded with the reason each is not the proposal.

## 1. The defect, in one paragraph

On a TPM-bound wallet the enclave opens a blob when a `TPM2_NV_Certify` proof says the counter **equals the value the
blob expects** (`open_full_fresh`, `verify_deposited` in `enclave/rcore/src/ops.rs`), and a verified proof arms the
load. Every child sealed from one parent expects parent + 1. The host judges k payouts from one parent, a restart
between each and the counter untouched, increments once and signs all k: 8 payouts, 7,216,000 sat, under a
5,000,000-sat window (#65). The hardware state is one number, and a number cannot say which child was chosen.

**What a fix must give:** from one parent, at most one child whose signature can ever exist; a host that withholds the
hardware step gets no signature; an unattended restart still works.

**Why no protocol over a plain counter does it.** Any sibling that expects a later number stays reachable by further
increments. A variant in which every load first burns one increment still yields one extra payout per restart.

## 2. What was measured on a physical TPM

A laptop's firmware TPM 2.0, `tpm2-tools` 5.6, no build. Each probe creates one NV index at its own handle and removes
it at exit; the TPM's handle lists were identical before and after both runs. The scripts are in
`docs/audit/r18-probes/`.

**Probe 1, `probe-extend-index.sh` — an extend-type index anyone with the owner authorisation may extend:**

| Question | Result |
|---|---|
| The index holds exactly SHA-256(old ‖ data) | yes, twice in a row |
| `TPM2_NV_Certify` under a restricted P-256 key attests the extended value and the nonce | yes, a 173-byte attestation |
| **The holder of the owner authorisation reaches a sibling value** | **yes**: `TPM2_NV_UndefineSpace`, define again (the Name is identical), replay the earlier extensions, extend with the other child's r; the same key certifies it |

A re-created **counter** starts above every counter that TPM ever deleted. A re-created extend index starts at zero,
and the host relayed every r. So the direction first named in #63 fails as stated.

**Probe 2, `probe-signed-extend.sh` — the same index, writable by policy only: `TPM2_PolicySigned` by a P-256 key
whose private half is outside the TPM (the stand-in for the enclave), over the session nonce and the command's
cpHash:**

| Question | Result |
|---|---|
| An extend under the owner authorisation, or the index's own | refused, both |
| An extend with the outside key's signature over (nonceTPM ‖ expiration 0 ‖ cpHash), 68 bytes | accepted; the value is SHA-256(old ‖ r) |
| The used session, again | refused |
| The old signature in a new session | refused (another nonce) |
| A signature for one r used to extend another | refused (the session is bound to the command) |
| Delete and re-create with the **same** policy: the Name is identical; the old authorisations | refused; nothing can extend the new index but a fresh signature |
| Delete and re-create with a policy the attacker can satisfy | a **different Name** |

**The second implementation (the auditor's condition, RESP-r18 §3.3): swtpm 0.7.1 with `tpm2-tools` 5.4**, in a
throwaway container on the build box, 2026-12-09. Probe 2's rows 1–6 gave the same results: both unsigned extends
refused; the signed one accepted and equal to SHA-256(old ‖ r); the used session, the replayed signature and the
swapped command refused; the index re-created under the same policy has the same Name and accepts no old
authorisation. Row 7 is not confirmed there in form: the attacker's key did not load (the emulator ran without a
resource manager and was out of object slots), and the Name differed only because the policy bytes did. Probe 1's
delete, re-create and replay reached the sibling value on swtpm too; its certify step failed in that container for
the same reason and is confirmed on the physical TPM only.

## 3. The five options

| # | Option | Closes the fan-out against root | Unattended restart | New code in the enclave | What it leans on |
|---|---|---|---|---|---|
| 1 | Extend index; the host cannot delete it (the TPM's owner and lockout authorisations are kept off the server) | yes, while the secrets stay off the server | kept | small: the expectation becomes a hash | an operator secret typed on the server at setup; changes the TPM for every other user of it; a `TPM2_Clear` path must also be closed |
| 2 | Extend index; the host never learns r (the enclave speaks to the TPM over a salted, parameter-encrypted session) | yes | kept | large: TPM session cryptography (KDFa, AES-CFB, session HMAC), command building | a pinned TPM decryption key |
| 3 | A PCR and the attested reset count | yes, until a reboot | **lost on every reboot**; kept for a daemon restart | medium: a quote parser beside the NV one | a PCR nothing else extends; the attestation key in the endorsement hierarchy |
| 4 | No hardware fix; the documentation is corrected to say so | no | kept | none | the label: against root the bound is the hot float |
| **5** | **Extend index writable only with the enclave's signature (probe 2)** | **yes** | **kept** | **small: one P-256 signature and one SHA-256 per seal; the expectation becomes a hash** | the pinned index Name (already pinned), which now also fixes the write policy |

Not verified beyond this table: options 1–3 were not built or probed; their rows are reasoning from the TPM
specification as the dev reads it.

## 4. Option 5, as a design

**Objects.** At `INIT` the enclave makes a P-256 key pair K, sealed with the state, used for nothing else. `tpm-setup`
defines an NV index: extend type, SHA-256, `POLICYWRITE` and no other write attribute, `authPolicy` =
`PolicySigned(K)`. The owner's `Anchor` pins the attestation key and the index Name as today. The Name is a hash over
the index's attributes and policy, so pinning it pins "only K's signature writes here".

**A seal.** Where `seal_or` stores `expected + 1` today:

1. the host opens a policy session and hands its `nonceTPM` in with the request;
2. the enclave draws r (16 bytes, RDRAND), computes the child's expectation v′ = SHA-256(v ‖ r), seals it, and returns
   r with a signature by K over (nonceTPM ‖ 0 ‖ cpHash of `NV_Extend(index, r)`);
3. the host persists the blob, then presents the signature to the TPM and extends;
4. the next call opens the child only against a certify of v′, as today's comparison with the counter.

**Why the fan-out closes.** Siblings A and B of one parent carry r_A and r_B, and the host may hold both
authorisations. Once it extends with r_A the index is at v_A; B expects SHA-256(v ‖ r_B), and no sequence of commands
returns the index to v: an extend only moves forward, and a re-created index accepts nothing but K's signature, which
the enclave gives only inside a seal on a blob it has just proven fresh.

**The auditor's three conditions of 2026-12-09, and the fourth this adds:**

- (a) r from the enclave's RNG, fresh per seal: as above;
- (b) one extend reaches one value: probe 1, question 1;
- (c) signing gated on a fresh certify of the child's value: unchanged gate, new operand;
- **(d) the index cannot be walked back by deleting it: probe 2, the last two rows.** Without (d), (b) is not enough.

**What stays as it is.** The attended override (`Anchor`), the session marks, the proof deposit and its single use,
`STATE_STALE` as the refusal. The provider who owns a virtual TPM is outside this (V7), as before. Which TPM holds the
key is still trust-on-first-use at anchor.

**What gets worse, stated.**

- **Liveness.** Root can delete the index or extend the chain's own authorisations out of order; the wallet then
  waits for the owner's `Anchor`. Root can already stop the signer.
- **A crash between persisting the blob and the extend** leaves a child whose authorisation died with its session.
  The parent is still fresh, so the operation is repeated from it; nothing is signed twice.
- **A crash between the extend and persisting** cannot happen in the honest order (persist first) and, if the host
  inverts it, costs the owner an `Anchor`.
- **Wear.** One NV write per seal, as the counter today; whether an orderly (RAM-backed) extend index is acceptable is
  a question for the implementation REQ.
- **A new wallet.** The state gains K and a 32-byte expectation; the measurement changes.

## 5. Break-tests before a DESIGN-PASS

On the physical TPM, with the enclave in host simulation driving a real index through `signerd`'s `tss` transport:

1. the eight-sibling sequence of #65: exactly one signature, seven `STATE_STALE`;
2. the withheld extend: no signature;
3. delete and re-create under the same policy, then every stored authorisation: nothing opens;
4. delete and re-create under another policy: the Name mismatch is refused (`TPM_INDEX`);
5. the crash cases of §4: the repeated operation signs once.

The software-TPM versions of 1–2 turn #65's marked assertions around.

**Deploy gate, the owner's direct go, on the node:** that the node's virtual TPM defines an extend-type index with
`POLICYWRITE` and a `PolicySigned` policy over an external P-256 key, and certifies its value. If it does not, option 4
is the fallback for that tier and the label stays.

## 6. Questions to the auditor

1. Is option 5 the design to carry, or does any of 1–3 deserve a probe first?
2. K: a fresh key sealed with the state, or derived from the sealed seed under its own label?
3. Does (d) as probed satisfy you, or do you want the delete-and-replay run against a second TPM model?
4. P-256 signing enters the enclave (today it only verifies P-256). Acceptable under hard rule 6 as stated here?
