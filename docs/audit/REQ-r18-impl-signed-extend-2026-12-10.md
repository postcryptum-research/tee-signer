# REQ-r18 — the TPM chain index (issue #63) — IMPL — 2026-12-10

**Status:** sent to the auditor 2026-12-10 for an IMPL-PASS. Branch `r18-signed-extend` (PR #67). The design is
`REQ-r18-tpm-fanout-options-2026-12-09.md` option 5 as amended by `REQ-r18a-signed-extend-with-counter-2026-12-09.md`
(§3, §3a, §3b), with its DESIGN-PASS and conditions in `RESP-r18-tpm-fanout-options-2026-12-09.md` §4–§6 (both on
PR #66). The reproducer of #63 was merged before any core/enclave code (#65). The co-author's reviews of #67 are
answered on the PR; what they changed is marked below.

## 1. What the code does

**Core (`core/src/tpm_chain.rs`, new; `tpm_attest.rs`, `state.rs`, `update.rs`, `proto.rs`).**

- K = HKDF-SHA256(seed, `tee-signer/tpm-extend-auth/v1` ‖ try byte) reduced to a P-256 scalar; deterministic ECDSA
  (RFC 6979) over SHA-256 of 68 bytes: nonceTPM (32) ‖ expiration 0 (4) ‖ cpHash (32). K signs nothing else.
- Computed inside, never an input: the key's Name, the `PolicySigned` policy digest, the index's Name with and
  without `TPMA_NV_WRITTEN`, the `NV_Extend` command hash. Checked in the tests against values captured from a
  physical TPM.
- `TpmAnchor.chain: Option<{handle, value}>`; state encoding v5; `bump_tpm(child)`; the anchor identity includes the
  handle; `Message::Anchor` carries a signed `chain: Option<u32>` (domain `anchor/v3`) and must equal the state's
  (`ANCHOR_TPM_MISMATCH`): an `Anchor` neither starts nor drops a chain.
- `certified_pair` / `verify_bound`: the counter's attestation and, for a state with a chain, the chain's — from one
  `TpmProof`, over one nonce. A state with a chain and no chain attestation: `TPM_REQUIRED`; a counter-only state
  with one: `TPM_PARSE`; either value off: `STATE_STALE`.
- Card v4 (`chain_birth: (K's public key, v₀)`), status v3 (`tpm_chain: (handle, value)`), ops `CHAIN_NONCE` (13),
  `CHAIN_AUTH` (14).

**Shell (`enclave/rcore/src/ops.rs`, `session.rs`, `envelope.rs`).**

- `seal_or` is the single place that draws r, signs the one extend for the deposited session nonce and stores the
  child's expectation (c + 1, SHA-256(v ‖ r)); the authorisation is kept in a single-take slot after a successful
  seal only.
- `build_init` is the single call site of `authorise_first_extend_at_init` (the unwritten Name); test
  `the_first_extend_has_one_site` holds it, for a function of any visibility *(co-author)*.
- **New since the design, found by a break-test:** the session nonce serves ONE call — it is cleared after every
  operation that is not a deposit — and an operation that will seal a state with a chain refuses at its door
  (`TPM_NONCE`) before it charges or raises a session mark. Before this, a judgement refused at the seal for a
  missing nonce had already raised the load's sequence mark (liveness only) *(co-author's point 8)*.
- Envelope v4; `INSTALL` of a born-bound blob opens on counter = birth + 1 **and** chain = v₀.

**Host (`host/signerd`: `tpm.rs`, `tpm_tss.rs`, `tpm_chain.rs`, `main.rs`) — untrusted plumbing.**

- Transport trait: `chain_handle`, `chain_session`, `chain_define`, `chain_extend`; `certify` returns both
  attestations when the index is written. `software` (a model written from the TPM specification, independent of
  `signer-core`) and `tss` (raw ESAPI: `StartAuthSession`, `LoadExternal`, `PolicySigned`, `NV_Extend`,
  `NV_DefineSpace`) carry it; `remote` does not (the counter alone).
- Daemon: session nonce deposited before every proof-gated call; at `init` the index is defined from the card's
  key (an occupied handle is refused, also before the call); blob durable → `CHAIN_AUTH` → extend → increment; a
  failed extend is a failed persist (503, signing refused, the counter not moved).
- `tpm-setup --chain-index` checks the handle is free and creates nothing; `tpm-teardown --chain-index` removes the
  index only by a record that holds its Name and only if it matches the template.

**Owner (`owner/owner-cli`).** `check_card_chain`: a born-bound card without a chain is `CARD_NO_CHAIN` unless
`--counter-only` (recorded, repeated at every anchor); a chain is recorded with the Name computed from the card.
The anchor signs the chain's handle and refuses a state whose chain is not the record's. `chain_finding`: see §3.

## 2. Evidence, by condition

| Condition | Where it is shown |
|---|---|
| c1 — open needs counter AND chain, fail-closed | `core`: `verify_bound`, `a_certify_of_the_chain_is_read_and_each_lie_has_its_reason`; `replay.rs::r18_of_eight_siblings_one_signs` (counter moved, no extend: no sibling opens) |
| c2 — one function signs over the unwritten Name, from `INIT` only | `the_first_extend_has_one_site`; `core`: `the_first_extend_is_signed_over_the_unwritten_name`; `r18_recreated_index_and_the_single_first_extend` (no call but `INIT` yields an authorisation for an unwritten index; `INSTALL` yields none) |
| c3 — session nonce present, exactly 32 bytes, expiration 0 | `core`: `a_session_nonce_of_any_other_length_is_refused`; shell: `chain_nonce_store`; `replay.rs` (a call without a deposit: `TPM_NONCE`; the nonce of a refused call is gone) |
| c4 — a non-orderly index keeps its value across TPM Reset | run on swtpm (`docs/audit/r18-probes/probe-reset-retains.sh`, on PR #66). **Not yet run on a physical TPM** — see §4 |
| c5 — one seal one r; the owner's tool refuses a sibling | `r18_of_eight_siblings_one_signs` (eight children, eight chain values); `owner-cli`: `a_sibling_is_the_same_counts_the_same_counter_and_another_chain_value` — with the reading of §3 |
| c6 — both attestations in ONE deposit for one nonce | `r18_recreated_index_and_the_single_first_extend`: the counter's alone (`TPM_REQUIRED`), a chain attestation of another value (`STATE_STALE`), of the unwritten Name (`TPM_INDEX`) |
| re-`INIT` (RESP-r18 §6) | same test, last block: a new `INIT` is another wallet with another K; its authorisation does not write the old index; the old blob stays shut |
| K conditions | `k_is_a_function_of_the_seed_alone_and_signs_deterministically`; K has one caller pair (`authorise_extend`, `authorise_first_extend_at_init`); the signed structure is fixed-length (68 bytes) |
| REQ-r18 §5 break-tests 1–5, REQ-r18a §6 6–10, BT-7 as amended | `r18_of_eight_siblings_one_signs`, `r18_recreated_index_and_the_single_first_extend` (BT-6 with the counter handed to the attacker, index written and unwritten *(co-author)*), `r18_an_old_pair_and_the_anchor_sibling` (an old pair opens the parent once more and that child never opens; the `Anchor`'s child and a judgement of the same state — one signs *(co-author)*) |
| through the `tss` transport against a real index | `host/signerd` `chain_tests::real_tpm_the_enclaves_authorisation_is_what_the_tpm_checks` and `real_tpm_of_three_siblings_one_opens` (ignored by default; run on the laptop's physical TPM 2026-12-10, both pass, handle lists identical before and after); `scripts/e2e-tss-local.sh` (birth with the chain, restart, rollback → `STATE_STALE`, the owner's anchor with the chain; same TPM, passes) |
| the model against the core | `host/signerd/src/tpm_chain.rs::what_the_core_signs_the_model_accepts` |

Suites at the head of the branch: `core`, `enclave/rcore` (18 dispatcher tests), `host/signerd` (22 + 2 ignored),
`owner/owner-cli` (58), the fuzz replay gate, `e2e-local.sh`, `e2e-no-tunnel.sh` (its born-bound wallet now has a
chain on the software transport). CI on PR #67 is the gate for the merge.

## 3. Where the implementation reads a condition, for your ruling

1. **c5, "equal counts".** The header feed seals without raising any of the three counts, so two honest states of
   one wallet routinely have equal counts and different chain values. The tool therefore calls a state a sibling
   when the three counts **and the counter expectation** are equal and the chain value differs; a lower counter
   expectation at equal counts is reported as writes undone below the counts. Both refuse `arm`/`anchor` without
   `--i-have-investigated`. The owner's own anchor raises the message nonce, so it is never its own sibling.
2. **The first sibling test on a real TPM uses `FREEZE` children**, not judgements (a daemon-level test has no
   wallet to build a PSBT from). The property shown is the one of #63: of the children of one state, one opens.
3. **`INIT` with an index already written at the handle** is refused `TPM_PARSE` by the core (a chain attestation
   where none is expected); the daemon refuses it earlier with a plain message. No change proposed.
4. **The daemon defines the index** (owner hierarchy, as `tpm-setup` does for the other two objects). It decides
   nothing: an index with another policy or value only makes the enclave refuse.

## 4. Open, stated

- **c4 on a physical TPM**: needs a restart of the machine that holds it — the owner's step on the laptop, or the
  node's vTPM at the deploy gate. Proposed: at the deploy gate, as RESP-r18 §6 allows.
- **The fuzz harness** follows the envelope and message formats and keeps its model on the counter-only binding; a
  model of the chain in the fuzzer is not written. Proposed as the next change after this one, not a condition of it.
- **Probe row 8 on swtpm** (for the record) is not rerun.
- **Process:** `owner-cli` and `signerd --features tss` were built on the laptop — the build box has neither
  libtss2 nor pcsc, and the runs need the laptop's TPM (the owner's ruling of 2026-12-09 allows runs there).

## 5. What I ask

An IMPL-PASS for the core/enclave diff of `r18-signed-extend` against `main`, your ruling on §3 point 1, and your
word on whether either of the first two items of §4 is a condition of the merge. The node is not touched by this
change: the migration of the T2 wallet waits for your pass and the owner's direct go.

## 6. After the pass: the co-author's reviews of the host side and the documents (2026-12-10)

No file under `core/` or `enclave/` changed after `08df0be`. On the untrusted side and in the documents:

- **`signerd`:** a write of a state WITH a chain that finds no authorisation waiting is a failed persist, said
  before the counter moves (it was skipped without a word and the counter incremented — liveness only). Test in
  `chain_tests`.
- **`owner-cli`:** the route "born unbound, bound by the first `anchor`" reached the counter alone on a warning.
  Now that anchor is refused until `--counter-only` is given, once; the record keeps when and where it was asked
  (`counter_only_chosen`), as `init --counter-only` does. The anchor prints the index's Name whole.
- **Documents:** the lost-index cost is narrowed to the one new case (the chain index lost while the attestation
  key and the counter stand — a cleared or replaced TPM was a recovery already); `deploy/README.md` says an
  existing wallet stays on the counter alone; `docs/RELEASES.md` says issue #63 is open in the tag `v0.1.0`.

