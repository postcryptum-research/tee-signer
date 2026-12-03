# REQ-r14 — the genesis anchor and the TPM's provenance — IMPL — 2026-12-03

**Status:** sent to the auditor 2026-12-03 for an IMPL-PASS. Branch `r14-genesis-anchor`; the design is
`REQ-r14-genesis-anchor-design-2026-12-03.md` with its DESIGN-PASS `RESP-r14-genesis-anchor-design-2026-12-03.md`
(parts A, B, D; part C → R15; conditions C-R14-1…3). The reproducer, C-R13-5, C-R13-6 and the #23 items were committed
before any core/enclave code (`92169e5`, verified by the auditor).

## 1. What the code does (part A)

- `InitRequest` gains `genesis: Option<GenesisId { ak_pk, nv_name }>` (host-relayed, unsigned — Q2).
- `INIT`, `TEST_INIT` and `INSTALL` take the live nonce and the deposited proof **at entry**, whatever follows (one rule,
  modelled exactly by the harness). With a genesis, `INIT` checks the identity (`INIT_ANCHOR_INVALID`), requires a proof
  (`TPM_REQUIRED`) and verifies it with no expectation; the certified value `C` is the birth counter, pinned in
  `Envelope.genesis` (Envelope v2), frozen. The keys-only blob expects `C + 1`. The load is armed at `(0, genesis id)`.
- `INSTALL` of a born-bound blob verifies the proof against `C + 1` (`STATE_STALE` on another value, `TPM_REQUIRED` without
  one; every build, Q6) and arms `(0, genesis id)`; the state is born with `tpm = genesis` at `C + 1`, and the seal moves it
  to `C + 2` as every write. A genesis-less keys-only blob keeps R13 rule 3 (`INSTALL_AFTER_ANCHOR` in an anchored load) —
  this is the rule-4 extension to envelopes, under rule 3's existing reason.
- **C-R14-1:** `genesis_matches` in `open_full_stale` (so every Fresh op and every stale full open) **and** in `seal_or`
  (the write site): a state beside a genesis must name the same identity, else `ANCHOR_TPM_MISMATCH`. `STATUS`/`REPORT`
  read through `open` and do not apply it (they report; nothing they return decides a signature).
- `IdentityCard` v3 (`tee-signer/identity/v3`) carries `genesis: Option<(GenesisId, birth counter)>`, at `INIT` and at
  `REPORT` (recomputed from the envelope). Keys-only `STATUS` reports `tpm_bound`/`tpm_expected = C + 1`.
- Host: `/v1/init` takes `genesis_ak_pk_hex`/`genesis_nv_name_hex` and goes through `call_fresh` with a genesis (refused
  without a TPM transport); `/v1/install` already did. `signerd init --tpm-info-file`.
- Owner: `owner-cli init --tpm-info-file --tpm-proof-file --tpm-proof-nonce-file --tpm-provenance <verdict|none>`;
  verifies the owner's own attested read first; `check_card_genesis` → `CARD_ANCHOR_MISMATCH` (stripped, substituted or
  invented anchor) and `GENESIS_COUNTER_BEHIND` (birth counter below the owner's read); the record keeps the genesis; the
  first policy observation of a born-bound record must be TPM-bound (an unbound one is a revert, never adopted).

## 2. Part B

`signerd tpm-certify-ak` (tss feature, one-shot, raw ESYS): reads the certificate from NV `0x01C101D0` under owner
authorization (chunked, trimmed to the DER's own length), marshals both `TPMT_PUBLIC`s, and runs `TPM2_Certify(our AK,
platform AK 0x81000003)` over the owner's nonce. `owner-cli tpm-verify-ak` (module `tpm_provenance.rs`) verifies the chain
to the root the owner pins, validity at the owner's clock, CA/pathLen/RSA-2048/inner = outer, the certificate key equal to
the platform AK's public area, the RSASSA signature over the attest, a `TPM_ST_ATTEST_CERTIFY` over the owner's nonce whose
certified Name is our AK's (recomputed from its public area, whose point must be the pinned `ak_pk`). Refusals by name.
No EK certificate (C-R14-2).

## 3. Deviations from the design, stated

1. **The part-B parser lives in `owner-cli`, not in `signer_core::tpm_attest`.** Nothing in the enclave uses it; keeping it
   out of `core/` keeps the TCB unchanged. The harness does not need it.
2. **`qualifiedSigner` is not checked.** The design said "equals the Name of the platform AK"; by the TPM spec it is the
   signer's *Qualified* Name (a hash over the hierarchy's chain), not recomputable from the public area. The signer is
   bound by the signature verifying under the certified key's public area, which the certificate names. `certifyInfo.name`
   (the certified object's Name) is checked; `qualifiedName` is not read.
3. **Algorithms:** the certify signature RSASSA only (RSAPSS refused by name); the chain RSA PKCS#1 v1.5 with SHA-256/384/512.
   If the node's real chain (C-R14-3) uses anything else, the set is extended at the review, with a vector.
4. **No root is compiled in yet** (`AZURE_VTPM_ROOT_SHA256 = None`): until the real chain is read on the node at this review
   (C-R14-3), `tpm-verify-ak` requires the owner's `--accept-root <sha256>`. The pin lands with the fingerprint.
5. The rule-4 extension to envelopes uses rule 3's reason (`INSTALL_AFTER_ANCHOR`), not `TPM_REQUIRED` — same refusal, the
   existing vectors unchanged.

## 4. Vectors

- `enclave/rcore/tests/replay.rs` `finding_r14_…` (the reproducer of `9c64945`, inverted): INIT naming a TPM without a proof
  → `TPM_REQUIRED`; with one → card v3 names (identity, 2000); keys-only status bound at 2001; INSTALL without a proof →
  `TPM_REQUIRED`, with one → born bound at 2002, ops 1; FREEZE; a restart: the retained INIT blob → `TPM_REQUIRED` /
  `STATE_STALE`, another TPM's proof → `TPM_*`; a non-point AK → `INIT_ANCHOR_INVALID`; the T1 path unchanged.
- `core/tests/reaudit_r13.rs`: card v3 roundtrip, domain v3, a v2 card does not decode, the digest binds the stripped /
  another key / another index / another counter.
- `owner-cli`: `card_genesis_mismatch_and_a_counter_behind_the_owners_read`, `a_born_bound_record_adopts_…`;
  `tpm_provenance::tests` — a throwaway root → intermediate → platform-AK chain and a software certify: positive, then
  unpinned root, no root, missing intermediate, expired leaf (`AK_CERT_CHAIN`), certificate key ≠ public area
  (`AK_CERT_KEY`), another signer and a PSS tag (`AK_CERTIFY_SIG`), another nonce (`AK_CERTIFY_NONCE`), another AK's Name and
  a public area for another point (`AK_CERTIFY_NAME`), a truncated attest and a SHA-1 nameAlg (`AK_CERTIFY_PARSE`).
- `signerd`: `der_prefix` (the certificate trimmed from NV padding; short and non-SEQUENCE refused).
- **Fuzz:** the dispatch model mirrors every rule above (entry consumption, `genesis_at_init`, the born-bound INSTALL, the
  identity re-check at open and at the TEST_INIT seal, the keys-only status, the REPORT card). Seeds S23 (genesis INIT
  refusals then honest; INSTALL without / another AK / honest; FREEZE; reload; the retained INIT blob `STATE_STALE` and
  `TPM_REQUIRED`), S24 (a lying birth counter is pinned and strands the wallet: `STATE_STALE`), S25 (TEST_INIT genesis
  beside an unbound injected state → `ANCHOR_TPM_MISMATCH`; beside keys-only → born bound). The harness's INSTALL now signs
  for the blob's own wallet (identical for every existing fixture) — before it, an INIT'd blob could never be installed in
  the harness, which first made two of the injected cases below vacuous; found by mutation, fixed.
- **`fuzz/injected-defects.sh`: five R14 cases (48 total)** — the INIT proof unverified, the INSTALL expectation dropped,
  the state not born bound, the card without the genesis, the C-R14-1 re-check dropped. Each confirmed RED by hand against
  the seed oracle (`honest_objects_pass_their_targets`, F10 messages: `INIT accepted although the reading refuses
  TPM_REQUIRED`, `INSTALL refusal codes differ`, `INSTALL refused ANCHOR_TPM_MISMATCH although the reading accepts`, `INIT:
  the identity card`, `TEST_INIT accepted although the reading refuses ANCHOR_TPM_MISMATCH`). The full script was not run
  end to end in this session (48 × ~5 min); the decorrelated run is yours.

Gates on the branch head: core, rcore (`nosgx,test-init`), signerd (`nosgx,tss`), owner-cli, fuzz (7/7 replay) — fmt,
clippy `-D warnings` (SafeMath lints), tests.

## 5. Not done in this round, stated

- `tpm-certify-ak` has run on no real TPM: the laptop's PTT has no certified platform key and the Azure node is not touched
  without your verification and the owner's go. **At this review:** the owner (or the dev with the owner's go) runs it once
  on the T2 node, read-only apart from one certify signature, and `tpm-verify-ak` against Microsoft's downloaded root;
  the fingerprint and issuer names go into `deploy/README.md` and `AZURE_VTPM_ROOT_SHA256` (C-R14-3), with a vector from
  the real chain if it needs an algorithm outside §3.3.
- The laptop `e2e-tss-local` run with a genesis INIT (PTT, transient handles) — next, before the merge.
- The records at the IMPL-PASS: THREAT-MODEL §5 (the keys-only INSTALL row closed on T2; the TOFU row narrowed), ENCLAVE.md
  (card v3, envelope v2), DESIGN §10, CONDITIONS (C-R13-4/5/6, C-R14-1/2/3), PROTOCOL. The owner steps are in FAQ EN/RU
  ("From the R14 build on") on this branch; the deploy README's migration row comes with the migration.

## 6. Questions

1. The entry-consumption rule for `INIT`/`TEST_INIT`/`INSTALL` (a deposit is consumed even by a request that fails to
   decode) — acceptable, or should a malformed request leave the deposit?
2. `genesis_matches` on stale full opens too (POLICY etc.), not only on Fresh ops — keep (fail-closed), or narrow?
3. Deviation 2 (`qualifiedSigner` not read) — agree?
