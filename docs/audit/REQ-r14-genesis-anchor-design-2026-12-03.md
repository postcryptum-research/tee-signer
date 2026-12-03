# REQ-r14 — the genesis anchor (C-R13-4) and the TPM's provenance (the TOFU remedy) — DESIGN — 2026-12-03

**Status:** sent to the auditor 2026-12-03 for a DESIGN-PASS. **Partial rulings 2026-12-03:** Q3 acceptable (re-`init`, no owner message on
keys-only blobs); Q4 part C split out as **R15** (independent; its semantics the owner's decision); Q6 agreed (the INSTALL
proof rule on every build, the `AUTO_ARM` label unchanged); Q1 acceptable under the binding condition in §1.2; Q2 and Q5 held
for the auditor's firsthand read. No `core/`/`enclave/` code until the full DESIGN-PASS. No `core/` or `enclave/` code is written before it. The
reproducers (the keys-only INSTALL in a fresh process succeeding today) and the test-only conditions C-R13-5 and C-R13-6 go
on the branch `r14-genesis-anchor` first, asserting today's behaviour, so the fixes invert them.

**Why now.** The owner's instruction of 2026-12-03: everything on the table is done, then a full re-audit as on 2 December.
On the table, as code: C-R13-4 (this round's part A), the trust-on-first-use remedy the paper names as "not built" (part B),
L-04's sliding window (part C, the owner's decision, proposed here with its cost), and the test-only follow-ups C-R13-5 and
C-R13-6 with the information items of issue #23 (part D). Part A changes the enclave and is one new measurement and one
owner migration; part B is host and owner code only and is used in that migration's `init`; part D rides on the same branch.

---

## 1. Part A — the genesis anchor: the TPM binding exists from `INIT`

### 1.1 The residual it closes

THREAT-MODEL §5, "Keys-only INSTALL in a fresh process" (C-R13-1): a new enclave process has no memory of any lineage, so
root can restart and INSTALL the retained keys-only INIT blob into a new, unanchored lineage. R13 made that lineage unarmed
on the PAUSE build and refused by the owner's tool on three regressions; the mechanical belt the auditor named — a fresh
counter proof pinned to a genesis expectation at INSTALL — is this part. After it, on a TPM deployment, **no blob of the
wallet is ever unanchored**: the keys-only blob carries the anchor from the moment it is sealed, so re-opening it in any
process needs a live `TPM2_NV_Certify` equal to its expectation, which the counter left behind on the first write after it.

### 1.2 Mechanism

- **`InitRequest` v2** carries an optional genesis anchor identity: `genesis: Option<(ak_pk: [u8; 65], nv_name: [u8; 34])>`
  — the TPM attestation key and the counter index Name the owner verified on their own machine (part B says how), the
  same two values the `Anchor` message carries today. Strict encoding as everywhere (`Enc::option`).
- **`INIT` with a genesis anchor requires a fresh proof.** The host runs the R9 sequence it already runs for every
  `Fresh` op (`TPM_NONCE` → certify → `TPM_PROOF` → `INIT`). The enclave takes the deposited proof for its live nonce and
  verifies it with `verify_nv_certify` against the request's identity with **no expectation** — at genesis there is none;
  the proof establishes that the named key signs for the named index now and reads the counter value `C`. The anchor is
  pinned in the **envelope**: `Envelope.genesis = Some(TpmAnchor { ak_pk, nv_name, expected: C })`; `seal_or` bumps it to
  `C + 1` like the state's, and the host increments the counter after persisting, as for every write (seal → persist →
  increment). The load is armed for the keys-only blob under the genesis identity (`arm_at(0, genesis.identity_digest())`),
  so the attended `INSTALL` that follows in the same process is covered (R13 rule 1). No proof → `TPM_REQUIRED`; a bad one →
  its `TPM_*` reason; a malformed identity (not a P-256 point, not a SHA-256 Name) → `INIT_ANCHOR_INVALID`. Nonce and proof
  are consumed whatever the verdict (REQ-r9 Q5).
- **`INSTALL` on a genesis-anchored envelope is a `Fresh` op.** It takes the deposited proof and requires the certified
  counter to equal `Envelope.genesis.expected` — `STATE_STALE` when only the value differs (the retained INIT blob in a
  fresh process, after the lineage has moved the counter on), `TPM_REQUIRED` without a proof, the `TPM_*` reasons for a
  bad one. The state is **born bound**: `State::new_at_init` takes `tpm: Option<TpmAnchor>` and copies the genesis anchor
  with its current expectation; from then on the state's anchor is the one `seal_or` bumps and every `Fresh` op verifies, as
  today, and `Envelope.genesis` is frozen as the birth record (identity and the counter at birth). **Binding condition (the auditor's Q1 ruling,
  2026-12-03):** the two copies are re-checked on every load, not only copied at birth — every `open_full_fresh` and every
  `INSTALL` requires `Envelope.genesis.identity_digest() == state.tpm.identity_digest()` when both exist and refuses
  `ANCHOR_TPM_MISMATCH` otherwise (a host presenting envelope X with state Y), with an injected-defect case for it. R13 rules 1–4 stand
  unchanged beside this; rule 4 extends to envelopes: in a load that has verified any proof (`anchored_seen`), an envelope
  **without** a genesis anchor is refused `TPM_REQUIRED` by `INSTALL`, like a tpm-less state blob.
- **`IdentityCard` v3** adds `genesis: Option<(ak_pk, nv_name, counter_at_init)>` (`IDENTITY_DOMAIN` → `tee-signer/identity/v3`;
  a v2 card does not decode, as v1 did not after R13 — a new measurement is a new wallet). The owner's tool compares the
  card's genesis with the identity **it sent** and refuses `CARD_ANCHOR_MISMATCH` otherwise (the F-01 pattern: the host
  cannot strip or substitute the anchor unseen). The card's `counter_at_init` is the value the enclave read at `INIT`; the
  tool compares it with its own attested read (part B's `tpm-certify` over the owner's nonce, taken minutes before) and
  refuses `GENESIS_COUNTER_BEHIND` if the enclave's is lower (a counter that went backwards between the owner's read and
  the enclave's is not a counter).
- **The `Anchor` message stays** for what it was always for besides the first binding: a crash between the seal and the
  increment (`expected = N + 1`, counter `N`: the owner re-pins the expectation after investigating; identity must match the
  sealed one, `ANCHOR_TPM_MISMATCH` otherwise), and the unanchored lineages of the no-TPM tier and the laptop. A crash
  between `INIT`'s seal and its increment is resolved by **`init` again** (nothing exists yet but keys the owner has not
  funded), not by an `Anchor` on a keys-only blob: no owner message is accepted on a keys-only blob today, and this design
  adds none.
- **No-TPM path unchanged.** `genesis: None` is the T1 and `e2e-local` path: `INIT`, `INSTALL` and the later `Anchor` behave
  as today. The enclave cannot know whether a TPM exists and does not decide; the owner's tool does, from what it sent and
  what the card shows — exactly the F-01 arrangement for the keys.
- **Formats.** `Envelope` `VERSION` 1 → 2 (`genesis` after `recovery_pk`; a v1 envelope is refused — no v1 blob opens under
  the new measurement anyway); `InitRequest` gains the option; `TestInitRequest` gains an optional genesis for the replay
  harness (set from the state's anchor when the state has one, so vectors keep one identity); `IdentityCard` v3;
  `StatusResponse` unchanged (`tpm_bound` is true from `INSTALL`; `tpm_expected` as today). `MAX_CARD_BYTES` 512 still holds
  (65 + 34 + 8 more).

### 1.3 The host and the owner's tool

- **signerd**: `POST /v1/init` and `POST /v1/install` go through `call_fresh` when the TPM transport is configured (today
  `init` and `install` are plain calls); `/v1/init` takes the optional `genesis` (ak_pk, nv_name) from the owner's request body
  and relays it. Nothing else: the daemon relays bytes.
- **owner-cli `init`**: new `--tpm-info-file`, `--proof-file`, `--proof-nonce-file` (the three the `anchor` command takes); the
  tool verifies the owner's own attested read exactly as `anchor` does (C-R9-D), and, where the wallet record names an Azure
  vTPM, requires part B's provenance proof first (§2). It sends the identity in the `InitRequest`, verifies the DCAP quote
  over the card as today, compares the card's keys (R13) **and** its genesis (this round), and writes the record with
  `tpm_bound: true`, the anchor identity and the birth counter — so the first status after `INSTALL` reconciles without an
  `authorized_anchor` flag. `install` needs no change in the tool (the proof is the daemon's `call_fresh`).
- **The migration script** (`deploy/README.md`, the FAQ in both languages): the `anchor` step disappears from the honest
  flow; `tpm-info` and the owner's `tpm-certify` move **before** `init`; the R7 arm drill stays as the drill it is (a
  genesis-bound state auto-arms on the first fresh proof after a restart, which the R9 drill shows). The owner's steps go
  down by one; the owner's verifications go up by one (part B).

### 1.4 What it does and does not close

Closes, on a TPM deployment: the keys-only INSTALL in a fresh process (the INIT blob is `STATE_STALE` the moment the
lineage has written once); the pre-anchor installed blob (there is none: the state is born bound). THREAT-MODEL §5 row
"Keys-only INSTALL in a fresh process" → closed by R14 on T2; the `AUTO_ARM` label unchanged (it arms without a proof, so
rollback of state blobs costs the float as its label says — this round does not touch it). Does not close: the TPM's
identity trusted on first use (part B narrows it), the control-plane restore of disk and vTPM together (the model's V7 row).

### 1.5 Vectors (committed first, inverted by the fix)

- `finding_r14_keys_only_install_in_a_fresh_process_needs_no_proof` (`enclave/rcore/tests/replay.rs`): INIT in process 1
  (TPM transport), the lineage anchored and advanced; process 2 (a fresh `session::reset`) INSTALLs the retained INIT blob
  with no proof — **succeeds today**; after R14 refuses `TPM_REQUIRED`, and with a live proof refuses `STATE_STALE`.
- The honest flow with a genesis anchor: INIT (proof) → INSTALL (proof) → HEADERS → JUDGE/SIGN auto-armed → restart → the
  first fresh op auto-arms (R9 drill); the state's `tpm_expected` equals the counter at every step.
- INIT with an anchor and no proof → `TPM_REQUIRED`; with a proof over another nonce → `TPM_NONCE`; for another index →
  `TPM_INDEX`; a malformed identity → `INIT_ANCHOR_INVALID`.
- A stripped anchor (`genesis: None` where the tool sent one) → the card has none → the tool refuses `CARD_ANCHOR_MISMATCH`
  (owner-cli test); a card whose `counter_at_init` is below the owner's attested read → `GENESIS_COUNTER_BEHIND`.
- Rule-4 extension: a genesis-less envelope INSTALLed in a load that has seen an anchored lineage → `TPM_REQUIRED`.
- `e2e-local` (no TPM) and `e2e-tss-local` (the laptop's PTT, the honest flow with the genesis anchor) green; the replay
  corpus unchanged; the differential invariant extended with the envelope anchor; injected-defect cases: the INIT proof check
  dropped, the INSTALL expectation check dropped, the card's genesis not populated from the request, the rule-4 extension
  dropped.

---

## 2. Part B — the TPM's provenance: `TPM2_Certify` of our AK by the platform's certified key

### 2.1 The residual and what the platform offers

Today the owner verifies, before pinning, that the attestation key signs for the counter index over the owner's own nonce
(`tpm-certify`), which proves the key and the index are in **a** TPM the daemon can reach — not that the TPM is the
platform's. THREAT-MODEL §5 "TPM identity at anchor time": a root who substitutes a software TPM before the first anchor is
pinned as genuine. The paper names the remedy, "a `TPM2_Certify` of the attestation key by the platform's certified key
before pinning", as not built.

What Azure Trusted Launch provides (read 2026-12-03 from Microsoft's Trusted Launch FAQ and from Constellation's
`internal/attestation/azure/trustedlaunch` — the latter archived, read as a worked example, not as a dependency): the
vTPM carries an **Azure-issued attestation key** at the persistent handle `0x81000003` (RSA) and its **certificate** in the
NV index `0x01C101D0`, signed by Microsoft's CA; the FAQ names the root "Azure Virtual TPM Root Certificate Authority 2023"
(download link on the FAQ page) with "Global Virtual TPM CA" intermediates. Constellation verified the AK certificate
against an embedded Microsoft root, fetched the intermediate from the certificate's AIA URL, and bound quotes to the
certified key by **public-key equality**. Caveats it hit, which the implementation must expect: the AIA URL can be
absent (then the intermediates must be supplied), the embedded roots and intermediates expire (two of the three read
today are past their validity by their own fields; the FAQ's 2023 root runs to 2048), and the certified key is RSA.

### 2.2 Mechanism (host and owner code only; no enclave change)

- **signerd `tpm-certify-ak --nonce-file <owner nonce> --out <file>`** (the TPM transport, read-only on the TPM apart from
  the signature it asks for): reads the platform AK certificate from NV `0x01C101D0` and the platform AK's public area from
  `0x81000003`; runs `TPM2_Certify(objectHandle = our AK, signHandle = platform AK, qualifyingData = the owner's nonce)`;
  writes the `TPMS_ATTEST` (`TPM_ST_ATTEST_CERTIFY`), the RSA signature, the platform AK's `TPMT_PUBLIC`, our AK's
  `TPMT_PUBLIC` and the certificate DER (plus the chain the certificate's AIA yields, if it yields one) to the out file.
  Handles configurable (`--platform-ak`, `--platform-ak-cert-nv`), Azure's as the defaults.
- **owner-cli `tpm-verify-ak`** (on the owner's machine, offline apart from an optional AIA fetch the owner may replace by
  files): (i) the certificate chain to a **pinned Microsoft root** carried in the tool like Intel's DCAP root is today, with
  `--root-file`/`--chain-file` to supply another platform's or a renewed root; validity checked at the owner's clock; (ii)
  the certificate's public key equals the platform AK's `TPMT_PUBLIC`; (iii) the RSA-SSA (PKCS#1 v1.5 or PSS per the
  `TPMT_SIGNATURE`) signature over SHA-256 of the attest verifies under it; (iv) the attest parses with the bounds-checked
  reader of `signer_core::tpm_attest` extended with `ST_ATTEST_CERTIFY`: magic, type, `qualifiedSigner` equals the Name of
  the platform AK's public area, `extraData` equals the owner's nonce, `certifyInfo.name` equals the Name of **our** AK's
  public area, whose public point equals the `ak_pk` of `tpm-info`; (v) prints the verdict and writes it into the wallet
  record (`tpm_provenance: azure-vtpm, root <fingerprint>, verified <time>`). Every mismatch refuses by name
  (`AK_CERT_CHAIN`, `AK_CERT_KEY`, `AK_CERTIFY_SIG`, `AK_CERTIFY_PARSE`, `AK_CERTIFY_SIGNER`, `AK_CERTIFY_NONCE`,
  `AK_CERTIFY_NAME`).
- **Fail-closed where it applies.** `init` with a genesis anchor requires a recorded provenance verdict for the identity it
  pins when the record (or `--platform azure-vtpm`) names a platform with a certified key; the laptop's PTT and other
  platforms without one record `tpm_provenance: none`, stated, and `init` proceeds with the warning printed — the owner's
  explicit choice, logged, never a default.
- **The `Name` computation** (`alg ‖ SHA-256(TPMT_PUBLIC)`) and the `TPMT_PUBLIC` parse land in `signer_core::tpm_attest`
  (pure, bounds-checked, tested) so the tool and the harness share one reader; nothing in the enclave calls them in this
  round. The `TpmAnchor` the enclave pins is unchanged.

### 2.3 What it closes

The TOFU row narrows from "any software TPM root can present" to "the platform's certified key, under Microsoft's CA, says
our AK is resident in the same TPM" — trust in the provider's CA and hypervisor, which the model already carries (V7). The
paper's "not built" sentence becomes "built, verified at every `init`" if this lands before submission. Not closed: the
control plane; a platform without a certified key (stated per record).

### 2.4 Vectors

Throwaway material built by the harness (never a real Azure key): a self-made root → intermediate → platform-AK chain and
a software-generated `TPMS_ATTEST` certify. Positive: the full chain verifies. Negative, each refused by name: a chain to an
unpinned root; an expired leaf; a leaf whose key differs from the platform AK's public area; a signature by another key; an
attest with another nonce; `certifyInfo.name` of another AK; `qualifiedSigner` of another key; a truncated attest; a Name
with a different hash algorithm. On the node, at the implementation review: the real chain read once (read-only), its
issuer names recorded in `deploy/README.md`.

---

## 3. Part C — L-04: a bounded sliding window (proposal; the owner's decision)

POLICY.md states the tumbling window loudly: up to 2× `maxOutflow` can leave across one boundary. A sliding window changes
the mandate's semantics; the auditor left it to the owner. The owner's instruction of 2026-12-03 puts everything on the
table into work, so the proposal is here with its cost, and the owner says yes or no at the DESIGN-PASS.

- **Exact sliding window** (every spend with its height, summed over the last `blocks`): unbounded state — rejected.
- **Bucketed sliding window**: the window of `blocks` is `K = 12` buckets of `blocks / 12` blocks each (`blocks` is a
  multiple of 12 or the bucket is `ceil`); `Window` carries, per cap (outflow, unlisted, fees, each trusted label), a ring of
  `K` sums plus the current bucket's start height; a charge is judged against the sum of the `K` most recent buckets plus the
  candidate; a header that moves past a bucket boundary rotates the ring (zeroing the buckets skipped). The burst across a
  boundary is bounded by `(1 + 1/K) × cap` instead of `2 × cap`; the state grows by `K × 8` bytes per cap. State encoding v4;
  the mandate format unchanged; `POLICY.md`'s sentence changes to "the cap is the most that leaves in any `blocks`
  consecutive blocks, up to one twelfth over at a bucket boundary".
- **Cost**: core `judge.rs`/`state.rs` (the charge, the roll, the encoding), the replay vectors that assert window sums, new
  vectors at bucket boundaries, the differential invariant; one round's review. **Question to the auditor (§6 Q4) and the
  owner**: in R14 or as R15 after it.

---

## 4. Part D — riding along on the branch

- **C-R13-5**: throwaway-CA negative vectors for the three `piv_attest` guards (an inner algorithm differing from the
  outer; an issuer RSA modulus below 2048 bits; a `pathLenConstraint` violation), each refused by name, in
  `owner/owner-cli/src/piv_attest.rs` tests with certificates the test builds itself.
- **C-R13-6**: the two R12 injected cases that the gate catches through `clippy -D warnings` get a behavioural vector each
  in `fuzz/injected-defects.sh`, so a relaxed lint could not hollow them.
- **Issue #23**, the items that are cheap on the files this round touches: `/v1/receipts` bounded (the tail, parse failures
  counted and reported, not dropped); the live `enclave_id` compared with the wallet record at `sign` (a clear error instead
  of the enclave's domain refusal); the daemon's `nonce + 1` shown and bounded; `describe()` shows `version` and
  `scriptTypes`; `hwm.txids` a set with the same JSON shape; the `yubikey` crate pin reviewed against its releases; the
  `session.rs` `ensure()` comment naming the `TCSNum 1` invariant (enclave diff — rides with part A). The `&buf[..size]`
  clamp of `tpm_tss.rs`: already L-03 of R13, verified at the review.

---

## 5. Deployment

One new measurement (part A), one owner migration as a new wallet, with the migration script changed as §1.3 says and part
B's `tpm-verify-ak` before `init`. Parts B and D need no new measurement; they land in the same PR and are used by that
migration. Builds, ceremony, reproduction and the owner's `go` as every round; the T2 image diff to the auditor before load.

---

## 6. Questions for the auditor

1. **The envelope anchor.** The genesis anchor in the `Envelope` (shell level) beside the state's `TpmAnchor` (core), with
   the state born from it at `INSTALL` and the envelope's copy frozen as the birth record — acceptable, or do you want one
   location (the anchor moved out of `State`, a larger core change)?
2. **INIT's proof without an expectation.** At genesis the enclave accepts any certified value `C` and pins `C` (then `C + 1`
   on seal) — the only point where a counter value is taken from a proof without a sealed expectation. The owner's tool
   checks the card's `counter_at_init` against the owner's own attested read taken minutes earlier (`GENESIS_COUNTER_BEHIND`).
   Enough, or do you want the owner's attested value in the `InitRequest` as a floor the enclave enforces (the R9a shape)?
3. **The crash between `INIT`'s seal and its increment** resolved by `init` again rather than by an `Anchor` on a keys-only
   blob — acceptable?
4. **Part C in R14 or as R15.** Independent invariants, independent vectors; one branch keeps one migration. Your preference,
   and the owner's yes or no on the semantics.
5. **Part B's trust statement.** Pinning Microsoft's root in the tool with an owner-supplied override, the AIA fetch optional
   and replaceable by files, validity at the owner's clock — the right boundary? And: is "the platform's certified key" (the
   Azure AK and its Microsoft-issued certificate) the chain you expect, or do you want the EK certificate as well where the
   vTPM exposes one?
6. **The `AUTO_ARM` build.** Unchanged by this round (it arms without a proof). Keep its label as is, or should the genesis
   anchor also refuse `INSTALL` without a proof on that build (it would — the rule is the enclave's; the label stays about
   state blobs)? We propose: the rule applies to every build, the label stays.

---

## 7. Records to update at the IMPL-PASS

THREAT-MODEL §5 (the keys-only INSTALL row → closed on T2 by R14; the TOFU row → narrowed by part B; the V7 row unchanged);
`docs/audit/CONDITIONS.md` (C-R13-4 discharged; C-R13-5/6 discharged); `docs/DESIGN.md` §10 (R14 row); `docs/audit/PROTOCOL.md`;
`docs/ENCLAVE.md` §5 (card v3) and §2 (envelope v2); `docs/FAQ.md`/`FAQ_ru.md` and `deploy/README.md` (the owner's steps:
`tpm-verify-ak`, `init` with the anchor, no `anchor` step); `docs/POLICY.md` if part C lands; the paper's two sentences on the
papers branch after the deployment.
