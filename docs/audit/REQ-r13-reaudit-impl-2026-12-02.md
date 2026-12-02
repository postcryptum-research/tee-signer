# REQ-r13 — the full re-audit of 2026-12-02: the fixes (IMPL) — 2026-12-02

**Round:** R13, implementation. **Branch:** `r13-reaudit` (PR #34, <https://github.com/postcryptum-research/tee-signer/pull/34>; the head under review is the
one named in the message to the auditor). **Design:** `REQ-r13-reaudit-design-2026-12-02.md`, **DESIGN-PASS**
`RESP-r13-reaudit-design-2026-12-02.md` at `6db0246`, conditions C-R13-1…4. **Findings:** F-2026-12-02-01…05 and
L-01…L-06, I-01/I-02 of the auditor's re-audit of `main` `ea02248` (the audits repository, `audits/tee-signer/2026-12-02/`;
issue #33). **Asked of the auditor:** IMPL-PASS before the merge, checking what the DESIGN-PASS named — the six
reproducers inverted red→green at the implementing ref (each renamed to the behaviour it now proves), the auditor's own
keys-only re-INSTALL PoC re-run inverted, the honest-flow regression suite unchanged (e2e-local, e2e-tss-local, the replay
corpus), the enclave populating the card from the request it bound and the tool comparing against what *it* sent, the
check ordering of §1.2, the attested-bytes-only boundary of §1.4. **Status:** **IMPL-PASS** 2026-12-03 at `0a85869` (`RESP-r13-reaudit-impl-2026-12-03.md`) — the auditor's own runs (tests, injected-defects 42/42, e2e-local), Q1–Q5 answered, follow-ups C-R13-5/6.

## 1. What was built, against the design

### 1.1 F-01 — the identity card v2 binds both keys (Critical)

- `core/src/proto.rs`: `IdentityCard` gains `owner_pk: [u8; 65]` and `recovery_pk: [u8; 65]` after `tier` (the SEC1
  uncompressed P-256 points the `InitRequest` carries — **the design wrote 33 bytes; the owner and recovery keys are
  65-byte P-256 points, as `InitRequest` has always carried them; corrected here**), `IDENTITY_DOMAIN =
  "tee-signer/identity/v2"`, `MAX_CARD_BYTES = 512`: the `InitResponse` and `ReportResponse` decoders bound the card by it
  (they read 4096 and 256 before). A v1 card does not decode (the strict decoder wants the two keys; a trailing byte is
  refused).
- `enclave/rcore/src/ops.rs`: `init` fills the card from the request it validated and seals — the same `owner_pk` /
  `recovery_pk` that go into the envelope and into `State::new_at_init`; `report` fills it from the envelope's keys of
  record. So the card names the INIT binding: after an owner rotation the **status** (§1.4) names the current owner, the
  card still names the owner the enclave was initialised with; the recovery key cannot rotate, so the card's is for the
  wallet's life. `status` carries `owner_pk`, `recovery_pk` and `pending_owner_pk` from the state (the envelope's for a
  keys-only blob).
- `owner/owner-cli/src/main.rs`: `init` decodes the v2 card and runs `check_card_keys(&card, &<the public point of the
  owner key it holds>, <the --recovery-pk it was given>)` **before** anything is written — `CARD_KEYS_MISMATCH` otherwise,
  the record untouched; the record stores both attested keys (`owner_pk`, `recovery_pk`, hex). `recovery-verify` decodes
  the record's card and runs `recovery_key_is_attested(&card, &<the recovery key presented>)` before any decryption —
  `RECOVERY_KEY_MISMATCH` — and refuses a record whose `recovery_pk` differs from the card's (a hand-edited record).
  `attest` decodes the v2 card. The comparison is always against the value the tool holds or sent, never a host-relayed
  echo (the DESIGN-PASS's IMPL note on F-01). `reconcile_policy` (§1.4) names a recovery key in the attested status that
  differs from the record's as "a SUBSTITUTED recovery key; never legitimate".
- `fuzz/src/seeds.rs`, `fuzz/src/dispatch.rs`: the model's cards and status carry the keys.

### 1.2 F-02 — the keys-only re-INSTALL and the process-wide arm (Critical)

`enclave/rcore/src/session.rs` keeps four new volatile values — `HWM_OPS` (the operation mark), `ANCHORED_SEEN`,
`ARMED_AT_OPS`, `ARMED_AT_ANCHOR` — behind `armed_for(ops, &anchor)`, `arm_at(ops, &anchor)`, `check_ops`, `raise_ops`,
`note_anchored`, `anchored_seen`; `reset()` (test builds) clears them all. `enclave/rcore/src/ops.rs` applies the four
rules of the design's §2:

1. **The arm is bound to the blob that armed it.** `arm_at(ops, anchor_id)` after the seal of an accepted `Arm`/`Anchor`
   (`apply_message`), at a verified counter proof in `open_full_fresh` (the opened blob's count and its anchor's
   `identity_digest()` — a new `TpmAnchor::identity_digest()` over the attestation key and index Name), at `INIT` for the
   keys-only blob (`arm_at(0, &[0; 32])`). `JUDGE`/`SIGN` ask `armed_for(s.ops, &anchor_id(&s))` — `NOT_ARMED` for a blob
   behind that count or of another anchor identity; the `auto-arm` build's `armed_for` is `const true`, the binding
   compiled out with the pause (C-R13-3 untouched).
2. **The operation mark.** `seal_or` (the one seal helper) calls `raise_ops(s.ops)` for every blob it seals — `HEADERS`
   included (its count is unchanged, but a fresh load's mark rises to it). `apply_message`, `headers`, `judge_op`,
   `sign_op` check `check_seq` (`SEQ_BEHIND_SESSION`) then `check_ops` (`STATE_ROLLBACK`); on `STATE_ROLLBACK` the
   freshness flag is set false (the op did not apply). `FREEZE` checks neither mark — the emergency stop is accepted on
   any blob — and raises it by sealing.
3. **INSTALL after an anchor.** `install` refuses `INSTALL_AFTER_ANCHOR` once `anchored_seen()` and `STATE_ROLLBACK` when
   `!check_ops(0)` — two independent kills, as the DESIGN-PASS mapped them to the PoC's step (a).
4. **A tpm-less blob after an anchor.** `open_full_fresh` on a blob without an anchor refuses `TPM_REQUIRED` once
   `anchored_seen()` (the deposit, if any, is not consumed); `note_anchored()` is set by a verified fresh proof and by
   `anchor_live_counter` (the owner's `Anchor` message path).

**Order of the checks, per op.** Fresh ops (`HEADERS`, `JUDGE`, `SIGN`, `FREEZE`, non-Anchor `APPLY_MESSAGE`):
`open_full_fresh` — validate-on-open (`STATE_INVALID`), rule 4, then the proof (`TPM_REQUIRED` / `TPM_PARSE` / … /
`STATE_STALE`; a verified proof arms and notes the anchor) → `check_seq` → `check_ops` → `armed_for` (`JUDGE`/`SIGN`) →
`activate_pending()` (§1.3) → the op. The `Anchor` message: `open_full_stale` → `check_seq` → `check_ops` → the owner's
proof (`anchor_live_counter`). `INSTALL`: open → "already installed" → rule 3 → the signature and the mandate checks.

**A consequence, surfaced by the tests and encoded in them:** within one load, once a proven op has sealed, the
superseded blob is a rollback for the rest of the load — even at the same seq — because the mark follows the count, not
the signings. Two R9 tests had primed the TPM by running a proven `FREEZE` and *discarding* its output; they now adopt the
sealed blob (`tpm_counter_freshness_r9`: the captured-Anchor replay moved before the freeze, and the stale blob after it
asserts `STATE_ROLLBACK` with the freshness flag false; `anchor_pins_the_live_counter_r9a`: every priming adopts, the
counter readings renumbered — 508/509/511/512/513/514/515 — and the superseded blob asserts `STATE_ROLLBACK`). Nothing
else in the honest flows changed; `e2e-local` and `e2e-tss-local` run the R7/R9/R12 sections unmodified.

**The stated residual (C-R13-1).** A fresh process has no memory: after `TEST_RESET_SESSION` the keys-only `INSTALL` is
accepted, the new lineage is unarmed (`!tpm_bound && !boot_armed`), `HEADERS` feeds it, `JUDGE` refuses `NOT_ARMED` — the
last section of the inverted F-02 reproducer, and dispatch seed S22. The owner's tool on that lineage (C-R13-2): the
keys-only status itself is an `ALARM` line in `note_status` ("the enclave attests NO installed mandate … while your
record holds …"), the re-installed status fails the count line (`ops behind`), the policy line (`tpm_bound: you anchored this wallet to a TPM,
the enclave holds NO binding — a REVERT of the anti-rollback counter (C-R12-2)`) and the digest line — three distinct lines, the override refused unless `--i-have-investigated`
(+ `--accept-policy <digest>`) is given explicitly and journaled (the R12 mechanism, unchanged).

### 1.3 F-03 — activation before classification; `TRUSTED_INDEX` (High)

`enclave/rcore/src/ops.rs`: `judge_op` and `sign_op` call `s.activate_pending()` after the arm check and **before**
`classify` — the mandate of record at this height classifies and judges (the judge's own activation is then a no-op);
`status()` activates before it reports, as before. `core/src/judge.rs`: a `Trusted { dest }` index outside the mandate's
list is `Reason::TrustedIndex` (`.ok_or_else(|| no(Reason::TrustedIndex))?` where `unwrap_or_default` read a zero cap).
`fuzz/src/dispatch.rs`: the model activates before it classifies, the same way.

### 1.4 F-04 — the status attestation over the canonical response; the tool reads only attested bytes (High)

- `core/src/proto.rs`: `StatusResponse` gains `owner_pk`, `recovery_pk`, `pending_owner_pk: Option<[u8; 65]>` before
  `attest_sig`; `encode_body()` is every field but the signature in canonical order, `encode()` = body ‖ signature,
  `attest_digest() = domain_digest(STATUS_ATTEST_DOMAIN, body)` with `STATUS_ATTEST_DOMAIN = "tee-signer/status-attest/v2"`;
  the free `status_attest_digest` over the subset is gone. (The JSON is not signed a second time — RESP-r13 Q4.)
- `enclave/rcore/src/ops.rs`: `status` signs `attest_digest()` for the keys-only and the installed branches.
- `host/signerd/src/main.rs`: `status()` returns the response **and its canonical bytes**; `StatusJson` gains
  `attested_hex` (the canonical bytes, hex); the daemon's own fields (`enclave`, `tpm_transport`, `persist_error`) stay
  JSON fields next to it, unattested as before.
- `owner/owner-cli/src/main.rs`: `Signerd::get` — with a wallet record, `verify_status_attestation(&v, &identity_pk)`
  decodes `attested_hex` as a `StatusResponse`, verifies the signature under the record's identity key, checks
  `identity_pk`, recomputes the policy digest from the attested parts (`policy_digest_parts(mandate_hash, frozen, pending,
  pending_owner (+ its key), owner_pk, recovery_pk, tpm_bound)`) → `STATUS_DIGEST_MISMATCH`, and returns
  `attested_value(&r, st)`: a JSON built **only** from the decoded fields (the daemon's field names, so every reader of
  the tool is unchanged; `best_hash` reversed to display order) plus the attested keys, the signature, the attested hex and
  `host_unattested { enclave, tpm_transport, persist_error }`. The caller works on that value, never on the daemon's
  JSON; `note_status` records from it. No `attested_hex` → `STATUS_UNATTESTED` ("no attested_hex in the status (a daemon
  before R13?)"); `initialised: false` over a record → `STATUS_UNATTESTED` ("the daemon reports no enclave state at all
  (initialised:false) while your record names a wallet…") **before** anything else, the record untouched — the fail-open
  path of the finding is gone. `note_status` with `installed != true`: an `ALARM` line when the record has a policy or
  counts, and no record change. `reconcile_policy` compares the attested `owner_pk`/`recovery_pk`: a recovery difference
  is named as substituted (never legitimate); an owner difference is adopted only when the record's authorized owner (the
  rotation the owner signed) equals the attested key, otherwise named as "a rotation or recovery you did not sign"; a
  first observation is adopted only when no difference stands.
- `fuzz/src/dispatch.rs`: the model's status digest is **its own** — a literal `"tee-signer/status-attest/v2"` over the
  canonical bytes minus the trailing 64-byte signature — so a collapsed domain or a digest over a subset in `core/` turns
  the gate red (§3's injected cases); the model's status carries the keys and `boot_armed` from `armed_for`.

### 1.5 F-05 — `OPS_REGRESSION` is an alarm (Medium)

`owner/owner-cli/src/monitor.rs`: `OPS_REGRESSION` joins the alarm set (one `POST /v1/freeze`, verdict `ALARM`, exit 2),
tested end to end with the journal and the freeze count.

### 1.6 The Low findings and I-01/I-02

- **L-01** closed by rule 2 (seed S21: a `FREEZE`'s predecessor at the same seq is `STATE_ROLLBACK`).
- **L-02** `docker/Dockerfile.enclave-build`: `FROM ubuntu:22.04@sha256:b000e69a…` (the `22.04` tag's index digest as
  of 2026-12-02); the CA bundle installed first from the live archive (the snapshot service is https-only; it decides no
  byte of the enclave), then `/etc/apt/sources.list` rewritten to `https://snapshot.ubuntu.com/ubuntu/20261201T000000Z`
  with `Acquire::Check-Valid-Until "false"`, so gcc, binutils and libc resolve to one instant on every rebuild (the
  laptop sanity run: `binutils 2.38-4ubuntu2.14`, `gcc 4:11.2.0-1ubuntu1`, `libc6 2.35-0ubuntu3.18`, `build-essential
  12.9ubuntu3`; `apt-get update` from the snapshot took 5½ minutes here); the SGX SDK installer checked against
  `sha256 1f15a19c…` before it runs; the `MANIFEST` names the base digest, the snapshot instant, the installer digest and
  the gcc/g++/binutils/libc6/make/python3/openssl versions. `docker/build-enclave.sh`: `NO_CACHE=1` → `docker build
  --no-cache`. `docs/REPRODUCIBLE-BUILD.md`: the pin, the no-cache rule for a measurement to be published, the caveats
  rewritten (the measurements on record were built under the tag and hold as measured). The next agreement builds are
  made with `NO_CACHE=1`; the recipe was not run end to end on the laptop (no SGX SDK here; the box runs it at the
  merge).
- **L-03** `host/signerd/src/tpm.rs`: `tpm2b_bytes(buf, size, what)` bounds-checks before every slice; the six slices of
  `tpm_tss.rs` go through it; tests `an_oversized_size_field_is_an_error_not_a_panic`, `an_oversized_answer_is_refused`.
- **L-04** `docs/POLICY.md` `window.blocks`: the tumbling window stated loudly (up to 2× `maxOutflow` across one
  boundary; a sliding window is the owner's decision — RESP-r13 Q3).
- **L-05** `enclave/rcore/src/ops.rs`: `impl Drop for Keys` erases the fields in place (`erase_xpriv`: the private key's
  `non_secure_erase`, the chain code zeroed); `derive_keys` zeroises the mnemonic (`zeroize` with the `alloc` feature for
  `String`), the 64-byte seed and the master key after deriving. (`Cargo.lock` of rcore unchanged: `zeroize` was already
  in the closure; only its feature set grew.)
- **L-06** `enclave/rcore/src/session.rs`: `TPM_PROOF_MAX = 580` (4 + `MAX_ATTEST_LEN` 512 + 64), the slot 73 words;
  the unit test `the_proof_slot_matches_the_decoder_bound` ties the three constants together; the replay test
  `tpm_proof_deposit_takes_the_largest_decodable_proof_l06` deposits 508/509/511/512-byte attests and refuses 513
  (`TPM_PARSE`). `fuzz/src/dispatch.rs` `PROOF_STORE = 580`.
- **I-01/I-02** `owner/owner-cli/src/piv_attest.rs`: `verify_signature` refuses a certificate whose signed (inner)
  `tbsCertificate.signature` algorithm differs from the outer one (RFC 5280 §4.1.2.3) and an issuer RSA modulus below
  2048 bits (`MIN_RSA_BITS`; every Yubico link is RSA-2048); `build_chain` honours `BasicConstraints.pathLenConstraint`
  (`check_path_len`: the number of CA certificates below the one examined, RFC 5280 §4.2.1.9). The existing positive
  chain tests pass; **no synthetic negative certificate vectors were added** (§6 Q4).

### 1.7 Elsewhere

`core/src/reason.rs`: `StateRollback`, `InstallAfterAnchor`, `TrustedIndex`, `CardKeysMismatch`, `StatusDigestMismatch`
(the owner-tool codes `RECOVERY_KEY_MISMATCH`, `STATUS_UNATTESTED` are strings of the tool). `core/src/tpm_attest.rs`:
`TpmAnchor::identity_digest()`. `enclave/rcore/tests/replay.rs`: `SESSION_LOCK` taken poison-tolerant (a panicking test
no longer fails every later one); `override_sees_every_operation_r12`: `frozen` and the other display fields now flip
the signature (they are under the digest), the attested keys asserted. Docs: `ENCLAVE.md` §3/§4a/§4b/§4c/§5, `POLICY.md`
§6 (the new codes) and `limits`, `FAQ.md` / `FAQ_ru.md` (the R13 entry, the audit entry), `THREAT-MODEL.md` §5 (the five
rows and the Low row → fixed on the branch, IMPL round open), `DESIGN.md` §10, `deploy/README.md` (the planned R13
migration row), `CONDITIONS.md` C-R13-1…3, `REPRODUCIBLE-BUILD.md`, `fuzz/README.md`.

## 2. Conditions

| id | status on this branch |
|---|---|
| C-R13-1 | the §5 residual row; named in `ENCLAVE.md` §4c, `POLICY.md` §6, the FAQ entry (EN/RU); pinned by the last section of the inverted F-02 reproducer and by seed S22 |
| C-R13-2 | the three regressions as three distinct lines, the override explicit and journaled (R12's mechanism); the keys-only state an `ALARM`; `initialised:false` over a record refused |
| C-R13-3 | untouched by R13 — `enclave/Makefile` refuses `AUTO_ARM=1` with `CEREMONY=1`, the `auto-arm` feature is its own MRENCLAVE, the tier string carries `/AUTO_ARM`; `armed_for` is `const true` there, as the flag was |
| C-R13-4 | R14 queued (`DESIGN.md` §10); not taken into R13 — the install-time anchor changes the migration protocol (the TPM objects before INSTALL) and deserves its own design |

## 3. Vectors

**The six reproducers, inverted and renamed** (each asserted the finding at `f6ac901`, each now proves the fix):

| finding | was | now |
|---|---|---|
| F-01 | `finding_2026_12_02_01_identity_card_does_not_bind_the_recovery_key` | `enclave/rcore/tests/replay.rs::finding_2026_12_02_01_identity_card_binds_the_recovery_key` — two INITs differing only in the recovery key give different card bytes and signatures; the decoded cards name the keys sent |
| F-02 | `…_keys_only_reinstall_strips_the_anchor` (the auditor's PoC) | `…_keys_only_reinstall_is_refused_after_the_anchor` — after the genuine proof: `INSTALL` → `INSTALL_AFTER_ANCHOR`; `HEADERS`/`JUDGE` on the unbound blob → `TPM_REQUIRED`; `JUDGE` on the superseded bound blob → `STATE_ROLLBACK`; after a reset, a `FREEZE` then the keys-only `INSTALL` → `STATE_ROLLBACK`; after a reset alone the INSTALL is accepted, unarmed, `JUDGE` → `NOT_ARMED` (C-R13-1) |
| F-03 | `…_classified_against_the_pre_activation_mandate` | `…_classified_against_the_activated_mandate` — a payout above the activated mandate's trusted cap is refused `CAP_TRUSTED_TX`, one inside it is accepted, the receipt names the activated mandate's hash and the trusted label |
| F-04 | `finding_2026_12_02_04::spoofed_display_binds_the_old_digest_without_a_flag` | `owner/owner-cli/src/main.rs::reaudit_r13::finding_2026_12_02_04_spoofed_display_is_not_read_the_revert_is_seen` — the display fields a relay rewrote are not read; the attested revert is named and the override refused |
| F-04b | `…::initialised_false_bypasses_the_signature_and_poisons_the_record` | `…::finding_2026_12_02_04b_uninitialised_or_unattested_status_is_refused_and_the_record_untouched` |
| F-05 | `monitor.rs::finding_2026_12_02_05_ops_regression_is_only_a_warning` | `monitor.rs::finding_2026_12_02_05_ops_regression_is_an_alarm` — the journal line, `"verdict":"ALARM"`, exit 2, exactly one `POST /v1/freeze` |

**New vectors.** `core/tests/reaudit_r13.rs`: `a_trusted_index_outside_the_list_is_refused_trusted_index`,
`the_identity_card_v2_binds_both_keys_and_a_v1_card_does_not_decode`, `every_status_field_is_under_the_attestation` (34
single-field mutations each change `attest_digest()` and round-trip; the signature is outside; sign/verify/relay/tamper).
`enclave/rcore/src/session.rs`: `an_arm_covers_its_blob_and_later_ones_under_the_same_anchor_only`,
`the_operation_mark_ratchets_and_the_anchor_flag_is_sticky_until_reset`, `the_proof_slot_matches_the_decoder_bound`.
`enclave/rcore/tests/replay.rs`: `tpm_proof_deposit_takes_the_largest_decodable_proof_l06`; the R9/R9a adaptations of
§1.2 assert `STATE_ROLLBACK` + the flag false on every superseded blob. `host/signerd/src/tpm.rs`: the two L-03 tests.
`owner/owner-cli`: `the_json_boundary_only_the_attested_bytes_are_read`,
`card_keys_mismatch_and_a_substituted_recovery_key_in_the_status` — the F-01 **belt** has its own assertions there
(`recovery_key_is_attested`: the attested key passes, another key is `RECOVERY_KEY_MISMATCH`) and its end-to-end step in
`e2e-local.sh` (`recovery-verify` with a second recovery key refused before any decryption, then the attested one verifies). `fuzz/tests/replay.rs`: dispatch seeds **S21** (rule 2)
and **S22** (rules 3/4 and the C-R13-1 residual), the seed files regenerated (`write_seeds`: `seeds/dispatch/seed-37`,
`seed-38` new; the `proto_decode` seeds of types 5/7/9 — `InitResponse`, `StatusResponse`, `ReportResponse` — plus
`cross_type/seed-11` and `dispatch/seed-06` follow the v2 encodings). `fuzz/injected-defects.sh`: six R13 cases
(rule 2's comparison and its raise; rule 3's two kills; rule 4; the attestation body losing `frozen`), and the R12 domain
case following the domain to v2 — rule 1 has no gate case (from outside it is shadowed by rules 2 and 4 and by every
verified proof re-arming; its vectors are the `session.rs` unit tests), nor has the F-03 ordering (a due pending mandate
is not reachable from the dispatch seeds; the rcore replay test is its vector), nor the `TRUSTED_INDEX` default (not
reachable through `classify`; the core test is its vector). `scripts/e2e-local.sh`: a relay on 7392 that rewrites every
display field but relays the attested bytes (the tool shows the attested values), one that flips a nibble of
`attested_hex` (`STATUS_UNATTESTED`), one that answers `initialised:false` (refused, the record byte-identical),
`recovery-verify` with a second recovery key (`RECOVERY_KEY_MISMATCH`) then with the right one.

## 4. Runs (2026-12-02, laptop)

`core`: fmt, clippy `-D warnings` (the three rule-9 lints), tests OK — the three new tests of `reaudit_r13.rs` included.
`enclave/rcore --features nosgx,test-init`: fmt, clippy, 6 unit + 11 replay tests OK (`--test-threads=1`; the three
inverted reproducers, the L-06 test and the adapted R9/R9a tests among them). `host/signerd`: fmt, clippy
(`nosgx,tss`), tests 9/9 OK. `owner/owner-cli`: fmt, clippy, 39 tests OK (the four `reaudit_r13` tests and the F-05 test
among them). `fuzz`: clippy `--no-default-features --all-targets` OK; the replay gate `cargo test --no-default-features`
green twice — after the proof-store change (270 s) and after seeds S21/S22 with the model's own status digest (7 passed,
1 ignored, 289 s): the model and the enclave shell agree on every step of both seeds, the reasons in order.
`scripts/e2e-local.sh` (nosgx, the software TPM): OK end to end — the R7, R9, R12 sections unchanged, then the R13
section: `the display the relay rewrote is not read: mandate_hash, frozen, ops, seq, pending, tpm_bound, policy_digest
all as attested`, `tampered attested bytes: STATUS_UNATTESTED`, `initialised:false with a record: refused, not believed`,
`the record is untouched`, `refused: RECOVERY_KEY_MISMATCH`, then the right recovery key verifies — final line
`e2e-local: OK (incl. REQ-r9 TPM counter, REQ-r12 override bindings, R13 attested-only status and the attested keys)`.
The two scripts needed one adaptation each: with a record the tool now shows the attested view, so the daemon's
`tpm_transport` is read under `host_unattested` (the assertions themselves unchanged).
`scripts/e2e-tss-local.sh` (the laptop's real TPM, the project's own test handles `0x81000200` / `0x01800200`, torn down
after — `TPM handle lists: identical to before`): OK end to end — the R9, R9a (the anchor pins the LIVE counter), the
rollback (`STATE_STALE` against the real counter, no auto-arm) and the R12 override sections unchanged under the new
shell rules; the one adaptation above (`tpm_transport` under `host_unattested`).
`fuzz/injected-defects.sh`: **42 of 42 injected defects caught** — the full sweep on the clean tree at `e50ae78` caught 40
and reported 2 edits that did not apply (the two C-R7-4 cases still looked for `if !session::armed() {`, which rule 1
turned into `armed_for(s.ops, &anchor_id(&s))`); their patterns were re-targeted, and the C-R9-C missing-proof case was
re-targeted too (its `0,/TPM_REQUIRED/` range now hit rule 4's refusal first — it was caught, by the wrong seed); the three
re-run on their own with the script's own helpers: caught, with the signatures their names promise (`accepted although
the reading refuses ["NOT_ARMED"]` on JUDGE and on SIGN; `… ["TPM_REQUIRED"]` on the proof-less JUDGE). The six R13
cases: rule 2's comparison and its raise → `STATE_ROLLBACK` mismatches (seed-36); rule 3's `INSTALL_AFTER_ANCHOR` and rule
4's `TPM_REQUIRED` → the refusal codes differ (seed-38 = S22); rule 3's count-zero kill → seed-36; the attestation body
without `frozen` → the model's own digest refuses the enclave's signature (seed-19). The R12 domain case at v2 → `the
enclave's status attestation does not verify under its own identity key` (seed-00). `core/` and `enclave/rcore/src/`
restored clean after every case. The auditor's own run of the script in a decorrelated clone is the usual belt (C-R10-7(b)).
L-02's recipe: the digest-pinned base pulled and the snapshot instant resolved on the laptop (§1.6); the image itself is
built on the box at the merge, with `NO_CACHE=1`, as the next ceremony's agreement builds.

## 5. What is not in this branch

The enclave build on real SGX (a new MRENCLAVE), the ceremony signature, the T2 image and the T2 migration — owner-run,
after the IMPL-PASS; the migration is a **new wallet** (the v2 card does not match a v1 record; `0e3949aa` is unfunded).
R14 (C-R13-4). A sliding outflow window (the owner's decision). Synthetic negative certificate chains for I-01/I-02.
The paper's corrections (the owner's step 4, after the fixes land).

## 6. Questions for the auditor

1. **The superseded-blob consequence (§1.2).** Within one load, any proven seal makes the superseded blob a rollback even
   at the same seq; the two R9 tests that discarded a `FREEZE`'s output were adapted to adopt it (the honest host always
   does). Is the adaptation acceptable as the honest flow, and is `FREEZE` checking no mark (the emergency stop accepted
   on any blob, raising the mark by sealing) the right reading of "fail-closed"?
2. **Rule 1 from outside.** `armed_for(ops, anchor)` is not separately observable: a blob behind the count is
   `STATE_ROLLBACK` first, a tpm-less blob `TPM_REQUIRED` first, and a bound blob of another lineage arrives with a proof
   that re-arms. Kept as the belt the design named; its vectors are unit tests. Agreed, or is an rcore-level vector
   wanted that reaches `NOT_ARMED` through the binding alone (we found none reachable without a test-only hook)?
3. **The card after a rotation (§1.1).** The card names the INIT binding (the envelope's keys); the status names the
   current owner. The tool's `init` compares the card with what it sent; nothing compares the card's `owner_pk` after a
   rotation (the status does that, under the attestation). Is that the intended split?
4. **I-01/I-02 without negative certificate vectors.** The three checks are code paths with no synthetic chain to prove
   the refusal (building one needs a throwaway CA generator in the tests). Is that a condition of the IMPL-PASS or a
   follow-up?
5. **The 65-byte correction** of the design's 33-byte keys (§1.1) — recorded here; the design document is not amended.
