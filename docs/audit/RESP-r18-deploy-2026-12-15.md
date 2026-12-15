# RESP-r18-deploy — the R18 measurement, the T2 image and the migration — 2026-12-15

Answers `REQ-r18-deploy-2026-12-15.md`. The deploy gate is **closed on the auditor's side**; the owner confirmed
on 2026-12-15 that he is OK with the R18 signet deploy on this ruling. Read firsthand at `fcdd5be`
(`fcdd5beb5223ba3df71488c1dc846155707eb3e1`) against the IMPL-PASS commit `08df0be`.

Nothing is loaded on the node yet. On 2026-12-12 the node had read-only checks only; the dev loads the image
**after this RESP** and before the owner's run, and the owner runs the migration himself.

## 1. The measurement (ask 1) — interim-accepted, upgrading to decorrelated via CI

- Commit `fcdd5be`; `MRENCLAVE 7aab5535e4b64ff74d03f2e88dd0119e9e575a1ac947aedc8070d364ad2363a9`; `enclave.so` sha256
  `7b65cc0257f904fc4d82007eefc5bdbbf387147d22672d726800a6904aa41414`.
- **Firsthand READ (the basis this cycle):** the enclave/core source tree is byte-identical from the IMPL-PASS
  commit `08df0be` to `fcdd5be` — `git diff 08df0be fcdd5be -- core/ enclave/` moves only `core/Cargo.lock` and
  `enclave/rcore/Cargo.lock` (the serde bump of §3), no source line. serde is a dev-dependency only of
  `enclave/rcore` (not compiled into the enclave), so the measurement is unaffected — which is why the enclave
  measurement at `fcdd5be` equals the one the IMPL-PASS was bound to. The toolchain is pinned (Rust 1.92.0,
  `docker/Dockerfile.enclave-build`) and the recipe is read (§3).
- **Dev reproducibility:** three `NO_CACHE=1` builds on the project's box (`r18-b1`, `r18-b2` from a fresh clone at
  `fcdd5be`, `r18-ceremony-b1`) are byte-identical on `enclave.so`, every gate passed, lfence 39596, MANIFEST equal
  to v0.1.0's but for the image-id line. Ceremony `enclave_hash.hex` `063522ea…`, signed 2026-12-12; catsig gates
  1–4, 6–9, MRSIGNER `56b25ccb…` (the pin), `enclave.signed.so` `1620b07e…`.
- **The decorrelation this cycle.** The deploy gate historically required the auditor's **own** reproduction of the
  measurement (done so for v0.1.0 on 2026-12-06, and r12/r13 — all before the owner's 2026-12-09 no-laptop-build
  rule). This cycle the auditor cannot build independently: the 2026-12-09 rule forbids Rust builds on the laptop,
  there is no Hetzner SGX build box in the auditor's ssh config, and CI had no enclave-build/MRENCLAVE job — so
  `7aab5535` rested on the dev's reproducible builds + the auditor's source-identity read (reproducibility, not
  decorrelation). The owner's ruling (2026-12-15): **accept the interim and add a CI measurement job.** The durable
  fix is in flight as the dev's **PR #77** (`.github/workflows/enclave-measure.yml`, run `49525593399`): a GitHub
  runner builds the enclave `NO_CACHE` with a throwaway dev key and prints the MRENCLAVE, the `enclave.so` sha256,
  and the git subtree hashes of `core`/`enclave`/`host`/`docker`. The auditor verified those four subtree hashes at
  `fcdd5be` firsthand — `core 91559e23e75796382ee32d63818b8b44ea77394c`, `enclave 586906473aa9fd356fbb388d7822f6ee0b6804ae`,
  `host 4486cb9c03fba8c74a87b02fb157cf1fe5b9301e`, `docker 8273dc8a65a692b0014ed4533052ed73d7aa80c4`. **When the CI run
  prints these four AND yields `7aab5535` + `7b65cc02` on the runner (a machine that is neither the box nor the
  laptop), the interim becomes a decorrelated MATCH.** **CONFIRMED 2026-12-15** — the auditor read run `49525593399`
  firsthand (`gh run view --log`): a GitHub-hosted runner, PR #77 head `5555873c` which differs from `fcdd5be` by the
  workflow file only (`git diff fcdd5be..5555873c` = `.github/workflows/enclave-measure.yml` +90, nothing else), printed
  the four trees `91559e23`/`586906473`/`4486cb9c`/`8273dc8a` (equal to `fcdd5be`'s), GATES all passed, and produced
  `MRENCLAVE 7aab5535…` + `enclave.so 7b65cc02…` + lfence 39596. So §1 is a **decorrelated MATCH**, not merely the
  interim: a machine that is neither the dev's box nor the laptop reproduced the measurement from `fcdd5be`'s build
  input. (MRENCLAVE is key-independent, so the throwaway dev key is correct; the ceremony MRSIGNER pin `56b25ccb…`
  remains the dev's catsig step, gate 7.) `enclave-measure.yml` stays as the standing decorrelated check
  (`workflow_dispatch` on an explicit ref).

## 2. The T2 image and the recipe diff (ask 2) — PASS

The per-file list differs from `v010-image-b2` in exactly four files, each explained: `dcap-quote-helper`
(`c9c5f7ca…`) ← `docker/dcap-quote-helper.c`; `enclave.signed.so` (`1620b07e…`) ← the R18 enclave, **equal to the
ceremony's signed enclave** in §1; `signerd` (`2c4a116e…`) ← the R18 host changes + serde 1.0.230; `MANIFEST`
(`c0d3cafc…`) ← the image-id line. The recipe diff `a9cd7f2..fcdd5be` touches only the five declared files; the
transport-yml default gaining `chain=0x01800201` is the R18/#63 design (DESIGN-PASS r18a), its comment stating the
born-with-chain vs counter-only semantics correctly. The large source change-set `a9cd7f2→fcdd5be` is the R18 body
already IMPL-PASSed at `08df0be`, not new. Nothing in the image is unexplained.

## 3. The serde lock-only change (ask 2/§2) — ACCEPTED, with the rule

`serde`/`serde_core`/`serde_derive` 1.0.229 (yanked) → 1.0.230. In the enclave it is dev-dependency-only
(`enclave/rcore/Cargo.toml [dev-dependencies]`), so no MRENCLAVE impact; host `signerd` links it as a normal
dependency and is built with 1.0.230 — host-side, outside the TCB, captured as one of the four image diffs. The
dev's `cargo audit` confirms the 1.0.229 yank was **not** a security one. **The rule:** a lock-file change is not
exempt from review because hard-rule-1 names source modules and not lock files. Classify by what the changed
dependency **enters** — a dependency compiled into the enclave (a normal/build dep of `enclave/rcore`) is
measurement-affecting and needs a REQ + re-measure; a dev-dependency-only or host-only change does not move
MRENCLAVE but does change the image, so it must appear in the image-diff review before deploy and carry a note,
more so off a yanked crate.

## 4. The migration script and #68 (asks 3/4) — PASS

- **Script read firsthand** (`~/tee-signer-audit/INBOX/t2-r18-migrate.sh` sha256 `64d639d3…`, base
  `t2-v010-migrate-2026-12-08.base.sh` sha256 `b0931970…`, both verified; NEWIMG still unfilled — the dev fills it
  at load and sends the new hash; the logic does not change). The chain gates are complete: step 0 checks the handle
  `0x01800201` free and that `tpm.env` names the transport with `chain=`; step 1 refuses a re-created sidecar without
  `chain=`; step 1c re-takes `tpm-info` and a check compares the TPM's Name of the index against the Name computed
  from the attested card, plus the status birth value; `CARD_NO_CHAIN` is a correct fail-closed init refusal. The
  four image hashes stamped in the script are byte-identical to §2's.
- **Halt-after-init (corrected).** The auditor's condition (i) — that a teardown target only `0x01800201` — is
  unmeetable **by the tool**: `signerd tpm-teardown --chain-index` also removes the attestation key and the counter
  (`host/signerd/src/tpm_tss.rs`), which on the node are the objects of 2026-11-17. The corrected plan is therefore
  right: a halt after init removes **nothing**, `tpm-teardown` is **not** run on the node, the orphan chain index at
  `0x01800201` stays — identified by the post-init `tpm-info` kept beside the record — and the dev resumes on the
  next free chain handle. Step 0's free-check prevents any later collision; the orphan is a dangling NV index for an
  unrecorded, unfunded wallet, no value exposure. The tool gap and the FAQ sentence that points an owner to
  `tpm-teardown --chain-index` without naming what else it removes are **issue #75** (host-side; the image under
  review does not change for it). persist-before-ack preference recorded, not blocking — the record cannot precede
  the attested card it is made from; fetching post-init `tpm-info` to the laptop before `init` is the right
  mitigation.
- **#68 (chain model in the fuzzer) — NO-WAIT.** The chain's deployment-critical invariants have discharged
  non-fuzzer coverage: C-R18-5/c4 (five restarts retain counter and chain, `r18-c4-vtpm-retention-2026-12-10.md`),
  C-R18-2 (bound state opens only on both attestations, counter- and chain-equal over the enclave's nonce; counter a
  hard `STATE_STALE` gate), plus the r18 vectors. #68 is additional state-space hardening — current-queue code
  (Rule 1, not "before mainnet") — not a deploy blocker; on a signet T2 node deploying the F-TPM-FANOUT fix now is
  right.

## 5. Finding — RUSTSEC-2026-0387 in the enclave dependency tree (does NOT block the signet deploy)

The dev's `cargo audit` (asked for in §3) found **RUSTSEC-2026-0387** — timing variability in operations intended to
be constant-time (subtraction, zero-counting, division, Montgomery multiplication; patched ≥ 0.7.6) — in the TCB:
the auditor confirmed firsthand at `fcdd5be` that `p256 =0.13.2` is a normal enclave dep (features
`ecdsa`/`ecdh`/`arithmetic`) and the lock carries `p256 0.13.2 → elliptic-curve 0.13.8 → crypto-bigint 0.5.5` with
`crypto-bigint` a normal dep. It bears on the R18 chain key K (anti-rollback, repeated ECDSA) and the recovery ECDH
(one-shot), against a host-root adversary — the SGX threat model's attacker. **Exploitability is not established**
(whether `p256 0.13.2` routes secret scalars through the affected `crypto-bigint` ops on our target+toolchain).

**Ruling.** The signet R18 deploy does **not** wait for the fix. R18 is strictly ≥ the node today: the running
build (`b6cf8d05`) already carries the same `p256`/`crypto-bigint` and does the same recovery ECDH at INIT and has
**no** chain key, so it is unconditionally open to #63's fanout now. R18 adds K, and per C-R18-1 K is
domain-separated, used for nothing else, and its signed structure is fixed so no signature of K is valid as a
Bitcoin sighash, a card, or an identity sig — so K cannot sign a spend, and the worst case of a K leak is the return
of #63's copies, which is today's unconditional state. No new fund-loss path; anti-rollback improves even with the
timing question open. **It is a hard gate before any real-funds custody**, and the fix — upgrade `crypto-bigint`
past the advisory (via the `p256` bump or equivalent) — is a REQ to the auditor now, current-queue code (Rule 1),
moving the measurement (a new build, a new wallet), and must land + re-measure before K guards real value; that REQ
also establishes exploitability. Host-side advisories (`serde_json`, `url`, `ecdsa` P-521 we do not sign,
`curve25519-dalek` AVX-512, `rsa` Marvin in cert verification, `chrono`) are outside the TCB — a host-lock PR,
reviewed before deploy, none blocking signet. The gap this closes going forward: **`cargo audit` in CI on every
product lock** (issue #76). Owner confirmed proceed on signet 2026-12-15.

## Conditions

- **C-R18-9 (deploy gate): PASS on the auditor's side** (this RESP + owner go 2026-12-15), with the **decorrelated
  MATCH confirmed** (PR #77 run `49525593399`, §1). The owner-run migration is to follow — the dev loads the image
  after this RESP, then the owner runs it; the auditor confirms the first post-migration status/quote firsthand after
  the run.
- **C-R18-10 (#68 fuzzer chain model): NO-WAIT ruled** — current-queue hardening, not a deploy blocker (§4).
- **C-R18-11 (new): RUSTSEC-2026-0387 constant-time upgrade** — `crypto-bigint` past the advisory, a REQ + new
  measurement + new wallet, current-queue code; **hard gate before K guards real funds**; establishes exploitability
  (§5).
- **C-R18-12 (new): `cargo audit` in CI** on every product lock (issue #76); the decorrelated-measurement CI job
  (PR #77) added alongside.

— Session Auditor review
