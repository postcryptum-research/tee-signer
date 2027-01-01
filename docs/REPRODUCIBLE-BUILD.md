# Reproducible build — rebuild the enclave and match the published MRENCLAVE

The point of publishing this repository is that **anyone can rebuild the enclave and get the same
measurement** the project's node attests. `MRENCLAVE` is a hash of the enclave's pages and its
launch configuration; it does not depend on who signs the enclave or when. So a build on your machine
with a throwaway signing key must produce the **same 64-hex value** as the ceremony-signed enclave that
runs on the node. If it does not, something in the recipe or in this document is wrong — report it
(`SECURITY.md`).

## Published measurements

| `MRENCLAVE` | Source | Signer of the deployed enclave | Where it runs |
|---|---|---|---|
| `21c11dca98c2c47cf974fce5df2bb9546207647cb85b0aecb8b4982da2afe068` | `main` at `68017c3` (2026-12-30; the fix round of 2026-12-30 on top of R19 and R20 — REQ-r22, a change of the order of the trusted entries waits the timelock, issue #159; REQ-r23, issues #163, #164, #165, #166 and #171; the enclave's sources as graded at `580e642`, `docs/audit/RESP-r23-impl-2026-12-30.md`) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (the owner's signature of 2027-01-01, catsig with every gate, gate 7 the pin; `enclave.signed.so` sha256 `d5110957cc68af1ae7b914ec1de354e27ac641f8eda2cb1c801102f7b80341cb`) | the project's signet T2 node since 2027-01-01 21:12Z (`deploy/README.md`; wallet `634759d8`, born bound to the vTPM with a chain index, mandate version 2) |
| `c5329419be872709e64a37f71b12134eec3170265b08fc5946733838f003dfe2` | `main` at `29113da` (2026-12-27; R19 — the P-256 stack without the dependency of RUSTSEC-2026-0387 and the report card with the chain's birth; R20 — the second version of the mandate, `return` and `voucher` in place of `unlisted`; the enclave's sources as at the IMPL-PASS commit `bc34dd3`, one comment changed since with the line count kept) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (the owner's signature of 2026-12-27, catsig with every gate, gate 7 the pin; `enclave.signed.so` sha256 `f0f1676c95b47780068e6fbf4d913b12c6687b4f4eda34ad5e8b10af11ff8e5d`) | the project's signet T2 node 2026-12-27 16:17Z → 2027-01-01 21:12Z, retired (`deploy/README.md`; wallet `465185ee`, born bound to the vTPM with a chain index, mandate version 2, never funded) |
| `7aab5535e4b64ff74d03f2e88dd0119e9e575a1ac947aedc8070d364ad2363a9` | `main` at `fcdd5be` (2026-12-12; R18 — the chain index in the TPM beside the counter, the fix of issue #63: PRs #66 and #67, the enclave's sources as at the IMPL-PASS commit `08df0be`; on top of R17) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (the owner's signature of 2026-12-12, catsig with every gate, gate 7 the pin; `enclave.signed.so` sha256 `1620b07e3cf17bb9e7df15037bd0df819e02312db2b496dd7136653e0a2621b9`) | the project's signet T2 node 2026-12-15 15:16Z → 2026-12-27 16:16Z, retired (`deploy/README.md`; wallet `2fd0b4f4`, born bound to the vTPM with a chain index, never funded) |
| `4f3722033b6dc934bfa966e5ebd3cf62be6bae3c212f9ed698f1bc3ef26e6aef` | `main` at `a9cd7f2` (2026-12-06; R17 — the fixes of the full audit of `daf2ba4`, tracked in #49: PRs #50 and #52; the enclave's sources are the same at `f2ef45a`, where PR #51 changed `host/` and `owner/` only). The build of release `v0.1.0` (`docs/RELEASES.md`) | not signed yet: the agreement below is on the dev-signed builds; the ceremony signature is the owner's step | nowhere: the T2 node went from `b6cf8d05…` (the row below) straight to the R18 build (the row above) |
| `b6cf8d05997cb271ad1a5cc6b00444cbd21d02da735d840071863bea6f6c54df` | `main` at `ed8f584` (2026-12-06; R14 — the install-time genesis anchor and the TPM's provenance; R15 — the sliding window; R16 — the usage-list bound and one state version per build; the owner-side fix of issue #39; PRs #36, #42, #43) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (the owner's signature of 2026-12-05, catsig with every gate, gate 7 the pin; `enclave.signed.so` sha256 `86ff6848…`) | the project's signet T2 node 2026-12-05 23:42Z → 2026-12-15 15:15Z, retired (`deploy/README.md`; wallet `659d22a1`, bound to the counter alone, so issue #63 held for it; never funded) |
| `cd19586d5203c59f0647eaba8cba0b033a3253f1a4721b62d4a59607a4cf3398` | `main` at `2a4a875` (2026-12-02; R13 — the fixes of the full re-audit of 2026-12-02: the v2 identity card naming both keys, the shell's four rules against a keys-only re-INSTALL and a superseded blob, activation before classification, the status attestation over the whole response, `OPS_REGRESSION` an alarm, the pinned build recipe; PR #34) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (`enclave/ceremony/`; the owner's signature of 2026-12-03, catsig with every gate, gate 7 the pin) | the project's signet T2 node 2026-12-03 11:58Z → 2026-12-05 23:42Z (`deploy/README.md`; wallet `b61cc144`, retired, never funded) |
| `d97d41a89d7244c9b6a09223fb9b81e6901c079cf796a6ee0b6d97663d0d4285` | `main` at `9dce8c7` (2026-12-01; REQ-r12 — the attended override sees every operation: the sealed operation count, the attested status and the owner's expected policy bound into `Arm`/`Anchor`; PRs #31 + #32) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (`enclave/ceremony/`; the owner's signature of 2026-12-01, catsig with every gate, gate 7 the pin) | the project's signet T2 node 2026-12-01 16:06Z → 2026-12-03 11:57Z, retired (it carried F-2026-12-02-01…05 — two Critical, two High, one Medium — at the production level until the R13 migration; wallet `0e3949aa`, never funded) |
| `a4388862344d70851343f5b0828815d30f23ce7274181279019fedf7e016b25b` | `main` at `e797f6e` (2026-11-26; REQ-r11 TCB hardening — one TCS, the classify scan-cost cap, validate-on-open, the SafeMath deny-lints; PR #29) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (`enclave/ceremony/`) | the project's signet T2 node 2026-11-25 23:21Z → 2026-12-01 16:06Z, retired (it carried F-2026-12-01-01 at the production level until the R12 migration; wallet `13c4a8da`, never funded) |
| `9a18d5a8e6f2fc1628bfe45543864592f6003a739ae67e75f515cefbc9ce47a5` | `main` at `9139e49` (2026-11-21; O01 + F02 — the frozen-chain policy-update rule and the owner-at-the-operation fix, PRs #3/#5) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (`enclave/ceremony/`) | the project's signet T2 node 2026-11-21 17:11Z → 2026-11-25 23:21Z, retired (0 sat, never funded; superseded by the R11 build); was: since 2026-11-21 17:11Z (`deploy/README.md`) |
| `2ae884224a57301b09afef86aa158a374cf6383e708799fbe2ff4415ee981e96` | `main` at `fae6a84` (2026-11-21; the F-2026-11-20-01 fix, PR #2) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (`enclave/ceremony/`) | the project's signet T2 node 2026-11-21 13:03Z → 17:11Z, retired (it carried the O01 liveness trap and F-2026-11-21-01, both LOW, labelled); was: since 2026-11-21 (`deploy/README.md`) |
| `2073c234229af3986b9b5a8cd3abc844d1e808a97db14ffb46846a13257410cc` | `main` at `4dd6285` (2026-11-19) | the ceremony key, `MRSIGNER 56b25ccb4c1e446df1be4b308cd305b2d43e3f44745c10118bd7bad7bb2c0d41` (`enclave/ceremony/`) | the project's signet T2 node 2026-11-19 → 2026-11-21, retired (it carried fuzz finding F-2026-11-20-01; `fuzz/findings/mandate_compare/FINDING.md`); was: since 2026-11-19 (Azure DCsv3, DCAP-attested) |

Agreement on record for `cd19586d…`: the dev's three builds on the project's box, each with `NO_CACHE=1` (2026-12-02 22:47–23:49Z) — the synced (rsync) tree, a fresh `git clone` of `2a4a875` and the ceremony gendata — `compare-builds.sh` REPRODUCIBLE, `enclave.so` byte-identical (sha256 `a8c49f32aad59a44a8e1d58a0c38fc295f52230600cb3fc1f958b91a2429cb47`), every gate passed, lfence 39015; the auditor's build on an unrelated x86-64 machine with a throwaway dev key from a fresh clone of the public `2a4a875` (root tree `f8447416…`, `NO_CACHE=1`, 2026-12-02 23:56 → 00:05Z; `MRENCLAVE:` line and the raw `sigstruct.dump` `enclave_hash` both `cd19586d…`, `enclave.so` byte-identical, `DisableDebug = 1`, one TCS, lfence 39015, `SOURCE_DATE_EPOCH 1700000000`) — **MATCH, the deploy-content gate cleared** 2026-12-03; and the ceremony build (the owner's signature 2026-12-03 ~10:59Z, catsig 11:00Z on the gendata's own image, gates 1–4/6/7/8, gate 7 `MRSIGNER 56b25ccb…`). Two further builds of the same source with the follow-up recipe of PR #35 (the bootstrap packages re-pinned to the snapshot) — the auditor's and the box's — gave the same `enclave.so`: six builds, two recipes, two machines, one measurement. The only difference between any two `MANIFEST`s was the live-archive openssl/ca-certificates line set that PR #35 removed (the caveat below).

Agreement on record for `b6cf8d05…`: the dev's three builds on the project's box, each with `NO_CACHE=1` (2026-12-05 22:35–23:00Z) — the synced (rsync) tree, a fresh `git clone` of `ed8f584` and the ceremony gendata (its 256-byte signing material carries the measurement) — `compare-builds.sh` REPRODUCIBLE, `enclave.so` byte-identical (sha256 `0b684991d3ba0a0fe3f2e3c7d79032c9ab3275d611403edef5c62be9942bf472`), every gate passed, lfence 39308; the auditor's build from a fresh clone of the public `ed8f584` with a signing key generated for it, its own image tag, `NO_CACHE=1` (2026-12-06; the `enclave_hash` read from its own `sigstruct.dump`, `enclave.so` byte-identical, gates 1–4, 6 and 8 passed, `DisableDebug = 1`) — **MATCH** 2026-12-06. **Where the two sets of builds ran (checked 2026-12-06, see the topology note below):** the dev's three on the project's build box, the auditor's on the owner's laptop — another machine and another Docker daemon. An earlier agreement of three builds on `d07a6e13…` (`main` at `a2efbef`, R14 + R15 without R16) was superseded before any signature and is not a build on record.

Agreement on record for `4f372203…`: the dev's three builds on the project's box, each with `NO_CACHE=1` (2026-12-06 18:57–19:15Z) — the synced (rsync) tree, a fresh `git clone` of `a9cd7f2` and the ceremony gendata (its 256-byte signing material carries the measurement) — `compare-builds.sh` REPRODUCIBLE, `enclave.so` byte-identical (sha256 `eede865e1190b98cc78b982ef0d8ec9d18f6ca061a0b22add03e587f2dc3f800`), every gate passed, lfence 39359; the auditor's build from a fresh `git archive` of `a9cd7f2` in an empty directory, `NO_CACHE=1`, a dev key (2026-12-06; `MRENCLAVE` and the `enclave.so` sha256 both equal, gates 1–4, 6 and 8 passed, `DisableDebug = 1`, one TCS, lfence 39359, the same MANIFEST: base image digest, package snapshot `20261201T000000Z`, `rustc 1.92.0`, SGX 2.28.100.1 / DCAP 1.25.100.1) — **MATCH** 2026-12-06. This is the first agreement under the recipe that checks the Rust installer and Intel's repository key by sha256 (PR #52). Where the two sets of builds ran: as in the topology note below. Not yet done for this measurement: the ceremony signature and any deployment.

Agreement on record for `21c11dca…`: the dev's three builds on the project's box, each with `NO_CACHE=1` (2027-01-01 15:44–16:02Z) — the synced tree, a fresh `git clone` of `68017c3` and the ceremony gendata — `compare-builds.sh` REPRODUCIBLE, `enclave.so` sha256 `731071a7beb79d540066176bfc68bbfb03c2457035fcc602d13d864a4f17d5df`, every gate passed, lfence 40559; and the `enclave-measure` workflow on a GitHub-hosted runner, on `68017c3` itself (run `52845836462`, 2026-12-30): the same `MRENCLAVE` and the same `enclave.so` sha256. The auditor and the co-author each downloaded that run's artifact and read the value themselves (`docs/audit/RESP-r23-deploy-2027-01-01.md`). The auditor did not build it himself.

Agreement on record for `c5329419…`: the dev's three builds on the project's box, each with `NO_CACHE=1` (2026-12-27 15:25–15:44Z) — the synced tree, a fresh `git clone` of `29113da` and the ceremony gendata — `compare-builds.sh` REPRODUCIBLE, `enclave.so` byte-identical (sha256 `91ec9d2f05c46b030a942c5b52c2005d848b3c29b60dda40768ad3f4b7fff1f5`), every gate passed, lfence 40509; and the `enclave-measure` workflow on a GitHub-hosted runner, which printed the same `MRENCLAVE` on `main` at `939fb56` (2026-12-26; `git diff 939fb56 29113da -- core enclave docker` is empty). The auditor did not build it himself (`docs/audit/RESP-r20-deploy-2026-12-27.md`).

Agreement on record for `7aab5535…`: the dev's three builds on the project's box, each with `NO_CACHE=1` (2026-12-12) — the synced tree, a fresh `git clone` of `fcdd5be` and the ceremony gendata — `compare-builds.sh` REPRODUCIBLE, `enclave.so` byte-identical (sha256 `7b65cc0257f904fc4d82007eefc5bdbbf387147d22672d726800a6904aa41414`), every gate passed, lfence 39596; and **a build on a GitHub-hosted runner** by the `enclave-measure` workflow (`.github/workflows/enclave-measure.yml`; run `49525593399`, 2026-12-15 11:06Z): a fresh `git archive`, `NO_CACHE=1`, a signing key made in the job, the same `MRENCLAVE`, the same `enclave.so` sha256, every gate passed, lfence 39596. The run measured commit `5555873`, which differs from `fcdd5be` by the workflow file alone: the git trees of the four directories the build reads are the same (`core` `91559e23e75796382ee32d63818b8b44ea77394c`, `enclave` `586906473aa9fd356fbb388d7822f6ee0b6804ae`, `host` `4486cb9c03fba8c74a87b02fb157cf1fe5b9301e`, `docker` `8273dc8a65a692b0014ed4533052ed73d7aa80c4`); the auditor read the run's log and confirmed it — **MATCH** 2026-12-15 (`docs/audit/RESP-r18-deploy-2026-12-15.md` §1). This time the second machine is not the auditor's: he had no machine to build on in this cycle, and the runner is a machine neither he nor the dev controls. The workflow stays: it measures every change under `core/`, `enclave/`, `host/` and `docker/`, and any commit on demand.

**Topology note for every agreement on this page (2026-12-06; the auditor asked that the record not overstate).** "The auditor's build on an unrelated machine" means, in each paragraph that says so and in the one above: the owner's laptop, where the auditor's session runs — a physical machine and a Docker daemon other than the project's build box, where every build of the dev runs (over SSH). So the two sets of builds do not share a build host, and a compromise of the build box alone would show as a mismatch. What they do share: the dev's session runs on that same laptop under the same user account, so the laptop is separate from the build box but not from the dev's reach; and both builds fetch the same pinned base image and the same package snapshot, so a fault upstream of the recipe is common to both. A rebuild by a party with a machine of their own is what would add to this; none is on record.

Agreement on record for `d97d41a8…`: the dev's build from the synced (rsync) tree, the dev's build from a fresh `git clone` of `9dce8c7` (`compare-builds.sh` REPRODUCIBLE, `enclave.so` byte-identical, every gate passed, 2026-12-01 15:44–15:48Z), and the auditor's build on an unrelated x86-64 machine with a throwaway dev key from a fresh clone of the public `9dce8c7` (root tree `38d11f9c…`; the image rebuilt from the pinned Dockerfile; `MRENCLAVE:` line and the raw `sigstruct.dump` `enclave_hash` both `d97d41a8…`; `DisableDebug = 1`, one TCS, lfence 38991 against R11's 38879, `SOURCE_DATE_EPOCH 1700000000`) — **MATCH, the deploy-content gate cleared** 2026-12-01 — and the ceremony build (the owner's signature, catsig 2026-12-01 ~16:00Z, gates 1–4/6/7/8 passed, gate 7 `MRSIGNER 56b25ccb…`, lfence 38991) — all four `d97d41a8…`, `enclave.so` byte-identical across the dev's three.

Independent agreement on record for `a4388862…`: the dev's build from the synced (rsync) tree, the dev's build from a fresh `git clone` of `e797f6e`, the ceremony build (catsig, gate 7 MRSIGNER `56b25ccb…`), and the auditor's build on an unrelated machine with a throwaway dev key — all `a4388862344d70851343f5b0828815d30f23ce7274181279019fedf7e016b25b` with `DisableDebug = 1`, one TCS (TCSNum 1 / TCSPolicy 1, gate 8) and LVI `lfence` 38879.

Independent agreement on record for `9a18d5a8…`: the dev's build from the synced tree, the dev's build from a fresh
`git clone` of `9139e49`, the ceremony build, and the auditor's build on an unrelated machine with a throwaway key —
all `9a18d5a8…` with `DisableDebug = 1`, lfence 38803 (`deploy/README.md`, the second 2026-11-21 migration row). For
`2ae88422…`: the same four, `enclave.so` byte-identical across them (the first 2026-11-21 row). For `2073c234…`: the synced tree, a clean `git archive` of
`4dd6285`, the ceremony build and the auditor's build (`docs/audit/RESP-r9a-anchor-live-counter-impl-2026-11-19.md`,
addendum 2). Earlier measurements and the commits they came from are in the `docs/audit/` round files.

The recipe below uses the current commit; substitute the commit of the row you are verifying.

## What you need

- an x86-64 Linux machine with Docker (BuildKit enabled), about 10 GB of disk and network access
  for the image build (Intel's apt repository and SDK installer, static.rust-lang.org, crates.io). **No SGX
  hardware is needed**: compiling, signing and measuring are offline operations of Intel's `sgx_sign`.
- a fresh clone of this repository at the commit you want to verify (build from a fresh clone:
  the Docker context is the repository root, and a working tree full of `target/` directories only
  slows the build).

## Build

```bash
git clone https://github.com/postcryptum-research/tee-signer.git && cd tee-signer
git checkout 68017c3                      # the commit of the measurement you are verifying (21c11dca…)
SIGN=dev ENCLAVE_KEY=$PWD/out/dev-key.pem OUT=$PWD/out/build-1 docker/build-enclave.sh
```

**A commit from before #98 (merged 2026-12-19) needs one more line** before the build, `git checkout c61f185 -- docker/Dockerfile.enclave-build`. Its recipe checks the file with Intel's repository key
against a recorded sha256. On 2026-12-18 Intel added a second key to that file, the hash no longer matches, and the
build stops at that check. The recipe on `main` since then pins the key itself, by its fingerprint, and under
`docker/` the two commits differ in that step of that one file. Checked by a build, not by reading: a fresh clone at
`fcdd5be` with the recipe file of `c61f185` gave `7aab5535e4b64ff74d03f2e88dd0119e9e575a1ac947aedc8070d364ad2363a9`
on the project's build box on 2026-12-27 (one build; the layers before the key step came from the builder's cache,
the key step and everything after it ran). For `29113da`, `main` and any later commit that line is not needed.

What happens:

1. `docker build -f docker/Dockerfile.enclave-build` creates the pinned build image: Ubuntu 22.04 **by digest**
   (`ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb`), the Ubuntu archive read from
   the `snapshot.ubuntu.com` instant `20261201T000000Z` (so `gcc`, `binutils` and `libc` are the same on every rebuild),
   the SGX SDK installer checked against its recorded sha256 — R13, L-02 of the 2026-12-02 re-audit; before it the base
   was `ubuntu:22.04` by tag — the Intel SGX SDK and PSW packages at `2.28.100.1` / DCAP `1.25.100.1` from Intel's repository, whose signing key is
   pinned by its fingerprint (`1504 34D1 488B F803 08B6 9398 E5C7 F0FA 1C6C 6C3C`): only that key is exported into
   apt's keyring, and a served file without it fails the build (before #98 the file was checked against a
   recorded sha256), Rust `1.92.0` as the standalone installer of that release
   checked against its recorded sha256 (before the re-audit of 2026-12-06 it was installed by the `rustup` script fetched
   at build time, pinned by version only). **The repository key expires on 2027-03-20.** After that date apt refuses
   the repository under this key, and if Intel signs the repository with another key before then, apt refuses it
   under the pinned one: either way the recipe then changes (the new key's fingerprint), and the build comparison
   shows that the measurement does not move with it. Intel's repository is not a dated snapshot as the Ubuntu archive is, so a
   rebuild of a published measurement after that date needs the recipe of that day, not this one. Then the crate
   closure fetched once with `--locked` so the build itself runs offline, `SOURCE_DATE_EPOCH` fixed.
   The image compiles the unsigned `enclave.so` and the daemon.
2. A container signs the enclave with the key at `ENCLAVE_KEY` (generated on the spot if the file
   does not exist — a dev key, labeled as such; it never matters for the measurement) and runs every
   build gate (`docs/ENCLAVE.md` §7): no `cpuid` outside the pinned SDK baseline, no test symbols,
   `--locked` build without `--allow-multiple-definition` or `TEXTREL`, `DisableDebug=1`, the LVI
   `lfence` count above its floor.
3. The outputs land in `OUT`: `enclave.signed.so`, `enclave.so`, `sigstruct.dump`, `MANIFEST`
   (toolchain and package versions), `lfence-count.txt`, `cpuid-sites.txt`, `build.log`.

The last lines of the run are the verdict:

```
build+gates: OK
MRENCLAVE: 21c11dca98c2c47cf974fce5df2bb9546207647cb85b0aecb8b4982da2afe068
outputs: /…/out/build-1
```

`build+gates: FAILED` means a gate refused the build — read `build.log`; a reproduction of that is a
report in itself.

For a measurement that is to be **published** (a ceremony build, an agreement build) run with `NO_CACHE=1` in front
(`NO_CACHE=1 SIGN=… docker/build-enclave.sh` → `docker build --no-cache`): a cached layer is an old layer, and the
recipe's pins are only as good as the layer that applied them. The project's own agreement builds are made that way
from R13 on; a verifier's first build has no cache to worry about.

## Compare

Against the published value: the `MRENCLAVE:` line must equal the table above for the commit you
checked out. Against a second build (yours again, or someone else's `OUT` directory):

```bash
SIGN=dev ENCLAVE_KEY=$PWD/out/dev-key.pem OUT=$PWD/out/build-2 docker/build-enclave.sh
docker/compare-builds.sh out/build-1 out/build-2
```

`compare-builds.sh` is the project's gate 5: it compares `MRENCLAVE`, `ATTRIBUTES` and mask,
`MISCSELECT` and mask, `ISVPRODID` and `ISVSVN` from the two `sigstruct.dump`s and reports
`REPRODUCIBLE` or the diff. It deliberately does **not** compare the signing date, the signer's
modulus (`MRSIGNER`) or the signature — those differ between your dev key and the ceremony key by
design. `enclave.so byte-identical` is the usual outcome as well, but only the SIGSTRUCT fields are
the claim.

## Verify a running node against the measurement

A build on your machine proves what the source measures to. Whether a **node** runs that enclave is
a separate question, answered by DCAP attestation: the owner's `owner-cli` asks the node for a quote
over a fresh nonce and verifies seven things — the certificate chain to the pinned Intel SGX Root CA,
`ATTRIBUTES.DEBUG = 0`, the expected `MRENCLAVE`, the pinned `MRSIGNER`, the identity card signed by
the enclave's identity key, `report_data` bound to the nonce and the card, and the TCB status against
the recorded exceptions (`owner-cli init --expect-mrenclave …` at wallet creation, `owner-cli attest`
afterwards; `docs/FAQ.md`, "verify the enclave"). The verifier refuses a debug enclave, a wrong
measurement, a wrong signer and an unbound quote — those refusals are part of the test suite.

## What the measurement covers, and what it does not

- **Covers:** every page of the enclave image (code and initial data of `rcore` + `signer-core` +
  the SDK trusted runtime) and the launch configuration (`Enclave.config.xml`: heap, stack, TCS
  number, `DisableDebug`, ProdID, SVN, `MiscSelect`). A one-byte source change in the enclave, a
  dependency bump in `enclave/rcore/Cargo.lock`, or a different toolchain changes it. So does a
  **line shift** in a file whose panic locations the binary embeds — checked on the deployed build
  2026-11-19: `core/src/{classify,headers,judge,sign}.rs` and `rcore/src/session.rs` appear as
  `file:line` data in `enclave.so`, which is why even a comment or license header added to those
  files is a new measurement (and why such headers are batched into the next ceremony build).
- **Does not cover:** the signer (`MRSIGNER` is a separate field), the signing date, the host daemon
  `signerd`, the owner tool, the BTCPay plugin, this documentation. A host-side change ships without a
  new measurement; an enclave change cannot.

## The sidecar image around the enclave (host code, not measured)

The T2 node receives the enclave inside a container image, `tee-signer/signerd:t2`
(`btcpay/docker/Dockerfile.signerd-t2`, assembled by `btcpay/docker/build-signerd-image-t2.sh <build output>`). The image
is host code: nothing in it is covered by the measurement, and the owner's quote check does not depend on it. It is still
what holds the daemon's bearer token and talks to the TPM, so its content is pinned and listed:

- **Pinned since 2026-12-06:** the base `ubuntu:22.04` by digest and every Ubuntu package from the same dated snapshot
  as the enclave build image; the nine Intel runtime packages by version from Intel's repository (it has no snapshot;
  apt checks each package against Intel's signed index). The four files of ours come from the build output.
- **The claim:** `btcpay/docker/image-files.sh <image>` prints one line per file (sha256, mode, owner, path), and two
  builds of the same build output agree on that whole list. On record (2026-12-06, `ab044b0`): three `NO_CACHE=1` builds
  on the project's box, 4264 lines each, the lists identical (sha256 of the list `78866651…498afb`); and the auditor's
  build on another machine and Docker daemon (the topology note above) from his own build output — `signerd` and
  `dcap-quote-helper` byte-identical to the box's; `enclave.signed.so` differs by the signing key (another MRSIGNER),
  and `MANIFEST` only in its final `image: sha256:…` line, the enclave-build image's local id (layer metadata). With
  those two lines left out the two machines' lists are identical: 4262 lines, sha256
  `c3232abc3a8ff7b254d9a10edb7b59a2667b76ba2b3be582fb0015ee7f8eb3ee` on both — the base OS, the daemon and the quote
  helper are the same bytes on both machines. The Docker image id is not a claim (layer metadata differs between builds
  and machines). The build script writes the list next to the tarball (`signerd-t2-image.files.sha256`).
- **On the node since 2027-01-01:** the image `35e3bab4c10d`, with `21c11dca…` (tarball sha256
  `b8229f83f246d078d775a2470a242fec8ea967b92b96e27ad7531ceadd9be49d`). Against the image before it, its per-file list differs in three files: `signerd`, `enclave.signed.so` and `MANIFEST`.
- **On the node 2026-12-27 → 2027-01-01:** the image loaded on 2026-12-27 (`71875e589293`, with `c5329419…`; tarball sha256
  `f5baf4db4e420c2d7d8f2aae83a4e4f2f395442ce3c057bcbd7daf27d257c440`). Against the image before it, its per-file list differs in four files: `signerd`, `enclave.signed.so`, `MANIFEST` and apt's keyring for Intel's repository, which now holds the one pinned key (`docs/audit/REQ-r20-deploy-2026-12-27.md` §2).
- **On the node 2026-12-15 → 2026-12-27:** the image `64f3721df0ad`, with `7aab5535…` (tarball sha256
  `68a48b5b69516d52e864f426f08fb2b9b8ed0e1830fa6604cc14cd69e6ef7d9e`), a pinned one, built by this recipe. Its
  per-file list differs from the `v0.1.0` image's in four files, each explained to the auditor (`signerd`,
  `dcap-quote-helper`, `enclave.signed.so`, `MANIFEST`; `docs/audit/RESP-r18-deploy-2026-12-15.md` §2). The image
  before it (`fe0d81878b21`, 2026-12-05, with `b6cf8d05…`) was built before the pin.
- **Limits:** every build on record ran on one day; that the list stays the same on a later day rests on the pins
  and is checked the next time the image is built. Both machines fetch the same pinned base image and snapshot, so a
  fault upstream of the recipe is common to both. Intel's repository could in principle replace a package under the
  same version; apt would accept it if Intel signed it.

## Caveats, stated

- The base image is pinned by digest and the Ubuntu archive by a snapshot instant since R13 (2026-12-02, L-02 of the
  re-audit); the measurements above were built under `ubuntu:22.04` by tag, and the agreement on record for each holds
  for it as measured. The snapshot service is Canonical's: if it is unavailable the image build **fails** rather than
  falling back to the live archive (the CA bundle alone is installed from the live archive first — the snapshot service
  is https-only — and decides no byte of the enclave). **On the builds on record up to `cd19586d…`** that bootstrap left
  `ca-certificates`, `openssl` and `libssl3` at the live archive's versions of the build day, so two verifiers can see
  different versions of those three in their `MANIFEST`s and a different image digest — observed 2026-12-02/03:
  `openssl 3.0.2-0ubuntu1.30` on the project's box, `.31` on the auditor's machine, `enclave.so` byte-identical. That is
  **not** a build difference: the claim is `MRENCLAVE` and the SIGSTRUCT fields (`compare-builds.sh`) and, in practice,
  `enclave.so`; compare those. From the recipe after `2a4a875` (the L-02 follow-up of 2026-12-03) the three are re-pinned
  to the snapshot — an apt origin pin above priority 1000 and one allowed downgrade right after the switch — so every
  package in the image is the snapshot's whatever the day, and the `MANIFEST` lists them (the auditor's rebuild of
  `2a4a875` with the new recipe, 2026-12-03: `enclave.so` and `MRENCLAVE` unchanged, the `MANIFEST` differing from the
  old recipe's in those three lines only). The Docker image digest itself is **not** a claim: layer metadata differs
  between machines even for identical content; compare the `MANIFEST`, then the measurement. The `MANIFEST` names the base digest, the
  snapshot instant, the installer's sha256 and the versions of `gcc`, `binutils`, `libc6`, `make`, `openssl`, `libssl3`
  and `ca-certificates`.
- Intel's apt repository and SDK installer are fetched by version at image-build time, the installer checked against
  its recorded sha256. If Intel removes or re-publishes a version, the build **fails** (nothing is silently substituted); the pinned versions are in
  `docker/Dockerfile.enclave-build` and in every `MANIFEST`.
- The crate closure is pinned by the lockfiles and fetched with `--locked`; a yanked crate also fails
  the build rather than changing it.
