# Releases

The owner's decision of 2026-12-06 (the first release is `v0.1.0`; no binary is attached to a release; the two
numbers below — about six weeks, three days — are taken over as they stand). The rules are the ones agreed for the sibling project agent-keys (its issue
#340), taken over with this project's own parts named. Each rule says what it saves.

## The rule in one line

**A release and a full audit are one event.** A release tag is the commit a full audit read, plus the fixes of its
findings, re-read by the auditing side. No release exists that no full audit read, and there is one criterion to
agree on, not two.

## Versions and tags

- **One release version for the repository** (`vX.Y.Z`). The four product crates (`signer-core`, `rcore`,
  `signerd`, `owner-cli`) and the BTCPay plugin take it at the release. What is rebuilt far more often than a
  release is made keeps its own identity and is listed in the release's table: the enclave's **MRENCLAVE**, the
  state version, the mandate version, the BTCPay Server version the plugin is built against.
- **Tags.** `vX.Y.Z` is the release. From the first release on, the commit a full audit reads is tagged
  `vX.Y.Z-pre-internal-audit` (an audit by the project's own auditing side) or `vX.Y.Z-pre-external-audit` /
  `vX.Y.Z-post-external-audit` (an audit by an outside party). Before the first release an audit names its commit
  and nothing is tagged.
- **The tag is in the pull request, and CI places it** (the owner's rule, 2026-12-07). A pull request declares a
  tag by adding `releases/<tag>.md` — for a release, its notes. It is agreed like any other pull request; on its
  merge to `main` the `release` workflow places the annotated tag on the merge commit and, for a release, publishes
  the notes. Nobody tags by hand, so there is no question of who does. `scripts/release-tag.sh` is the whole rule
  (one new tag per merge; a release's crates and plugin at its version); the pull request's CI runs it as a check
  and shows the tag that merging would place. *Saves:* a tag nobody reviewed.
- **A tag is never moved.** The workflow does not touch a tag that exists, and tags are never deleted or
  re-pointed: a mistake gets a new version. *Saves:* "the commit a full audit read" silently meaning another commit.
- **By event, no calendar.** A release follows a closed full audit and nothing else. *Saves:* releases that are noise.
- **The changelog is gathered at release time** from the merged pull requests, with a short hand-written head for a
  user. No file that every pull request edits. *Saves:* merge conflicts in a shared file.

## What a release is

A tag, and release notes (`releases/vX.Y.Z.md`, in the pull request that declares the tag) that hold:

1. the head for a user: what changed for someone running a store, and what they must do (a new measurement means a
   new build, a ceremony and a new wallet — `docs/FAQ.md`);
2. the table: version, commit, MRENCLAVE and the `enclave.so` sha256 of the agreement builds
   (`docs/REPRODUCIBLE-BUILD.md`), the state and mandate versions, the BTCPay Server version, the toolchain, and
   the recipe's inputs from outside the tag, copied from the build's `MANIFEST`: the base image digest, the Ubuntu
   snapshot instant, the sha256 of the SGX SDK installer, of the Rust installer and of Intel's repository key with
   the key's expiry. A rebuild has a shelf life where an input is not an archive (Intel's repository is not); the
   list shows which input moved when a later rebuild differs;
3. which full audit read it: the commit, the date, the count of findings by severity, the issue that tracked the
   fixes, and every finding that was accepted rather than fixed, with its reason;
4. what the release does **not** claim: the tier each claim holds in (T0/T1/T2), the networks it has run on, and —
   until an outside party has audited it — that the audit was the project's own;
5. the merged pull requests since the last release.

No binary is attached: the enclave is rebuilt from the tag and compared by measurement, which is the claim.

## Full audits

The partial reading — a REQ, a pull request, a question to the auditor (`docs/audit/PROTOCOL.md`) — is part of
every change and goes on between full audits regardless. A **full audit** reads the whole product code at one commit.

- **The product code** is `core/`, `enclave/`, `host/`, `owner/`, the BTCPay plugin and the build recipe
  (`docker/`, the enclave `Makefile`). `fuzz/`, `docs/studies/`, the lab and the scripts of the test deployments
  are in the tree, outside what a release claims, and outside a full audit; what moves from them into the product
  is read when it moves and by the next full audit. *Saves:* auditing code that may be thrown away, and "audited"
  keeps meaning the product.
- **What starts one:** once per generation of the enclave — after a new measurement has been deployed and run live,
  and before the next round of changes to `core/` or `enclave/` begins; where no new measurement comes, no later
  than about six weeks of changes to the product code. Whichever comes first. The measurement a fix cycle
  produces belongs to the generation that was audited: deploying a release does not start a full audit; the next
  design round that changes `core/` or `enclave/` does, or the six weeks. *Saves:* the pile — an audit never
  reads more than one generation, and it reads code that has already run.
- **While it runs:** `main` goes on, but the product code is not touched until the report is in. Documents, tests,
  fuzzing and tools outside those paths continue. The bound is three days: if the report is not in by then, the
  paths open again and the audit re-reads what moved. *Saves:* re-reading pull requests at their heads.
- **What a finding blocks:** a High or a Medium blocks everything in the product code but its own fix. A Low or a
  note does not. *Saves:* deciding it by hand each time.
- **The fix cycle:** until the tag, `main` takes only the fixes of the audit's findings, each with its reproducer
  committed before the fix. `core/` and `enclave/` fixes go through one REQ for the round. The auditor re-reads
  the fixes and nothing else; his approval on the pull request is the implementation pass. A second full audit of
  the fixes is not run. *Saves:* the recursion of audit, fix, audit.
- **When it is closed:** every finding is fixed or accepted with its reason written in the tracking issue, the
  fixes are re-read, the report is updated. The tag follows.

## The record

| Release | Commit | Full audit | Tracking issue | MRENCLAVE |
|---|---|---|---|---|
| `v0.1.0` (the first) | the commit the tag `v0.1.0` names: the merge of this record (#54) on top of `939b898`, the last fix (#53) | 2026-12-06, of `daf2ba4`: High 1, Medium 5, Low and notes | #49 | `4f3722033b6dc934bfa966e5ebd3cf62be6bae3c212f9ed698f1bc3ef26e6aef` (`enclave.so` sha256 `eede865e1190b98cc78b982ef0d8ec9d18f6ca061a0b22add03e587f2dc3f800`; built from `a9cd7f2`, agreement of 2026-12-06 in `docs/REPRODUCIBLE-BUILD.md`; not deployed yet) |

**Found after `v0.1.0`.** Issue #63 (a TPM-bound wallet: the counter binds the count, not the blob) is open in the tag `v0.1.0`. It is fixed on `main` by R18 (`docs/ENCLAVE.md §4d`) and is not yet in a release; the row of the release that carries the fix will say so.
