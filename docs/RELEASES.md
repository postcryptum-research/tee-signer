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
  One exception, once wallets hold real coins: an urgent fix between two full audits is released as the last release
  plus that fix alone ([`PRODUCTION.md`](PRODUCTION.md#what-a-fix-needs-before-it-is-released)).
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
  **One exception, named (2026-12-30, accepted by the auditor in `audit/RESP-r23-findings-2026-12-30-design.md`):**
  the fix round of REQ-r22 and REQ-r23 changes `core/` and `enclave/` before the full audit of the generation
  deployed on 2026-12-27 (issue #150). The reason is part A of REQ-r23 (issue #166): the owner's approval of a
  restart on a wallet without a TPM. It is a deferral and not a skip. Every part of the round has the auditor's pass
  on its design and on its code before it is deployed, the round's build is deployed, and the full audit then
  reads that generation, this round included.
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

| Release | Commit | Full audit | Tracking issue | MRENCLAVE | Withdrawn |
|---|---|---|---|---|---|
| `v0.1.0` (the first) | the commit the tag `v0.1.0` names: the merge of this record (#54) on top of `939b898`, the last fix (#53) | 2026-12-06, of `daf2ba4`: High 1, Medium 5, Low and notes | #49 | `4f3722033b6dc934bfa966e5ebd3cf62be6bae3c212f9ed698f1bc3ef26e6aef` (`enclave.so` sha256 `eede865e1190b98cc78b982ef0d8ec9d18f6ca061a0b22add03e587f2dc3f800`; built from `a9cd7f2`, agreement of 2026-12-06 in `docs/REPRODUCIBLE-BUILD.md`; never deployed by the project) | 2026-12-30, every wallet: root on the server can spend beyond the policy, through #63 with the TPM counter and through #163, #166 and #171 without a TPM |

**Found after `v0.1.0`.** Issue #63 (a TPM-bound wallet: the counter binds the count, not the blob) is open in the tag `v0.1.0`. It is fixed on `main` by R18 (`docs/ENCLAVE.md §4d`) and is not yet in a release; the row of the release that carries the fix will say so. For a wallet without a TPM, #163, #166 and #171 are open in it as well; their fix is in no release yet. It is in the build the project's node runs since 2027-01-01 (`21c11dca…`), and not in the build of 2026-12-27. The build to use until the next release is the one the [`README`](../README.md#status) names, with a wallet born with the TPM's chain index.

**Builds that are not releases.** A build the project ran on its own node and has withdrawn stands here, so that the tool's list and this record name the same builds.

| Build | MRENCLAVE | Withdrawn |
|---|---|---|
| `main` at `29113da`, on the project's signet node 2026-12-27 → 2027-01-01 (`docs/REPRODUCIBLE-BUILD.md`) | `c5329419be872709e64a37f71b12134eec3170265b08fc5946733838f003dfe2` | 2027-01-01, wallets without the chain index: root on the server can spend beyond the policy, through #63 with the TPM counter alone and through #163, #166 and #171 without a TPM |

**The column "Withdrawn"** ([`PRODUCTION.md`](PRODUCTION.md), "The version a fix replaces"): the day, the wallets the entry is for (every wallet, or wallets without the chain index) and what is open in the build; "—" where a build is not withdrawn. `owner-cli` carries the same entries by measurement (`owner/owner-cli/src/withdrawn.rs`): `init` refuses such a build, `attest` and `monitor` name it. A test of `owner-cli` fails when the column and the tool's list differ.

## The names

| Registry | Name | What it is |
|---|---|---|
| crates.io | `tee-signer` | the trusted core (`core/`, named `signer-core` in this repository); its library is `tee_signer` |
| npm | `tee-signer` | a pointer only (`packaging/npm/`): it installs nothing and says where the real tool comes from |
| npm | `@tee-signer` | the scope for any npm package of ours; empty |
| PyPI | `tee-signer` | a pointer only (`packaging/pypi/`): importing from it raises `ImportError`; its command prints where the real tool comes from |

The crate `signer-core` on crates.io is not ours: that name was taken by an unrelated crate before this project
began, which is why the core is published under the project's name. The signer daemon (`signerd`), the owner's
tool (`owner-cli`) and the BTCPay plugin are not on any registry; they are built from this repository. Any other
package that offers tee-signer for download is not ours.

Held since 2026-12-12 (UTC): `tee-signer` `0.1.0` on crates.io, from the tag `v0.1.0`; the two pointers at `0.0.1`.
npm also lists `0.0.0-stage`, a placeholder its staged publishing made while `0.0.1` was in review: two files that
say so, nothing to run.
The crate's `0.1.0` is the core of that release, so issue #63 is open in it like in the tag (above).

## What the published crate differs in

The copy is made by `scripts/publish-crates.sh` from the tagged commit; the repository's manifest keeps
`publish = false`. It changes the name to `tee-signer` and the version to the release's; it adds the crate's page
(`packaging/crates/tee-signer/README.md`), the repository and the keywords; it leaves out the `hollow-test` feature,
which exists for the mutation suite only and whose code compiles out without it, and the integration tests with
their dev-dependencies, which stay here with their vectors. The manifest it publishes records the commit of the sources and the commit of the
page (`[package.metadata.source]`). CI runs the script's check on every pull request (it packages and builds the copy
of the commit under test, and uploads nothing), and `packaging/check.sh` checks that the pointers hold names and do
nothing.

## Publishing (the owner's steps)

1. **The crate.** A version can be yanked but never deleted, so the crate is published from a release's tag and
   from nothing else. Two ways:
   - **By the workflow `publish-crates`,** with no token stored anywhere (crates.io's "trusted publishing"): one
     owner starts it, `gh workflow run publish-crates.yml -f version=<number> -f commit=<the tagged commit> -f publish=true`,
     and the other approves it at the environment `crates-io`. Without `publish=true` it runs its check alone. It
     refuses unless the tag `v<number>` is on that commit and the release's notes are on `main`, and it publishes
     the tagged commit as that commit's own script packages it; crates.io gives the run a token for 30 minutes and
     for this crate only. The token is in the upload step alone, which builds nothing: the crate is packaged and
     verified in the step before it, without the token. Once, before its first use: the environment `crates-io`
     (required reviewers who cannot approve their own run, deployment limited to `main`, no bypass for
     administrators), and, in the crate's settings on crates.io under "Trusted Publishing", a GitHub entry with
     the owner `postcryptum-research`, the repository `tee-signer`, the workflow's file name `publish-crates.yml`
     and the environment `crates-io`. Both exist since 2026-12-12 (UTC; the entry is the owner's step). The
     workflow has not uploaded yet: only an upload asks crates.io for the token, so the next release is its first
     use, and a mismatch between the entry and the run stops it before anything is uploaded. A tag whose tree has
     no `scripts/publish-crates.sh` (`v0.1.0`) cannot go this way.
   - **By hand,** as `0.1.0` was: from a checkout with the tags, `VERSION=<number> scripts/publish-crates.sh`
     (the check: it packages and builds the copy, uploads nothing); then `cargo login`,
     `VERSION=<number> scripts/publish-crates.sh --publish --no-verify` (the check above built the same copy,
     so the run that holds the token builds nothing), and `cargo logout`.
   Then the crate is owned by a team of the organisation, not by one person:
   `cargo owner --add github:postcryptum-research:devs tee-signer`.
2. **npm.** The organisation `tee-signer` on npmjs.com (free for public packages). Then, logged in with two-factor
   authentication, in `packaging/npm/tee-signer/`: `npm publish --access public`.
3. **PyPI.** Logged in with two-factor authentication, in `packaging/pypi/tee-signer/`: `uv build`, then
   `uv publish`. Then a second owner is added to the project.
