# From a finding to a fix, once wallets hold real coins

tee-signer runs on a Bitcoin test network and has had no outside audit ([`README.md`](../README.md#status)).
This page says how the project will answer a finding once wallets hold real coins: from the report until the
coins of every owner are safe. It is written before that day, so that the rules exist when they are needed.
Read it again at every release and after every incident.

On the test network it is simpler. No real coins are at stake, so the maintainers' own findings are public
issues from the first day.

The project's owner decided these rules on 2026-12-30
([#160](https://github.com/postcryptum-research/tee-signer/pull/160)). Where a rule is older, the text links to
the document that holds it. What is still **open** says so and carries a proposal, and the maintainers settle it
before the first wallet holds real coins. The list at the end gathers what is left to do.

"Owner" on this page is the person who holds a wallet's owner key. "Maintainers" are the people who run this
project.

## What the project can and cannot do

The maintainers cannot stop, change or reach anybody's wallet. The enclave obeys the keys that were installed at
`init`, and nothing can be pushed to it. A fix reaches a wallet only when its owner acts:

| Where the fault is | How the fix arrives | What the owner does |
|---|---|---|
| inside the enclave (`core/`, `enclave/`) | a new build with a new measurement, which cannot open the state of the old one | creates a new wallet in the new build and moves the coins ([`FAQ.md`](FAQ.md#how-do-i-move-to-a-new-enclave-build-a-new-mrenclave)) |
| outside it (`signerd`, `owner-cli`, the BTCPay plugin) | a new version of that program | updates the program. An update of `signerd` restarts the enclave, so a wallet without a TPM waits for the owner's approval |

A fault inside the enclave is therefore the expensive case. The same path serves an advisory from Intel, or a
flaw in a library that the enclave contains.

## The levers

| Lever | Who pulls it | What it does | Its limit | Exists |
|---|---|---|---|---|
| Freeze | whoever holds the daemon's token, the `monitor` included. It needs no signature | no payment is signed until the owner lifts it | does not hold against a stolen owner key, which can lift it. Root on the server can keep it from the enclave | yes |
| Lower the caps, down to zero | the owner | applies at once | refused while another policy change is waiting, so `cancel` comes first. Root can keep it from the enclave | yes: `policy-sign` |
| Cancel | the owner key or the recovery key | drops a waiting policy change and a waiting new owner key | only until the waiting time is over | yes: `cancel` |
| Replace the owner key | the recovery key | a new owner key at once, and everything that was waiting is dropped | a thief who is also root can keep it from the enclave, or undo it with an old copy of the state (#122) | yes: `recover` |
| Move the coins with the signer | the owner, through BTCPay | a payment to a trusted address | the caps, so a large balance takes several windows | yes |
| Move the coins without the signer | the owner, with the recovery key and `wallet.json` | restores the seed on another machine and sends every coin to a new wallet | the recovery key leaves its safe place, and the old seed is used up | yes, but the move is not rehearsed yet |
| A release with the fix | the maintainers | gives owners a build or a program they can check | as fast as each owner acts | yes: [`RELEASES.md`](RELEASES.md) |
| A list of withdrawn builds in `owner-cli` | the maintainers | the tool refuses or names a build that should not be used any more | reaches only those who update the tool | yes: `init` refuses, `attest` and `monitor` name it (`WITHDRAWN_BUILD`); every message says the date of the list the tool carries |

Which lever helps depends on the fault. A freeze and a cap are rules that the enclave applies. If the finding is
that the enclave does not apply its rules, only moving the coins helps.

## Severity and time

The full audits already use High, Medium, Low and notes ([`RELEASES.md`](RELEASES.md)). This page adds one level
above them, and a time for each:

| Level | What it means | First answer | Owners are told what to do | The fix is released |
|---|---|---|---|---|
| Critical | coins can leave beyond the policy, or the seed can leave the enclave, without the owner key and without the recovery key | 24 hours | within 24 hours of confirming it | as soon as its review allows |
| High | the same under conditions that an owner can plausibly meet, or a tool shows the owner something other than what is signed | 3 days | within 3 days of confirming it | the next release |
| Medium | a protection is missing, and using that needs an unusual set-up | 5 business days | with the release | a planned release |
| Low, note | no loss follows | 5 business days | not needed | with other work |

These times begin with the first wallet that holds real coins. Until then there is one time for every report: the
maintainers aim to acknowledge it within 5 business days ([`SECURITY.md`](../SECURITY.md)).

The maintainers set the level together. While they disagree, the higher one holds.

## Telling owners

What exists:

- **Private reports.** Anybody can report a fault through the repository's private channel
  ([`SECURITY.md`](../SECURITY.md)).
- **Release notes.** They say what changed and what an owner must do ([`RELEASES.md`](RELEASES.md), "What a
  release is").
- **The measurement.** `owner-cli attest` refuses a build other than the one the owner expects. It does not know
  whether that build is still recommended.

**How an owner is reached.** The project has no list of owners and no contact for a wallet. So every notice is
published as a security advisory of the repository and in the release notes, and the README tells owners how to
follow both.

## What a fix needs before it is released

Already in force:

- a change inside the enclave has an accepted design before its code, and the auditor's pass before its merge
  ([`CLAUDE.md`](../CLAUDE.md) rule 1, [`audit/PROTOCOL.md`](audit/PROTOCOL.md))
- a test that shows the fault is committed before the fix ([`RELEASES.md`](RELEASES.md)), and every new check
  comes with the cases it must refuse ([`CLAUDE.md`](../CLAUDE.md) rule 5)
- a new build is published with its measurement and with the builds that agreed on it
  ([`REPRODUCIBLE-BUILD.md`](REPRODUCIBLE-BUILD.md))
- a release follows a closed full audit and nothing else ([`RELEASES.md`](RELEASES.md)).

**An urgent fix between two full audits.** This is the one exception to the last rule. An urgent fix is released as
the last release plus that fix alone, with the next patch number. The auditing side reads the fix, and the next
full audit reads it again.

**Who reads a fix.** The project's own auditor reads every fix. An outside auditor reads it as well when that is
needed and the fix falls within an audit cycle. An outside audit of every fix is not required.

**Where an urgent fix is prepared.** This repository is public, with its design requests, its tests and its audit
letters. A fix that is pushed here shows the fault to everybody on the same day. So the fix of a Critical or High
finding is written in the private fork that GitHub gives each advisory. The checks of `ci.yml` are run by hand,
because
["integrations, including CI, cannot access temporary private forks"](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/collaborating-in-a-temporary-private-fork-to-resolve-a-repository-security-vulnerability).
The fix, its design and its tests become public together with the release.

## The version a fix replaces

An old build runs for as long as its owner leaves a wallet in it. Nobody else can switch it off. What is open in
the release `v0.1.0` can be read only in documents today, for instance #63 in [`RELEASES.md`](RELEASES.md). No tool
says it.

**How a build is withdrawn.** The record in [`RELEASES.md`](RELEASES.md) has a column "Withdrawn" with the date,
the wallets it is for and the reason, and `owner-cli` carries the same list by measurement
(`owner/owner-cli/src/withdrawn.rs`; a test holds the two equal). `init` refuses a withdrawn build, `attest` and
`monitor` name it at every run. A build that was replaced for another reason than a finding is not on the list.
The first entry is the release `v0.1.0`.

**Which wallets an entry is for.** A finding can concern only some wallets, for instance those without a TPM. The
entry says so: it is for every wallet, or for wallets without the chain index (no TPM, or bound to the counter
alone). The tool refuses or names the build only for those (the owner's decision of 2026-12-30).

## Disclosure

1. A report stays in the private channel while it is confirmed and fixed.
2. The release is announced with the level, with who is affected and with what to do, without the detail.
3. The detail of a Critical or High finding follows after 30 days if the fault is inside the enclave, because each
   owner has to move to a new wallet, and after 14 days if an update of a program is enough. For the other levels
   it comes with the release.
4. If the fault is already being used, or the detail is out, everything is published at once.

The days in step 3 give little protection against a careful reader, because the published fix points to the fault.
So the announcement in step 2 has to be enough to act on.

A fault in somebody else's code goes to that project first, in private.

## Records

| What | Where |
|---|---|
| The finding, its design, its fix and the auditor's answer | the issue, the pull request and [`audit/`](audit/PROTOCOL.md), with what is still carried in [`audit/CONDITIONS.md`](audit/CONDITIONS.md) |
| The release, its measurement and what is still open in it | [`RELEASES.md`](RELEASES.md) and [`REPRODUCIBLE-BUILD.md`](REPRODUCIBLE-BUILD.md) |
| The incident: what was reported and when (UTC), which lever was pulled, when owners were told, what was learned | one page for each under `docs/incidents/` (the owner's decision of 2026-12-30; no incident so far, so no page yet) |

## Before the first wallet with real coins

What the documents already ask for:

- [ ] An outside audit is done ([`SECURITY.md`](../SECURITY.md)).
- [ ] The project's owner agrees explicitly ([`CLAUDE.md`](../CLAUDE.md) rule 3).
- [ ] The move of the coins after the loss of an enclave is rehearsed on a throwaway wallet
      ([`CONTINUITY.md`](CONTINUITY.md), drill D3).
- [ ] The exception for Intel's advisory INTEL-SA-00615 is decided again, not carried over from the test network
      ([`THREAT-MODEL.md`](THREAT-MODEL.md) §5, "Platform TCB").
- [ ] The guide for operators exists, and the signer runs on a server of its own ([`FAQ.md`](FAQ.md), "What is not
      done yet, honestly").

What the rules above still need:

- [ ] The release workflow can tag a branch that starts at the last release. Today it tags merges to `main` only
      ([`release.yml`](../.github/workflows/release.yml)), and by then `main` can hold more than the urgent fix.
- [x] The list of withdrawn builds exists ([#172](https://github.com/postcryptum-research/tee-signer/issues/172)).
- [ ] The README tells owners how to follow the security advisories and the releases.
- [ ] [`SECURITY.md`](../SECURITY.md) gives the levels and times above in place of its one time for every report.

What is added (the owner's decision of 2026-12-30):

- [ ] No Critical or High finding is open in the build for the kind of wallet that holds the coins. Today that would
      be #163, #166 and #171, for a wallet without a TPM.
- [ ] The design of [REQ-r21](audit/REQ-r21-enclave-time-design-2026-12-28.md) is built and deployed, so that the
      code closes #122 and #138 and not only the text describes them.
- [ ] The loss of the owner key is rehearsed as well (#154).
- [ ] Everything on this page that still says "open" is decided, and the page is read again.
