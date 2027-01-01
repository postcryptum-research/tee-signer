# tee-signer

**Sealed in the enclave. Never a file. Signs only what the owner allows.**

A BTCPay Server hot wallet keeps its BIP39 seed in NBXplorer's database and signs with it inside the BTCPay
process. Anyone who can act as BTCPay, through a stolen admin login, a plugin or root on the box, can read the
seed and sign any transaction, without limit.

tee-signer removes both risks. The seed is generated inside an Intel SGX enclave on the merchant's own server and
never leaves it in clear, so there is nothing to read. The enclave judges every payout against a mandate the
merchant signed on a separate device and refuses everything else, so a stolen admin login or a malicious plugin
can pay out no more than the mandate allows. What root on the server can still do is in
[If the worst happens](#if-the-worst-happens).

[![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](#license)
[![ci](https://github.com/postcryptum-research/tee-signer/actions/workflows/ci.yml/badge.svg)](https://github.com/postcryptum-research/tee-signer/actions/workflows/ci.yml)
[![secret scan](https://github.com/postcryptum-research/tee-signer/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/postcryptum-research/tee-signer/actions/workflows/gitleaks.yml)
![status: signet](https://img.shields.io/badge/status-signet-orange)
[![external audit: not yet](https://img.shields.io/badge/external%20audit-not%20yet-red)](#status)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-it-works-dark.svg">
  <img src="docs/img/how-it-works-light.svg" alt="A BTCPay seed in a database against a seed sealed in an SGX enclave, how one payout goes, the mandate, the three keys and the tiers">
</picture>

## Why it exists

On 2026-11-01 BTCPay Server instances running 2.4.1 or older had their **hot wallets swept**. The attacker
logged in as a BTCPay *admin*; the mechanism is still under investigation (BTCPay's statement, forklog). With
the seed and the signing inside BTCPay, reading the seed and signing any transaction were both one login away.

BTCPay's own statement (2026-11-02): *"Funds in wallets whose spending keys are held off the server,
including hardware wallets, were unaffected by these thefts."* A hardware wallet needs a human per
transaction; a merchant's payouts and sweeps do not have one. tee-signer is that recommendation made
automatic, for a merchant with one BTCPay box, no operators and no security team.

## What you get

- **No seed file.** The seed is generated inside the enclave and sealed to it. BTCPay keeps a watch-only
  xpub; the only other copy is a recovery blob encrypted to the merchant's offline recovery key.
- **Every payout judged inside the enclave.** Inputs must be the wallet's own, proven by derivation and the
  full previous transaction. Destinations are *trusted* (cold storage, an exchange) or *unlisted* (any other address), each
  class with a cap per transaction and a budget per window; fees are bounded. Anything else is refused, by name.
  The *unlisted* budget is an allowance, not a protection: a compromised server can take that much per window. A
  version 2 mandate has no such class — an address off the list is paid only as a return to the address that paid, or
  by a voucher the owner signed (on the project's node since 2026-12-27; [`docs/POLICY.md`](docs/POLICY.md)).
- **Rules that change only from the owner's device.** The owner key (a YubiKey 5, a TPM 2.0, or a keyfile
  kept off the server) signs the mandate. A loosening waits a timelock the owner can cancel. Routine
  payouts need nobody.
- **Budgets on Bitcoin time.** A window is 144 verified blocks, not 24 host-clock hours: a compromised host
  cannot reset the budget by moving the clock.
- **An enclave you can check.** It builds reproducibly without SGX hardware, and your `MRENCLAVE` must equal
  the published one. On T2 the owner's machine verifies the enclave's DCAP quote before trusting it.
- **A plugin, not a fork.** A BTCPay payout processor, "Sign with TEE signer" on the Send page and a status
  page; the store's wallet stays cold in BTCPay.

## See it work

The four BTCPay gates of [`btcpay/e2e/gates.sh`](btcpay/e2e/gates.sh), run against the non-debug enclave
on the project's T2 node (Azure DCsv3, signet), from the record in
[`docs/audit/REQ-r5-t2-azure-impl-2026-11-03.md`](docs/audit/REQ-r5-t2-azure-impl-2026-11-03.md#5-live-on-t2-signet):

```console
== gate (a): PASS store wallet is cold · == 3. plugin: settings [200], enclave tier T2-release, xpubMatches True, processor [200]
== gate (b): PASS nbxv1_metadata key rows = 0
== gate (c): PASS S2 signWithSeed → 503 · PASS S4 no payjoin · PASS S3 stock processor absent · PASS S1 follows from (a)
== gate (d.1): payout EPqB5TrGouC7bbUX2gR63ncddRw (2000 sat) → InProgress, proof txid 2c230c0607720ecef4b1ddf992fd4f98417a54188ad1b8e4de09131fa6333551
  enclave seq 1 → 2 · PASS the tx BTCPay broadcast is the one the enclave signed · PASS node holds it in its mempool
== gate (d.2): payout LW1t1Zbq9pWRULiQn2dJrTdEMEd created while frozen → PASS stays AwaitingPayment, seq unchanged (2) · PASS BTCPay logged FROZEN
== gate (d.3): PASS xpubMatches=false with a foreign wallet · PASS refused by name before any PSBT · PASS xpubMatches=true again
== gate (a) again after a BTCPay restart: PASS still cold · PASS key rows still 0
R3 gates: ALL PASS
```

(a) and (b): the store's wallet is cold and BTCPay's database holds no key. (c): the places where BTCPay
would sign with a hot seed are inert. (d.1): the transaction BTCPay broadcast is the one the enclave signed
([on signet](https://mempool.space/signet/tx/2c230c0607720ecef4b1ddf992fd4f98417a54188ad1b8e4de09131fa6333551)).
(d.2): a frozen signer refuses and charges nothing. (d.3): a store whose wallet is not the signer's is
refused before any PSBT exists. The run is from 2026-11-03, on an earlier build than the one under
[Status](#status).

## In technical terms

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-it-fits-dark.svg">
  <img src="docs/img/how-it-fits-light.svg" alt="The parts and the trust boundary. On the owner's machine: owner-cli, which builds, diffs and signs mandates, between the recovery key and the owner device (YubiKey PIV or TPM 2.0), which both work through it. owner-cli sends signed owner messages (mandate, arm, anchor, freeze) to signerd and checks the DCAP quote signerd returns against Intel's pinned root. On the merchant's server, untrusted: BTCPay Server and the plugin (watch-only xpub, payout processor) send a PSBT to signerd (HTTP API on loopback, header feed, receipts, TPM transport, quote helper) and get back a signed PSBT or a refusal; signerd passes the PSBT, block headers, the sealed state from disk and the TPM counter by ecalls into the SGX enclave and takes its answers back. Trusted: the enclave (rcore and signer-core, no_std), which holds the seed, the sealed state and the mandate, judges every PSBT and refuses on any doubt.">
</picture>

Everything left of the enclave is untrusted input to it. The enclave verifies the PSBT, the previous
transactions, the headers, the policy bytes and the owner's signature against its sealed state and the
owner's public key. Each signature leaves a receipt signed by the enclave's own stamp key: an audit and
development artifact (`owner-cli monitor` reads them), not a defense the product claims.

The mandate is the `AgentPolicy` model of the sibling project
[agent-keys](https://github.com/postcryptum-research/agent-keys), whose `hw-signer` backends hold the owner
key here: there a smart account enforces it on chain, here the enclave does. The name is generic on purpose:
the gate is not tied to one chain or signature scheme. One signing module exists today: Bitcoin PSBT, on
signet.

## Quick start

Rebuild the enclave and check it against the published measurement. Any x86-64 Linux machine with Docker;
no SGX hardware is needed:

```sh
git clone https://github.com/postcryptum-research/tee-signer.git && cd tee-signer
git checkout 68017c3            # the source of the build the T2 node runs
SIGN=dev ENCLAVE_KEY=$PWD/out/dev-key.pem OUT=$PWD/out/build-1 docker/build-enclave.sh
```

The run ends with its verdict, and the `MRENCLAVE` line must equal the published one:

```
build+gates: OK
MRENCLAVE: 21c11dca98c2c47cf974fce5df2bb9546207647cb85b0aecb8b4982da2afe068
```

The policy engine and its refusal vectors test on any machine with Rust:

```sh
cd core && cargo test
```

Every local check: [`CONTRIBUTING.md`](CONTRIBUTING.md#local-checks). Comparing two builds and what the
gates check: [`docs/REPRODUCIBLE-BUILD.md`](docs/REPRODUCIBLE-BUILD.md). Running a store on it, step by step,
on a cheap SGX1 box or on Azure DCsv3 with a YubiKey: the two worked setups in [`docs/FAQ.md`](docs/FAQ.md).

## If the worst happens

| What happens | A BTCPay hot wallet | tee-signer |
|---|---|---|
| The attacker logs in as BTCPay admin (the November 2026 attack, as reported) | the whole wallet is swept | at most the current window's budget; the merchant freezes |
| A malicious plugin, or code execution inside the BTCPay container | same | same: the plugin can only *ask* the enclave |
| Root on the server | same | **T2:** the seed stays out of reach. A rollback needs a restart, and a restarted enclave signs nothing until the owner arms it or the TPM proves the state is the latest; with the TPM's chain index (R18) only one copy of a state can sign, while a wallet on the counter alone keeps [issue #63](https://github.com/postcryptum-research/tee-signer/issues/63), and without a TPM, on `v0.1.0` and the build of 2026-12-27, root can get past the owner's approval ([issue #166](https://github.com/postcryptum-research/tee-signer/issues/166)) and an approved signer accepts states that another start sealed ([issue #171](https://github.com/postcryptum-research/tee-signer/issues/171); both fixed in the build the project's node runs since 2027-01-01), and on any build every start the owner approves can leave an earlier approved copy signing beside the new one ([issue #141](https://github.com/postcryptum-research/tee-signer/issues/141)). **T1:** no better than today |
| The owner's device is stolen | — | a loosening waits the timelock; the recovery key cancels it |
| The server dies, the disk is lost | the seed is in a backup, or gone | the recovery blob restores into any BIP84 wallet |

What an attacker can still steal, scenario by scenario: [`docs/HOW_IT_WORKS.md`](docs/HOW_IT_WORKS.md#what-an-attacker-can-still-steal).

## Honest tiers

| Tier | Hardware | What it is |
|---|---|---|
| **T2** | SGX with FLC + DCAP (Azure DCsv3, Xeon E-2200+, Ice Lake+); `DisableDebug=1`, attested | **The product.** Recommended with a wallet born bound to the server's TPM with its chain index (a physical TPM or a Trusted-Launch VM's virtual one); a wallet without a TPM binding is run at its owner's own risk ([FAQ](docs/FAQ.md)). Everything T1 closes, plus the seed out of root's reach (up to the SGX threat model; side channels and microcode TCB excluded) |
| **T1** | SGX1 without Flexible Launch Control (cheap bare metal, e.g. Xeon E3 v5/v6) | **Build and test, not for money.** Closes every non-root compromise of the host (with `ptrace_scope ≥ 2`), but launches only in debug mode, which root can read; no remote attestation |
| **T0** | software signer, no TEE | dev and CI only |

Both T1 and T2 close the November 2026 attack as reported (an attacker acting as the BTCPay admin); physical and Intel-level attackers are out of scope on every
tier. Why T1 launches only in debug: [`docs/ENCLAVE.md`](docs/ENCLAVE.md#7-build-gates-enclavemakefile-each-a-hard-failure);
adversaries, invariants and residual risks: [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

## Status

> [!WARNING]
> **No external audit yet.** Every round so far, from the policy core (R1) to the second version of the mandate (R20), merged
> only after an IMPL-PASS from an internal AI auditor answering a written request
> ([`docs/audit/`](docs/audit/PROTOCOL.md)). That is not a professional third-party audit; one comes before any
> mainnet funds. tee-signer runs on signet; nothing here has touched mainnet.

**The first release** is `v0.1.0` (2026-12-07): the commit of the project's first full internal audit with the
fixes of its findings. Its notes: [`releases/v0.1.0.md`](releases/v0.1.0.md); what a release is, and the record of
what was found after one: [`docs/RELEASES.md`](docs/RELEASES.md). Found after it: [issue #63](https://github.com/postcryptum-research/tee-signer/issues/63)
(High): on a wallet bound to the TPM counter, root could sign the window's budget once per copy of one state.
R18 fixes it on `main`; no release carries the fix yet. `v0.1.0` was withdrawn on 2026-12-30, so create no new
wallet in it ([why, and what to use instead](docs/RELEASES.md#the-record)). The trusted core of `v0.1.0` is on crates.io as
[`tee-signer`](https://crates.io/crates/tee-signer); the library alone protects nothing.

**The project's T2 node** runs, since 2027-01-01, the ceremony-signed build from `main` at `68017c3` (R19, R20 and the
fix round of 2026-12-30), DCAP-attested. Its wallet is bound from birth to a vTPM monotonic counter and to a chain index beside it, under an
attestation key Microsoft's certificate chain vouches for, and is re-armed by them after an unattended restart. Its
mandate is version 2: no `unlisted` budget; an address off the list is paid only as a return or by a voucher.

`MRENCLAVE 21c11dca98c2c47cf974fce5df2bb9546207647cb85b0aecb8b4982da2afe068`

That build is later than the release `v0.1.0`: it carries the fixes of the full audit (R17), R18, the curve stack of
R19 (which replaces the dependency of the timing advisory, issue #76), the second version of the mandate (R20) and the
fixes of the findings of 2026-12-30 (REQ-r22 and REQ-r23: issues #159, #163, #164, #165, #166 and #171). `v0.1.0` and
the build the node ran from 2026-12-27 to 2027-01-01 (`c5329419…`) do not have those fixes.
The same measurement is built on a GitHub runner by the `enclave-measure` workflow, on a machine that is neither the
project's nor a developer's. Open on it and current work: with the owner key and root on the server, or the owner key
on a signer that stood still for a timelock, neither the window caps nor the timelock hold (issue #122; the text says
so, the code does not fix it yet). Deployments and their record: [`deploy/README.md`](deploy/README.md); the
open conditions of the audit rounds: [`docs/audit/CONDITIONS.md`](docs/audit/CONDITIONS.md).

## Docs

New here? Start with [`docs/HOW_IT_WORKS.md`](docs/HOW_IT_WORKS.md), the idea on one page, and
[`docs/FAQ.md`](docs/FAQ.md): two worked setups, what gets refused and why, what to do when things break
(in Russian: [`HOW_IT_WORKS_ru.md`](docs/HOW_IT_WORKS_ru.md), [`FAQ_ru.md`](docs/FAQ_ru.md)). Then, in
order: [`THREAT-MODEL.md`](docs/THREAT-MODEL.md) (compromise) · [`DESIGN.md`](docs/DESIGN.md) (components,
key lifecycle, signing flow, the block clock) · [`POLICY.md`](docs/POLICY.md) (the mandate, field by field,
and the refusal reasons) · [`SPENDING-RULES.md`](docs/SPENDING-RULES.md) (when the enclave signs and who may change
that, held against the code) · [`CONTINUITY.md`](docs/CONTINUITY.md) (accidents and recovery) ·
[`audit/PROTOCOL.md`](docs/audit/PROTOCOL.md) (the review every enclave change goes through) ·
[`RELEASES.md`](docs/RELEASES.md) (what a release is: a full audit's commit plus its fixes) ·
[`PRODUCTION.md`](docs/PRODUCTION.md) (from a finding to a fix, once wallets hold real coins).

## License

Apache-2.0 — see [`LICENSE`](LICENSE).

## Contributing · Security · Contact

A refusal vector is the most welcome contribution: a PSBT or owner message the enclave must refuse, with
the expected verdict. [CONTRIBUTING.md](CONTRIBUTING.md) has the two kinds of change (enclave code goes
through the audit cycle first), the local checks and the layout of the repository.

Report a vulnerability privately through the [security policy](SECURITY.md), not in a public issue.

To talk about the project, or about keeping a merchant's hot wallet within limits with it, reach out on
[Telegram @kupermind](https://t.me/kupermind).

[![Website](https://img.shields.io/badge/Website-0D9488?logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTIiIHI9IjEwIi8%2BPHBhdGggZD0iTTIgMTJoMjAiLz48cGF0aCBkPSJNMTIgMmExNS4zIDE1LjMgMCAwIDEgNCAxMCAxNS4zIDE1LjMgMCAwIDEtNCAxMCAxNS4zIDE1LjMgMCAwIDEtNC0xMCAxNS4zIDE1LjMgMCAwIDEgNC0xMHoiLz48L3N2Zz4%3D)](https://postcryptum.io) [![X](https://img.shields.io/badge/X-000000?logo=x&logoColor=white)](https://x.com/PostCryptumHQ) [![Telegram](https://img.shields.io/badge/Telegram-26A5E4?logo=telegram&logoColor=white)](https://t.me/kupermind)
