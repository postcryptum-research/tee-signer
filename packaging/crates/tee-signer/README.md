# tee-signer

The trusted core of [tee-signer](https://github.com/postcryptum-research/tee-signer), a policy-enforcing Intel SGX
signer for BTCPay Server hot wallets: PSBT classification, the mandate (policy) engine, the header-chain clock,
canonical encodings and receipts. `no_std`, pure (bytes in, a verdict out, no I/O), so the enclave and the host's
tests run the same code.

In the repository this crate is `core/`, named `signer-core`; on crates.io it is published as `tee-signer`, and
its library is `tee_signer`. The crate `signer-core` on crates.io is not ours.

**Signet and testnet only.** No release of tee-signer is meant for mainnet funds, and no professional third-party
audit has been made yet. Each release is the commit a full audit by an internal AI auditor read; the notes of
each version are in the repository's `releases/` folder, and what was found after a release is in
[`docs/RELEASES.md`](https://github.com/postcryptum-research/tee-signer/blob/main/docs/RELEASES.md).

The library alone signs nothing and protects nothing: the guarantees come from running it inside the enclave the
repository builds, under the owner's signed mandate. What it enforces, and what an attacker can still do, is in
the repository's [threat model](https://github.com/postcryptum-research/tee-signer/blob/main/docs/THREAT-MODEL.md).

The integration tests and their vectors stay in the repository (`core/tests/`); they are not part of this
package.

Licence: Apache-2.0.
