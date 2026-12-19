# RESP — PR #98: pin Intel's SGX repository key by fingerprint (2026-12-19)

Audit record for PR #98 (`recipe-pin-sgx-key-fpr`, issue #97). Recipe read at `30cc93f8`; the
`.gitleaksignore` addition read at `86d22d4`; this record covers **`86d22d4`**. Verdict: **PASS**
as a recipe change — the dev merges after green CI; #87 then rides on a main that carries it.

## The change

Intel changed `download.01.org/intel-sgx/sgx_repo/ubuntu/intel-sgx-deb.key` on 2026-12-18 (now two
keys: the one our recipe pins, fpr `1504 34D1 488B F803 08B6 9398 E5C7 F0FA 1C6C 6C3C` exp
2027-03-20, and a new rsa3072 key with only a self-signature that the old key does not vouch for),
which broke the old sha256 file-pin. PR #98 replaces the file-hash pin with a **fingerprint pin** in
both `docker/Dockerfile.enclave-build` and `btcpay/docker/Dockerfile.signerd-t2`.

## Why it is sound (firsthand)

- **Recipe-only; measurement unaffected.** The diff touches two Dockerfiles only — no `core/`,
  `enclave/`, `host/` source, no `Cargo.lock` — and the package version pins
  (`libsgx-*=2.28.100.1-jammy1` etc.) are unchanged, so the build inputs are identical. The PR's own
  measurement job is the confirmation.
- **Fingerprint pin is the right anchor.** The old sha256 file-pin was brittle (any legitimate file
  change breaks the build) without being safer; pinning the key by its 40-hex fingerprint trusts the
  key, not the delivery.
- **Fail-closed, two independent ways.** The file is imported into a throwaway `GNUPGHOME`;
  `gpg --export <FPR>` emits only the pinned key into apt's keyring; then `test -s` fails if that
  export is empty (pinned key absent) AND a `--show-keys --with-colons` re-read fails unless the
  exported keyring's fingerprint equals the pinned FPR (nothing else got in). The recipe correctly
  does NOT rely on `--export`'s exit code (0 even for a missing key). The new unendorsed key is never
  exported, so it never reaches apt's keyring — "another key under the same URL is never trusted."
- **A pre-existing silent footgun closed.** `Dockerfile.signerd-t2` previously did
  `curl | gpg --dearmor` with no pin at all — it would have trusted the new key outright. Pinning it
  in the same change is right.
- **The `.gitleaksignore` addition (`86d22d4`) is hygiene-sound.** It suppresses exactly two
  findings in the gitleaks exact-finding form (`commit:file:rule:line`), for a PUBLIC key fingerprint
  (not a credential), with a documented reason — the narrowest possible form, not a pattern that
  could mask real secrets.

## Nits (non-blocking)

- `enclave-build` keeps the FPR as an overridable `ARG` while `t2` hardcodes it inline. Fine as-is
  (CI pins the arg; package versions are separately pinned); make them symmetric only if desired.
- The `.gitleaksignore` entries are keyed on commit `30cc93f8`; a squash-merge changes the commit
  sha, so gitleaks may re-flag at the merge commit. Consider an inline `# gitleaks:allow` on those
  two lines for durability, or re-add the merge-commit fingerprint. Hygiene follow-up, not a gate.

## Forward (issue #97, open)

Trusting a successor key before 2027-03-20 needs out-of-band authentication: the new key has only a
self-signature and our pinned key does not sign it, so there is no chain from our trust anchor to it
(presence at the URL is not provenance). No forcing event yet — jammy InRelease is still signed by
the old key; a scheduled check of which key signs InRelease is the right trigger to watch. Treat
2027-03-20 as the hard deadline to have the out-of-band authentication in hand.

## Cross-project note

The same 2026-12-18 rotation hits our other SGX recipes, which are unpinned (`curl | gpg --dearmor`):
bridge (`docker/Dockerfile`, `docker/Dockerfile.prover`) and phoenix
(`EthSignerEnclave/Dockerfile.azure`); perp's measured build is insulated by its sgx-mirror sha256
`.deb` pins. The fingerprint-pin pattern is being routed to those projects separately.
