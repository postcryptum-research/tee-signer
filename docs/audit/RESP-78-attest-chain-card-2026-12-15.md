# RESP — issue #78: the quoted card of a chain-born wallet, and the R18 deploy checks it closes

Auditor response, 2026-12-15. Records the review that the R18 migration row and the C-R18-9 CONDITIONS
row cite. Every value below was verified firsthand at its ref / on the deployed artifacts, not taken from
the development session's summary.

## 1. The defect (#78) — root cause, firsthand

`enclave/rcore/src/ops.rs` (origin/main):

- `init` builds the identity card WITH the chain birth: `chain_birth: first.as_ref().map(|(a, k_pk)| (*k_pk, a.child))`
  (line ~661), then signs that card: `identity_sign(&secp, &identity_sk, &card.digest())` (~663). So INIT's
  `card_sig` is over the card **with** the birth.
- `report` rebuilds the card from the sealed envelope with `chain_birth: None` (line ~824), because the sealed
  state does not hold the birth value, and sets `report_data = SHA-256(quote::DOMAIN ‖ nonce ‖ card.encode())`
  over that birth-LESS card (~831).

Consequence: for a wallet born with a chain, the card the quote commits differs from the card INIT signed by
exactly the chain birth (65-byte chain key k_pk + 32-byte birth value `a.child` = 97 bytes; `chain_birth: Option<([u8;65],[u8;32])>`). The chain *handle* is a separate 4-byte `GenesisId.chain` index (`0x01800201`) in the card's genesis field, not part of `chain_birth`. `owner-cli`'s verifier step 5 did a
strict byte-equal (`rec_card != card_bytes → bail`) and so REFUSED a legitimately chain-born T2 wallet.

Classification: a correctness / false-rejection defect at verification. NOT an attestation weakening — the
quote still binds the identity key to the measurement, and the birth remains authenticated by INIT's signature
over the full card. It surfaced in the field, not as an exploit.

## 2. PR #79 (7341dbe, merged to main 2e13343) — PASS, as an interim

`owner/owner-cli/src/main.rs`, the new `quoted_card_is_the_records(rec_card, quoted)`:

- `rec_card == quoted` → accept (byte-equal; counter-only wallets and any wallet whose quote carries the full card).
- else, take the record's `chain_birth`; accept ONLY if the record HAS a birth AND the record's genesis names a
  chain AND `record-without-birth.encode() == quoted`; then verify INIT's `card_sig` over the record's card WITH
  the birth (`signed_card.digest()`), and refuse any other tier/xpub/identity difference.
- The reverse — a quoted card naming a birth the record does not, a chain the record does not name, or the chain
  handle dropped — is refused; a new check also refuses if the record's identity key ≠ the quoted card's.

The argument stands: the identity key is fresh per init and bound to the measurement by the quote; `report_data`
is enclave-computed over the (birth-less) card; `card_sig` covers the birth; `quoted_card_is_the_records` pins
every other byte and refuses the reverse. The verifier-side test
`the_quoted_card_of_a_chain_born_wallet_lacks_only_the_birth` asserts the 97-byte difference, both-wallet-kind
acceptance, the reverse refusals, a per-byte flip sweep, another-birth-value, truncation, and a non-decodable
card. PASS as an interim accommodation.

## 3. Two conditions on the ENCLAVE part (OPEN — these are the real fix; tracked in #78-part2)

The #79 fix accommodates the root cause in the verifier. The root cause itself (REPORT cannot reproduce INIT's
card) is closed only on the enclave side:

1. REPORT reproduces INIT's card from the sealed state (so the quote commits the full card, birth included).
2. A `nosgx` test that INIT's card and REPORT's card are byte-equal for BOTH wallet kinds (counter-only and
   chain-born).

Co-author's optional point (noted, not required): once (1)+(2) land, scope or later drop the verifier's
relaxed "birth left out" branch, since a correct REPORT makes it dead.

These are DESIGN-first: no enclave code lands before the design of (1) is passed.

## 4. The two resume scripts — read before the owner ran them, verified firsthand

The owner ran the deploy from `.local/signet-t2/`. The scripts there, with their sha256:

- `t2-r18-migrate-2026-12-12.sh`  `18c1873a58191e2cfffdedafdbdf6a673f228147b13f94eaddb6123c65710d29`
- `t2-r18-resume-2026-12-15.sh`   `90df2419262cf24d7eb90e2b43227771907977de3ea24a939ddfb16111cdf0a6`
- `t2-r18-resume2-2026-12-15.sh`  `8e2bb771823d744b20ef6d6d8a7aef9fca21209f391cfe4f687d6b9bcd133483`

The executable tail of each — from `pin_moment "policy-sign (INSTALL, nonce 0)"` to EOF — is byte-identical
across all three: sha256 `86b53132baed04e4196482c99464a8efac86c08de6add6aa6709b9ae1b76a694`. So the resume and
resume2 scripts' install/sign action path is exactly the reviewed migrate script's; only the preamble/STAMP
(pinned to the halted run `20261215-151503`) differs. resume1 correctly fail-closed at the YubiKey signature
(operational; nothing reached the node); resume2 was cleared and owner-run.

## 5. Post-run check — C-R18-9 fully discharged (firsthand, on the deployed artifacts)

`.local/signet-t2/exchange/` (response fields):

- `status-installed-…`: installed=True, boot_armed=True, tpm_bound=True, tpm_last_fresh=True, tier T2-release,
  nonce 0, seq 0, mandate_hash `cb285b21912df128fd7695348bd9b6a9c0c34894627c659e4f45594bd0f8aa82`,
  mrenclave `7aab5535e4b64ff74d03f2e88dd0119e9e575a1ac947aedc8070d364ad2363a9`, fingerprint 2fd0b4f4.
- `quote-…`: quote_hex = 4734 bytes, sha256 `12c379dc9c92fd98315c08de271e351033b0c189eb6f0f03599546b8ae5bde2f`,
  mrenclave `7aab5535…`, tier T2-release, quoted_via dcap-quote-helper.
- MRENCLAVE identity: installed.mrenclave == quote.mrenclave == `wallet.json`.mrenclave ==
  `wallet-2fd0b4f4.json`.mrenclave == `7aab5535…`. quote == installed == wallet.
- Auto-arm drill (my 2026-11-26 rule — the transition must appear in a post-restart load, not a height delta):
  same session `0f80e153`, `status-r9-boot` boot_armed=False / tpm_last_fresh=False / tpm_expected 3832 / best
  335312 → `status-r9-drill` boot_armed=True / tpm_last_fresh=True / tpm_expected 3833 / best 335313.

The decorrelated MRENCLAVE match (GitHub-runner CI, enclave-measure.yml) is recorded separately in
RESP-r18-deploy-2026-12-15.md; this closes the remaining clause of C-R18-9 (quote == installed == wallet, and
the auto-arm transition).

## 6. The miss, named

At the original R18 IMPL-PASS, no `nosgx` test compared REPORT's card with INIT's card for a chain-born wallet.
The init-vs-report `chain_birth` discrepancy was therefore not caught in testing; it surfaced only in the field
when owner-cli's verifier rejected a real chain-born wallet's quote (#78). Neither the development session nor
the auditor caught it at IMPL-PASS. The condition in §3(2) is the test that would have. Recorded so the gap is
not silent.

— Session Auditor review
