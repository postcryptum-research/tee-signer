# REQ-r17 — the fixes of the full re-audit of 2026-12-06 in `core/` and `enclave/` — IMPL — 2026-12-06

**Status:** IMPL-PASS 2026-12-06 at `b2a7df7` (`RESP-r17-post-audit-fixes-impl-2026-12-06.md`). Sent to the auditor 2026-12-06. Branch `r17-post-audit-fixes`, pull request #50; the DESIGN-PASS is
`RESP-r17-post-audit-fixes-design-2026-12-06.md`. By the owner's rule for this cycle (issue #49) the auditor's approval
on the pull request is the IMPL-PASS.

**Commits on top of `daf2ba4`:** `cb7c88c` the reproducers (tests only, red); `b3b6ee6` the DESIGN REQ; then the core
fixes, the shell/host/fuzz/docs commit, the vectors commit, this file, then the supplement S1 (its reproducer, its
DESIGN REQ and RESP, its fix). No state field is added or removed and the state version does not move; no message's
wire format changes; no reason is added or renamed. **The sealed envelope's version moves 2 → 3** (S1: one field in
the sign record); a build decodes its own version only, and this measurement starts a new wallet in any case.

## 1. What changed, by finding

| Finding | Code | Proof |
|---|---|---|
| **H-1** | `mandate.rs` `compare`: every new entry in installed AND every installed entry in new, under the same label with `o.matcher == n.matcher`; caps may only go down. `matcher_tightening` is deleted | `core/tests/reaudit_1206.rs` `h1_*` (5); `vectors/r1/refuse-trusted-removal-pending-the-entry-cap-applies`; the fuzz oracle (§3) |
| **F1** | `judge.rs` `pub fn liveness_gate(&State) -> Result<HeaderRec, Reason>`, called by `judge_checks` in place of its five inline checks (same order, same reasons) and by `sign_op` after `activate_pending`, before the `last_judged` comparison; a refusal returns no blob | `enclave/rcore/tests/replay.rs` `reaudit_1206_f1_*` (the control, the deep-reorg freeze, the owner's FREEZE); `f1_the_liveness_gate_branch_by_branch`; dispatcher seed S26 |
| **F1, the sixth gate (S1)** | `REQ-r17s1-…`, the auditor's ruling in `RESP-r17s1-…` (the digest variant): `LastJudged.mandate_hash` = `Mandate::hash()` at JUDGE; `sign_op`, after `activate_pending`, refuses `PSBT_PARSE` when the mandate in force hashes to anything else. One comparison in place of the two rules first proposed; HEADERS clears nothing | `replay.rs` `reaudit_1206_f1_a_judgement_does_not_survive_a_change_of_policy` (the owner's tightening; a removal that matures; a new JUDGE on each blob refuses by the new cap; the control signs); dispatcher seed S27; an injected defect |
| **F3** | `headers.rs` `apply_headers`: the freeze moved below the verification loop and the fork choice | `core/tests/headers.rs` `f3_*` (2); the existing deep-fork vector still freezes |
| **F4** | `state.rs` `activate_pending`: the pending mandate is skipped while `chain.frozen`; the `from_checkpoint` branch is deleted; the owner rotation is unchanged | `f4_*` (3: no activation and the view kept; the rotation activates and the new owner re-pins, the old is `POLICY_SIG`; `POLICY_PENDING` → cancel → re-pin) |
| **F13** | `bounds::MAX_FEE_RATE` = 1 000 000 in `validate`; in the judge a `None` product is `OVERFLOW` | `f13_*` |
| **L-1** | `required_bits` takes `bip94` (testnet4): the boundary retargets from `period_bits` | `l1_*`, the real testnet4 headers 30228–30243 (30239 is a minimum-difficulty block, 30240 the boundary) and a control with a lying `period_bits` |
| **L-2** | for a fork point in the previous period, where minimum-difficulty blocks exist and the network retargets (testnet4), the period's bits come from walking `recent` back past minimum-difficulty headers to the first that is not, or to the period's first; no answer → `HEADER_INVALID` | `l2_*`: the fork path gives the direct path's verdict; an altered boundary header is refused; `recent` cut short → refused |
| **F7** | `sign.rs`: `sign_one` signs one input; the derived `Xpriv` is erased after it on every path (`erase_xpriv`, moved from the shell to `core`) | read |
| **F8** | `bip39.rs`: the bit buffer and each 11-bit index are zeroized | read |
| info | `SealedWith.extra` present → refused by APPLY (`POLICY_INVALID`), HEADERS (`HEADER_INVALID`), SIGN (`PSBT_PARSE`); `identity_sign`/`identity_pk` erase the `SecretKey` they build; `bump_tpm` is `checked_add` and the seal refuses `OVERFLOW`; a header batch that leaves `chain` unchanged returns no blob (`accepted = 0` with an empty `sealed`, or the bare refusal) | `reaudit_1206_f1_*` (the third-field and the no-blob legs) |
| info, host | `OUT_TOO_SMALL`: the comment on the status said the host retries; it does not. The comment now says what happens — the call changed nothing, `signerd` reports an error. No retry is added: a response above the fixed 2 MiB buffer is not reachable with a valid state, and the failure is closed (comment only, `enclave/rcore/src/lib.rs`) | read |
| kept | `Receipt::decode` (both versions) and `verify_p256` (high-S) carry the reason at the site (ruling 3) | read |

**The smallest cap (asked in the RESP).** A cap of `0` is valid for a trusted entry: `h1_zero_caps_stop_a_destination_at_once`
validates it, classifies it a tightening, applies it at once and has the judge refuse a payment to the destination
with `CAP_TRUSTED_TX("cold")`; `vectors/r1/refuse-trusted-caps-zero-destination-stopped` is the same through the vector
runner. The FAQ (EN, RU) and `POLICY.md` §5 give that as the step.

## 2. Expectations that changed

- `core/tests/transitions.rs` `classifier_fails_toward_loosening`: **"remove trusted"** and **"trusted matcher gap
  lowered"** expected `Tightening`; both are `Loosening` now. No other existing expectation changed in `core/` or
  `enclave/`.
- `fuzz/src/structured.rs`, both header models: a fork with no more work is `Ok(0)` at any depth; the freeze needs more
  work as well as depth.
- `fuzz/src/policy.rs`: the knob that set `max_fee_rate = u64::MAX` sets the bound (the largest valid rate).
- `fuzz/src/seeds.rs`: the variant `tightened-no-trusted` is renamed `loosened-no-trusted` (its 25 seed pairs renamed
  with it); new variants `loosened-narrow-gap` and `tightened-trusted-zero`.
- `docs/`: `POLICY.md` §5 and the `limits` table, `ENCLAVE.md` §4 and §6, `THREAT-MODEL.md` (the header feed), the FAQ
  in both languages.

## 3. Fuzz

- **`compare` (F2 target), the class property, both directions.** For a pair classified `Tightening`, every installed
  trusted entry has an entry of the same label in the new mandate whose matcher **covers** it — the same address, or
  the same key with every installed branch and a gap not smaller — with no cap higher, and the unlisted caps not
  higher. It is written on the matchers and does not call the rule under test; coverage is stated for every script the
  matcher matches, so no sampling is needed (stronger than the DESIGN's sampled form).
- **Headers (F6) and the dispatcher (F10)** follow §2; the dispatcher's SIGN model writes the gate out itself, in
  JUDGE's order, and refuses a third field; its HEADERS model returns no blob for an unchanged chain.
- **Seeds.** `mandate_compare`: the pairs of the three variants. `dispatch` S26: HEADERS, JUDGE, FREEZE, SIGN (`FROZEN`),
  Unfreeze, SIGN, JUDGE, SIGN. A plain test in the replay gate for F4.
- **Injected defects** (`fuzz/injected-defects.sh`, six new): the removal check dropped; the matcher equality relaxed
  to "same kind"; the gate's call removed from `sign_op`; the gate's owner-freeze branch removed; the freeze moved back
  above the verification; the frozen check on activation removed. The script takes `ONLY=<regex>` to run one round's
  cases. **Result of `ONLY='R17|F6: the deep-reorg|F4: the timelock'`
  on `4495cc3` (2026-12-06): every one of the eight cases CAUGHT by the replay gate, `core/` and `enclave/rcore/src/`
  restored clean** — the six new ones by, in order: the seed pair `base--loosened-no-trusted` (the class oracle,
  "trusted.len(1->0)"); `base--loosened-narrow-gap` ("trusted[0].matcher"); `dispatch/seed-42` ("F10 SIGN: accepted
  although the reading refuses FROZEN"); `judge/seed-01`; `headers/seed-02`; the F4 test of the gate. The two older
  cases that the F3 and F4 changes sit next to (the deep-reorg freeze dropped; the timelock wait dropped) are still
  caught. The whole script is the auditor's to re-run in a decorrelated clone, as in R10. The S1 case (`R17 S1`, the
  comparison switched off) is run on the head that carries it; its result on `bdcb332`: CAUGHT — by `dispatch/seed-34`, a seed older
  than the finding that already ran JUDGE, a tightening, SIGN (the model and the enclave agreed in signing there,
  which is why no oracle fired before the model stated the rule), and by S27; `R17 F1: SIGN no longer reads the
  liveness gate`, run beside it, is still caught.

## 4. What the dev wants the auditor to look at twice

1. **L-2's fail-closed leg can stall a testnet4 signer.** If a reorg crosses a retarget boundary and every header of
   `recent` at or below the fork point is a minimum-difficulty block, the fork is refused; if that fork is the chain
   the network follows, the header feed stops and no re-pin is offered (the chain is not frozen). `recent` holds
   `max_reorg + 12` headers, so it takes a run of at least 13 minimum-difficulty blocks ending at the fork point,
   across a boundary. Signet and mainnet cannot reach the branch. The DESIGN ruled fail-closed; the dev names the cost.
2. **The walk is limited to networks that retarget** (`allow_min_difficulty_blocks && !no_pow_retargeting`): on
   regtest the period's bits are never read, and the walk would have refused every fork across a boundary there (the
   fuzz model found it at once).
3. **HEADERS without a blob changes one host habit:** `signerd` persisted every HEADERS response, refusals included.
   It now persists only a returned blob (four sites). A freeze still returns one.
4. **`erase_xpriv` on a derived child** erases the copy `derive_priv` returned; the library's own temporaries inside
   `derive_priv` and `sign_ecdsa` are outside our reach, as for the account key (R13, L-05).

## 4a. From the ruling on S1

- **The median-time rule on a deep candidate — the direction, confirmed.** The laxer check can only help a header
  be *accepted into a candidate*. With a full `recent` (`max_reorg` + 12) a fork point that leaves fewer than
  eleven ancestors is deeper than `max_reorg`, so the only outcomes for that candidate are "no more work: ignored"
  and "more work: freeze". A header's time is read by nothing else: `judge.rs` and `state.rs` use heights, and a
  chain freeze is lifted only by the owner's re-pin (a signed mandate update), never by a header. So the weakness
  eases a freeze and nothing else. Stated in `THREAT-MODEL.md` (the header feed). The same fewer-than-eleven
  condition holds for the first ten headers after any checkpoint, on the direct path too — it is the checkpoint
  design, not a property of forks, and no signature depends on it either.
- **owner-cli binding the record's counts in Arm/Anchor** — not closed here; it waits for the auditor's reading of
  pull request #51.

## 5. Observations, not fixed here (the cycle's rule: fixes of findings only)

- The files under `fuzz/seeds/state_decode/` and three of `fuzz/seeds/judge/` are older than the generator
  (`write_seeds` rewrites 17 of them and adds 3); they still replay green. Only the `mandate_compare` pairs and
  `dispatch/seed-42` were written in this round.

## 6. Gates run on the branch head

`core`: fmt, clippy `-D warnings`, tests. `enclave/rcore`: fmt, clippy and tests with `nosgx,test-init`.
`host/signerd`: fmt, clippy `nosgx,tss`, tests `nosgx`. `fuzz`: clippy and the replay gate (8 passed, 266 s).
The enclave build, the decorrelated rebuild and the ceremony follow the IMPL-PASS, as for every measurement.
