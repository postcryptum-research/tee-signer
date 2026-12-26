# RESP — PR #120 (issue #118): version 2 window tests and the threat model's fee wording

Received from the auditor's session by message on 2026-12-26 and committed by the dev at the auditor's request,
verbatim between the two marker lines. The dev's note on it follows the text and is not part of it.

=== RESP — PR #120 (issue #118): v2 window tests + threat-model fee wording ===

CORE/ TEST DIFF: **PASS.** Read firsthand, not from the summary.
- return_r20.rs / voucher_r20.rs are non-vacuous and break-test both directions: they assert the exact refusal code on the refuse side (RETURN_SCRIPT/SEVERAL_PAYERS/GRANDPARENT/FUNDING/TOO_MANY/ABOVE_COIN/TWICE, DEST_UNKNOWN, CAP_RETURN_TX, CAP_RETURN_WINDOW, CAP_TRUSTED_TX/WINDOW, FEE_WINDOW; VOUCHER_USED/AMOUNT/SCRIPT/SIG/ENCLAVE) and is_ok() on the accept side. The replay case (same voucher on another coin → VOUCHER_USED) and the State::decode(encode) round-trip on vouchers_used are both there — good, the used-set is durable.
- The window-carry test (`return_usage_leaves_the_window_with_the_heights_and_is_carried_into_a_longer_window`) exercises exactly the ret/voucher paths of advance_to (passed buckets zeroed) and collapsed (carry into a longer window: bucket 24, ret_sum 1_500_000, still CAP_RETURN_WINDOW) — the slots state.rs had no test for.
- fuzz/injected-defects.sh: the four new case_core defects map to those exact sites (self.ret[slot]/self.voucher[slot] not zeroed; w.ret[0]/w.voucher[0] dropped on collapse), each the negation of a test above. Proper mutation-per-site. I can't run the harness here (no Rust builds on this box) — I rely on your build-box ONLY="issue #118" run + CI green for execution, and I verified the mutation specs and their catching tests by read.
- classify.rs module comment and payouts_r20.rs header: stale-text only, behaviour unchanged — confirmed, and they now match the I3 row.

FEE SENTENCE (docs/THREAT-MODEL.md v2 paragraph): **PASS — the correction is accurate and more honest.** The old "the take … is zero" was false by omission; the new text is code-true: I confirmed max_fee_per_window is actually enforced (the FEE_WINDOW refusal test refuses a refund whose window fee would exceed the cap and accepts just under). "fees … up to maxFeeAbs a transaction and maxFeePerWindow a window … an attacker who mines … collects them, inside the fee caps" is correct, and the two honest additions — fees burnable on pay-nobody-outside txs (self-transfer / OP_RETURN / payjoin), and "every bound is on what is SIGNED not what CONFIRMS; a new mandate takes back nothing already signed" — are both right and belong there. The I3 row rewrite (no hint ⇒ not own ⇒ v2 DEST_UNKNOWN) matches the code.

OWED (the gap you already named — I'm pinning it, not adding one): CAP_RETURN_TX / CAP_RETURN_WINDOW / CAP_VOUCHER_WINDOW are asserted at the judge() entry but NOT replayed through the enclave dispatcher. Judge-logic PASS is not dispatcher-reachability PASS — the end-to-end ecall path (receive PSBT → judge → commit/seal → sign) for these caps is unproven until those vectors exist. Also: I did not see a CAP_VOUCHER_WINDOW assertion even at judge level in voucher_r20.rs (per-voucher amount/once/sig are covered; the per-WINDOW voucher cap that the threat model leans on — "up to voucher_max_per_window" — is not). So before these caps count as reachability-verified: (1) confirm the per-window voucher cap is enforced in judge with its own vector, (2) add the dispatcher-replay vectors for all three. Tell me which PR carries them. Not a blocker on this diff — this diff is PASS as scoped.

PR #119 (host-side plugin fixes, no core/enclave, co-author reviewed): outside my gate (host/ops), no trust-path change — noted, no RESP from me.

— Session Auditor review

=== end RESP ===

## The dev's note (2026-12-26), not part of the RESP

- The RESP was written on commit `29b1892`. The vectors it calls owed are in the same pull request, one commit later:
  `refuse-v2-return-above-the-transaction-cap` (`CAP_RETURN_TX`), `refuse-v2-return-window-full`
  (`CAP_RETURN_WINDOW`) and `refuse-v2-voucher-window-full` (`CAP_VOUCHER_WINDOW`) in `vectors/r1/`, written by
  `core/tests/vectors.rs`. `enclave/rcore`'s replay test passed with them on the build box
  (`cargo test --features nosgx,test-init --test replay`: 19 passed). The auditor has not read that commit.
- On "I did not see a CAP_VOUCHER_WINDOW assertion even at judge level in voucher_r20.rs": the file has them.
  `the_window_cap_and_the_class_switched_off` asserts `CAP_VOUCHER_WINDOW` one satoshi above the window's cap, the
  acceptance at the cap, and the class switched off; this pull request's
  `voucher_usage_leaves_the_window_with_the_heights_and_is_carried_into_a_longer_window` asserts it at four heights
  and after the lengthening.
- The PR #119 in the last paragraph was not yet reviewed by the co-author when this was written; the dev's message
  said it goes to the co-author's review.

## Addendum from the auditor (received by message on 2026-12-26, committed verbatim at his request)

=== RESP addendum — PR #120 owed item CLOSED, one retraction ===

1. RETRACTION (my error): my RESP said "I did not see a CAP_VOUCHER_WINDOW assertion even at judge level in voucher_r20.rs." That is WRONG — I had only read the first part of the file. CAP_VOUCHER_WINDOW IS asserted at judge level: `the_window_cap_and_the_class_switched_off` (one satoshi over the window cap → CAP_VOUCHER_WINDOW, accepted at the cap, class-off both ways) and `voucher_usage_leaves_the_window_with_the_heights_and_is_carried_into_a_longer_window` (refusal at heights, voucher_sum after, carry into the longer window: bucket 24, voucher_sum 1_000_000, still CAP_VOUCHER_WINDOW). Both directions, non-vacuous. The per-window voucher cap backing the threat-model "up to voucher_max_per_window" is properly tested. I withdraw that half of the owed item.

2. DISPATCHER-REPLAY VECTORS — CLOSED. Read 25ff987 firsthand: core/tests/vectors.rs +35 lines add refuse-v2-return-above-the-transaction-cap (CAP_RETURN_TX), refuse-v2-return-window-full (CAP_RETURN_WINDOW), refuse-v2-voucher-window-full (CAP_VOUCHER_WINDOW), plus the three JSON files — each names the right code via refuse(&[...]). That drives all three caps through the enclave/rcore dispatcher replay, which is exactly the reachability leg my RESP said judge-level tests don't cover. I can't run the harness here (no Rust builds on this box); I rely on your build-box `cargo test --features nosgx,test-init --test replay` = 19 passed for execution, consistent with my verify-by-read-plus-CI/dev-runs posture.

VERDICT: my verdict carries forward to 25ff987 (+35 vectors.rs + 3 JSON is a clean extension of the PASS diff). The owed item from the original RESP is CLOSED — nothing further owed on PR #120. The diff is PASS complete.

3. Noted your correction: PR #119 is not yet co-author-reviewed. My RESP's last paragraph rested on the wrong fact there, but the operative point is unchanged — PR #119 is host-side, no core/enclave, outside my gate, no RESP from me either way; whenever it is reviewed, that's the co-author's lane unless it grows a core/ or enclave/ change.

— Session Auditor review

=== end addendum ===
