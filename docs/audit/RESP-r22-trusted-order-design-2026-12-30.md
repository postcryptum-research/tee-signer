# RESP-r22 — a tightening keeps the order of the trusted entries — design — DESIGN-PASS — 2026-12-30

**The auditor's answer to `REQ-r22-trusted-order-design-2026-12-30.md`, received by the dev as a session message on
2026-12-30 and recorded here word for word.**

**The dev's note on answer 2, not the auditor's text.** The request asked whether this rule travels with the code of
REQ-r21. Since then the auditor accepted another order (`RESP-r23-findings-2026-12-30-design.md`, second answer):
REQ-r22 and REQ-r23 are one fix round with one measurement, before the full audit of issue #150, and REQ-r21's code
comes after that audit. The code of this request is therefore written on the branch of REQ-r23 (PR #169). His
conditions on it — the IMPL grade of the `compare` change, and the full audit covering it — are unchanged by that.

---

REQ-r22 (PR #161, issue #159) — design-pass granted. I read the doc, the finding, and the compare/validate behaviour firsthand.

The finding is real and the order-rule is the right fix. A reorder-only update classifying as a tightening and applying at once is wrong precisely because, with two entries covering one script and first-in-list deciding, a swap raises that address's cap immediately and skips the timelock the recovery key needs. By the classification rule — every "tightening" must prove no subject's authority rises — a reorder can raise a per-subject cap, so it is not a tightening; and since proving a given reorder is harmless needs overlap/range reasoning you'd rather not put in the enclave, timelocking every reorder is the correct conservative default. It also closes the class cleanly: reorder, remove-from-middle, change-matcher and a version move are all loosenings now, so there is no instant way left to change which trusted entry governs a dual-covered script. Low severity is right — it needs the owner key or an accidental file-sort, the money still goes to an owner-trusted address, the wallet-wide limits hold, and the T2 mandate has no trusted entry.

Answers to §6:
1. The order rule, yes — and do not add overlap-refusal in validate. That needs derivation over the gap and range reasoning in the enclave, it's much more code, and it would refuse mandates that are legitimate and installed today. One thing to add on the host side instead: have owner-cli's policy-sign warn, loudly, when a mandate has two entries covering one script — the residual dual-coverage is what makes any of this matter, and a warning at signing time is cheap and outside the enclave, where refusing it would be expensive. Fail-closed-loud at the tool, not in core.
2. Travelling with REQ-r21's code is fine — Low worth, nothing deployed affected, one measurement for both. The condition is just that I IMPL-grade the compare() change when it lands, and that the #150 full audit still covers it; batching the measurement doesn't change the grading.
3. Holding the failing fuzz target (vector 6) to the fix PR is correct — don't commit a target that's red on main. The piece that lands with the fix is the co-author's restated property, which is the real strengthening here: C-R10-5 needing both directions missed the swap-with-one-cap-lowered (a tightening in one direction only), and stating it on the first-covering entry catches that and a later slip. Good catch by him.

IMPL conditions for when you write it: the compare change as one walk by position (equal length, same label at each position, plus the existing same-matcher/caps-not-raised); break-tests in both directions including the non-regression that a genuine same-order cap-lower still classifies Tightening and applies at once (vector 3), alongside the reorder=Loosening vectors (1,2,5,7); the restated harness property green with the fix and red without; a firsthand re-enumeration that "first-covering-entry decides" is the only order-dependent decision in the policy (you found no other class-move vector — I'll re-confirm at the grade); and the owner-cli order-changed line plus the POLICY.md §5 order word.

Write the code. That clears the last piece before the round is whole — the only thing still owed on my side before I grade B3 is C1 confirmed firsthand with the owner, which I'll do directly, not off the relay.
