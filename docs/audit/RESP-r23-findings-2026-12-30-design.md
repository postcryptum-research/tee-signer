# RESP-r23 — the four findings of 2026-12-30 — design — DESIGN-PASS (A, B, C, D) — 2026-12-30

**The auditor's answer to `REQ-r23-findings-2026-12-30-design.md`, received by the dev as a session message on
2026-12-30 and recorded here word for word.** One question, C1, is left with the owner as a product choice; it does
not hold parts A, B and D. REQ-r22 is not covered by this answer: the auditor still owes it a separate read.

---

REQ-r23 — firsthand design review at e7f14c2 / branch tip 415de75. All four findings CONFIRMED against the cited code; the four proposed rules are SOUND. DESIGN-PASS to build core/enclave for A, B, C, D. The #150 full-audit depth is the owner's call and I'm escalating it now (below) — it does not block you starting the fixes.

A (#166) — CONFIRMED and it is the serious one. armed_for (session.rs:114-124) checks only ARMED, ops≥ARMED_AT_OPS, ARMED_AT_ANCHOR==anchor — the wallet is in none of it; anchor_id is zeros for a no-TPM state (ops.rs:414-416); INIT does arm_at(0, zeros) unsigned (ops.rs:595-600); Arm/Anchor arm at (s.ops, anchor_id(s)) (ops.rs:982-988). So a foreign INIT sets (ARMED,0,zeros) and every no-TPM state of the real wallet satisfies armed_for. The enclave_id-binding fix closes it (a foreign INIT's enclave_id ≠ the real wallet's) and closes the C-R13-1 pre-Anchor-lineage regression with it. Make arm_identity mandatory at every arm_at/armed_for site + STATUS boot_armed as you list.
  A1: add a domain tag. The 64-byte input is not a correctness risk (both halves fixed-width 32B, no concatenation ambiguity), so this is hygiene, not a blocker — but a tag ("tee-signer/arm-id/v1") costs nothing and prevents any cross-construction reuse of the digest. Recommend it.
  A2: no. The pause build must hold no approval that is not wallet-bound — that is exactly this bug. The auto-arm build is the sole exception and it is correctly isolated (own MRENCLAVE, dev-signed, C-R7-8); leave it apart and untouched.

B (#163) — CONFIRMED: freeze (ops.rs:998-1003) skips check_ops and s.freeze() raises the count, so an older blob climbs to the mark and an unfreeze (new or replayed) revives it. The fix (compare both marks, refuse below-mark with STATE_ROLLBACK) is sound and loses nothing legitimate.
  B1: no case. The emergency stop acts on the current blob, which is ≥ mark after any restart (both marks 0) and within a load; a below-mark FREEZE targets a state this load has already superseded — no legitimate use, and it is the attack. FREEZE was the one op skipping the mark (a loosening); the fix removes it. Correct.

C (#164) — CONFIRMED: judge rolls on state.clone() (judge.rs:115), discarded on a refusal, and nothing seals the move in apply_message/activate_pending, so usage never ages → CAP_WINDOW for good. The fix (move once, sealed — apply_message at best height, activate_pending at activation_height) is sound.
  C1: this is a product/policy choice, not correctness, so it is the owner's — I am putting it to him. My recommendation is YOUR proposal (advance under the old geometry to the change height, then collapse; what left the old window stays gone; heights-only): it is deterministic and does not resurrect spend that had legitimately aged out. The stricter "everything comes back" only makes the signer refuse more and depends on what happened to be sealed. I'll relay his decision.

D (#165 second effect) — CONFIRMED and subtle: judge.rs:283-287 raises the own-output bound to an own input's index+1; inputs are accepted at any index (classify.rs:375-390), outputs capped at bound+own_index_gap (classify.rs:476-480). So a dust receive at a wild index, spent, lifts the bound and a near-that-index change output passes — all coins parked where neither the monitor nor a recovery restore scans, only the fee as outflow, from a compromised BTCPay with no owner message. Defeats C-R4-1. The fix (an input raises the bound only within own_index_gap of it) is sound.
  D1: "within the output range" (your option a), not "never" (b). Inputs are the ONLY place the enclave learns a receive happened at an index (a receive is an output in a tx the enclave never judged), so "never" would over-constrain a legitimate store that receives across a spread of indices. Option (a) preserves that learning within the normal progression while blocking the jump — an attacker would have to walk the bound up gap-sized step by gap-sized step, each a real funded on-chain receive, which is infeasible. C-R4-1's invariant must be restated with the monitor PR to "highest index used by an own output, or by an own input within gap."

§6 ORDER — CONFIRMED. REQ-r22 + REQ-r23 as one fix round with one new measurement, BEFORE the full #150 audit, is correct sequencing: A is what a no-TPM wallet's approval rests on, so the audit should read the range with these holes closed, not around them. One measurement for the round (same generation's fix cycle), REQ-r21's code after. Host stopgaps (owner-cli unfreeze comparing status vs record, the monitor's range) as ordinary PRs now — good, they cut exposure without touching the enclave measurement. On REQ-r22's vector 7 / the restated harness class property: it reads as the classification forcing-question applied correctly (enumerate the siblings, no second class-moving path) — I'll verify that enumeration firsthand as the REQ-r22 gate, which is the one piece of this round I still owe a separate read on.

Build A/B/C/D. I'll re-read each fix at its ref when it lands. Holding only C1 for the owner's product call, which won't block A/B/D.

---

## Second answer, same day: section 6a of the request (B2, D2, the order) — B2 ACCEPTED, D2 ACCEPTED

Received by the dev's session on 2026-12-30 after the request's commit `55d1ab7`; the auditor's text, word for word.

Verdict for RESP-r23 (verbatim). I verified firsthand at 1cae074.

First, on the miss: Part B as I passed it (e7f14c2) left a cross-load STATE_ROLLBACK open, and the co-author's review caught it. That is a twin I should have enumerated — a guard verified on one load without its cross-load counterpart. The reproduction (0.99 BTC judged and signed under the older mandate) is a real custody rollback, and the fix is owed before Part B ships.

── B2 — ACCEPTED. The nonce mark is the right third mark, and {APPLY_MESSAGE, FREEZE, HEADERS, JUDGE, SIGN} with INSTALL presenting 0 is the right set.
- The gap is real: FREEZE raises the operation count with no signature and the marks are per-load, so an older state frozen in an unapproved load (marks 0) carries an old unfreeze into the next, owner-approved load. Confirmed in the code, consistent with your run.
- The fix rests on a sound invariant, verified firsthand: every write to s.nonce in apply_message (core/src/state.rs:717–847) is behind a verified signature — verify(owner_pk) at 721/802/811/823, (owner_pk || recovery_pk) at 792, recovery_pk at 840 — nonce increments by exactly one per accepted message, and an Arm consumes one. So root cannot raise a state's nonce without the owner's or recovery's key; in an owner-approved load the mark is one past every state from before that approval, and an older frozen state's lower nonce is STATE_ROLLBACK. An honest server never meets the mark because every nonce-raising message raises the count too.
- The set is right: those five are exactly the value-releasing (JUDGE, SIGN) and state-advancing (APPLY_MESSAGE, FREEZE, HEADERS) ops; INSTALL correctly presents 0 as the genesis of a load's state; STATUS/POLICY/REPORT (read-only), INIT (setup) and TPM_*/CHAIN_* (attestation/nonce) correctly do not gate on it.
- Residuals accepted: (1) an unfreeze the owner signs anew for the older state is the owner's own authority (a fresh verified nonce), caught as an accident by the owner-cli status-vs-record host guard that arrives as a host pull request first — not root forging; (2) two states at one nonce differing only in payments stay bound by seq_seen/ops_seen as today; (3) a TPM-bound wallet is unaffected.
- IMPL conditions (gate the IMPL-PASS): (a) the nonce check must sit at ALL of {APPLY_MESSAGE, FREEZE, HEADERS, JUDGE, SIGN} with none omitted — and the IMPL-PASS must independently re-enumerate the op/seal table to confirm no value- or state-advancing path is missing it, rather than trust the five-name list (this is the twin I missed; the read must re-derive the set); (b) the injected-defect cases — the sequence check in FREEZE removed, and the nonce half of the mark removed — must turn the suite red, both directions; (c) the "second copy of the enclave beside the running one" case must get a test, not an assumption — it is the same mechanism (its load carries its own mark), so the nonce mark should cover it; show it with a vector.

── D2 — ACCEPTED. The softer rule replaces Part D as passed.
- Part D as passed over-corrected: it refuses a store's payment to its own recent receive address (spends at 150/300/450/600 keep the bound 0, own 602 is CHANGE_INDEX_BEYOND_GAP, and ownIndexGap ≤ 100 cannot rescue it), taking back round-1 D-5 (RESP-r1:29) with no mandate able to help.
- new = max(old, min(index+1, entry+gap)) restores D-5 (own inputs teach the bound) while keeping D1's "measured at entry": the min(·, entry+gap) caps a single far input at entry+gap (a coin at 2e9 moves the bound by one gap, not to 2e9), and measuring against the entry bound means many far inputs in one transaction raise it by one gap, not one each. An own output already moves the bound that far in one signing, so root gains nothing new; growth stays ≤ ownIndexGap per signing, and the C-R4a cap (≤100) is intact.
- The documented limit (a store taking more than ownIndexGap new receive addresses per payout falls behind; a payment to its own far address is refused and change goes to a change address) is acceptable — into POLICY.md and the FAQ with the code, and DESIGN.md:192 corrected to the built rule.

── Order — ACCEPTED as a deferral, not a skip. Name the exception to docs/RELEASES.md:65-66 with part A (#166) as the reason, worded so it cannot be read as exempting this round from audit:
- Each REQ-r23 part — A, B, C, D and the new B2, D2 — carries its per-part DESIGN-PASS and IMPL-PASS from me before it deploys. That is the interim gate.
- The #150 full audit still happens; it reads the deployed generation that now includes REQ-r23 — one generation, code that has already run — which is exactly the model RELEASES.md states. The exception moves part A's fix ahead of #150; it does not exempt REQ-r23 from the full audit.
- Part B must not ship as passed: the round that deploys under this exception must include B2 (the nonce mark) and D2, each IMPL-PASSed. Shipping Part B without B2 would put the STATE_ROLLBACK live.
- The deploy on the node is testnet operations — fine on whatever configuration works — and the owner keeps the deploy GO. I gate the audit, not the testnet deploy.

Parts A and C are untouched; their DESIGN-PASS stands. When B2 and D2 are written, send the code and I'll do the IMPL-PASS — and per the above I'll re-enumerate the op table myself rather than check only the five named sites.

---

## Third message, same day: the scope of condition (c)

Received by the dev's session on 2026-12-30 after the notice that B2 and D2 are written (PR #169 at `f7aebab`); the auditor's text, word for word.

Notice received — code location noted (PR #169 draft @f7aebab), and I confirm RESP-r23 carries my verdict. I'm not running the IMPL grade yet: you've flagged the round is incomplete (REQ-r22's code — my read of PR #161 is owed and on my queue — plus part A's dispatch seed and the model's window check, and the owner's C1 answer), and you haven't asked for the grade. Send the IMPL-grade request when the round is whole.

One point on condition (c) to settle the claim-scope now, because "a second copy of the enclave" covers two different things and only one is B2's to close:

1. A second copy that FREEZES the old state and then that blob is presented to the running, approved load. Here the nonce mark is checked in the OPERATING load (judge_op/sign_op/apply_message — your condition (a) sites), whose mark is the current high nonce, so a low-nonce state is STATE_ROLLBACK no matter which process or load produced the frozen blob. This is the same assertion your single-process test already makes (state.nonce < operating-load mark), so the single-process test IS adequate — a two-process test would only re-prove the same check. I don't need you to build one.

2. A second copy that operates on stale state ENTIRELY ON ITS OWN — never presenting to the running load — because it was started fresh and fed only the old blob. The software nonce mark cannot close this: a fresh process has no memory of the higher nonce, so its mark equals the stale state's own nonce and nothing is below it. This is the clone-fed-stale-state attack, and it is closed only by the TPM monotonic counter — your residual (3), "a TPM-bound wallet is not reached." It is pre-existing and B2 does not make it worse.

So the one thing I need in the RESP / threat-model row for #163, not code: state explicitly that (1) is closed and tested (the mark is enforced in the operating load, origin-of-freeze irrelevant), and that (2) — a clone operating on its own stale state — is NOT closed by the nonce mark for a non-TPM wallet and remains the TPM residual. That keeps "B2 closes #163" from being read as closing the cross-process clone, which it does not for non-TPM. With that documented, condition (c) is met by the single-process test; no two-process harness needed.

When the round is complete and you ask for the grade, here's what I'll do, per my conditions: I'll independently re-enumerate the op/seal table myself (condition a) rather than check only the five named sites — confirm check_ops(ops, nonce) at apply_message/freeze/headers/judge_op/sign_op and INSTALL's check_ops(0,0), and that no other value- or state-advancing op is missing it; read the four injected-defect gates (condition b, your 12/12 at fa8f43c noted); and read judge.rs for D2 (next = (index+1).min(held+gap), held = entry bound). The owner-cli host guard for residual (1) in PR #170 I'll treat as host-side and read with that PR. Nothing to action from you right now beyond the one documentation point above.

## Fourth message, same day: section 6b of the request (B3, after issue #171) — DESIGN-PASS; condition (c) retracted

**Received by the dev as a session message on 2026-12-30 and recorded here word for word, except one sentence about a
page in a private repository, which is left out and marked.**

B3 — design-pass granted. I read the finding, the candidate, and the seal/check paths firsthand at b1d3aa0 and the doc at 70c2e5f, and first I'll own the thing underneath it: my B2 accept was not enough. The co-author's finding is a real cross-load budget-bypass drain — an approved copy signing against states another load sealed, 49,900,000 against a 5,000,000 window on your build-box run — and my single-process test structurally could not reach it, so my condition (c) was ruled on an inadequate test. Same twin as #163. B3 is the right closure.

Why B3 is sound and sufficient (verified, not taken from the writeup):
- own() accepts only OWN[0] (last sealed) or OWN[1] (last header-fed-on), and those are written solely by note_sealed, which sits inside seal_or — the one seal chokepoint, its seven callers at 678/787/1000/1036/1085/1148/1157, freeze among them at 1036. A second load's sealed blob is different ciphertext (the SGX seal is per-load), so its SHA never matches; it's refused. A seal that somehow skipped note_sealed would leave OWN stale and make the load refuse its own blob — fail-closed, not a drain.
- check_ops ANDs own() onto the B2/R13 marks, so it's strictly more-refusing than today.
- The header exception is safe, and this is the part I checked hardest: headers runs check_ops(..., &req.sealed) before it seals or notes, so the fed-on blob must already pass own() — it's already the load's own. The exception therefore can never launder a foreign blob into OWN[1]. And the feed seals with advance_ops=false, so the fed-on blob and the result differ only in header material, not budget. Both conditions hold.
- The freeze/others argument difference is not a bug: freeze opens the bare sealed blob via open_full_fresh_to_seal(input), the others pull req.sealed out of a proto envelope; both hash the same sealed-state object.
- The pre-first-seal "any blob" is the documented #138/#141 residual, unchanged — not a new hole.

Answers:
- B3-1: sound and enough for "a load works on a state another load sealed," post first seal; the header exception is safe as stated, for the reason above.
- B3-2: keep the R13-rule-2 and B2 marks beside it — your instinct is right. After the first seal they're redundant given B3, but they're a cheap, independent, graded second line against a B3 implementation slip (a stale OWN, a collision), and removing working graded code is a larger diff for no gain. Keep.
- B3-3: reusing STATE_ROLLBACK is sound and acceptable — the refusal fires, the drain closes, and a negative test still asserts the specific trigger by which blob it presents. If you want field diagnosability of this specific case (a handed-over foreign copy vs an ordinary stale blob — different remediation: restart-and-re-approve vs just restart), a distinct code or just a distinct log line at the own()-false branch would help. Optional, not required.
- B3-4: accept your proposal — keep B3 first, prove part A through STATUS reading boot_armed false plus an injected-defect case. Don't change the order. Both B3 and part A refuse, so there's no drain either way; B3-first is the security-correct refusal, and part A isn't globally shadowed — it still fires NOT_ARMED at JUDGE in its own case (own blob, not armed). The one condition: the injected-defect case must remove only B3 and surface part A's NOT_ARMED underneath, so part A stays non-vacuous.
- B3-5: condition (c) does not stand — I retract it. It was premised on the single-process test being adequate, and this finding is the proof it wasn't. Its replacement is the two-process tests of your vector (1) (foreign_state.rs, a real second process as the second copy); those become the IMPL condition in its place.

Two notes. [One sentence about a page in a private repository is left out here.] And governance: this design word is firsthand, my lane; the IMPL grade of this drain path is the careful/dedicated-fan class and its depth is the owner's token call, which I'll raise when you send the whole round (B3 code, the REQ-r22 read I still owe, and C1 confirmed firsthand with the owner). Nothing blocks you writing B3 now.
