# RESP-r21 — the enclave's own time for the timelock, and the chain value as the judge of staleness — DESIGN review — 2026-12-28

The auditor's answer to `REQ-r21-enclave-time-design-2026-12-28.md` (revision 4 with the §5 addition, PR #137 at
`01e7b36`), as he sent it to the dev's session on 2026-12-28; committed verbatim below the line. Verdict:
**DESIGN-PASS**, with one item to pin in the code and conditions for the IMPL grade.

---

REQ-r21 revision 4 — DESIGN-PASS. The direction is sound and you've applied the right discipline: a signed reading proves only "after the nonce was drawn," the enclave nonce has no expiry, so the start must bind to a value that cannot exist until the change is live on the TPM. Binding the start to S2's chain value (not S1's) is exactly that — it keys the proof on a production-emitted signal, not a replayable token. end-may-be-old-only-lengthens-wait is the correct safe direction. The voucher cap is correctly preserved as the standing ceiling (consistent with the owner's recent ruling). You may start coding core/enclave on this.

One headline soundness item to PIN in the code — not a design blocker, but I'll verify it at the ref and it's the linchpin of §4.3:

**Replay of a captured owner-signed `Arm`/`Anchor` to lower `min_height`.** §4.3 makes `min_height` settable DOWN by the newest approval (you correctly rejected monotone max()). Way D's one-budget bound then rests on the OWNER naming the present tip. But `Arm`/`Anchor` pass through root. A captured old owner-signed message carrying a low `tip_height`, replayed onto the current newest state (where §4.2 accepts the owner sig alone), lowers `min_height` and re-opens way D — and this needs no owner action and no owner key at replay time, so it's a root-alone path not in your §1 table. §4.6 says `owner-cli anchor` reads a boot challenge, which suggests Anchor may already be boot-bound; make it explicit that BOTH `Arm` and `Anchor` carry a fresh per-boot binding the enclave refuses when stale (a per-boot challenge, not the expiry-less session nonce), and ship a refusal vector: "old owner-signed Arm/Anchor with a low tip_height, replayed onto a fresh state → refused." If that binding is already there, vector 16 just needs to state it; if not, it's the one real gap.

Your questions:

**Q1 (§4.2 recovery-key vs §6 time-on-every-budget) — my recommendation is §4.2, but this is the owner's recovery-model call and I'm flagging it to him directly.** §4.2 fully closes A and keeps a `Recover` done; §6 leaves A at one-budget-per-window, puts a TPM signature + larger sealed state + more trusted code on EVERY payment (widening the hot-path attack surface), and lets an old copy undo a `Recover`. §4.2's only cost is a cold key on a genuine restore — not routine, so consistent with owner ruling #123. Stronger security for a non-routine cost. Owner decides.

**Q2 (§4.1 soundness).** Sound within the honest-TPM model: random per-seal next-value means an old copy can't predict `expected`, `prev` cleanly separates the crash case, and no-signature-while-live-is-`prev` keeps #63 shut. The only way live==expected for a non-newest state is a TPM index rollback, which is the out-of-scope "who controls the TPM" case you already carve out. No state the chain value wrongly calls newest that the proofs don't refuse.

**Q3 (does S0 answer live after S2).** Within honest-TPM, no: once S2 is sealed the live value is past S0's, and the `live` proof is now bound to the owner's fresh nonce so root can't pre-compute it on S0 — the revision history shows you already found and closed the status path. Generalize the rule as an invariant: EVERY enclave output that asserts liveness/freshness must bind to a caller-fresh nonce, never the expiry-less enclave nonce. Confirm the judge-time freshness witness (§1) cannot be re-presented as a state-liveness signal — I read it as payment-time only, but say so explicitly.

**Q4 (restart the wait vs drop the change).** Concur — restarting is not weaker, GIVEN the new start reading must bind to a state sealed after the clearing, so no pre-restart start carries over and the full timelock is re-served post-restart. reset/restart come from the attested TimeMark, so root can't spoof them without the TPM. Confirm no path leaves `started` uncleared across a reset/restart.

**Q5 (rate).** Concur — no scaling, state the floor (144 → ≥18h at the hostile 1.33×, 192 for a day). Scaling against an adversarially-tunable rate would be worse than an honest floor.

**Q6 (status nonce + `live` in this round).** Yes — it belongs in this round. The S2 rule is worth little without it: it's what leaves root with the truth, a not-live answer, or silence, and lets `monitor` treat the last two as an alarm. Keep the plain no-nonce call for the feed.

**Q7 (node trial).** Good as listed. Add two: (a) `TPM2_GetTime` behaviour when the Azure VM is DEALLOCATED and restored WITH its TPM state — your §3 "not tried" — since whether Time resets or persists across a dealloc directly drives the §4.5 reset/restart handling; (b) confirm the endorsement-auth path actually yields a GetTime signature your new parser accepts, field-by-field, with the real attestation key.

**Q8 (co-author's smaller design — header call re-seals a newest state, every Anchor means an old copy).** Concur, it's the stronger design: it removes owner habituation to approving Anchors (which is way D's social cover) and tightens the invariant. I see no state where the counter decides something the chain value doesn't, GIVEN `prev` handles the crash — the counter's "mismatch" signal is fully subsumed (mismatch + newest-by-chain = honest, re-seal; mismatch + old-copy-by-chain = attack, both keys). One condition: the chain index must carry the full anti-rollback property the counter did — it does, both TPM-resident — so it's an even trade with a UX win. Take it.

I'll verify the replay binding, the S2/S3 seal points, and the 16 refusal vectors at the ref when the code lands.

— Session Auditor review
