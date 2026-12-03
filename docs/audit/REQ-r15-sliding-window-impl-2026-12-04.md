# REQ-r15 (+ the deferred R14 parts) — IMPL — 2026-12-04

**Status:** sent to the auditor 2026-12-04 for the combined IMPL review. Branch `r15-sliding-window` (built on
`r14-genesis-anchor` at `94542c5`, which holds the enclave/core IMPL-PASS of R14). The owner's decision: R14 and R15 ship
as one measurement and one migration.

## 1. The deferred R14 parts (RESP-r14 IMPL)

- `ccbddfb` — owner-cli: a born-bound wallet's install record starts TPM-bound (found by the real-TPM e2e); regression
  test red without the fix; `scripts/e2e-tss-local.sh` runs a second wallet born bound to the laptop TPM.
- `67ddd6c` — the R13 rule-3 injected case re-pointed to the guard's new place.
- `4cf5aaa`, `e9251c9`, `956bd2d` — C-R14-3 (closed by the auditor at `956bd2d`): Microsoft's root pinned, the public
  fixtures committed, `--accept-root` removed. **Reconciles REQ-r14 IMPL §3.4:** no root override exists any more.
- Part B's owner-cli verifier and its throwaway-chain negatives as sent (`tpm_provenance.rs`), plus `real_azure_chain`.

## 2. R15 (`abb600f`), per the DESIGN-PASS

- `core/src/state.rs`: `Window { origin, head, bucket, outflow, unlisted, fees: Vec<u64>, trusted: Vec<(label,
  Vec<u64>)> }`, rings of `N + 1` (`window_geometry`: `b = ceil(W/12)`, `N = ceil(W/b)`, `MAX_BUCKETS = 13`).
  `roll_window`: a geometry differing from the mandate's collapses the ring into one bucket at `best` (saturating — the
  larger usage is the stricter), then `advance_to(best)` zeroes the slots passed over (at most `N + 1`) and moves the
  head; `best` below the head's range moves nothing. Labels whose ring is all zero after an advance drop out.
- Encoding v4 (`STATE_VERSION_WINDOW`); v1–v3 decode with the tumbling sums in slot 0 of a fresh ring whose origin is the
  current best (`max(best, start)`), head 0 — counted for a full window from now; re-sealed as v4. Strict v4 decode: one
  ring length for every ring and every trusted ring, `2 ≤ len ≤ 13` (the list bound), `bucket > 0`; the trusted list
  bounded by `MAX_TRUSTED` as before.
- `core/src/judge.rs`: each cap against `ring_sum` (checked; `Overflow` refusal) plus the candidate; the trusted label's
  candidate added into its head slot, then the ring summed; the commit adds into the head slot only.
- Status (`ops.rs`, the fuzz mirror): the ring sums (saturating for display) and `start_height()` — the oldest counted
  bucket's first height.

**The four IMPL checkpoints:** (1) `ring_sum` is `try_fold` with `checked_add`, the judge refuses `Overflow`
(`a_sum_over_the_ring_that_overflows_is_refused`); (2) `best.checked_sub(origin)`, `idx.checked_sub(head)` — a
negative is "no move"; slot arithmetic `checked_rem`/`checked_add`; (3) every ring bounded at decode by `MAX_BUCKETS`
and the trusted list by `MAX_TRUSTED`, lengths cross-checked; (4) the head only advances (`advance_to` returns on a
negative step); a collapse sets `origin = best` and `head = 0`, so the head bucket's first height never moves back except
on a reorg collapse (lower `best`), which counts longer — and the migration puts the origin at the current best.

## 3. Vectors and gates

- `core/tests/finding_l04.rs` — the reproducer of `9ee6a9c`, inverted: `CAP_WINDOW` one block after the old boundary.
- `core/tests/window_r15.rs` — both sides of the expiry edge for outflow, unlisted, fees and a trusted label (refused at
  `h`, `h + W − 1` and the last block of bucket `i + N`; accepted from bucket `i + N + 1`); a partial budget sliding; a
  reorg below the head; the geometry for `W` = 1, 11, 12, 13, 144, MAX and all `W ≤ 2000` (`N·b ≥ W > (N−1)·b`, ring ≤
  13); a lengthening collapsing and the same length keeping the ring; the committed v1 vector migrated and re-sealed v4,
  five malformed rings refused; the overflow; **the differential invariant** through the real judge — four (seed, cap,
  W) runs of 300 spends, both accepting and refusing, every `W`-block interval summed by brute force ≤ cap.
- `core/tests/override_r12.rs` — v3/v2/v1 blobs synthesized from v4 (the window section swapped) decode and re-seal v4.
- The committed `vectors/r1` (v1 states) replay through the migration in rcore and fuzz unchanged.
- Fuzz: the policy oracle (F8) sums the ring, the fill split between the head and the oldest slot, the charge asserted in
  the head; **F8-R15**, an expiry oracle computing `b` and `N` from the REQ's definition, not from the code; state_decode
  and the dispatch model: v1–v3 old, re-sealed v4. Seeds regenerated.
- **Injected defects (52 cases; the four R15 ones run by hand through the script's own functions, all CAUGHT, tree
  restored):** the ring of `N` (F8-R15; under it the differential also fails: 1 026 571 in 144 blocks over a 1 000 000
  cap), the passed slots not zeroed, no collapse on a length change, the judge summing only the head.
- Gates: core (also `hollow-test`), rcore (`nosgx,test-init`), signerd (`nosgx,tss`), owner-cli, fuzz 7/7.

## 4. Docs

`POLICY.md` `window.blocks` (exact over any `W` blocks from R15; the `W/12` tail; a lengthening counts past spends for a
full window; earlier builds tumbling); `THREAT-MODEL.md` L-04 closed from the R15 build. ENCLAVE.md (state v4, envelope
v2, card v3), DESIGN §10 and CONDITIONS at the PASS.

## 5. Questions

1. Dropping all-zero trusted labels at an advance (keeps the list bounded by live usage, canonical) — fine?
2. The migration's origin at `max(best, start)` rather than the v3 start — the conservative reading of Q3; agree?
