# RESP-r15 (+ the deferred R14 parts) — IMPL — 2026-12-04

**Recorded by the dev from the auditor's message of 2026-12-04** (the auditor session, firsthand at `0cff158`, impl
`abb600f`). **Verdict: IMPL-PASS, no defect** — R15 and the parts of R14 deferred from `94542c5` (whose enclave/core
IMPL-PASS is `RESP-r14-genesis-anchor-impl-2026-12-03.md`). R14 + R15 are one measurement and one owner migration;
build, ceremony and deployment are the owner's call.

## The four checkpoints, in code

1. `ring_sum` folds every slot with `checked_add` → `Overflow`; the candidate is added with the checked `add`; the commit
   writes the head slots and the trusted rings only on accept — a refusal mutates nothing.
2. `advance_to`: `checked_sub(origin)`, `checked_div(bucket.max(1))`, `checked_sub(head)`; a reorg below the head is no
   move, the charge lands in the head; a jump of a ring or more zeroes the whole ring; no panic path.
3. Strict v4 decode: every ring capped at `MAX_BUCKETS` by the list bound, then `bucket == 0`, `n < 2` or unequal
   lengths refused — exactly `2..=13`, equal lengths, `bucket > 0`; the trusted list bounded.
4. Head and origin are encoded and decoded, so they survive a seal unchanged; the head only increases in `advance_to`.

## §5

1. **Dropping all-zero trusted rings at an advance — correct.** A label is kept iff any slot is non-zero; a near-cap
   label is never dropped; the candidate is not in the ring when the roll runs; a same-call spend re-creates the entry.
2. **The migration's origin `max(best, start)` — confirmed**; the sum in slot 0 (the head) counts a full window from now.

## Tests and injected defects

The two-sided expiry edge for all four caps (the arithmetic checked: a charge at `o + 63` expires at `o + 216`, 153 blocks
∈ `[W, W + b − 1]`); the geometry invariant over `W ≤ 2000`; the differential through the real judge, four
configurations including `b = 1` and `b = 13`, asserted non-vacuous; the v1 migration driven by the committed vector; the
ring-sum overflow; five malformed rings. The four R15 injected cases are mutations at the exact sites, each caught ("N not
N + 1" yields a ring of `N` and the differential's 1 026 571 > 1 000 000 burst).

## The deferred R14 parts

- `ccbddfb` (the born-bound record): sound; it removes a first-status false positive, and a later unbound status is still a
  REVERT.
- `67ddd6c`: the rule-3 (a) pattern matches `ops.rs:563`, rule-4 (b) stays at `ops.rs:321`; each hits one line; red.
- Part B with `real_azure_chain`: the pin equals Microsoft's published root; `build_chain` pins by SHA-256, terminates at
  the root, honours the CA flag and pathLen, verifies every link, checks validity; the real CA-03 → root verifies with the
  validity and tamper negatives.

## Residuals (labelled, non-blocking; one remains — the clock)

- `valid_at` uses the owner's clock for certificate validity — acceptable: the owner is the trust root on their own
  machine; the certify nonce gives freshness independent of the clock.
- The whole-ring-zero path on a jump of `N + 1` buckets or more: raised as lacking an explicit vector; the dev pointed to
  `core/tests/transitions.rs` `window_slides_by_buckets_and_never_moves_back` (a jump of 20 buckets, head 33, sum 0); **verified by the auditor at `0cff158` (lines 436–448, with the reorg behind the head), retracted — closed.**
