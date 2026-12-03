# RESP-r15 — L-04: a bucketed sliding window — DESIGN — 2026-12-03

**Recorded by the dev from the auditor's message of 2026-12-03** (the auditor session, firsthand at `7eeac6e`: the REQ and
the v3 `Window` state in `core/src/state.rs`). **Verdict: DESIGN-PASS**, all four questions accepted. R15 implementation
proceeds on `r15-sliding-window`; it is verified in the combined review with the deferred parts of R14.

## §3 exactness — re-derived independently

Any `W` consecutive blocks touch at most `floor((W−1)/b) + 2` buckets, and `floor((W−1)/b) + 2 = ⌈W/b⌉ + 1 = N + 1` with
equality at the worst alignment (checked for `b | W` and `b ∤ W`). At the last charge (height `h`, the head bucket) every
earlier charge inside the window sits in a bucket `≥ i(x) ≥ i(h) − N = head − N`, inside the ring of `N + 1`: the ring sum
captures every charge of any `W`-window ending at the current one, so the sum stays within the cap and there is no boundary
burst. `N` buckets miss exactly one bucket at the worst alignment — REQ-r14 part C's error. `N + 1` is necessary and
sufficient.

## §6 answers

1. **`N + 1` buckets, the conservative tail — accept.** Over-counting (a spend counts `W … W + b − 1` blocks) never admits
   more than the cap; the `(1 + 1/N)` alternative knowingly admits a burst above it.
2. **`K = 12` fixed in code — accept.** A precision knob, not a security bound (`W` and the caps stay in the mandate); the
   owner signs nothing new. `N ≤ 12`, so `N + 1 ≤ 13 = MAX_BUCKETS`. POLICY.md states that the tail scales as `W/K`.
3. **Collapse, do not refuse v3 — accept.** v3's tumbling sums into the head, and a window-length change's whole ring into
   the head, both count past usage for a full window from now — never an under-count; the collapse carries usage across
   with no discontinuity.
4. **A reorg below the head charges into the head — agree.** Fail-closed; the head never moves back.

## IMPL checkpoints (for the combined review)

1. `checked_add` across all `N + 1` slots plus the candidate (13 × `u64` can overflow), refused as `Overflow`.
2. Underflow-safe height arithmetic: `h − origin`, `i(best) − head` through `checked_*`.
3. The trusted list bounded at decode as each ring is bounded by `MAX_BUCKETS`, so a crafted v4 cannot blow up the state.
4. Head and origin monotonic across the v3 → v4 migration and across seal/unseal (the "best heights non-decreasing"
   premise rests on it).

The §4 differential invariant (a brute-force sum over every `W`-interval within the cap) and the injected defect "the ring
summed over `N`, not `N + 1`, must go red on the burst" are endorsed.
