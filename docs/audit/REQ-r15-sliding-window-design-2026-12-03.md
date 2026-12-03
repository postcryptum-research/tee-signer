# REQ-r15 — L-04: a bucketed sliding window — DESIGN — 2026-12-03

**Status:** sent to the auditor 2026-12-03 for a DESIGN-PASS. **The owner's decision (2026-12-03, relayed):** "R15 вместе
с R14" — the sliding window is built now and ships in the **same** measurement and the same owner migration as R14; R14's
merge and deployment wait for R15's IMPL-PASS. Origin: L-04 of the 2026-12-02 re-audit (RESP-r13 Q3: the tumbling window is
acceptable if stated loudly; the sliding window changes mandate semantics — the owner's call), part C of
`REQ-r14-genesis-anchor-design-2026-12-03.md`, split out as R15 (RESP-r14 Q4).

## 1. The problem, and a correction of the R14 part-C proposal

Today (`core/src/state.rs` `roll_window`, `judge.rs` per-window caps) every cap with a window — `limits.window.maxOutflow`,
`destinations.unlisted.maxPerWindow`, `limits.maxFeePerWindow`, each trusted label's `maxPerWindow` — is summed over
**fixed** windows `[start + kW, start + (k+1)W)`. A spend in the last block of one window and another in the first block of
the next: **2 × cap within two blocks**.

**Correction (self-found):** part C of REQ-r14 claimed that summing the last `K = 12` buckets bounds the boundary burst by
`(1 + 1/K) × cap`. That is wrong: with `K` buckets covering exactly `W`, a cap spent at the end of bucket 0 expires when
bucket `K` begins, `W − b + 1` blocks later — 2 × cap within fewer than `W` blocks. The design below sums **one bucket
more** than the window, which makes the bound exact.

## 2. The semantics (what POLICY.md will say)

> **The cap is the most that can leave in any `W` consecutive blocks — exactly, with no boundary burst.** The price is on
> the conservative side: a spend keeps counting for between `W` and `W + b − 1` blocks (`b`, the bucket, ≈ `W/12`), so the
> budget comes back up to one twelfth of a window later than a pure sliding window would give it back.

## 3. The design

- **Buckets.** `b = ceil(W / 12)`, `N = ceil(W / b)` (so `N ≤ 12` and `N·b ≥ W`); bucket of height `h`:
  `i(h) = (h − origin) / b` with `origin` = the window origin (today's `window.start_height`, initialised to the mandate's
  checkpoint height). For `W < 12`, `b = 1` and `N = W`.
- **State.** `Window { origin, head: u32 /* the newest bucket index */, outflow: [u64; N+1] ring, unlisted: ring,
  fees: ring, trusted: Vec<(label, ring)> }`; rings are fixed-length `N + 1 ≤ 13` vectors (bounded at decode by
  `MAX_BUCKETS = 13`). State encoding **v4**; `STATE_VERSION_OPS` (v3) still decodes: its tumbling sums go into the head
  bucket (they count from now for a full window — conservative), re-sealed as v4.
- **Roll** (`roll_window`, same call sites): with `best` known and `i(best) > head`, advance `head` to `i(best)`,
  zeroing the `min(i(best) − head, N + 1)` buckets passed over. `best` below the head's range (a reorg to a lower height) —
  no move; charges go into the head (they count longer: fail-closed). Never moves backwards, as today.
- **Judge.** The window sum of each cap is the sum of all `N + 1` ring slots (checked adds, `Overflow` refusal as today) plus
  the candidate; the reasons (`CapWindow`, `CapUnlistedWindow`, `FeeWindow`, `CapTrustedWindow(label)`) unchanged. The
  commit adds the candidate into the head slot.
- **Why exact.** Any `W` consecutive blocks `[x, x + W − 1]` touch at most `floor((W − 1)/b) + 2 ≤ N + 1` buckets. At the last
  charge inside them, at best height `h ≤ x + W − 1`, every earlier charge inside them sits in a bucket `≥ i(x) ≥ i(h) − N`,
  i.e. still in the ring, so the judged sum covers all of them: their total ≤ cap. (Best heights at successive charges are
  non-decreasing because the head never moves back; a charge under a lower best goes into the head — later, not earlier.)
- **A mandate update that changes `W`** (only a lengthening is a tightening, `mandate.rs` `clear(nl.window_blocks >=
  ol.window_blocks)`): at activation, `b` and `N` change, so the whole ring's sums collapse into the new head bucket at the
  current best (every past spend counts for a full new window from now — conservative) and the new ring starts. An update
  with the same `W` keeps the ring. A trusted label removed by an update keeps its usage until it expires (as today the label
  is copied, so a removal does not misattribute).
- **Status / report.** `window_outflow` etc. become the ring sums (what the judge would add the next spend to);
  `window_start` becomes the first height of the oldest counted bucket. Field names unchanged; the owner tool's status
  display reads them as "used in the counted window".
- **No new reason, no mandate-format change**, the owner signs nothing new. `PolicySummary` unchanged (the window is
  left out on purpose, `state.rs`).

## 4. Vectors (negative first)

- **The L-04 burst, refused:** `W = 144`, cap spent at the last block of what was the tumbling window; the next block's spend
  → `CapWindow` (today: accepted — the reproducer, committed red before the fix, as for every finding).
- Exactness at the edge: a spend of the full cap at height `h`; a spend at `h + W − 1` → refused; the first height where
  it is accepted is the start of bucket `i(h) + N + 1` (documented, between `h + W` and `h + W + b − 1`) — both sides of that
  boundary asserted, for each capped sum (outflow, unlisted, fees, one trusted label).
- Partial-budget sliding: three spends of cap/3 at bucket-spaced heights; a fourth refused until the first expires.
- A reorg to a lower best: no move, the charge lands in the head; later expiry asserted.
- A jump of more than `N + 1` buckets: the whole ring zeroed, no overflow in the head arithmetic (`u32` `checked_*`).
- `W < 12` (`b = 1`), `W = 12`, `W = 13` (`b = 2`, `N = 7`), `W = MAX_WINDOW_BLOCKS`.
- A mandate update lengthening `W`: usage collapsed and refused against the new cap; the same `W`: ring kept.
- Decode: v3 → head bucket; v4 roundtrip; a ring of the wrong length or > 13 refused; trailing bytes refused.
- **Differential invariant** (property test in `core/tests` and in the fuzz state model): for any sequence of (height,
  amount) charges the ring accepts, the sum over every `W`-block interval ≤ cap — checked by brute force against the list
  of accepted charges.
- **Injected defects** (`fuzz/injected-defects.sh`): the ring summed over `N` slots instead of `N + 1` (the R14 proposal's
  mistake — must go red on the burst vector), the head not zeroing passed slots, the collapse at a `W` change dropped.

## 5. Scope and placement

Code: `core/src/state.rs` (Window, roll, encoding v4, collapse at activation), `core/src/judge.rs` (sums over the ring),
`enclave/rcore/src/ops.rs` status/report fields (values only), the fuzz state model and seeds, `owner-cli` status wording,
`docs/POLICY.md` `window.blocks` sentence, `ENCLAVE.md` state v4. Branch `r15-sliding-window` off `r14-genesis-anchor`
(R14's head is not touched while it is under review); one IMPL review of R15 on top of R14; then **one** build, ceremony and
owner migration for both. No new crate; `no_std`; SafeMath (rule 9) throughout.

## 6. Questions

1. The `N + 1` bucket design and its exactness argument (§3) — accept? Is the conservative tail (a spend counting up to
   `W + b − 1` blocks) the right side to err on, rather than `(1 + 1/N)`-bounded bursts with a timelier return?
2. `K = 12` fixed in code (not a mandate field), as the mandate format stays unchanged — or should `K` be in the mandate?
3. The collapse-into-head at a window-length change and at the v3 → v4 decode — acceptable, or refuse the v3 decode
   outright (the migration is a new wallet anyway)?
4. Best height lower than the head (reorg): charge into the head — agree?
