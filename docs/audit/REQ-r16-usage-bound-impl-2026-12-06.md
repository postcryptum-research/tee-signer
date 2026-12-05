# REQ-r16 — IMPL — 2026-12-06

**Status:** sent to the auditor 2026-12-06 for the IMPL review. Branch `r16-usage-bound` on `main` `a2efbef`
(R14 + R15, IMPL-PASS at `54e4000`). Design: `REQ-r16-usage-bound-design-2026-12-05.md`, DESIGN-PASS relayed in
`RESP-r16-usage-bound-design-2026-12-05.md`. R16 joins R14 + R15 in one measurement; `d07a6e13…` is not signed.

## 1. §1 — the usage bound (`core/src/judge.rs`, `core/src/reason.rs`, `core/src/state.rs`)

- The per-label loop checks the **live** length before every push (note 1): a label with no entry, when the list holds
  `MAX_TRUSTED_USAGE` (now `pub`, one constant for judge and decode), adds `Reason::TrustedUsageFull`
  (`TRUSTED_USAGE_FULL`, appended) and `continue`s — no push, no slot or ring-sum access, no cap check for that label
  (note 2). The refusal returns through the existing `(Refusal, false)` path: no state change, no disarm.
- Vectors: `core/tests/issue_40.rs` (the reproducer, now green: the 65th label refused with no state; a label already
  in the list still charged at 64); golden `refuse-trusted-usage-full` and `accept-trusted-usage-last-slot` (63 other
  labels: accepted, 64 entries), replayed through the dispatcher by `enclave/rcore/tests/replay.rs`.

## 2. §2 — one state version per build (`core/src/state.rs`)

- `State::decode` refuses `version != STATE_VERSION_WINDOW`; the v1–v3 window branch, the pre-R12 tail branch and
  the constants `STATE_VERSION`, `STATE_VERSION_TPM`, `STATE_VERSION_OPS` are removed (the spent numbers are named
  in the comment).
- **A fact the design did not state:** the 51 golden vectors in `vectors/r1/` were version-1 states (last written
  before R9) and reached `State::decode` in the three replay runners (`enclave/rcore/tests/replay.rs` through
  `TEST_INIT`, `signerd replay` against a test-init build, the fuzz replay) — test paths only, but they kept working
  through the migration branch. They are re-issued by the generator (`TEE_VECTORS_OUT`, as `vectors/README.md`
  says): **only `state_hex` differs in each of the 51 files** (checked field by field against `HEAD`); names,
  verdicts, reasons, PSBTs and mandates are identical. Asked of the auditor: confirm the re-issue is acceptable for
  the "R1 bar".
- Vectors: `state_encoding_roundtrips_and_other_versions_are_refused` (well-formed v3, v2, v1 blobs refused; the v4
  body under versions 0, 1, 2, 3, 5, 65535 refused); `decode_round_trips_the_ring_and_refuses_a_malformed_one`.

## 3. §3 — the counting tail

The doc comment of `Window` (`core/src/state.rs`), `docs/POLICY.md` (`window.blocks`), `docs/DESIGN.md` §10,
`docs/ENCLAVE.md`, the header of `core/tests/window_r15.rs`. Vector
`the_reaccept_delay_at_both_ends_for_w_144_and_w_133`: for both windows, refused `N·b` and accepted `N·b + 1` blocks
after a spend in the last block of its bucket; refused `(N + 1)·b − 1` and accepted `(N + 1)·b` after one in the first.

## 4. Fuzz (not product code)

- `policy.rs`: a knob puts 64 or 63 foreign labels with usage into the window; the model predicts
  `TRUSTED_USAGE_FULL` from the REQ's number (64), not the enclave's constant, and skips that label's cap as the
  enclave does; **F8-R16**: every accepted state equals the decode of its encoding. Three seeds.
- `targets.rs`, `dispatch.rs`: an accepted state, and an opened envelope's state, is of the current version and
  canonical; the old-version allowances are gone. Seed `negative-version-3`.
- `fuzz/injected-defects.sh`: 54 cases; the two new ones run by hand on this branch — the guard removed: CAUGHT
  ("ACCEPTED although the rules refuse: TRUSTED_USAGE_FULL", and a corpus entry); version 3 admitted: CAUGHT
  ("a state of another version decoded").

## 5. Outside the measurement

`docs/POLICY.md` says what the enclave **signs** within any `W` consecutive verified heights and names held
transactions (#41.1); `TRUSTED_USAGE_FULL` in POLICY §6 and FAQ (EN, RU); the BTCPay plugin lists it among the
transient reasons (it heals with time, like a window cap). #39 is PR #42 (IMPL-PASS at `cc2a842`).

## 6. Gates run on the branch

`core`, `enclave/rcore` (`nosgx,test-init`), `host/signerd` (`nosgx,tss`), `owner/owner-cli`: fmt, clippy `-D
warnings`, tests — green. `fuzz`: clippy and the replay gate — green.
