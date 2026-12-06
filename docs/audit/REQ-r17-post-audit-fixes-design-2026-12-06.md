# REQ-r17 — the fixes of the full re-audit of 2026-12-06 in `core/` and `enclave/` — DESIGN — 2026-12-06

**Status:** sent to the auditor 2026-12-06 for a DESIGN review. Tracked in issue #49. No `core/` or `enclave/` code is written; the branch
`r17-post-audit-fixes` holds this file and the reproducers (`cb7c88c`, tests only, red on `main`).

**Source.** The full re-audit of `main` at `daf2ba4` (two lines, the session auditor's and the independent one):
High 1, Medium 5, Low and info. This REQ takes every finding that lies in `core/` or `enclave/`; the host, the owner's
tool, the plugin and the build recipe are fixed outside it, a reproducer before each fix. The dev read every site and
reproduced H-1, F1, F3, F4 and F13.

**The owner's rule for this cycle (2026-12-06).** Only fixes of this audit's findings merge until the release. The
auditor re-reads the fixes and nothing else: his approval on the pull request is the implementation review, and no
second full audit follows in this cycle.

**One measurement.** `core/` and `enclave/` are byte-identical at `ed8f584` (deployed, `b6cf8d05…54df`, signet) and
`daf2ba4`, so every finding below is in the deployed build. The fixes change the measurement; they ship as one build
and one new wallet. No state field is added or removed, so the state version does not move.

## 1. H-1 (High) — taking an address out of a trusted class is a loosening

**Confirmed.** `mandate.rs:625-635` walks the new list only, so an installed entry absent from it is never looked at,
and `matcher_tightening` (`:682-691`) accepts a descriptor with fewer branches or a smaller gap. `state.rs:675-686`
installs a tightening at once. The addresses that left the class are unlisted from that moment: the unlisted caps apply
where the entry's caps did, and the unlisted usage does not include what was paid under the label (`Window.trusted` is
per label, by design). With an entry held tighter than the unlisted class, the holder of the owner's key alone raises
what may be paid to the address, at once.

**Reproducers** (`core/tests/reaudit_1206.rs`, red on `main`): `h1_removing_a_trusted_destination_is_a_loosening`
(`Ok(Tightening)`), `h1_narrowing_a_trusted_descriptor_is_a_loosening` (gap 20 → 5; branches `[0, 1]` → `[0]`),
`h1_the_removal_waits_the_installed_timelock` (through `apply_message`: no pending, the new mandate judges at once; the
recovery key's cancel inside the timelock). Control, green: lowering the caps of an entry that stays is a tightening.

**Design.** The set of trusted classes may not change in a tightening:

- every installed entry is in the new list under the same label with an **identical** matcher, and every new entry is
  in the installed list (as today); anything else clears `tight`;
- the caps of an entry may be lowered (as today);
- `matcher_tightening` is removed: a matcher is equal or the change is a loosening.

So in a tightening every script keeps its class and its label, the caps of each class do not rise, and the usage stays
where it was counted. That is the property the fuzz oracle will state (below), and it needs no per-script proof.

**What the owner loses, and what replaces it.** A destination can no longer be removed at once. To stop payments to it
at once the owner lowers its two caps (a tightening, applies at once); the removal itself then waits the timelock like
any change of the list. `POLICY.md` §5, the FAQ (EN and RU) and `owner-cli`'s message for a parked update say this.
If the validation refuses a cap of 0 the smallest accepted value is documented instead; the dev checks it at
implementation and reports which.

**Rejected:** keeping removal a tightening when the unlisted caps do not exceed the entry's and the usage is carried
over. It needs a transfer of usage between classes at the update (new accounting in the TCB, and the counted amount
would have to be merged into rings of another class), for the one case of an owner in a hurry, whom the cap change
already serves.

**Vectors (negative first).** The three reproducers; a refusal vector in `vectors/r1` for a payment to the removed
address at the old unlisted cap while the removal is pending (judged by the installed mandate: `CAP_TRUSTED_TX`); the
existing expectations that assert "removal is tightening" are changed and listed in the IMPL REQ. **Fuzz:** the
`compare` oracle gains the class property — for a pair classified `Tightening`, every script matched by an installed
trusted entry (sampled from its matcher) is matched by the entry of the same label in the new mandate, and no cap of
that entry or of the unlisted class is higher. **Injected defects:** two cases (the removal check dropped; the matcher
equality relaxed to the old rule), each caught by a vector and by the oracle.

## 2. F1 (Medium) — SIGN repeats JUDGE's liveness gates

**Confirmed.** `sign_op` (`ops.rs:974-1032`) checks the session's sequence and operation marks and the boot arm; it
does not read `s.frozen`, `s.armed`, `s.chain.frozen` or `not_after_height`. HEADERS does not advance the operation
count, and FREEZE keeps `last_judged`, so a blob frozen after the judgement still carries the charge SIGN looks for.

**Reproducer** (`enclave/rcore/tests/replay.rs::reaudit_1206_f1_sign_refuses_what_judge_refuses_for_liveness`, red on
`main`): JUDGE accepts; a deep fork freezes the chain; SIGN on that blob returns a signature. The second leg (the
owner's FREEZE, then SIGN) was run separately with the first assertion removed: it signs as well.

**Design.** One function in `core/src/judge.rs`, `liveness_gate(&State) -> Result<HeaderRec, Reason>`: `frozen` →
`FROZEN`; `!armed` → `FRESHNESS_SEQ_BEHIND`; `chain.frozen` → `CHAIN_REORG`; no best header → `CHAIN_STALE`; best
height above `not_after_height` → `MANDATE_EXPIRED`. `judge_checks` calls it in place of its five inline checks (same
order, same reasons), and `sign_op` calls it after `activate_pending` and before the `last_judged` comparison. A
refusal at SIGN changes no state and returns no blob.

**Question to the auditor — the freshness witness at SIGN.** The report lists the witness and tip-lag check as the
fifth gate. The dev's proposal is not to repeat it at SIGN, for this reason: the token is the host's input, and the
enclave's `best` moves only when the host feeds headers. A host that wants to sign later presents the token it used at
JUDGE and withholds headers; the check passes exactly as it did at JUDGE. Repeating it stops nothing the host cannot
replay, while the four state gates are facts sealed in the blob the counters force the host to present. If the auditor
rules the other way, SIGN takes the token in `extra` and runs the same witness function, refusing without a state
change where JUDGE would disarm (the disarm is sealed by the next JUDGE).

**Vectors.** The reproducer's two legs; SIGN after an expiry reached by headers (`MANDATE_EXPIRED`); SIGN on a state
disarmed by a later JUDGE (`FRESHNESS_SEQ_BEHIND`); the control (JUDGE then SIGN on an untouched blob signs).
**Injected defects:** the gate's call removed from `sign_op`; each of the gate's branches removed (caught by JUDGE's
existing vectors and by SIGN's new ones).

## 3. F3 (Medium) — the deep-reorg freeze fires only for a verified chain that would win

**Confirmed.** `headers.rs:130-141` sets `chain.frozen` from the attachment point's depth, before any header of the
batch is verified. `recent` keeps `max_reorg + RECENT_EXTRA` headers, so a parent deeper than `max_reorg` is always
available to name.

**Reproducers** (`core/tests/headers.rs`, red on `main`): `f3_an_invalid_header_on_a_deep_parent_does_not_freeze` (a
header failing its own target: `CHAIN_REORG` and frozen, where `HEADER_INVALID` and no change are expected);
`f3_a_valid_deep_fork_with_less_work_does_not_freeze`.

**Design.** The order becomes: attachment point (unknown parent → `HEADER_INVALID`); verify every header of the
candidate (link, bits, target, proof of work, median time, work), any failure → `HEADER_INVALID`, no state change; fork
choice — no more work than `best` → `Ok(0)`, no state change; only then, if the fork point is deeper than `max_reorg`,
freeze and return `CHAIN_REORG`; otherwise adopt. A freeze is then always backed by a chain that is valid by every
rule the enclave checks and has strictly more work. The cost before a refusal is bounded by the batch limit
(`MAX_HEADERS`), as for any batch.

**Vectors.** The two reproducers; the existing deep-fork vector (valid, more work → freeze) stays as the control.
**Injected defect:** the freeze moved back above the verification.

## 4. F4 (Medium) — a pending mandate does not end a freeze

**Confirmed, and reachable.** `activate_pending` (`state.rs:566-585`) replaces the chain view with the pending
mandate's checkpoint when the chain is frozen. HEADERS does not call `activate_pending`, so a batch can carry `best`
past the activation height and a later batch freeze the chain with the mandate still pending; the next operation of
any kind then installs it and clears the freeze.

**Reproducer** (`core/tests/reaudit_1206.rs::f4_a_matured_pending_does_not_clear_a_deep_reorg_freeze`, red on `main`).

**Design.** While `chain.frozen`, the pending **mandate** does not activate; the `from_checkpoint` branch in
`activate_pending` is removed. The freeze ends only by the owner's signed re-pin (`apply_message`, unchanged). With a
mandate pending the path is the one RESP-r10-O01 already has a vector for: cancel (owner or recovery key), then
re-pin. The pending **owner rotation** activates as before: it does not touch the chain view, it has waited its
timelock uncancelled, and holding it back would hand the re-pin to the key being retired.

**Vectors.** The reproducer; frozen with a matured pending → `POLICY_PENDING` on the re-pin, cancel, re-pin applies
(the existing v6, re-asserted with a matured pending); a matured rotation activates while frozen and the new owner's
re-pin is accepted, the old owner's refused. **Injected defect:** the frozen check removed.

## 5. The Low findings in `core/`

- **F13.** `Mandate::validate` gains `bounds::MAX_FEE_RATE` = 1 000 000 sat/vB (`Invalid::Limits` above it); with a
  transaction bounded by `MAX_PSBT` the product cannot overflow. In the judge the `checked_mul` stays and its `None`
  becomes a refusal (`OVERFLOW`) in place of a skipped cap. Reproducer:
  `f13_a_fee_rate_cap_too_large_to_apply_is_not_a_valid_mandate`. The deployed mandate's rate is far below the bound.
- **L-1 (testnet4, BIP94).** At a boundary the retarget is computed from the period's first header's bits
  (`period_bits`) when the network is testnet4, and from the last header's bits elsewhere, as Core does. Vector: the
  real testnet4 header at height 2016 with its predecessors, and a negative control.
- **L-2 (testnet4).** For a fork point in the previous period the period's bits are found by walking `recent` back
  from the fork point to the first header that is not minimum-difficulty, inside that period; when `recent` does not
  reach one, the batch is refused (`HEADER_INVALID`), fail-closed. Vector: the real testnet4 headers 2014–2016, the
  reorg path giving the same verdict as the direct one.
- **F7, F8.** `sign_own_inputs` erases each derived child key after its signature (the helper that erases an `Xpriv`
  moves from the shell into `core`, one copy); `bip39::mnemonic` erases its bit buffer and the index it builds.
  `core` takes `zeroize` as the shell already does (same version, no default features): **a dependency inside the
  enclave that `core` does not name today, though the enclave already links it — the auditor's to accept**, or the dev
  writes the two erasures with `core::ptr::write_volatile` and names no crate.

L-1 and L-2 do not touch signet or mainnet; they are fixed in this build because the header code is one function and
a known wrong branch in it is a caveat the code can simply outgrow.

## 6. The info items on the enclave side

| Item | Proposal |
|---|---|
| `SealedWith.extra` decoded and ignored by APPLY, HEADERS, SIGN | refused when present (`POLICY_INVALID`, `HEADER_INVALID`, `PSBT_PARSE` — each op's existing parse reason); SIGN changes if §2's question is ruled the other way |
| the identity key not erased in `build_init` and `sign_op` | the `SecretKey` built from it is erased after use (`non_secure_erase`), on every return path |
| `bump_tpm` saturates | `checked_add`; the seal helper refuses `OVERFLOW`, as it does for the operation count |
| `Receipt::decode` accepts versions 1 and 2 | **kept, with the reason written at the site:** the owner's monitor reads receipt logs of earlier wallets with this decoder; the enclave decodes only a receipt it encoded itself (current version). A strict decoder for the enclave's one call site is offered if the auditor prefers it |
| `verify_p256` accepts a high-S signature | **kept, with the reason:** the owner's hardware keys (PIV, TPM) do not normalise S; each message carries a nonce the state consumes, and nothing compares signatures for identity. Normalising in the owner's tool and refusing high-S in the enclave is possible; the dev sees no property it buys |
| a header batch that attaches nothing is sealed and counted | with §3 a refused or no-work batch changes no state; HEADERS then returns the reason (or `accepted = 0`) **without a new blob**, and the host persists nothing and increments nothing. The response's `sealed` becomes empty in that case; the host change is outside the enclave and goes with it in one pull request |

## 7. What does not change

The state encoding and its version; the wire format of every message; every existing reason's name (no new reason is
needed); the two-phase rule; the owner's ceremony. The recovery blob is untouched.

## 8. Order and what the auditor is asked

1. A DESIGN verdict on §1–§6, with rulings on: the freshness witness at SIGN (§2); `zeroize` in `core` or volatile
   writes (§5); the two "kept" rows of §6.
2. Implementation on this branch: the fixes, vectors, fuzz oracle and injected-defect cases as listed; the IMPL REQ
   names every changed expectation. The auditor's approval on the pull request is the IMPL-PASS (the owner's rule
   above).
3. One build, the auditor's decorrelated rebuild, the owner's ceremony, a new wallet — as for every measurement.
