# REQ-r21 — a time the host cannot move, for the timelock and for a stale `Anchor` — design — 2026-12-28

**To the auditor. Design only: no line of `core/` or `enclave/` is written before a DESIGN-PASS.** This one waits its
turn in your queue. Issue #122 (found by the co-author, confirmed by the dev in the code). The documents say what
holds today since `003c0e2` (#131); this request is the code side.

## 1. What holds today, read in the code at `main` (`dd2ac23`)

The signer has no time of its own. It counts in blocks it has been shown.

- A loosening activates at the signer's best height plus `timelockBlocks` (`core/src/state.rs`, the `Loosening` arm of
  `apply_message`: `best.checked_add(s.mandate.timelock_blocks)`). `activate_pending` (`core/src/state.rs:636`) asks
  only whether the best height has reached that number. `RotateOwner` (`:791`) waits the same way.
- An owner-signed `Anchor` re-arms a state that no longer matches the TPM counter (`apply_anchor`,
  `check_override_bindings` at `:843`). The window of that state is as empty as it was when the copy was taken.
- `signerd` passes an owner message to the enclave whatever the distance between the signer's best block and the
  node's (`h_message`, `host/signerd/src/main.rs:1155`).

Three ways follow. Each needs the owner key; the first two need root as well.

| | Way | Needs | Takes |
|---|---|---|---|
| A | Old sealed copy, `Anchor` signed with the stolen owner key, spend the window again; repeat | owner key + root | the balance, one window's budgets per restart |
| B | Old copy at least a timelock old (or headers held back from the live state for a timelock), a loosening signed with the stolen key, all existing headers fed in one round | owner key + root | the balance, at once |
| C | The node stood still for a timelock (down, cut off); a loosening is submitted with the daemon's token; the next feed round hands over the missing headers | owner key + the token, no root | the balance, at once |

The freshness witness does not guard any of them: its token is asked for when a payment is judged, after
`activate_pending`, and under the mandate already in force (`core/src/judge.rs:116`, `:160`, `:168`).

## 2. The proposal in one paragraph

On a TPM-bound wallet the enclave takes a second reading from the TPM it is already bound to: `TPM2_GetTime` over the
enclave's own nonce, signed by the pinned attestation key. From it the enclave uses `Time` (milliseconds since the TPM
was started; software cannot set it) and the pair `resetCount`, `restartCount`. A loosening and an owner rotation
activate when **both** the blocks and the time have passed. An `Anchor` accepted on a stale state leaves the window
counted as spent until a window's time has passed. `signerd` gets a check of its own for way C. A wallet without a
TPM gets only the `signerd` check; §8 says what that leaves.

## 3. What the TPM offers, read in the specification and on the node

Specification: TPM 2.0 Library, revision 1.59, read in the published PDFs on 2026-12-28.

- Part 1 §36.1: "Time is a free-running hardware value that is not under software control. Time advances when the Time
  circuit is powered and is reset to zero when power to the Time hardware is lost."
- Part 1 §36.2: "Time is unaffected by TPM2_ClockSet()", and "the rate at which Time advances may be in error by as
  much as 32.5%".
- Part 3 §29.3 (`TPM2_ClockRateAdjust`): the nominal rate is within 15 percent of real time, and "if the adjustments
  are incorrect, it will be possible to make the difference between advance of Clock/Time and real time to be as much
  as 1.15² or ~1.33". The command takes owner or platform authorization, which root on the server has.
- Part 1 §36.4–36.5: `resetCount` goes up on every TPM Reset, `restartCount` on Resume, Restart and `_TPM_Hash_Start`,
  and returns to 0 on a Reset. Together they mark every discontinuity of `Time`.
- Part 3 §18.7: in the answer of `TPM2_GetTime` the values appear twice. When the signing key is in the storage
  hierarchy, "the values in TPMS_ATTEST.clockInfo and TPMS_ATTEST.firmwareVersion are obfuscated but the values in
  TPMS_ATTEST.attested.time are not". The command needs endorsement authorization.
- `Clock`, which the `TPM2_NV_Certify` proofs already carry, is of no use here: `TPM2_ClockSet` moves it forward.

The reference implementation (microsoft/ms-tpm-20-ref, `main`, read 2026-12-28) agrees: `GetTime.c` fills
`attested.time` from `g_time` and `TimeFillInfo` in clear; `Attest_spt.c` adds a per-key constant to the outer
`resetCount`, `restartCount` and `firmwareVersion` for a key outside the platform and endorsement hierarchies; its
platform clock limits the rate adjustment to 5000 parts in 30000 either way.

On the T2 node (read-only, 2026-12-27 23:07 UTC, `tpm2_readclock` twice, 5 s apart):

- `Time` 3,472,513,385 ms, about 40.19 days; the VM has been up since 2026-11-17 18:18 UTC, 40.20 days. `Time` counts
  from the VM's start.
- Between the two readings `Time` advanced 5,031 ms while the system clock advanced 5.031 s.
- `resetCount` 3, `restartCount` 0. `TPM2_GetTime` is in the TPM's command list.
- Our attestation key (`0x81000200`) is a restricted ECC signing key created under the owner hierarchy
  (`host/signerd/src/tpm_tss.rs:1156`), so the outer copy is obfuscated and the enclave must read `attested.time`.

**Not tried:** `TPM2_GetTime` itself with our key on the node (it needs the endorsement authorization, which I did
not probe, and a signature by the signer's key); a reboot of the node between two readings; how Azure's virtual TPM
behaves when the VM is deallocated, moved or restored together with its TPM state.

## 4. The design

### 4.1 The proof (`core/src/tpm_attest.rs`, pure)

A second parser next to `parse_nv_attest`, same style, every field bounds-checked, nothing skipped by length:

```
TPMS_ATTEST { magic = TPM_GENERATED, type = TPM_ST_ATTEST_TIME (0x8019), qualifiedSigner, extraData = nonce (32),
              clockInfo (read, not used), firmwareVersion (read, not used),
              attested = TPMS_TIME_ATTEST_INFO { time u64, clock u64, resetCount u32, restartCount u32, safe u8,
                                                 firmwareVersion u64 } }   — and the end of the buffer
```

The signature is ECDSA P-256 by the attestation key pinned in the sealed `TpmAnchor`, verified as the counter proof
is. The verdict is `TimeMark { reset: u32, restart: u32, ms: u64 }`. No new crate in the enclave.

The nonce is the one the enclave already issues for the counter proof of the same call. The two proofs cannot stand
for each other: the structure type is inside what the TPM signs, and each parser accepts its own type only.

### 4.2 When the proof is asked for

On a TPM-bound state the host deposits the time proof with the counter proof for every call that goes through the
Fresh path. The enclave refuses (`TPM_TIME_REQUIRED`) when it needs the mark and has none:

- `apply_message` with a loosening or a `RotateOwner`;
- any call while a pending change or a hold (§4.4) exists, at the point where it would otherwise activate or lapse;
- `Anchor`.

A call that needs no mark (a payment with nothing pending and no hold) is judged as today, proof or no proof.

### 4.3 The timelock: blocks and time

`Pending` and `PendingOwner` gain `accepted: TimeMark`, taken from the proof of the call that accepted the change.
`activate_pending` installs the change only when all of these hold:

1. the best height has reached `activation_height` (as today);
2. the call carries a time mark with the same `reset` and `restart` as `accepted`;
3. `mark.ms − accepted.ms ≥ timelockBlocks × 600,000` (checked arithmetic; overflow refuses).

If the mark's `reset` or `restart` differs from `accepted` (the TPM was restarted), the wait **starts again**:
`accepted` is replaced by the present mark and the change stays pending. A restart can therefore only lengthen the
wait. Your first read of #122 asked that a restart invalidate the change; I propose the restart of the wait instead because
it is never shorter than the full length and spares the owner a new signature after an ordinary reboot. If you see a
way in which re-basing is weaker than dropping, the change is dropped and the owner signs again.

The mandate's format does not change: the time is derived from `timelockBlocks` at ten minutes a block.

**The rate.** Root can make `Time` run up to about a third fast (§3). Unscaled, a timelock of 144 blocks is then
worth at least 18 hours of real time against root, and 24 hours otherwise. Scaling the requirement by 4/3 would give
the full day against root and make every honest wait 32 hours. I propose no scaling and the floor stated in the
documents; your ruling.

### 4.4 A stale `Anchor`: the window stays spent

When `apply_anchor` is applied to a state that did not match the live counter, the new state carries
`hold: Some(TimeMark)`. While a hold exists, `judge` treats every budget that is counted per window as exhausted:
every class's `maxPerWindow` (`return`, `voucher`, `unlisted`), `limits.window.maxOutflow` and
`maxFeePerWindow`. Only a transaction whose outputs are all the wallet's own is signed. Refusal: `WINDOW_HELD`.

The hold lapses when a call carries a mark of the same `reset`/`restart` with
`mark.ms − hold.ms ≥ window.blocks × 600,000`. A different `reset`/`restart` restarts it, as in §4.3. A further
stale `Anchor` sets it anew. An `Anchor` on a state that matched the counter (the first binding of a wallet, a
re-binding after a counter someone else moved forward while the state is the newest) sets no hold — see question 3.

With this the thief of way A is back to one window's budgets per window of real time, which is what the cap promised.
The price falls on the honest owner too: after a crash between the save and the increment, or a restored backup,
the signer pays no one for a window's time. It still signs to the wallet's own addresses.

A pending change found in a state that a stale `Anchor` re-arms has its wait restarted as well (`accepted` := the
`Anchor`'s mark): the copy may be older than the timelock.

### 4.5 `signerd` (host side, not trusted; no REQ needed, listed for your read)

Before it passes on a `PolicyUpdate` that `mandate::compare` (`core/src/mandate.rs:680`) calls a loosening against
the installed mandate, or a `RotateOwner`, `signerd` runs one feed round and refuses while the node's newest block is
older than 90 minutes by the host's clock or the enclave's best height is behind the node's. A tightening and a
`Cancel` pass as today: the owner may need them exactly when the node is behind. This closes way C for
every wallet, with or without a TPM. Root skips it; against root the enclave's own time is what holds.

### 4.6 State and deployment

The sealed state gains `accepted` in the two pending structures and `hold`. The state is sealed to the measurement,
so a build with this change starts a new wallet, as every build has; no migration of a sealed state is involved.
`signerd` asks the TPM for one more signature per call (`TPM2_GetTime` with the endorsement authorization and the
attestation key's).

## 5. What it closes and what it does not

| Way | After the change |
|---|---|
| A | one window's budgets per window of real time (per 3/4 of it under a hostile rate) |
| B | the loosening waits the timelock in time since it was accepted by this state, whatever headers exist |
| C | refused by `signerd`; with root skipping that, held by the time as B |

Not closed, and said so in the documents:

- The owner key alone still signs vouchers up to `voucher.maxPerWindow` per window. That is the cap, and it now holds.
- Who controls the TPM controls `Time`. On Azure that is the provider, as for the counter.
- A wallet without a TPM (§8).

## 6. The alternative: the recovery key on a stale `Anchor`

The co-author's first variant: an `Anchor` on a bound state that does not match the counter needs the recovery key's
signature. It needs no new TPM structure and closes way A fully, not to one cap per window. It does not close B by
headers held back from the live state, nor C. Its price is that every crash between the save and the increment,
every restored backup and every counter moved by someone else sends an honest owner for the cold key, and root can
cause the last at will. The owner's word on #123 speaks against flows that need the cold key routinely. I do not
propose it; it could be added later as an option of the mandate without changing what is proposed here.

## 7. Refusal vectors (each ships with the check)

1. The co-author's: an old copy, an `Anchor` and a loosening signed by the owner key, all existing headers in one
   batch — the old mandate is still in force.
2. A loosening with the blocks passed and the time one millisecond short — pending.
3. The time passed and the blocks one short — pending.
4. A loosening accepted in one `reset`, the proof at activation from the next `reset` with a large `ms` — pending,
   wait restarted; the same for `restart`.
5. A loosening or `RotateOwner` on a bound state with no time proof — `TPM_TIME_REQUIRED`.
6. A time proof over another nonce — `TPM_NONCE`; signed by another key — the signature reason of the counter proof;
   a counter proof (`TPM_ST_ATTEST_NV`) offered as a time proof and the reverse — `TPM_PARSE`.
7. The outer (obfuscated) values made to look passed while `attested.time` is short — pending.
8. A stale `Anchor`, then a payout to a non-own address within the window's time — `WINDOW_HELD`; a transaction to
   own addresses — signed; one millisecond before the hold lapses — `WINDOW_HELD`; at the bound — judged as usual.
9. A stale `Anchor` over a state with a pending loosening older than the timelock, existing headers fed — pending.
10. `ms` arithmetic at `u64::MAX` and `timelockBlocks` at its bound — refused, no wrap.
11. Every truncation and every over-long field of the time structure — `TPM_PARSE` (and a fuzz target of its own).
12. `signerd`: a loosening while the node's tip is 91 minutes old — refused before the enclave is called; a
    tightening at the same moment — passed on.

## 8. A wallet without a TPM

T1 claims nothing against root and keeps that. A T2 wallet that was never bound to a TPM has the `signerd` check
only: way C is closed for it, ways A and B stay as the documents describe them since #131. `Arm` on such a wallet
has the same bindings as `Anchor` and gets no hold, because the enclave has nothing to measure a window's time with.
I see no honest way to give such a wallet a time; if you see one, it belongs here.

## 9. Questions

1. **Re-base or drop** a pending change when `reset`/`restart` moved (§4.3).
2. **The rate**: no scaling with the 3/4 floor stated, or the 4/3 factor (§4.3).
3. **Which `Anchor` sets a hold.** I propose: only one applied to a state that did not match the counter. An
   `Anchor` whose state matches (binding for the first time) sets none. Is there a way to present a stale state to
   the enclave as a matching one at that moment that the counter proof does not already refuse?
4. **What a hold blocks.** Everything counted per window, own-only transactions pass. Or should it refuse every
   signature?
5. **`TPM_TIME_REQUIRED` only where the mark is needed** (§4.2), or on every call of a bound state, which is simpler
   to reason about and makes a TPM that stops answering `GetTime` stop payments?
6. The trial on the node before any of this is deployed: one `TPM2_GetTime` with the attestation key, compared field
   by field with the parser, and a reading before and after a restart of the VM. Is anything else to be measured on
   the virtual TPM first?

## 10. Not run

Nothing was built or run for this request. The code was read at `dd2ac23`; the specification and the reference
implementation were read in their published sources; the node's TPM was read with `tpm2_readclock`,
`tpm2_readpublic` and `tpm2_getcap` only.
