# REQ-r21 — a time the host cannot move for the timelock; an old copy does not come back on the owner key alone — design — 2026-12-28

**Revision 2 (2026-12-28), after the co-author's read of revision 1 (PR #137) and his issue #138. Revision 1 is in
the branch's history; §10 lists what changed and why.**

**To the auditor. Design only: no line of `core/` or `enclave/` is written before a DESIGN-PASS.** This one waits its
turn in your queue. Issues #122 and #138 (found by the co-author, confirmed by the dev in the code). The documents say what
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

Four ways follow. A to C need the owner key; D needs only an owner who does not notice.

| | Way | Needs | Takes |
|---|---|---|---|
| A | Old sealed copy, `Anchor` signed with the stolen owner key, spend the window again; repeat | owner key + root | the balance, one window's budgets per restart |
| B | Old copy at least a timelock old (or headers held back from the live state for a timelock), a loosening signed with the stolen key, all existing headers fed in one round | owner key + root | the balance, at once |
| D | #138: an old copy, the owner approves the restart without noticing (`arm` or `anchor`); root feeds the existing headers one window at a time (`Window::advance_to` empties every slot passed) | root, an unnoticing owner | one window's budgets for every window the copy is behind |
| C | The node stood still for a timelock (down, cut off); a loosening is submitted with the daemon's token; the next feed round hands over the missing headers | owner key + the token, no root | the balance, at once |

The freshness witness does not guard any of them: its token is asked for when a payment is judged, after
`activate_pending`, and under the mandate already in force (`core/src/judge.rs:116`, `:160`, `:168`).

## 2. The proposal in one paragraph

Two means, each for what it fits. **Against an old copy (ways A and D):** on a wallet born with a chain index the
chain value, not the counter, says whether a state is the newest; an `Anchor` on a state that is truly an old copy
needs the recovery key's signature next to the owner's; and every `Arm` and `Anchor` names the chain height the owner
sees, below which the enclave signs no payment. **Against a skipped timelock (ways B and C):** the enclave takes
`Time` from the TPM it is bound to, and a loosening or an owner rotation activates when both the blocks and the time
have passed, the wait starting from a reading that provably came after the state holding the change. `signerd` gets
a check of its own for way C. §8 says what a wallet without a chain index is left with.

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

On the T2 node (read-only, 2026-12-27 22:53 UTC, `tpm2_readclock` twice, 5 s apart):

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

### 4.1 What is stale: the chain value decides (`core/`, pure)

Today an `Anchor` is how the owner re-arms any state that does not match the counter. Three different things hide
behind that: a crash between the save and the increment, a counter that someone else moved forward, and a real old
copy. The first two happen to an honest owner; only the third is the attack. A wallet with a chain index can tell
them apart, because every seal draws a random number for the next chain value (`enclave/rcore/src/ops.rs:501`):

- the live value is the one the state expects → the state is the newest, whatever the counter says;
- the live value is the one the state was extended **from** → the signer stopped between the save and the extend;
  the state is again the newest. For this the sealed `ChainAnchor` keeps that earlier value (`prev`, 32 bytes);
- anything else → an old copy.

### 4.2 An `Anchor` on an old copy needs the recovery key

`Message::Anchor` gains an optional second signature by the recovery key over the same digest. `apply_anchor` on a
state with a chain index:

- newest by §4.1 → as today, the owner's signature is enough;
- an old copy → refused with `ANCHOR_NEEDS_RECOVERY` unless the recovery key's signature is present and verifies
  (the enclave holds that key and checks it for `Recover`).

This closes way A fully and way D on such a wallet: an old copy no longer passes on the owner key alone, noticed or
not. The honest owner needs the cold key after a restored backup or a real rollback, and not after a crash or a
moved counter. Root can force the case by deleting the newest state; that stops the signer today as well.

Revision 1 proposed a hold on the window instead and set the recovery key aside for its price. The co-author showed
that the hold fails (after it lapses, root feeds an old copy the existing headers one window at a time, 10 budgets
for a copy 1,440 blocks old), and that with §4.1 the price is much lower than I assumed. The repair of the hold would
be a time proof on every payment and a time per window slot; §6 keeps it as the alternative.

### 4.3 `Arm` and `Anchor` name the height the owner sees (#138)

Both messages gain `tip_height: u32`, the height of the chain as the owner's tool sees it when it signs. The new
state keeps `min_height = max(old, tip_height)`, and `judge` refuses every signature while the best height is below
it (`CHAIN_BEHIND_OWNER`). The headers still have to be fed, but the window then arrives at the present in one step:
in the co-author's run a copy 1,440 blocks old gives 10 budgets without the rule and 1 with it. This is the whole
protection of a wallet without a chain index against way D, and a second layer where §4.2 applies. A thief who signs
the message names a low height, so against ways A and B it gives nothing.

### 4.4 The time proof (`core/src/tpm_attest.rs`, pure)

A second parser next to `parse_nv_attest`, same style, every field bounds-checked, nothing skipped by length:

```
TPMS_ATTEST { magic = TPM_GENERATED, type = TPM_ST_ATTEST_TIME (0x8019), qualifiedSigner, extraData (32),
              clockInfo (read, not used), firmwareVersion (read, not used),
              attested = TPMS_TIME_ATTEST_INFO { time u64, clock u64, resetCount u32, restartCount u32, safe u8,
                                                 firmwareVersion u64 } }   — and the end of the buffer
```

Signed by the attestation key pinned in the sealed `TpmAnchor`, verified as the counter proof is. The verdict is
`TimeMark { reset: u32, restart: u32, ms: u64 }`. No new crate in the enclave.

**What the reading is bound to.** A reading over the enclave's nonce proves only that it was made after the nonce
was drawn, and the nonce has no expiry (`enclave/rcore/src/session.rs:183`): root can draw a nonce in a second
process, have the TPM sign the time at once, and hand the reading in a day later. So two kinds:

- a reading that **ends** a wait: `extraData = SHA-256("tee-signer/time/end" ‖ nonce)`. It may be old; that only
  lengthens the wait.
- a reading that **starts** a wait: `extraData = SHA-256("tee-signer/time/start" ‖ nonce ‖ chain value)`, where the
  chain value is the one the sealed state that already holds the pending change expects. That value did not exist
  before the state was sealed, so the reading is younger than the state.

### 4.5 The timelock: blocks and time

`Pending` and `PendingOwner` gain `started: Option<TimeMark>`. The call that accepts the change seals it with
`started = None`. A later call, on the state that holds the change, fills it from a start reading (§4.4). The change
installs only when all of these hold:

1. the best height has reached `activation_height` (as today);
2. `started` is set, and the call carries a reading with the same `reset` and `restart`;
3. `mark.ms − started.ms ≥ timelockBlocks × 600,000` (checked arithmetic; overflow refuses).

If the reading's `reset` or `restart` differs from `started` (the TPM was restarted), `started` is cleared and the
wait begins again from the next start reading. An `Anchor` clears it as well. The mandate's format does not change.

**The rate.** Root can make `Time` run up to about 1.33 times fast (§3). I propose no scaling and the floor stated
in the documents: 144 blocks are worth at least 18 hours against root. An owner who wants a full day writes 192.

### 4.6 What the day is worth, and the status

`Cancel`, the tightening that freezes and `Recover` all pass through root, and the signed status carries no nonce of
the owner's tool: root can answer with a genuine status from a copy sealed just before the change, which shows
nothing pending. So against a thief who has both, the regained day helps an owner who notices by other means and
moves the coins with the recovery key outside the server; the documents will say exactly that. To make the status
worth more, `STATUS` takes a nonce from the owner's tool into what the enclave signs, and on a bound wallet answers
only on the Fresh path. Root is then left with the truth or silence, and `owner-cli monitor` treats silence as an
alarm (#124).

### 4.7 `signerd` (host side, not trusted; no REQ needed, listed for your read)

Before it passes on a `PolicyUpdate` that `mandate::compare` (`core/src/mandate.rs:680`) calls a loosening against
the installed mandate, or a `RotateOwner`, `signerd` runs one feed round and refuses while the node's newest block is
older than 90 minutes by the host's clock or the enclave's best height is behind the node's. A tightening and a
`Cancel` pass as today. This closes way C for every wallet. Root skips it.

### 4.8 State, messages and deployment

Sealed state: `prev` in `ChainAnchor`, `started` in the two pending structures, `min_height`. Messages: the second
signature in `Anchor`, `tip_height` in `Arm` and `Anchor`, the nonce in the status request. The state is sealed to
the measurement, so a build with this change starts a new wallet, as every build has. `signerd` asks the TPM for
`TPM2_GetTime` only on calls that start or end a wait.

## 5. What it closes and what it does not

| Way | Wallet born with a chain index | Counter alone, or no TPM |
|---|---|---|
| A | closed: an old copy needs the recovery key | open, as the documents say since #131 |
| B | the loosening waits the timelock in time, counted from after it was sealed (3/4 of it under a hostile rate) | open against root |
| C | refused by `signerd`; held by the time when root skips that | refused by `signerd`; open against root |
| D | closed by §4.2; one budget by §4.3 if the owner brings the recovery key without noticing | one budget (§4.3) |

Not closed, and said so in the documents:

- The owner key alone still signs vouchers up to `voucher.maxPerWindow` per window. That is the cap, and it holds.
- Who controls the TPM controls `Time` and the chain index. On Azure that is the provider.
- What the regained day is worth (§4.6).

## 6. The alternative for way A: time on every budget

Keep the owner key alone on a stale `Anchor`, and let a budget come back only when the blocks **and** the time have
passed: every slot of the window keeps the time of its last charge, every payment carries a start-bound reading, and
a budget spent before a restart of the VM can come back up to a day late. It needs no cold key after a restored
backup. It costs a TPM signature and a larger sealed state on every payment, more trusted code, and it bounds way A
to one budget per window where §4.2 closes it. I propose §4.2; the owner's word on #123 (no flows that need the cold
key routinely) is kept by §4.1, which leaves the cold key for a restore.

## 7. Refusal vectors (each ships with the check)

1. An old copy (live chain value neither expected nor `prev`), an `Anchor` signed by the owner key alone —
   `ANCHOR_NEEDS_RECOVERY`; with a recovery signature by another key — refused; with the right one — accepted.
2. A state whose live chain value is `prev` (the crash), and one whose counter was moved while the chain value is
   the expected one — the owner's `Anchor` alone is accepted.
3. The co-author's, for the window: a copy ten windows old re-armed with `tip_height` at the real tip, headers fed
   window by window — nothing is signed below the tip (`CHAIN_BEHIND_OWNER`), one budget at it, the second refused.
4. The co-author's, for the timelock: an old copy, an `Anchor` and a loosening, all existing headers in one batch —
   the old mandate is still in force.
5. His second: a loosening, then a reading signed before the change was sealed, offered as the start — `started`
   stays empty. An end-bound reading offered as a start, and the reverse — refused.
6. The blocks passed and the time one millisecond short — pending; the time passed and the blocks one short — pending.
7. `started` in one `reset`, the end reading from the next with a large `ms` — pending, `started` cleared; the same
   for `restart`.
8. A reading over another nonce — `TPM_NONCE`; signed by another key — the signature reason of the counter proof; a
   counter proof offered as a time proof and the reverse — `TPM_PARSE`.
9. The outer (obfuscated) values made to look passed while `attested.time` is short — pending.
10. `ms` arithmetic at `u64::MAX` and `timelockBlocks` at its bound — refused, no wrap.
11. Every truncation and every over-long field of the time structure — `TPM_PARSE` (and a fuzz target of its own).
12. A status request with the owner's nonce answered from another nonce's signature — the tool refuses it.
13. `signerd`: a loosening while the node's tip is 91 minutes old — refused before the enclave is called; a
    tightening at the same moment — passed on.

## 8. A wallet without a chain index

- **No TPM (T1, or T2 never bound).** T1 claims nothing against root. Such a wallet gets §4.3 (way D costs one
  budget) and the `signerd` check (way C). Ways A and B stay as the documents describe them.
- **Bound to the counter alone.** The counter's next value is known in advance, so it can neither tell a crash from
  an old copy (#63) nor date a reading. Such a wallet is treated as the one above. A wallet initialised with a TPM
  since R18 is born with a chain index.
- **Bound later by an `Anchor`.** A copy from before the binding has no anchor, and there the `Anchor` itself names
  the TPM (`core/src/state.rs:904`): a thief can name a key of their own, which signs any time. The protection of
  this request holds for a wallet bound at `init`, and the documents will say so.

## 9. Questions

1. §4.2 against §6: the recovery key on an old copy, or time on every budget.
2. §4.1: is there a state that the chain value calls the newest and that is not, which the chain proofs do not
   already refuse? `prev` is the new sealed field that the answer rests on.
3. §4.4: is the chain value the right thing to bind a start reading to, and is "the call after the one that
   accepts" enough, or should the start wait one more state, when the enclave has also seen the change live on the TPM?
4. §4.5: restarting the wait on a `reset`/`restart` change instead of dropping the change (your first read asked for
   dropping; with the start rule of §4.4 the co-author and I see no way in which restarting is weaker).
5. The rate: no scaling, the floor stated.
6. §4.6: the status over the owner's nonce — in this round or one of its own.
7. The trial on the node before deployment: one `TPM2_GetTime` with the attestation key compared field by field
   with the parser; a reading before and after a restart of the VM, and after the VM is deallocated and started
   again; how long one `TPM2_GetTime` takes. Anything else?

## 10. What changed from revision 1, and what was not run

From the co-author's read (PR #137) and #138, each checked in the code before it was taken:

- the hold on the window is gone: it did not bound way A (`Window::advance_to`), and it would have refused the
  own-address transactions it claimed to pass, since a fee counts as outflow (`core/src/judge.rs:293`);
- a reading that starts a wait is bound to the chain value (the nonce alone lets a wait start in the past);
- staleness is decided by the chain value, which spares the honest owner after a crash and a moved counter;
- with that, the recovery key on an old copy became the proposal for way A, and way D of #138 was added with
  `tip_height`;
- §4.6 and the third case of §8 are new; the reading on the node is dated 22:53 UTC, not 23:07.

Nothing was built or run for this request. The code was read at `main`; the specification and the reference
implementation in their published sources; the node's TPM with `tpm2_readclock`, `tpm2_readpublic` and
`tpm2_getcap` only. The co-author's figures for the window come from his run of the window code on its own.
