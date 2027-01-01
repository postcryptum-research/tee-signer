# The mandate (policy) — field by field

**Status:** draft v1 for the first audit round (2026-11-03). The JSON below is the owner-side
representation; the enclave sees only the **canonical binary encoding** produced by `signer-core`
(`Mandate::to_canonical`), and the owner signs that encoding. Unknown fields are an error on both
sides (a misspelled cap must never become "unlimited"). Amounts are satoshis as unsigned integers;
heights are block heights; there are no wall-clock fields.

> **Read first: the mandate is the protection, so a wrong mandate is the vulnerability.** The enclave signs what the
> mandate allows and nothing else; it cannot tell a good rule from a bad one. `THREAT-MODEL.md` §0 gives the test (name
> the policy, then look for the input that satisfies it and still drains funds) and says where this format stands on
> it. The plain consequence for version 1: `destinations.unlisted` above zero means a compromised server can take that
> much per window, to any address, with no fault in the signer. Set it to `0` unless you accept exactly that
> (issue #94). A **version 2** mandate has no such class: it pays an address you did not list only as a `return` of a
> received coin to the address that paid it, or by a `voucher` you signed (REQ-r20, "`destinations`, version 2" below).
> Version 2 is in the source from the R20 change; **the project's node runs it since the build of 2026-12-27; an earlier build knows version 1 only.**

## 1. The one rule: the file is intent, the sealed state is law

Editing a mandate file changes nothing. The enclave enforces only the mandate that was installed by
an owner-signed `PolicyUpdate` with the next nonce (`DESIGN.md §6`). `owner-cli policy show`
prints, field by field, the installed mandate next to a file, marking every `DIFF` — the same habit
as TPM_sign's `permission show`.

## 2. Example — a merchant with daily sweeps to cold storage, refunds and a few signed payouts

```json
{
  "version": 2,
  "network": "signet",
  "wallet": {
    "fingerprint": "d34db33f",
    "account": "84'/1'/0'",
    "scriptTypes": ["p2wpkh"]
  },
  "destinations": {
    "trusted": [
      { "label": "cold", "descriptor": "wpkh([73c5da0a/84'/1'/0']tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/0/*)", "gap": 20,
        "maxPerTx": 100000000, "maxPerWindow": 500000000 },
      { "label": "exchange-deposit", "address": "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        "maxPerTx": 20000000, "maxPerWindow": 50000000 }
    ],
    "return":  { "maxPerTx": 1000000, "maxPerWindow": 5000000 },
    "voucher": { "maxPerWindow": 5000000 }
  },
  "limits": {
    "maxPerTx": 100000000,
    "window": { "blocks": 144, "maxOutflow": 500000000 },
    "maxFeeAbs": 100000,
    "maxFeeRate": 100,
    "maxFeePerWindow": 500000,
    "maxInputs": 64,
    "maxOutputs": 32,
    "ownIndexGap": 100,
    "maxReorg": 6
  },
  "rules": {
    "sighash": "ALL",
    "payjoin": "inflow-only",
    "opReturn": "none",
    "rbf": true
  },
  "freshness": { "required": false, "maxTipLag": 6 },
  "validity": { "notAfterHeight": 390000 },
  "timelockBlocks": 144
}
```

This file is read by `owner-cli` as it stands (a test of the tool reads it out of this page). Before you use it:

- **It is a version 2 mandate and needs a build with REQ-r20** (the project's node runs one since 2026-12-27). The
  release `v0.1.0` knows version 1 only and refuses this file at the install. For `v0.1.0` write `"version": 1`,
  take out `return` and `voucher`, and add `"unlisted": { "maxPerTx": 0, "maxPerWindow": 0 }` to `destinations`.
  Keep `maxFeePerWindow`: that release enforces it.
- **The key and the address are published test values** (the test vector of BIP 84 and the example address of
  BIP 173). Nobody should send coins to them: put your own cold-storage descriptor and your own addresses in their
  place, and your wallet's fingerprint in `wallet.fingerprint`.
- **There is no `chain` here.** `owner-cli policy-build` reads the checkpoint from your node or a block explorer and
  writes it in; a `chain` you type by hand needs all six fields of `chain.checkpoint` (§3).
- **`validity.notAfterHeight` must lie above the checkpoint**, or the mandate is refused. 390000 is about a year
  ahead of signet's height at the end of 2026; set it from the height you see.
- **One entry for every address.** The first trusted entry that covers an address decides its caps. Do not list an
  address by itself when one of your descriptors already covers it, and do not list it twice. `owner-cli policy-sign`
  and `policy-show` print a line starting `!! TWO TRUSTED ENTRIES COVER THE SAME ADDRESS` when a mandate does; the
  signer accepts such a mandate all the same. The order of the list is part of the policy.
- `freshness.required` is `false`: the witness is a developer option and not part of the product.

## 3. Fields

### Top level

| Field | Required | Type | Meaning |
|---|---|---|---|
| `version` | yes | `1` or `2` | the mandate's version. Version 2 has `return` and `voucher` in place of `unlisted` (see `destinations`, version 2) and needs a build with REQ-r20; anything else is refused |
| `network` | yes | `mainnet` \| `testnet4` \| `signet` \| `regtest` | selects chain parameters and the address encoding; must equal the network sealed at init |
| `wallet` | yes | object | the wallet this mandate governs; must equal the sealed wallet |
| `destinations` | yes | object | destination classes and their caps |
| `limits` | yes | object | transaction-wide bounds |
| `rules` | yes | object | structural rules |
| `chain` | yes | object | the header-chain checkpoint |
| `freshness` | yes | object | the freshness-witness precondition (`DESIGN.md §3`) |
| `validity` | yes | object | when the mandate stops working |
| `timelockBlocks` | yes | u32, 1 … 52 560 (≈ one year; REQ-r10-F02) | how long a loosening update waits before activation; a larger value is refused at install — it would make every later loosening and rotation unqueueable |

### `wallet`

| Field | Type | Meaning |
|---|---|---|
| `fingerprint` | 4 bytes hex | master fingerprint, as returned at init |
| `account` | path | account derivation; v1 accepts `84'/coin'/n'` only |
| `scriptTypes` | list | v1: `["p2wpkh"]`; `p2tr` is a later REQ. An input or own output of another type is refused |

### `destinations`

A **trusted** entry is matched by `address` (exact `scriptPubKey`) or by `descriptor` (v1: `wpkh(KEY/0/*)`
and `wpkh(KEY/1/*)`, `tr(KEY/…)` later; `KEY` an xpub with origin). Descriptor matching derives
indices `0..gap` from the descriptor's xpub in-enclave and compares scripts; `gap` ≤ 1000. **Cost:** a descriptor
entry is `2 × gap` key derivations per classification (both branches), and a signing classifies twice (judge, then
sign); at the bounds — 64 entries × `gap` 1000 — a signing took 12.2 s with 2 outputs and 18.1 s with 500 outputs on the
project's T2 node (2026-11-25, `deploy/README.md`) and the daemon answered nothing else meanwhile. Larger transactions
cost more — the upper figure is a 500-output transaction; the trusted-list size is the dominant lever, the transaction's
output count the secondary one. An `address` entry costs nothing; size `gap` and the list to what you need.
`owner-cli policy-build`, `policy-show` and `policy-sign` print this cost for the file in hand — the derivations per
classification, the share of the cap and the implied seconds per signing — before anything is signed (C-R11-6). Each
trusted entry has its own `maxPerTx` and `maxPerWindow`. A `trusted` output counts toward the entry's
caps **and** toward `limits.window.maxOutflow`.

`unlisted` is every output that is neither own nor trusted. `maxPerTx` bounds the **sum** of unlisted
outputs in one transaction; `maxPerWindow` their sum over the window. Set both to `0` to refuse
unlisted destinations entirely (a sweep-only wallet).

#### `destinations`, version 2: `return` and `voucher` (REQ-r20; deployed on the project's node 2026-12-27)

```json
"version": 2,
"destinations": {
  "trusted": [ … ],
  "return":  { "maxPerTx": 300000, "maxPerWindow": 600000 },
  "voucher": { "maxPerWindow": 900000 }
}
```

A version 2 mandate has no `unlisted` (writing a non-zero one is an error). An output is judged in a fixed order: own,
trusted, `return`, `voucher`; anything else is refused with `DEST_UNKNOWN`. Both objects are optional and **absent
means off**: nothing pays an unknown address unless you wrote the class in. `limits.maxFeePerWindow` is required.

**`return`: a received coin may go back to the address that paid it.** The server marks an output as the return of one
of the transaction's inputs and attaches the transactions that funded the payment. The enclave checks, by hashing
every transaction down from the coin it is asked to spend, that:

- the coin is the wallet's, on the **receive branch** (`0`). A coin on the change branch (`1`) is never returned
  (`RETURN_CHANGE_COIN`);
- the transaction that paid it has 1 to 8 inputs, and **every** one of them was spent from the same script — the
  payer (`RETURN_SEVERAL_PAYERS`, `RETURN_FUNDING`, `RETURN_GRANDPARENT`);
- the output pays that script (`RETURN_SCRIPT`) and no more than the coin (`RETURN_ABOVE_COIN`); one return per coin
  (`RETURN_TWICE`), at most 4 coins offered for a return in a transaction (`RETURN_TOO_MANY`).

`maxPerTx` and `maxPerWindow` bound what a compromised server can send back (`CAP_RETURN_TX`, `CAP_RETURN_WINDOW`);
zero or absent turns the class off. What the rule gives and what it does not:

- A return goes to **whoever can spend the paying address**, not to a person. A customer who paid from an exchange
  gets the coin back at the exchange's address. That is why `return` is a setting you turn on, and why refunds to a
  new address need a voucher.
- The rule cannot tell your own money from a customer's. If you move coins in from a wallet whose key is on the
  server, to a **receive** address, root can "return" them to that key, within the caps. Keep your own money on the
  change branch: `owner-cli address` prints a change address by default, and BTCPay's own *Receive* page hands out
  receive-branch addresses (as do invoices; `BTCPayWallet.ReserveAddressAsync`, `DerivationFeature.Deposit`).
- A coin is spent once, so a rolled-back state cannot return it twice; `return` needs no counter.
- The enclave does not know whether the paying transaction is mined. A spend of a coin that never confirms is
  worthless — the property every own input already rests on.

**`voucher`: your signature on one payment.** A voucher names the enclave, one script, a maximum amount and a last
block height, carries a random number, and is signed by the owner key under its own domain tag
(`tee-signer/voucher/v1`; it can never pass as a mandate or any other owner message). `owner-cli voucher` writes one;
the server attaches it to the output it pays. The enclave refuses a voucher for another enclave
(`VOUCHER_ENCLAVE`), another script (`VOUCHER_SCRIPT`), a larger amount (`VOUCHER_AMOUNT`), a bad signature
(`VOUCHER_SIG`), past its height (`VOUCHER_EXPIRED`), reaching more than 2 016 blocks above the enclave's chain tip
(`VOUCHER_TOO_FAR`), or already paid (`VOUCHER_USED`); at most 4 voucher outputs in a transaction
(`VOUCHER_TOO_MANY`). `voucher.maxPerWindow` bounds the sum vouchers release in a window (`CAP_VOUCHER_WINDOW`); zero
or absent turns the class off.

- **Once.** The enclave seals the number of every voucher it paid until the voucher expires, at most 256 at a time
  (`VOUCHER_LIST_FULL` beyond that: wait for some to expire, or sign shorter-lived ones). An expired number leaves
  the list and a floor rises past its height, so a voucher that left the list cannot pay again whatever the server
  shows the enclave as the chain.
- **"Used" means accepted, not confirmed.** The enclave records a voucher when it accepts the payment, before it
  signs. A server can hold
  the transaction back and report a failure. Look for the transaction (the receipt names its txid) before you sign a
  second voucher for the same payment: both would pay. A signed payment that is stuck is moved by spending its
  change output with a higher fee, not by a new voucher.
- **The amount is the server's choice, up to the maximum.** A voucher pays once, whatever the amount: a server can
  attach it to a smaller payment to the same address, and it is then used. That costs you a voucher, not funds.
- **Used only where it was needed.** On an output that is the wallet's own or a trusted destination the voucher is
  not read as the reason for the payment and is not used up: it stays payable, to the address it names, until its
  height.
- A voucher replayed under a state rollback pays the same address you approved again; the designs that keep the
  state fresh (the owner's arming, the TPM counter and chain) cover the list like every other counter in the state.

Every class counts toward `limits.maxPerTx` and `limits.window.maxOutflow`.

**The fee is inside the net outflow (auditor R5, load-bearing).** Net outflow = Σ own inputs −
Σ own outputs = Σ non-own outputs **+ fee**. Every class — trusted included — counts toward
`limits.window.maxOutflow`. So the amount an attacker can burn in fees per window is bounded by
`window.maxOutflow`, **not** by `maxFeeAbs` (which bounds one transaction only). Named residual,
bounded and detectable, V1-level: an attacker may (i) burn up to about `window.maxOutflow` per
window in fees while every payment lands in the merchant's own cold storage, and (ii) exhaust the
window budget so legitimate payouts wait for the next window. The optional `limits.maxFeePerWindow`
caps the fee burn below the outflow budget.

### `limits`

| Field | Meaning |
|---|---|
| `maxPerTx` | upper bound on **net outflow** (Σ own inputs − Σ own outputs) of one transaction, any class |
| `window.blocks` | window length `W`. **From the R15 build (REQ-r15, L-04 of the 2026-12-02 re-audit): a sliding window — every per-window cap (`maxOutflow`, `unlisted.maxPerWindow`, a trusted entry's `maxPerWindow`, `maxFeePerWindow`, and under a version 2 mandate `return.maxPerWindow` and `voucher.maxPerWindow`) is the most the enclave accepts within ANY `W` consecutive heights of the highest chain it has verified, with no boundary burst, as long as that height does not fall.** It is a bound on what is accepted, not on what confirms: a host can hold accepted payments back and broadcast several windows' worth later; the owner's monitor counts by confirmation height and detects that, it does not prevent it. The enclave keeps the window as buckets of `b = ceil(W/12)` blocks and sums the last `N + 1` of them (`N = ceil(W/b)`). A spend at height `h` stays counted until the head reaches the bucket `N + 1` after its own, so the budget it used is available again `N·b + 1 … (N + 1)·b` blocks after `h`: 145 … 156 blocks for `W = 144`, and `W + 12 … W + 23` for `W = 133`. Since `W ≤ N·b ≤ W + b − 1`, that is 1 … `2b` blocks later than a pure sliding window would return it (at most about a sixth of a window; on the conservative side, never above the cap). A mandate update that changes `W` moves the spends that are still counted into one bucket at the height the update takes force, and counts them for a full new window from there; what had already left the old window stays gone (REQ-r23 C, issue #164: on a build before that fix the move was repeated at every refused request, and the usage never left). Builds before R15 used fixed (tumbling) windows, where up to 2× `maxOutflow` could leave across one boundary |
| `window.maxOutflow` | upper bound on the sum of net outflows in a window |
| `maxFeeAbs` | fee = Σ all inputs − Σ all outputs, absolute bound **per transaction** |
| `maxFeePerWindow` | optional; sum of fees over the window. Absent = bounded only by `window.maxOutflow` (fee ∈ net outflow, see `destinations`) |
| `maxFeeRate` | sat/vB against a **lower-bound** vsize computed in-enclave from the input/output types (own P2WPKH exact, foreign inputs at P2TR key-path size, shortest DER signatures). Lower bound is the conservative direction: the computed rate is never below the real one, so the check can only refuse more. Liveness note (auditor): a fair fee on a transaction larger than the estimate can be over-refused; set `maxFeeRate` with that in mind, `maxFeeAbs` is the hard backstop. At most 1 000 000 sat/vB (R17): a larger value is not a valid mandate, so the rate check is never skipped |
| `maxInputs`, `maxOutputs` | sizes the fixed enclave heap; refuse above |
| `ownIndexGap` | an own output has to use an index below `own_index_bound + gap` on its branch; using it raises the bound. Spending an own coin raises the bound as well (the enclave learns of a receive only when the coin is spent), by at most one `gap` per payment, wherever the coin sits. So a store that takes more than `gap` new receive addresses between two payouts falls behind: a payment to its own recent receive address is then refused with `CHANGE_INDEX_BEYOND_GAP` until enough payouts have moved the bound. Change is not affected: it goes to the next change address |
| `maxReorg` | a verified chain with more work that forks deeper than this freezes the signer until the owner re-pins the checkpoint |

### `rules`

| Field | Values | Meaning |
|---|---|---|
| `sighash` | `ALL` | v1 accepts only `ALL`; a PSBT `sighash_type` of anything else, or absent-with-default on a non-ALL flag, is refused |
| `payjoin` | `none` \| `inflow-only` \| `outflow-allowed` | `none`: any foreign input refuses. `inflow-only`: foreign inputs allowed only when net outflow ≤ 0 (the merchant receives; the usual payjoin receiver case). `outflow-allowed`: foreign inputs allowed and net outflow judged by the same caps as a normal spend |
| `opReturn` | `none` \| `zero-value` | whether a zero-value `OP_RETURN` output is tolerated (it is in no class and does not count toward caps). Explicit rule (auditor R4c): an `OP_RETURN` with non-zero value, or any `OP_RETURN` under `none`, refuses |
| `rbf` | bool | whether `nSequence < 0xfffffffe` is accepted; a replacement is a new transaction and is charged again (conservative) |

### `chain`

`checkpoint.{hash, height, time, bits, periodStartTime, periodBits}`: the header the enclave starts from,
with what the verifier needs to continue from it. An update may move the checkpoint only to a
header the enclave has already verified, or re-pin after a freeze. **Back, or the same height with different
content, is a loosening** (fuzz finding F-2026-11-20-01). At install, while the chain is not frozen, a changed checkpoint
is accepted only if **every** field is pinned by the enclave's own header record: `hash`/`height` a verified
recent header, `time` and `bits` that header's, `periodStartTime`/`periodBits` the enclave's current-period
values — which it knows exactly only for a header of the **current retarget period**, so a header of an
earlier period is refused (`POLICY_INVALID`) rather than trusted on the owner's word. While the chain is
**frozen** by a reorg deeper than `maxReorg` there is no local header to validate against: a re-pin applies
**at once** (to any height below `notAfterHeight`: the block-height timelock cannot run while frozen), is
**checkpoint-only** (any other field changed in the same update is refused), and the owner's signature is the
root of trust for that recovery (`THREAT-MODEL.md`, V5 ∧ frozen). **While frozen, any policy update that does not
re-pin the checkpoint is refused `CHAIN_REORG`** (REQ-r10-O01): a tightening would be a no-op and a loosening would
park in `pending` for ever, since the block height cannot advance while the chain is frozen. A pending update queued
before the freeze must be cancelled first (`Cancel`, owner or recovery key); then the re-pin. A pending mandate does
not activate while the chain is frozen, even when its height has come (R17): the freeze ends by the re-pin alone. A
pending owner rotation whose height has come does activate, so the re-pin is the new owner's to sign.

### `freshness`

| Field | Meaning |
|---|---|
| `required` | `true`: every signature needs a witness token whose tip is within `maxTipLag` blocks of the enclave's best header and whose `last_seen_seq ≤` the enclave's sequence; a rolled-back enclave therefore pauses instead of overspending. `false`: no token needed; rollback is bounded and detected only (labeled) |
| `witnessPubKey` | P-256 public key of the owner's monitor; must be present when `required` |
| `maxTipLag` | how stale a token's tip may be, in blocks (1–144). **This number is the rollback residual** (auditor R13): within `maxTipLag` blocks of the rolled-back point, a token with `last_seen_seq ≤` the rolled-back sequence and a tip still within the lag passes both checks once. Set it as small as the witness cadence allows; the exposure per network (mainnet ≈ 10 min/block; signet/testnet cheaper PoW, faster) is shown at `GET /v1/status` |

### `validity`

`notAfterHeight`: after this height every signing request is refused until a new mandate is
installed. Pick it like a certificate expiry (e.g. +1 year of blocks ≈ 52 560). There is no
`notBefore`: an update activates by nonce and timelock.

## 4. What is NOT in the mandate, deliberately

- No wall-clock times. The enclave has none.
- No "approved invoice" or "approved payout" lists from BTCPay. BTCPay is the compromised party in
  the threat model; nothing it asserts can loosen a rule. Customer payouts are what the `unlisted`
  caps are for.
- No per-transaction owner approval. That would be a hardware wallet, and merchants already have
  those; the point here is unattended signing inside a bound.

## 5. Tightening vs loosening (what applies at once, what waits the timelock)

An update is **tightening** iff every one of these holds; otherwise it is loosening and waits
`timelockBlocks` of the *installed* mandate.

**The classifier fails toward loosening (auditor R6, load-bearing).** It runs field by field on
the **canonical decoded** mandate, never on JSON. A field that is unknown, absent on either side
(but for a first `maxFeePerWindow` and a first `witnessPubKey`, see the table),
of a different shape, or not *provably* tightening by the table below makes the **whole** update
loosening. There is no default of "tightening"; the only way to apply at once is for every field
to be provably in the restrictive direction.

| Field | tightening direction |
|---|---|
| `destinations.trusted` | an entry's `maxPerTx` / `maxPerWindow` lowered; **the set of entries unchanged and in the same order: none added, none removed, none moved, every label with the identical address/descriptor at the same position** (REQ-r22, issue #159: the first entry that covers an address decides its caps, so a change of order alone waits the timelock, whether or not two entries share an address; in the build the project's node runs since 2027-01-01 (`21c11dca…`), not in `v0.1.0` nor in the build of 2026-12-27, where a change of order alone applies at once. R17: a removal or a narrower descriptor moves addresses into `unlisted`, under other caps and with their usage counted from zero, so it waits the timelock; to stop a destination at once, lower its two caps) |
| `destinations.unlisted.*` | lowered |
| `version` | unchanged. A move between version 1 and version 2, in either direction, changes which classes exist and waits the timelock |
| `destinations.return.*`, `destinations.voucher.maxPerWindow` (version 2) | lowered (to zero: the class is off at once; `owner-cli` writes zero for an object left out of the file) |
| the voucher key (version 2; `owner-cli` writes none, the owner key signs) | unchanged. A key added, replaced **or removed** is a loosening: after a removal the owner key signs vouchers, which it could not while another key was named. A voucher key that leaked is stopped at once by `voucher.maxPerWindow` set to zero |
| `limits.maxPerTx`, `window.maxOutflow`, `maxFeeAbs`, `maxFeeRate`, `maxInputs`, `maxOutputs`, `ownIndexGap`, `maxReorg` | lowered |
| `limits.maxFeePerWindow` | lowered, or absent → present |
| `limits.window.blocks` | raised (a longer window with the same budget is tighter) |
| `rules.payjoin` | moved toward `none`; `rules.opReturn` toward `none`; `rules.rbf` to `false` |
| `chain.checkpoint` | unchanged, or moved **strictly forward** — same height with different content is not forward and is loosening (F-2026-11-20-01); a re-pin while the chain is frozen bypasses this table and applies at once, checkpoint-only (see `chain` above) |
| `freshness.required` | `false → true`; `freshness.maxTipLag` lowered; **`witnessPubKey` changed or removed = loosening** (a new witness could hide a rollback), a first one is not |
| `validity.notAfterHeight` | lowered |
| `timelockBlocks` | raised |
| `network`, `wallet` | unchanged (a change is refused outright) |

**A judgement ends with its policy (R17).** JUDGE records the hash of the mandate it judged under, and SIGN signs
only while the mandate in force is that one. A payment judged before a tightening, or before a pending change
matured, is not signed after it: SIGN answers `PSBT_PARSE` and the host judges again under the mandate in force.

Nonce, owner rotation and recovery: `DESIGN.md §6–7`.

## 6. Refusal reasons (machine-readable, stable identifiers)

`PSBT_PARSE`, `UNKNOWN_FIELD`, `INPUT_NO_PREVTX`, `INPUT_PREVTX_MISMATCH`, `INPUT_NOT_OWN`,
`INPUT_FOREIGN_FORBIDDEN`, `INPUT_SCRIPT_TYPE`, `OUTPUT_SCRIPT_TYPE`, `CHANGE_INDEX_BEYOND_GAP`,
`SIGHASH`, `TX_VERSION`, `RBF_FORBIDDEN`, `OPRETURN_FORBIDDEN`, `CAP_TX`, `CAP_WINDOW`,
`CAP_UNLISTED_TX`, `CAP_UNLISTED_WINDOW`, `CAP_TRUSTED_TX(label)`, `CAP_TRUSTED_WINDOW(label)`,
`TRUSTED_USAGE_FULL`, and from R20 (version 2 mandates) `DEST_UNKNOWN` (an output that is not own, not trusted, not a
return and not a voucher payment), `RETURN_GRANDPARENT`, `RETURN_SEVERAL_PAYERS`, `RETURN_FUNDING`, `RETURN_TOO_MANY`,
`RETURN_SCRIPT`, `RETURN_ABOVE_COIN`, `RETURN_TWICE`, `RETURN_CHANGE_COIN`, `CAP_RETURN_TX`, `CAP_RETURN_WINDOW`,
`VOUCHER_TOO_MANY`, `VOUCHER_PARSE`, `VOUCHER_SCRIPT`, `VOUCHER_AMOUNT`, `VOUCHER_ENCLAVE`, `VOUCHER_SIG`,
`VOUCHER_EXPIRED`, `VOUCHER_TOO_FAR`, `VOUCHER_USED`, `VOUCHER_LIST_FULL`, `CAP_VOUCHER_WINDOW` (each explained under
"`destinations`, version 2" above),
`FEE_ABS`, `FEE_RATE`, `FEE_WINDOW`, `TOO_MANY_INPUTS`, `TOO_MANY_OUTPUTS`, `OVERFLOW`, `MANDATE_EXPIRED`,
`FROZEN`, `CHAIN_STALE`, `CHAIN_REORG`, `FRESHNESS_MISSING`, `FRESHNESS_SIG`, `FRESHNESS_TIP`,
`FRESHNESS_SEQ_BEHIND` (rollback suspected — needs owner re-arm), `POLICY_SIG`, `POLICY_NONCE`, `POLICY_NETWORK`,
`POLICY_WALLET`, `POLICY_PENDING`, `STATE_UNSEALABLE`, `SEQ_BEHIND_SESSION`, and from R7 `NOT_ARMED` (this enclave
load has not been approved by the owner: no judging or signing until `Arm`), `ARM_CHALLENGE` (an `Arm` over
another load's challenge — a replay), `ARM_SEQ_BEHIND` (the owner saw a higher sequence than the enclave
remembers: the state was rolled back), and from R9 (IMPL-PASS 2026-11-10) `TPM_REQUIRED` (the state
is TPM-bound and no counter proof was presented for this call), `TPM_PARSE` (the proof is not a well-formed
NV attestation), `TPM_NONCE` (the proof is not over the nonce this enclave issued for this call — a replay),
`TPM_INDEX` (another counter index than the pinned one), `TPM_SIG` (not signed by the pinned attestation key),
`STATE_STALE` (the TPM certifies a counter other than the one this blob expects: a rollback, a crash between
seal and increment, or a spurious increment — the owner's `Anchor` resolves it), and from R9a (IMPL-PASS 2026-11-19; on T2 since 2026-11-19, ceremony-signed build `2073c234…`)
`ANCHOR_TPM_MISMATCH` (an `Anchor` on a TPM-bound state names another attestation key or counter index than the
sealed ones: the host handed the owner the identity of a TPM it controls — the TPM identity is bound for the
wallet's life; a replaced TPM under a living wallet means a new wallet or a re-bind ceremony, never a retry),
`ANCHOR_COUNTER_BEHIND` (the host's live counter proof is below the value the owner saw certified — a lying host
or a replaced TPM), and from R11 `STATE_INVALID` (the sealed state opened but its mandate fails its own bounds —
impossible under the seal, so a corrupted state file or a test build; refused at the one door every op passes,
before any gate reads a bound and before a counter proof is consumed) and `POLICY_TOO_EXPENSIVE` (the
trusted-destination scan would exceed its derivation bound of 128 000 — `MAX_TRUSTED × MAX_BRANCHES × MAX_GAP`, the
validated worst case — unreachable for a mandate that passed `validate`); and from R12 `ARM_OPS_BEHIND` (the owner's
override says they saw more operations than this blob remembers — a rolled-back state, a signing or not: every seal
but the header feed advances the sealed operation count), `ARM_POLICY_MISMATCH` (the policy the owner's signed override
expects — mandate, freeze, pending items, keys, TPM binding — is not the policy this blob holds: a reverted or
substituted policy, refused before any count is looked at) and, on the owner's machine only, `STATUS_UNATTESTED` (a
status the daemon relayed without a valid identity-key attestation is shown to nobody); and from R13 (the re-audit of
2026-12-02, `REQ-r13-reaudit-design-2026-12-02.md`) `STATE_ROLLBACK` (the blob is behind the **operation** mark of this
enclave load — a freeze, a tightening or a header batch this load already sealed is missing from it; the seq mark counts
signings only, so an older blob at the same seq was accepted before R13 — the freshness flag reads false after it),
`INSTALL_AFTER_ANCHOR` (an `INSTALL` in a load that has verified a counter proof of an anchored lineage: the host is trying
to start a second, unanchored lineage from the kept keys-only INIT blob — never legitimate), `TRUSTED_INDEX` (a classified
output names a trusted destination the mandate of record does not have: an inconsistency between classification and
judgment, refused rather than charged at a default cap), `TPM_REQUIRED` now also for a blob WITHOUT an anchor in a load
that has seen an anchored one; and on the owner's machine only `CARD_KEYS_MISMATCH` (the enclave's signed identity card
names an owner or recovery key other than the one the tool sent to `init`: nothing is recorded), `RECOVERY_KEY_MISMATCH`
(`recovery-verify` with a key other than the one attested in the card: refused before any decryption),
`STATUS_DIGEST_MISMATCH` (the policy digest in the attested status is not the digest of the attested parts — a status that
does not agree with itself), and `STATUS_UNATTESTED` also for a status with no attested bytes or with `initialised:false`
once a wallet record exists (a daemon that reports no enclave state over a recorded wallet is refused, not believed, and
the record is not touched). Every one of them has at least
one refusal vector in `vectors/`, in the `rcore` replay test or in `core/tests`.
