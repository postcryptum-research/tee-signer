# REQ-r20 — payouts that do not pay unknown addresses — design — 2026-12-19

**To the auditor. Design only: no line of `core/` or `enclave/` is written before a DESIGN-PASS.** No urgency against
the rounds already in your queue (R19's implementation, the agent-keys audit); this one waits its turn.

Issue #94. The owner's direction of 2026-12-19: the `unlisted` budget is the product's weak assumption, and the
design should aim at not paying addresses the owner does not know.

## 1. What holds today, read in the code at `main` (`ba55990`)

- `core/src/classify.rs` gives every output one of three classes: own (derived in the enclave, I3), trusted (matches an
  entry of the mandate), and `Unlisted` — "every output that is neither own nor trusted" (`docs/POLICY.md` §3).
- `core/src/judge.rs` bounds `Unlisted` by `destinations.unlisted.maxPerTx` and `maxPerWindow`, and by the window's
  whole outflow. Nothing else is asked of an unlisted output: its address is whatever the PSBT carries.
- The PSBT comes from the host. So a root on the server, with no rollback and no fault in the enclave, obtains
  signatures to addresses of his choice up to `unlisted.maxPerWindow` in any window, until the owner freezes
  (`docs/THREAT-MODEL.md`, the "Cannot" paragraph and the rows on V1). The documents say so; the design is what is weak.
- With `unlisted` at 0 the loss to an attacker's address is zero, and a rollback re-spends only budgets whose
  destinations are the owner's own. Then the wallet cannot pay a customer at all.
- Every own input already needs its full previous transaction (`non_witness_utxo`, I2: the txid is recomputed).

## 2. What BTCPay gives a signer to work with (its documentation, read 2026-12-19)

- A refund is a pull payment made from a paid invoice. The store shares a claim link; "Once a customer clicks on the
  link you've provided adds their refund bitcoin address and claims the invoice, the next step is to process a refund"
  (docs.btcpayserver.org/Refund).
- Nothing in the pages read commits a refund address at payment time or proves that the claimant is the payer; "Anyone
  who has it [the claim link] may submit a claim against the available limit, although the store can reject an
  unapproved payout" (docs.btcpayserver.org/Users/pull-payments).
- A payout waits in "Awaiting Approval" until the store approves it; approval may be automatic per pull payment.

So in stock BTCPay the only thing that vouches for a payout address is the store's approval, given on the server:
exactly the party the threat model distrusts. `docs/POLICY.md` §4 refuses "approved payout lists from BTCPay" for that
reason, and that stays.

## 3. The proposal: two new destination classes, and `unlisted` named as what it is

An output that is neither own nor trusted is judged, in this order, as one of:

### 3.1 `return` — the coin goes back to where it came from (no owner present, nothing taken from the host)

**Rule.** An output with script `S` and amount `a` is of class `return` when the transaction has an own input `I`
whose previous transaction `T` (already required, I2) has an input `J` such that:

1. the PSBT carries the full transaction `G` that `J` spends (a new per-input proprietary field; the enclave recomputes
   `G`'s txid and compares it with `J`'s outpoint, as I2 does for `T`);
2. `S` equals the script of the output of `G` that `J` spends;
3. `a` ≤ the value of the own output of `T` that `I` spends, and each `I` backs at most one `return` output in the
   transaction.

In words: the wallet received a coin in `T`; a `return` output sends at most that coin's value to an address that
funded `T`, and the transaction spends that very coin.

**Why the host cannot bend it.** `T` and `G` are bound by hashes down from the outpoint the enclave signs for; a forged
`T` or `G` gives a signature for a coin that does not exist, which is never mined. The address is read out of the
chain's own data, not out of anything the host asserts.

**Why it needs no counter and no state.** The refund spends the coin it refunds. The chain lets a coin be spent once,
so a rollback, a fork of the state or a replay cannot repeat a `return`: the second one is a double spend. This class
has no rollback loss by construction.

**What an attacker gets.** Only what he paid in himself: to receive a `return` he must own an input of `T`. He can
also push other payers' coins back to those payers, which costs the merchant those sales and him nothing gained; that
is bounded by `return`'s own caps (§3.4) and by the freeze.

**Limits of the class, named.**
- The coin must still be unspent: a refund after the coin was swept or consolidated is not a `return`.
- The money goes to the paying address, which for a customer who paid from an exchange is the exchange's. BTCPay's
  documentation prefers asking the customer for an address for this reason. The owner chooses per mandate whether the
  class is on.
- A `T` with inputs of several parties (a coinjoin, a batched payment) lets any of them be the target. With
  `rules.payjoin: inflow-only` the merchant's own input may be among them; a `return` to an own script is an own
  output and is not counted here.
- Fees: the refund's fee comes out of the same net outflow as today.
- One more full transaction per refunded coin in the PSBT (size and parsing in the trusted code; bounds in §5).

### 3.2 `voucher` — an address the owner signed for (the owner present, off the server)

**Rule.** The owner's key signs a voucher `{enclave_id, script S, max amount, not-after height, voucher nonce}` with
`owner-cli` on his own device, as he signs a mandate today. The PSBT carries the voucher next to the output. The
enclave checks the signature under the pinned owner key, `S`, the amount and the height, and records the nonce in
sealed state so one voucher pays once.

**Cost, said plainly.** This is the per-payout owner approval that `docs/POLICY.md` §4 declined ("that would be a
hardware wallet"). It is proposed as an option for the payouts `return` cannot serve (payroll, a customer who must be
paid to a new address), not as the main path. A voucher's replay under a rollback pays the same approved address
again; its loss is bounded by the voucher and lands at an address the owner chose, and the freshness designs of R7/R9
apply to the nonce as to every other counter in the state.

### 3.3 `unlisted` stays, off by default, and is described as a hole

`destinations.unlisted` keeps its meaning and its caps for an owner who decides to carry the risk. Changes:
- `owner-cli policy-build` writes `unlisted` as 0/0 unless asked, and `policy-diff` prints, for a non-zero value, the
  sentence "a compromised server can take up to this much per window".
- `README.md`, `docs/POLICY.md`, `docs/THREAT-MODEL.md` and the FAQ call it what it is: a bounded allowance to any
  address, not a protection.

### 3.4 Caps

`destinations.return: { maxPerTx, maxPerWindow }` and `destinations.voucher: { maxPerWindow }`, both absent = class
off. Both count toward `limits.window.maxOutflow` like every class.

## 4. Mandate and wire changes

- Mandate version 2 with the two optional objects of §3.4; a version-1 mandate keeps today's behaviour exactly.
- A loosening by `docs/POLICY.md` §6's table: adding or raising `return` or `voucher` waits the timelock; removing or
  lowering applies at once.
- PSBT proprietary fields: per input, the grandparent transaction(s) for `return`; per output, a voucher.
- Sealed state: the used voucher nonces (bounded count, like the trusted entries; the bound is part of this REQ's
  implementation and must seal within the existing blob size — the lesson of the sixty-fifth entry).
- New refusal reasons, each with vectors: grandparent missing or txid mismatch; `return` script mismatch; `return`
  above the coin; two `return`s on one coin; voucher signature, enclave id, script, amount, height, nonce reuse;
  the two classes' caps.

## 5. Questions for the auditor

1. Is §3.1's binding sound as stated: does anything let the host choose `S` other than by being a funder of `T`?
   Particular doubts: a `T` whose input `J` spends a script the attacker controls only jointly; taproot key-path inputs
   (the script is in `G`, not in `J`'s witness, which is why `G` is required for every type); a `T` that is itself
   unconfirmed or replaced.
2. Is "the chain lets a coin be spent once" enough to leave `return` without a window counter, or should the caps of
   §3.4 stay as a second bound (my proposal: they stay, for the griefing case)?
3. Parsing two more levels of host-supplied transactions in the trusted code: which bounds do you want on `G`
   (size, count per PSBT), given the existing limits on `T`?
4. `voucher`: is the owner's mandate key the right key for it, or does it need its own domain separation tag and
   possibly a delegated, weaker key (a second device that can approve payouts and cannot change the mandate)?
5. Is there a reason to keep `unlisted` in version 2 at all, or should version 2 drop it and leave it to version-1
   mandates?

## 6. Not in this request

- Any payer-side commitment of a refund address at payment time: no wallet or BTCPay support exists to build on.
- The plugin's part (asking NBXplorer for `G`, a "refund to source" action, vouchers in the payout processor): host
  side, untrusted, follows the enclave's rules.
- Deployment and the migration of the T2 wallet to a version-2 mandate.

## 7. Addendum (2026-12-19): the mandate read against "state the policy, then exhibit the input that satisfies it yet drains funds"

The owner asked the auditor to treat the soundness of the policy itself as the audit target. Read by the dev against
that test, before the auditor's own read, so the request carries what the dev already sees:

1. **A rule that admits any destination.** `unlisted` (§1, the subject of this request). **A second one of the same
   kind: the fee.** A fee is value released to whoever mines the block. `docs/POLICY.md` §3 names it: up to about
   `window.maxOutflow` per window may be burnt in fees, and `limits.maxFeePerWindow` is optional (the deployed signet
   mandate has none). An attacker who mines, or pays a miner, collects it. **Proposal for version 2:**
   `limits.maxFeePerWindow` is required, and `policy-diff` prints it as "a compromised server can burn up to this much
   per window".
2. **Every path that releases value.** Signing a PSBT is the only one that moves coins. The seed leaves the enclave
   only inside the recovery blob, to the recovery key pinned at init. Named so the auditor can check there is no third.
3. **Two rules that together permit what each forbids.** R17 closed one (a trusted entry removed fell into `unlisted`
   with fresh usage). The new classes add the question of precedence, which this request fixes: own, then trusted, then
   `return`, then `voucher`, then `unlisted`; an output takes the first class it satisfies and is counted only there,
   and a mandate change that removes `return` or `voucher` while `unlisted` is non-zero is a loosening (the outputs
   fall into `unlisted`), so it waits the timelock, by the same reasoning as R17.
4. **Enforced at the release point over what the enclave holds.** `return` rests on hashes of transactions the enclave
   recomputes; `voucher` on the owner key pinned at init; neither on a value the host asserts.
5. **Who can change the policy.** Unchanged: the owner key, loosening under the timelock that the recovery key can
   cancel.

Question 6 for the auditor: is the required `maxFeePerWindow` of item 1 the right closure for the fee, or do you see a
tighter one (a fee bound per unit of value moved)?

## 8. After the DESIGN-PASS (`RESP-r20-design-2026-12-19.md`, 2026-12-19)

The verdict was written against the request before §7. Taken from it:

- **Q5 adopted: mandate version 2 has no `unlisted` at all.** Its grammar cannot say "pay any address". §3.3 changes
  accordingly: `unlisted` exists only in version-1 mandates, which the documents label as the open allowance. With
  that, the precedence of §7 item 3 in version 2 is own, trusted, `return`, `voucher`, else refuse; and removing a
  class is a tightening (its outputs are refused), as condition 6 has it.
- Conditions 1 to 6 are the implementation's checklist; the reserved voucher-key slot (Q4) is in the version-2 format
  from the start.
- **Still open with the auditor: §7's question 6** (the fee as an any-destination allowance; `maxFeePerWindow`
  required in version 2). The implementation treats it as required unless the auditor rules otherwise.

## 9. Correction to §3.1 (2026-12-19): `return` as first written is unsound for a multi-party `T`

Found by the co-author's review of this pull request; checked by the dev and correct. §3.1 took `S` from *any* input
`J` of `T` and bounded the amount by the wallet's coin. Nothing tied the amount to what the owner of `J` put in. The
input that satisfies the rule and drains funds: `T` is a coinjoin that pays the merchant, the attacker is one of its
participants with an input from `S_att` (his own value returns to him as his own output of `T`), and root builds a
`return` of the customer's whole payment to `S_att`. All three conditions of §3.1 hold. So §3.1's sentence "Only what
he paid in himself" was false, the "limits" bullet on several parties understated it, and the review's answer (a) to
Q1 rests on the same sentence. Bounding the amount by `J`'s value does not repair it, for the reason in brackets.

**The rule that replaces conditions 1 and 2 of §3.1.** A coin `I` (an own output of `T`) is returnable only if
**every input of `T` that does not spend a script of the wallet's own** spends an output with **one and the same
script `S`**, each such output read from its full transaction `G_j` carried in the PSBT and matched by txid; the
`return` output's script must equal that `S`. Condition 3 (amount ≤ the coin; one `return` per coin) stands.

- Whether an input of `T` is the wallet's own is decided by the enclave's derivation over the script read from its
  `G_j` (I3's rule), never by a label. So a `G_j` is required for every input of `T`, own or not.
- What it covers: a payer who pays from one address; a batch from one hot address; a payjoin under `inflow-only`
  (the merchant's own inputs are set aside by the bullet above).
- What it does not cover: a coinjoin, and a payer who combines coins from several addresses. Those refunds are not a
  `return`; they need a `voucher`.
- Why this is the line: which scripts belong to one party is not on the chain. One script on every foreign input is
  the only statement of "one payer" the enclave can check from transaction data. A shared script (a multisig) is one
  payer for this purpose: the refund goes back under the same joint control.
- Bounds for the trusted parser change with it: `T` may have at most a stated number of inputs for its coin to be
  returnable (proposal: 8), each with one `G_j` under the size bound of Q3. Over the count: not returnable, a named
  refusal, nothing truncated.

**"No rollback loss by construction" now holds without the qualification the review raised**, because the class no
longer contains a destination the host chooses: a rolled-back enclave can re-sign a `return` only to the payer's own
script, and the chain still takes one spend per coin.

**The product consequence, for the owner (the co-author's question 2).** With `unlisted` gone from version 2 (§8), a
refund to a customer who paid from several addresses or through a coinjoin has no unattended path: the owner signs a
`voucher` for it. The dev's position, to be confirmed by the owner: accept that (option a). Keeping `unlisted` as an
opt-in would put back the rule the owner asked to remove, for the convenience of the minority of refunds that `return`
cannot serve.

**For the auditor:** Q1's answer (a) and condition 1 need a second read against this section; new vectors: a `T` with
two foreign scripts (refuse), a `T` with one foreign script on several inputs (accept), a `T` with own inputs plus one
foreign script (accept), a missing or mismatched `G_j` on any input (refuse), `T` over the input count (refuse).

## 10. Second correction (2026-12-19): a payjoin `T` is not returnable; the rule gets simpler

The auditor's candidate against §9, checked and confirmed. In a payjoin under `inflow-only`, `T` has the payer's
input(s) from `S` and an own input of the merchant, and the merchant's output of `T` carries both values: the payer
pays 1, the merchant adds 0.5 of his own, the own output `I` is 1.5. §9 set the own input aside and made `I`
returnable to `S` up to its value, so root refunds 1.5 to a payer who paid 1: 0.5 of the merchant's own funds.

The auditor's proposed bound, min(value of `I`, sum of `T`'s inputs from `S`), does not close it: the payer's inputs
include his change. With an input of 1.2 from `S` and 0.2 of change back to the payer, the bound is 1.2 and the
payment was 1. What the payer paid is the wallet's net inflow in `T`, which needs every own output and own input of
`T` identified, and with several own outputs a sum across separate spending transactions, which is state.

**The rule, final form, replacing §9's:** a coin `I` (an own output of `T`) is returnable only if **every input of
`T` spends an output with one and the same script `S`** (each read from its txid-matched `G_j`), `S` is not a script
of the wallet's own, the `return` output's script equals `S`, the amount is at most the value of `I`, and one `return`
per coin.

- A `T` with an own input fails "one and the same script" by itself, so a payjoin-received coin is not returnable and
  goes to `voucher`. §9's bullet that listed payjoin as covered is withdrawn.
- All value in such a `T` came from `S`, so every own output of `T` is the payer's money, and the sum of all returns
  from `T` cannot exceed what `S` put in. No net-inflow arithmetic and no state.
- The enclave no longer decides own-ness of `T`'s inputs (§9's first bullet is withdrawn): it compares scripts for
  equality, and checks once that `S` is not own (a `return` to an own script is an own output anyway).
- Vectors, replacing §9's list: one script on every input (accept); two scripts (refuse); an own input beside one
  foreign script, the payjoin case (refuse, with the amount of the over-refund it would have allowed in the test's
  name); a missing or mismatched `G_j` on any input (refuse); `T` over the input count (refuse); amount above the
  coin (refuse); two returns on one coin (refuse).

## 11. The owner's decision (2026-12-19)

Asked whether refunds that `return` cannot serve (a coinjoin, a payer with several addresses, a payjoin) get only the
voucher path or `unlisted` returns to version 2 as an opt-in, the owner answered: only by the owner's signature.
So §8 stands without a transition clause: a version-2 mandate has own, trusted, `return` (§10) and `voucher`, and
refuses every other output.
