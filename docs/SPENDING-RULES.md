# Spending rules of tee-signer

## 1. What this page is

This page says when the enclave, the protected program that holds the wallet's key, signs a payment, and who may change that. It puts in one place what is spread over several documents. It is for auditors and for anyone who changes these rules in the code.

Sections 2 to 7 were first written from the documents alone, without opening the code, and then held against the code at `e7f14c2faaf8f7e37cd66405b12b9d9a36bc455b`. They now state what the code does. The places changed by REQ-r22 and REQ-r23 (the findings of 2026-12-30, [D1] to [D4], [D6], [D7]) state the code of that round, which is in the build the project's node runs since 2027-01-01 (`21c11dca…`) and not in `v0.1.0` or the build of 2026-12-27. A mark such as [Q3] points to a question the documents had left open, [D1] to a place where the code does something else than intended. Both are in section 9. If this page and the code differ, the code decides and the page has to be corrected.

Not covered: key formats, attestation, sealing, the checks on block headers, the parsing of a PSBT (the unsigned transaction), the BTCPay plugin, the owner's monitor.

The rules are in `core/src/` (`classify.rs`, `judge.rs`, `state.rs`, `mandate.rs`) and in the enclave's shell, `enclave/rcore/src/` (`ops.rs`, `session.rs`). The fields of the policy are explained in [`POLICY.md`](POLICY.md).

## 2. What the enclave keeps

The *mandate* is the policy the owner signed, version 1 or 2. The *best height* is that of the chain with the most work among those the enclave has verified. A *load* is one running instance of the enclave. JUDGE and SIGN are the two steps of a signing (section 3).

The host stores the state, sealed so that only the enclave can read or change it:

| Name | Meaning | Changed by |
|---|---|---|
| mandate | the policy in force | `INSTALL`, `PolicyUpdate`, a waiting change that takes effect |
| `pending`, `pending_owner` | a waiting mandate and a waiting owner key, each with the height at which it takes effect | `PolicyUpdate`, `RotateOwner`, `Cancel`, `Recover` |
| owner key | signs the owner's messages | `RotateOwner`, `Recover` |
| recovery key | signs `Recover` and `Cancel` | nothing |
| `nonce` | number of the last accepted message | each accepted message, +1 |
| `frozen` | the freeze that needs no signature | `FREEZE`, `Unfreeze` |
| chain view | the best header, the last `maxReorg` + 12 headers, and a freeze flag of its own | headers, a re-pin (section 5) |
| window | the sums of net outflow, fees and each class, per bucket (section 4) | accepted JUDGE, row 11 of 3.1, a mandate with another window length |
| `own_index_bound` | the highest index of an own address seen, plus 1, for each branch (0 receive, 1 change). One payment raises it by at most `ownIndexGap` [D3] | accepted JUDGE |
| `seq` | number of accepted payments | each one +1, `Rearm` |
| `ops` | number of sealed operations, header feeds not counted | each one +1 |
| `armed`, here the *witness flag* | false after a suspected rollback | JUDGE, `Rearm` |
| `last_judged` | the one payment SIGN may sign | accepted JUDGE |
| TPM binding | the identity of a TPM (a security chip) and the values it has to show: a counter and, on a wallet born with one, a chain index, a hash that every seal extends by a new random number | every seal, `Anchor` |
| `vouchers_used`, `voucher_floor` | the numbers of paid vouchers, and the lowest last height still accepted | accepted JUDGE |

Four things are in the memory of a load only and are lost at a restart:

- for which state the load is *armed*
- its *marks*: the highest `ops` and `nonce` it has sealed, and the highest `seq` of its payments and messages
- which state it sealed last, and after a header update also the one that update was made on
- whether it has seen a TPM-bound state.

## 3. When a payment is signed

JUDGE checks a payment, charges it to the limits and returns the new state. SIGN then signs it. So the host holds the charged state before a signature exists.

JUDGE takes rows 1 to 4 of 3.1, lets a waiting change take effect if its height has come, and then checks the shape (3.2, 3.4), the rest of 3.1 and the amounts (3.3). The first failure ends the check. What is marked * is checked together with the amounts, and these failures are reported all at once. `OVERFLOW` and `PSBT_PARSE` always come alone. "At most" lets the limit itself pass.

### 3.1 May anything be signed at all

| # | Passes when | Refusal |
|---|---|---|
| 1 | the state opens and its mandate is valid | `STATE_UNSEALABLE`, `STATE_INVALID` |
| 2 | TPM-bound state: a fresh proof signed by the TPM shows the expected values. Other state: this load has seen no TPM-bound one | `TPM_REQUIRED`, `TPM_PARSE`, `TPM_NONCE`, `TPM_INDEX`, `TPM_SIG`, `STATE_STALE` |
| 3 | `seq`, `ops` and the number of the owner's last message are not below this load's marks [D4]; and once this load has sealed anything, the state is the one it sealed last, or the one its last header update was made on [D7] | `SEQ_BEHIND_SESSION`, `STATE_ROLLBACK` |
| 4 | this load was armed for this wallet: on a state with the same enclave id and the same TPM binding, or like this one with none, and an `ops` not above this one's [D6] | `NOT_ARMED` |
| 5 | `frozen` is not set | `FROZEN` |
| 6 | the witness flag is true | `FRESHNESS_SEQ_BEHIND` |
| 7 | the chain view is not frozen | `CHAIN_REORG` |
| 8 | there is a best header [Q7] | `CHAIN_STALE` |
| 9 | the best height is at most `notAfterHeight` | `MANDATE_EXPIRED` |
| 10 | if `freshness.required`: a token signed by `witnessPubKey`, the monitor's key, names a header the enclave still keeps, at most `maxTipLag` blocks below the best one. A token that cannot be read is refused before the shape, even if none is required | `FRESHNESS_MISSING`, `FRESHNESS_SIG`, `FRESHNESS_TIP` |
| 11 | the token's `last_seen_seq` is at most `seq`. If not, the witness flag turns false, and that is sealed together with the window as it stands now | `FRESHNESS_SEQ_BEHIND` |

SIGN repeats rows 1 to 9 and the shape without what is marked *. It checks no limit, charges nothing and changes no state. It signs only the bytes named in `last_judged`, at the same `seq` and under the same mandate, else `PSBT_PARSE`. So under a new mandate it does not sign the payment, unless the identical old one is in force again before another payment is accepted. New headers, a new owner key or a lifted freeze do not stop it [Q1].

### 3.2 The shape of the transaction

A *hint* is the PSBT's claim that an input or an output belongs to a key path of the wallet.

| Passes when | Refusal |
|---|---|
| at most `maxInputs` inputs and `maxOutputs` outputs | `TOO_MANY_INPUTS`, `TOO_MANY_OUTPUTS` |
| at least one input and one output, no coin twice, no unknown field | `PSBT_PARSE`, `UNKNOWN_FIELD` |
| every input, a foreign one too, brings its full previous transaction, the only source of amounts | `INPUT_NO_PREVTX`, `INPUT_PREVTX_MISMATCH` |
| an input hinted as ours: the enclave derives the same key and script, at any index [Q3] | `INPUT_NOT_OWN` |
| an own input is `p2wpkh`, the only type `scriptTypes` can hold. The row above already refuses any other | `INPUT_SCRIPT_TYPE` |
| the signature covers everything (`ALL`) | `SIGHASH` |
| an output hinted as ours: the enclave derives the same key and script | `OUTPUT_SCRIPT_TYPE` |
| and its index is below `own_index_bound` + `ownIndexGap` [Q3] | `CHANGE_INDEX_BEYOND_GAP` |
| an `OP_RETURN` output (data, no payment) has value 0, and `opReturn` is `zero-value` [Q10] | `OPRETURN_FORBIDDEN` |
| * the transaction has version 1 or 2 | `TX_VERSION` |
| * `rbf` is true, or every `nSequence` is at least 0xfffffffe | `RBF_FORBIDDEN` |
| * at least one input is ours [Q11] | `INPUT_NOT_OWN` |
| * foreign inputs, by `payjoin`: none under `none`, only without a net outflow under `inflow-only`, any under `outflow-allowed` [Q8] | `INPUT_FOREIGN_FORBIDDEN` |
| * version 2: every output, also one of value 0, has a class [Q10] | `DEST_UNKNOWN` |

An input without a hint is *foreign* and is never signed, even if it is ours. An output gets the first class that fits:

1. *own*: a hint the enclave has verified
2. *trusted*: the address of a trusted entry, or one of the first `gap` addresses of its descriptor (a family of addresses). The first entry in the list wins [D1]
3. in version 2 *return*, then *voucher* (3.4)
4. in version 1 *unlisted*, which is everything else.

### 3.3 Amounts per transaction and per window

*Net outflow* is own inputs minus own outputs: the payments and the fee, less foreign inputs, never the change. If the wallet receives more than it spends, it is 0 [Q8]. The *fee* is all inputs minus all outputs. A class is charged the sum of its outputs, without the fee. For a window limit, what still counts (section 4) and this payment together are at most the limit. The window limits of a trusted label, `return` and `voucher` are checked only if the payment pays that class, the other ones at every payment.

| Amount | At most, per transaction | At most, per window |
|---|---|---|
| net outflow | `limits.maxPerTx` (`CAP_TX`) | `window.maxOutflow` (`CAP_WINDOW`) |
| fee | `maxFeeAbs` (`FEE_ABS`), and `maxFeeRate` × a lower bound of the size (`FEE_RATE`) | `maxFeePerWindow` (`FEE_WINDOW`), optional in version 1 [Q11] |
| `unlisted`, version 1 | `unlisted.maxPerTx` (`CAP_UNLISTED_TX`) | `unlisted.maxPerWindow` (`CAP_UNLISTED_WINDOW`) |
| each trusted label [Q9] | its `maxPerTx` (`CAP_TRUSTED_TX(label)`) | its `maxPerWindow` (`CAP_TRUSTED_WINDOW(label)`) |
| `return`, version 2 [Q9] | `return.maxPerTx` (`CAP_RETURN_TX`) | `return.maxPerWindow` (`CAP_RETURN_WINDOW`) |
| `voucher`, version 2 | none, each voucher has its own maximum | `voucher.maxPerWindow` (`CAP_VOUCHER_WINDOW`) |

A `return` or `voucher` limit of 0 switches the class off, even for an output of value 0. At most 64 trusted labels can have usage in the window (`TRUSTED_USAGE_FULL`). A sum that does not fit into 64 bits is `OVERFLOW`, outputs above inputs are `PSBT_PARSE`. A replacement transaction is charged again, and so is a second JUDGE of the same bytes, unless it carries a voucher, which is then used up [Q18].

### 3.4 Returns and vouchers, version 2

A *return* sends a received coin back to the script that paid it. It passes when:

- at most 4 coins are offered for a return (`RETURN_TOO_MANY`) [Q11]
- the coin is an own input on branch 0 (on branch 1: `RETURN_CHANGE_COIN`)
- the transaction that paid it has 1 to 8 inputs (`RETURN_FUNDING`), the transactions that funded these inputs are attached and match (`RETURN_GRANDPARENT`), and all of them were paid from one and the same script (`RETURN_SEVERAL_PAYERS`)
- the output pays that script (`RETURN_SCRIPT`), at most the value of the coin (`RETURN_ABOVE_COIN`), one output per coin (`RETURN_TWICE`).

The enclave does not check whether the paying transaction is mined, or whether that script belongs to the wallet itself.

A *voucher* is a signature on one payment: the enclave, a script, a maximum amount, a last height `not_after` and a random number. It passes when:

- at most 4 outputs carry one (`VOUCHER_TOO_MANY`), each well formed (`VOUCHER_PARSE`)
- the output pays its script, at most the maximum (`VOUCHER_SCRIPT`, `VOUCHER_AMOUNT`)
- \* it names this enclave (`VOUCHER_ENCLAVE`) and is signed by the voucher key if the mandate names one, else by the owner key in force (`VOUCHER_SIG`)
- \* `not_after` is not below the best height or `voucher_floor` (`VOUCHER_EXPIRED`), and at most 2,016 above the best height (`VOUCHER_TOO_FAR`)
- \* its number is not used yet, nor on another output of the same payment (`VOUCHER_USED`), and the list of 256 used numbers has room (`VOUCHER_LIST_FULL`).

The number is recorded when JUDGE accepts the payment, whatever the amount [Q12]. With a later accepted payment, a number whose `not_after` is below the best height leaves the list, and `voucher_floor` rises to that `not_after` + 1. A voucher on an own or trusted output is ignored and not used up.

## 4. The window

W is `window.blocks`, b is W / 12 and N is W / b, both rounded up.

- **Buckets.** Blocks are counted in buckets of b, from the checkpoint at install or from the height at which the last new length took force. The newest bucket, the *head*, and the N before it are kept.
- **Start.** A payment is charged to the head when JUDGE accepts it, even if it is never signed, sent or mined [Q1].
- **End.** It counts until the head is N + 1 buckets further. Its budget is back N·b + 1 to (N + 1)·b blocks later, for W = 144 that is 145 to 156.
- **Rolling.** The head follows the best height, but never back. A bucket it passes starts at 0. The result is kept only when a payment is accepted, or refused by row 11 of 3.1.
- **New length.** If b or N changes, the window first moves on under its old length to the height where the new mandate takes force. What is still counted then goes into one new bucket at that height and counts for a full new window. Payments that had already left the old window stay gone. This happens once, where the mandate changes, and is kept with it [D2].
- **Any other new mandate.** All sums stay until they run out, those of a removed label too [Q15]. The new limits apply to them.
- **Reorganisation.** A lower best height gives nothing back. New payments go into the head [Q20].
- **No blocks.** Nothing comes back. Headers that were held back and are fed later bring a budget for every window they begin, possibly within minutes.

## 5. Who may change what

A message from the owner names the enclave and carries the number `nonce` + 1, else `POLICY_SIG` or `POLICY_NONCE`. A refused message changes nothing in the state. A waiting change whose height has come takes effect before the signature is checked, a mandate only while the chain view is not frozen. Messages, headers and `FREEZE` need rows 1 to 3 of 3.1, but not an armed load. `Anchor` needs, in place of row 2, a live TPM proof that need not show the values the state expects.

A mandate has to stay inside these bounds, else it is `POLICY_INVALID` [Q17]:

- `window.blocks` and `timelockBlocks` 1 to 52,560, `maxInputs` and `maxOutputs` 1 to 500, `ownIndexGap` 1 to 100, `maxReorg` 1 to 1,000, `maxTipLag` 1 to 144, `maxFeeRate` at most 1,000,000, `notAfterHeight` above the checkpoint
- at most 64 trusted entries, each with a label of its own and a `gap` of 1 to 1,000
- `witnessPubKey` if `freshness.required`, and in version 2 `maxFeePerWindow`.

A mandate for another network is `POLICY_NETWORK`, for another wallet `POLICY_WALLET`. The recovery key cannot become the owner key (`POLICY_INVALID`).

| Message or event | By | In force | What else |
|---|---|---|---|
| `INIT`, a new wallet | anybody who can call the enclave, no signature | at once | the wallet gets the two keys named in the call, and is born with a TPM if the call names one and brings a live proof. Arms the load for the wallet it creates and for no other [D6]. It is a seal, so a wallet this load worked on before is refused from then on, until a restart [D7] |
| `INSTALL`, the first mandate | owner key, number 0 | at once | refused over a mandate (`POLICY_PENDING`) and in a load that has sealed any state, or another wallet's `INIT` since (`STATE_ROLLBACK`). On a wallet born with a TPM it needs a proof with the values of its birth. Any other wallet is refused in a load that has seen a TPM-bound state (`INSTALL_AFTER_ANCHOR`) |
| `PolicyUpdate`, tighter | owner key | at once | a payment judged before is no longer signed. The sums stay |
| `PolicyUpdate`, looser | owner key | when the best height is at least H + `timelockBlocks`, both as they were at acceptance (H is the best height) | until then the old mandate rules and any further `PolicyUpdate` is refused (`POLICY_PENDING`), a tighter one and a re-pin too. Takes no effect while the chain view is frozen |
| `PolicyUpdate` on a frozen chain view, a *re-pin* | owner key | at once | changes the checkpoint (else `CHAIN_REORG`), to any height below `notAfterHeight` [Q6], and nothing else (else `POLICY_INVALID`). The chain view starts again there, not frozen [Q5] |
| `Cancel` | owner key or recovery key | at once | drops both waiting changes [Q14], but not one that has just taken effect [Q2] |
| `FREEZE` | anybody who can call the enclave, no signature. The server program asks for its access token | at once | drops nothing, a waiting change still takes effect [Q13]. Has to pass row 3 of section 3.1 like every other operation [D4] |
| `Unfreeze` | owner key | at once | does not lift the freeze of the chain view |
| `RotateOwner`, a new owner key | owner key | as a looser mandate, but also while the chain view is frozen | refused while another one waits (`POLICY_PENDING`) [Q14] |
| `Recover`, a new owner key | recovery key | at once | drops both waiting changes [Q2]. Vouchers of the old owner key no longer pass. Mandate, sums and freeze stay |
| `Rearm` | owner key | at once | sets the witness flag to true, and `seq` to the message's if that is higher |
| `Arm` | owner key | at once, for this load | names this load's challenge (`ARM_CHALLENGE`), the state's policy (`ARM_POLICY_MISMATCH`), and a `seq` and `ops` not above the state's (`ARM_SEQ_BEHIND`, `ARM_OPS_BEHIND`). `frozen` and the witness flag stay [D6] |
| `Anchor` | owner key | at once, for this load | as `Arm`, and binds the state to the values the TPM shows now, even if the state is an older one. It has to be the TPM the state is bound to (`ANCHOR_TPM_MISMATCH`), with a counter not below what the owner saw (`ANCHOR_COUNTER_BEHIND`) |
| voucher | owner key, or the voucher key if there is one | with its payment | its number is recorded [Q12] |
| block headers | the host, no signature | if all are valid and their chain has more work | the best height moves. A chain that forks off more than `maxReorg` blocks back freezes the chain view instead, which then takes no more headers (`CHAIN_REORG`) [D5]. No waiting change takes effect |
| restart | the host | at once | the memory of the load is lost (section 2), the sealed state stays. On a TPM-bound wallet a proof with the expected values arms the new load |

## 6. What counts as tighter or looser

An update is tighter only if every field is provably tighter or equal. Otherwise all of it is looser.

| Field | Tighter or equal when |
|---|---|
| `limits.maxPerTx`, `window.maxOutflow`, `maxFeeAbs`, `maxFeeRate`, `maxInputs`, `maxOutputs`, `ownIndexGap`, `maxReorg`, `maxTipLag`, `notAfterHeight`, `unlisted.*`, `return.*`, `voucher.maxPerWindow` | not higher |
| `maxFeePerWindow` | not higher, or set for the first time |
| `window.blocks`, `timelockBlocks` | not lower |
| trusted entries | the same entries at the same positions: each with the same label and the identical address, or descriptor and `gap`, and no limit higher. Any change of the order is looser [D1] |
| `payjoin`, `opReturn`, `rbf` | unchanged or moved toward `none`, `none`, `false` |
| `freshness.required` | unchanged or newly `true` |
| `witnessPubKey` | unchanged, or set for the first time [Q16] |
| voucher key, `version` | unchanged. Removing the voucher key is looser |
| `checkpoint` | unchanged or strictly higher [Q6] |
| `network`, `wallet` | unchanged. A change is refused |

While the chain view is not frozen, a changed checkpoint has to be a header the enclave still keeps and has verified in the current difficulty period, else `POLICY_INVALID`. `RotateOwner` always waits.

## 7. What always holds

**(A)** marks what rests on one assumption: the host always presents the newest sealed state and runs no second armed copy. A wallet born with the TPM's chain index enforces this itself, until the owner approves an older state with an `Anchor`. Any other wallet does not. Without the assumption:

- an older state the owner approves brings one budget for every window begun since it and the state it replaces parted ([#138](https://github.com/postcryptum-research/tee-signer/issues/138))
- an earlier approved copy keeps budgets of its own ([#141](https://github.com/postcryptum-research/tee-signer/issues/141))
- without a TPM, on `v0.1.0` and the build of 2026-12-27, both cost more, up to the whole balance, because an approved load also takes states that another start has sealed [D7]
- on a wallet bound to the TPM's counter alone, root can start several copies from one state, each with budgets of its own, and needs no approval ([#63](https://github.com/postcryptum-research/tee-signer/issues/63))
- a thief with the owner key and root on the server is bounded only by the balance ([#122](https://github.com/postcryptum-research/tee-signer/issues/122))
- without a TPM, on `v0.1.0` and the build of 2026-12-27, root needs no approval at all [D6], and an older mandate can come back without a restart [D4].

The properties:

- **P1 (A).** The payments JUDGE accepts at any W consecutive best heights have together a net outflow of at most the `window.maxOutflow` in force at the last of these payments, if W did not change and the best height did not fall in between [Q20]. One more payment, judged before, can be signed there [Q1]. What is mined there has no bound.
- **P2 (A).** The same holds for every other window limit of 3.3, at the last payment that is charged to it.
- **P3 (A).** Every signed payment kept every limit per transaction when it was judged, under the mandate still in force when it is signed.
- **P4.** A refused JUDGE or SIGN changes no sealed state, except by row 11 of 3.1. It uses up its TPM proof, unless row 1 refuses it.
- **P5 (A).** A voucher is charged at most once, at most its maximum and only for its script, even if the best height falls.
- **P6.** A return pays only the one script that funded the paying transaction, at most the value of the coin. A second one would spend the same coin, so it does not need (A).
- **P7.** No signature exists before the host was given the charged state.
- **P8 (A).** A looser mandate, or a new owner key by `RotateOwner`, is not in force before the best height has risen by the `timelockBlocks` installed at its acceptance. These are blocks the enclave has seen, not time. At most one of each waits. The exception is a re-pin: it is in force at once, and it can end the wait of a new owner key by moving the best height [Q5].
- **P9.** What JUDGE accepts after a tighter update, it would have accepted in the same state without it. There is one exception. A longer window has new buckets, in which the budget of a later payment can be back up to one bucket earlier than in the old ones. The limit within any W heights holds all the same. On `v0.1.0` and the build of 2026-12-27 a tighter update can also change the order of the trusted list [D1].
- **P10 (A).** Without new headers or a re-pin no budget comes back and no waiting change takes effect.
- **P11.** After a restart nothing is judged or signed before an `Arm`, an `Anchor` or a TPM proof with the expected values, except in a build compiled with `AUTO_ARM`. On `v0.1.0` and the build of 2026-12-27 this holds only for a state that is bound to a TPM [D6].
- **P12 (A).** An owner's message is accepted at most once, by one enclave.
- **P13 (A).** Nothing is signed, even if judged before, while `frozen` is set, the witness flag is false, the chain view is frozen or the mandate has expired.
- **P14.** Foreign inputs are never signed, and only an output the enclave derived itself counts as change.
- **P15.** In version 2 every output of a signed payment is own, trusted, a return, under a voucher or a permitted `OP_RETURN`.

## 8. What is about to change

**REQ-r21**, accepted on 2026-12-28 and not built yet ([design](audit/REQ-r21-enclave-time-design-2026-12-28.md), [answer](audit/RESP-r21-enclave-time-design-2026-12-28.md)):

- On a wallet born with a TPM chain index every `Anchor` will also need the recovery key (`ANCHOR_NEEDS_RECOVERY`). A state the index proves to be the newest will be sealed again without the owner.
- On such a wallet a looser mandate or a new owner key will also wait 600 seconds of TPM time per block.
- On every wallet `Arm` and `Anchor` will name the height the owner sees, and nothing will be signed below it (`CHAIN_BEHIND_OWNER`).
- The server program will hold back a looser mandate or a new owner key while its newest block is older than 90 minutes or the enclave is behind it.

## 9. Held against the code

### 9.1 What the documents left open

Read at `e7f14c2faaf8f7e37cd66405b12b9d9a36bc455b`. The last column names the function that decides.

| # | Question | What the code does | Decided in |
|---|---|---|---|
| Q1 | Do the window limits bound what is judged or what is signed? | What is judged. SIGN checks no limit and no voucher again. One judged payment can be signed later, also after its charge has left the window, after its voucher's `not_after` or after a `Recover` | `sign_op` |
| Q2 | Does a late `Cancel` or `Recover` still stop a change? | No. A change whose height has come takes effect before the message is read. Only a mandate that a frozen chain view holds back can still be dropped | `State::apply_message` |
| Q3 | Which address indices are ours? | For an output those below `own_index_bound` + `ownIndexGap`. For an input all, and it raises the bound by at most `ownIndexGap` above the bound the state held before the payment [D3] | `classify_inner`, `judge_checks` |
| Q4 | What does a new window length do to past payments? | Section 4 and [D2] | `State::rebucket`, `State::roll_window` |
| Q5 | What does a re-pin do to the window and to a waiting owner key? | Both see the best height jump. A re-pin far ahead empties the window, and the waiting owner key takes effect at once. It needs a frozen chain view and the owner key. A waiting mandate blocks it until a `Cancel` | `State::apply_message` |
| Q6 | May a checkpoint go back? | On a frozen chain view to any height, and forward to any height below `notAfterHeight`. Otherwise only to a header the enclave still keeps, as a looser update | `State::apply_message`, `compare` |
| Q7 | When is a payment refused with `CHAIN_STALE`? | Only without any best header, which an installed state always has. A header feed that stands still has no refusal of its own | `liveness_gate` |
| Q8 | Are foreign inputs always refused? | No, there are three modes. A payment that brings the wallet more than it takes is charged 0 | `judge_checks` |
| Q9 | Is a limit per transaction meant per output? | No, it is for the sum. A limit of 0 lets an output of value 0 pass for a trusted label, and for `unlisted` in version 1 | `judge_checks` |
| Q10 | Does an `OP_RETURN` need a class in version 2? | No. It is in no class and in no sum | `classify_inner`, `judge_checks` |
| Q11 | Three refusals | `INPUT_NOT_OWN` also means that no input is ours. `FEE_WINDOW` exists. `RETURN_TOO_MANY` counts the coins offered, not those returned | `judge_checks`, `classify_inner` |
| Q12 | When is a voucher used up? | When JUDGE accepts the payment, so also if it is never signed | `judge_checks` |
| Q13 | Does `FREEZE` need a TPM proof? | On a TPM-bound wallet yes. An older state of it can be neither frozen nor signed on | `freeze` |
| Q14 | How many changes can wait? | One mandate and one owner key, independent of each other. `Cancel` drops both | `State::apply_message` |
| Q15 | What does a change of `version` do to the sums and the used vouchers? | They stay | `State::activate_pending` |
| Q16 | Is a field that appears or disappears tighter or looser? | Looser, except a first `maxFeePerWindow` and a first `witnessPubKey`. The owner's tool writes an absent `return` or `voucher` as a limit of 0, so switching a class off is tighter | `compare` |
| Q17 | Which bounds has a mandate? | Those of section 5 | `Mandate::validate` |
| Q18 | Is a payment that is judged twice charged twice? | Yes, or refused with `VOUCHER_USED` if it carries a voucher. Signing twice charges nothing | `judge_op`, `sign_op` |
| Q19 | Old wording: fixed windows, one change in flight, an `Anchor` without a proof, a waiting change that takes effect with the next headers | Corrected in the documents together with this page. "Until the next window" there means: until the budget is back (section 4) | |
| Q20 | Does P1 hold when the best height falls? | Not always. Take W = 144, a full budget spent at height 1,000, the last of its bucket, and a small payment at 1,145, where that budget is back. If a chain with more work then ends at 1,143, the rest of a second budget passes, and the heights 1,000 to 1,143 hold almost two | `Window::advance_to` |

### 9.2 Where the code does something else than intended

The most serious ones were D6 and D7. D1 is fixed by REQ-r22 ([request](audit/REQ-r22-trusted-order-design-2026-12-30.md), [answer](audit/RESP-r22-trusted-order-design-2026-12-30.md)), D2, D3, D4, D6 and D7 by REQ-r23 ([request](audit/REQ-r23-findings-2026-12-30-design.md), [answers](audit/RESP-r23-findings-2026-12-30-design.md)). The fixes are in the build the project's node runs since 2027-01-01 (`21c11dca…`); `v0.1.0` and the build of 2026-12-27 do not have them and behave as each entry says under "before the fix".

- **D1. The order of the trusted list ([#159](https://github.com/postcryptum-research/tee-signer/issues/159)).** Two entries can cover the same address, and the first one decides its limits. Before the fix an update that only swaps them counts as tighter and applies at once, and it can raise the limit of that address. **Fixed (REQ-r22):** a tighter update keeps the same entries at the same positions, so any change of order waits the timelock. `v0.1.0` and the build of 2026-12-27 do not have the fix.
- **D2. A new window length ([#164](https://github.com/postcryptum-research/tee-signer/issues/164)).** The past payments should count for one full window from the update. Before the fix they started to count anew at every payment that was refused, so if they left no room, every payout was refused from then on. **Fixed (REQ-r23 C):** the move is made once, where the mandate changes (section 4).
- **D3. Address indices ([#165](https://github.com/postcryptum-research/tee-signer/issues/165)).** An own input is accepted at any index. Before the fix it lifted the limit for own outputs to its own index. **Fixed (REQ-r23 D2):** it lifts the limit by at most `ownIndexGap` above the bound the state held, as an own output can. The price: a store that takes more than `ownIndexGap` new receive addresses per payout falls behind for a while. Still open on the host side: the monitor searches only a limited range, so it can miss coins beyond it.
- **D4. `FREEZE` on an older state ([#163](https://github.com/postcryptum-research/tee-signer/issues/163)).** It raises that state's `ops`, and `ops` is what a load compares. Before the fix, on a wallet without a TPM, an older state could catch up in this way as long as no payment was accepted since, and after an `Unfreeze` its old mandate was in force again. **Fixed (REQ-r23 B, B2 and B3):** `FREEZE` passes the marks like every other operation, a third mark holds the number of the owner's last message, and a load takes only the state it sealed last [D7]. What the owner's tool still has to catch: an `unfreeze` the owner signs anew for an older state shown after a restart (`owner-cli unfreeze` compares it with the wallet record).
- **D5. A very deep fork ([#158](https://github.com/postcryptum-research/tee-signer/issues/158#issuecomment-8215189315)).** The chain view freezes only if the enclave still keeps the block where the other chain forks off, so up to `maxReorg` + 11 blocks back. A deeper fork is refused as `HEADER_INVALID`. The best height then stands still and a re-pin is refused, because the chain view is not frozen.
- **D6. An approval was not tied to a wallet ([#166](https://github.com/postcryptum-research/tee-signer/issues/166)).** On a wallet without a TPM a restarted load should wait for the owner's `Arm`. Before the fix an `INIT` with any two keys, or an `Arm` for another wallet without a TPM, armed the load for every state without a TPM. So root could restart the signer and have it sign on an older state, again and again, without the owner. **Fixed (REQ-r23 A):** the approval names the wallet (row 4 of section 3.1).
- **D7. States of another start ([#171](https://github.com/postcryptum-research/tee-signer/issues/171)).** Before the fix, on a wallet without a TPM, a load compared only the counts of a state with its own. It did not ask which start had sealed it. Root could have states with an almost unused budget sealed before the restart or in a second copy, and give them to the approved load one after the other, so one approval could cost the whole balance. **Fixed (REQ-r23 B3):** after its first seal a load takes only the state it sealed last, or the one its last header update was made on (row 3 of section 3.1). What stays are the two bounds above it in section 7 (#138, #141).
