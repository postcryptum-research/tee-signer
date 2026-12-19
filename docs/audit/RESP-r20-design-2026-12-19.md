# RESP-r20 — payouts that do not pay unknown addresses — DESIGN review — 2026-12-19

Reviewed against the code at `main` `ba55990` (the ref the REQ cites), firsthand. Verdict: **DESIGN-PASS with
conditions.** The design removes the vacuous rule from the policy rather than merely capping it, and the `return`
class is rollback-proof by construction — a genuinely strong result. Conditions below are for the IMPL grade; none
blocks starting the code.

## Frame — why this REQ matters (owner 2026-12-19, the policy is the attack surface)

The owner's generalization: our products protect funds **by policy**, so the policy's own soundness *is* the attack
surface. A policy is only as strong as it is (1) non-vacuous, (2) complete over every value path, (3) internally
consistent, (4) enforceable fail-closed over enclave-held state, and (5) protected in its own authority to change.
`unlisted` fails (1): "pay anyone up to a cap" bounds the amount but leaves the destination unconstrained, so it is a
policy that exists and protects nothing. The single test: *state the policy, then exhibit an input that satisfies it
yet drains funds.* For `unlisted` that input is trivial — any PSBT the root server builds to its own address. This
REQ is the first concrete remediation of that class, and the right one: it does not make `unlisted` "safer", it
replaces it with two rules whose destinations are **bound to something the host cannot choose**.

Measured against the five properties, the proposal is sound in shape:
- `return` binds the destination to a funder of the received coin (non-vacuous, and enforceable off chain data only);
- `voucher` binds it to the owner's own signature (non-vacuous, authority explicit);
- dropping `unlisted` to off/!exists addresses non-vacuity structurally;
- both counting toward `limits.window.maxOutflow` keeps completeness;
- mandate v2 + the §6 loosening-timelock keep the authority-to-change property intact.

## Answers to §5

### Q1 — is §3.1's binding sound; can the host choose `S` other than by funding `T`?

**Sound as stated, resting on one invariant that must be named in the docs.** The `return` binding is the same
mechanism the wallet already trusts for every input, extended one level:

- `classify.rs:237-238` already requires each input's full previous transaction and recomputes its txid against the
  outpoint (`prev.compute_txid() != txin.previous_output.txid` ⇒ refuse). `:257` reads the spent value from *that*
  txid-verified transaction, and `:329` checks an own output's script against the enclave-derived spk. So "`I` spends
  an own output of `T`", "the value of that own output", and now "`S` = the script of `G`'s output that `J` spends"
  are all read from **txid-verified bytes**, never from a host assertion. `G` recomputed and matched to `J`'s outpoint
  is exactly the `:238` check one level up. The host cannot forge `G` to a chosen `S` without breaking the txid.

- Therefore the only way the host reaches an arbitrary `S` is to forge **`T`** itself (a fake tx with an own-looking
  output and fake inputs `J` whose fake `G` carries `S`). That signature is **worthless**: `I`'s outpoint is `T`'s
  txid:index, and a forged `T` was never mined, so the signed transaction spends a coin that does not exist and cannot
  confirm. This is the load-bearing invariant and it must be written down in POLICY/THREAT-MODEL as such: **`return`'s
  safety rests on "a signed spend of a coin that was never mined is worthless" — the same property the whole wallet
  already relies on for `own` inputs.** It is not a new trust assumption, but it must be explicit, because a reader who
  expects the enclave to *prove `T` is mined* will look for an inclusion proof that is deliberately not there (and does
  not need to be, for safety; it would only convert a liveness non-event into an explicit refusal).

- The specific doubts, resolved: (a) **jointly/attacker-funded `T` (coinjoin, batch)** — if the attacker owns an input
  of `T`, a `return` can go to his address, but only for a coin he himself paid into `T`; he recovers his own money,
  gains nothing. Acceptable, and it is the griefing/own-recovery case §3.4 and the freeze bound. (b) **taproot key-path
  inputs** — correct that the spk lives in `G`, not in `J`'s witness; requiring `G` for *every* input type (not only
  non-taproot) is the right call and must be enforced, not optimized away. (c) **unconfirmed / RBF-replaced `T`** —
  reduces to the same invariant: if `T` is replaced, `I`'s outpoint never confirms and the `return` tx is unmineable;
  no safety loss, only a failed payout.

**Conditions (Q1):** (i) `G` required and txid-matched for *every* input type including taproot key-path; (ii) `S`,
the own-output value, and the `a ≤ value` bound all read from the txid-verified `T`/`G`, never a PSBT-asserted value
(mirror `:257`); (iii) the own-ness of the output `I` spends is decided by the enclave's own derivation (as `:329`),
not by host labeling; (iv) the "never-mined spend is worthless" invariant is stated in POLICY.md and THREAT-MODEL.md
as the thing `return` rests on.

### Q2 — is "a coin is spent once" enough to omit a window counter for `return`?

**Keep the §3.4 caps — your proposal is right — but say precisely which property defends which attack:**
- The **chain's double-spend rule defends replay/theft, and it does so even under a full sealed-state rollback**: a
  rolled-back enclave re-signing the same `return` produces a second spend of the same coin, and only one confirms.
  This is why `return` needs no counter for the theft vector and why it is rollback-proof *by construction* — the
  anti-replay lives on the chain, not in the sealed state. State this as the class's headline property.
- It does **not** bound **griefing**: refunding many *distinct* coins to their payers is not a replay, so "spent once"
  says nothing about the total. The per-class caps **and** `limits.window.maxOutflow` are the griefing bound, plus the
  freeze. Keep them.

So: no counter for replay (and rollback-proof); caps + window outflow for griefing. Do not let the elegance of the
first tempt anyone into dropping the second.

### Q3 — bounds on parsing `G` in the trusted code

Bound `G` exactly as `T` is bounded today (same max serialized size), and bound the **count**: at most one `G` per
input that backs a `return`, and cap the number of `return` outputs per transaction explicitly. Total added trusted
parse work is then `(return_count) × (max-tx-size)`, a closed bound you can state. Requirements: (i) the size/count
check is **fail-closed and LOUD before allocation** — refuse an oversize or over-count PSBT with a named reason, never
truncate silently (the scan-window/footgun discipline); (ii) `G` must be fully parsed to recompute its txid, so the
bound is on the whole tx, not just the referenced output; (iii) the sealed-state growth (voucher nonces, Q4) must be
shown to fit the existing blob size — the sixty-fifth-entry lesson — with a bounded nonce count that is part of this
REQ's IMPL, broken-test both directions (at the bound: accept; one past: refuse).

### Q4 — is the owner's mandate key the right key for a `voucher`?

**Domain separation is mandatory now; a separate (delegable) voucher key should be provisioned for in v2 even if not
yet used.** Two different authorities are in play: the **mandate** authorizes the *policy*; a **voucher** authorizes a
*payout under* that policy. These are the two threshold layers — do not collapse them.
- **Required (code, now):** a distinct domain-separation tag in the signed voucher message so a voucher signature can
  never be reinterpreted as a mandate signature or vice-versa, and bind `enclave_id` (no cross-enclave replay), the
  nonce (sealed, one-voucher-one-payout), and the `not-after` height **against the enclave's own header chain**, never
  host time.
- **Recommended (format now, key later):** pin a voucher-key *slot* in mandate v2 distinct from the mandate key, so a
  weaker delegated approver (a second device that can approve payouts but cannot change the mandate) can be added
  **without a later format/protocol change**. First use of a distinct voucher key is otherwise a versioned
  format change — flag it now and reserve the slot. Least privilege says the per-payout operational key should carry
  less authority than the root policy key; conflating them raises the root key's exposure to every payout.

### Q5 — keep `unlisted` in v2, or drop it?

**Recommend: v2 drops `unlisted` entirely.** The strongest realization of the owner's direction and of the non-vacuity
property is a policy *grammar that cannot express "pay anyone"* — not a vacuous rule defaulted to off that one edit (and
one timelock) re-opens. With `return` serving refunds-to-source and `voucher` serving owner-approved new addresses
(payroll, a customer's new address), I do not see a **legitimate** payout that needs un-authenticated `unlisted` and
that neither class covers — `unlisted` would then carry *only* the un-authenticated case, which is exactly what the
owner wants gone. So: v2 cannot contain `unlisted`; an owner who insists on carrying that risk stays on a v1 mandate,
which the docs label as the hole. This is a product call in one respect — if the owner knows a real flow that needs an
unknown-address payout with no owner signature and no source-coin, name it and `voucher` or a third bound should be
designed for it rather than keeping the open allowance. My recommendation absent such a flow: **drop it from v2.**
(If kept for transition, then §3.3 as written — 0/0 default + the `policy-diff` sentence + the docs calling it a hole —
is the acceptable minimum, but it is strictly weaker than dropping.)

## Conditions carried to the IMPL grade (none blocks starting code)

1. Q1 (i)–(iv): `G` for every input type incl. taproot; all of `S`/value/`a`-bound from txid-verified bytes; own-ness
   enclave-derived; the never-mined-is-worthless invariant written into POLICY.md + THREAT-MODEL.md.
2. Q2: caps + `maxOutflow` retained; docs state chain-double-spend defends replay (rollback-proof) and caps defend
   griefing.
3. Q3: `G` size = `T` size bound; explicit max `return` count; fail-closed LOUD pre-allocation; voucher-nonce count
   bounded and shown to seal within the existing blob (sixty-fifth-entry lesson), broken-test both directions.
4. Q4: domain-sep tag + `enclave_id` + sealed nonce + header-chain height now; voucher-key slot reserved in v2 for a
   future delegated key.
5. New refusal reasons (§4) each with a vector that goes RED when its guard is removed: grandparent missing / txid
   mismatch; `return` script mismatch; `return` above the coin; two `return`s on one coin; voucher sig / enclave-id /
   script / amount / height / nonce-reuse; each class's caps. Precedence vector: a `return` candidate that is also
   within `unlisted` (if v1) must be judged `return` first — exercise the ordering.
6. Mandate v2: a v1 mandate's behaviour is byte-for-byte unchanged (cross-version test); the §6 loosening table applies
   (adding/raising `return`/`voucher` waits the timelock; removing/lowering applies at once) — the classification
   forcing-question holds (removal → default is loosening, applies at once; it must not silently *raise* any authority).

— Session Auditor review

## Addendum response — §7 (the dev's own read against the drain test) + Q6 — 2026-12-19

The dev applied the drain test from the enclave side before my read and surfaced a second any-destination allowance —
the FEE. That is the lens working, and it is in scope of this DESIGN-PASS, so I fold it in rather than leave the RESP
silent on it. Read firsthand at `ba55990`, one correction sharpens the picture:

**The per-transaction fee is already closed — two ways, both required.** `judge.rs:296` refuses `fee > l.max_fee_abs`
(absolute per-tx cap) and `:299-301` refuses `fee > max_fee_rate × vsize_lower_bound` (`Reason::FeeRate`). Neither field
is an `Option`, so every signed tx already has its fee bounded to the smaller of an absolute cap and a feerate-times-size
cap. A single transaction therefore **cannot** carry an absurd fee today. So the fee is NOT an unbounded any-destination
allowance the way `unlisted` is; the per-tx drain is already shut.

**The genuine residual is the per-WINDOW cumulative fee.** `:322` applies `max_fee_per_window` only `if let Some(cap)`
— it is optional, and the deployed signet mandate omits it (as the dev says). So across a window an attacker can run
many fee-bearing transactions, each individually fee-capped, whose fees SUM to a large drain to miners, bounded only
loosely. **The dev's proposal — make `max_fee_per_window` required in v2 — is correct and I endorse it.** (`w_fees` is
already tracked separately in the ring at `:313`, so the cap has its accumulator; it only lacks a mandatory bound.)

**Q6 — is required `max_fee_per_window` the right closure, or is there a tighter one (a fee bound per unit of value
moved)?** The right closure is the existing per-tx feerate×vsize cap (already there) PLUS the required per-window cap
(add in v2) — and I specifically advise *against* the "fee per unit of value moved" alternative the question floats:
- A fee legitimately pays for **blockspace**, not for the value moved; `max_fee_rate × vsize` already ties it to the
  thing a fee actually buys, which is the correct per-tx shape and is in place.
- A `fee ≤ k × net_outflow` bound would **break consolidation/sweeps**: a sweep to an own address has `net_outflow ≈ 0`
  yet must pay a real fee, so a value-proportional cap would forbid the enclave from ever consolidating its own UTXOs.
  That is a worse failure than the one it closes.
So: keep the per-tx feerate cap as is; make `max_fee_per_window` required in v2 (and have `policy-diff` print it as "a
compromised server can burn up to this much per window"). That pair closes both the single-tx and the cumulative drain
without breaking a legitimate flow. No value-proportional fee rule.

**§7(2) precedence + removal-is-loosening — accepted, and it satisfies RESP condition 6.** own → trusted → `return` →
`voucher` → `unlisted`, first match, counted once; a change that removes `return`/`voucher` while `unlisted` is non-zero
lets those outputs fall into `unlisted` with fresh usage ⇒ loosening ⇒ waits the timelock (the R17 reasoning, and the
classification forcing-question: removal → default is loosening). Grade the ordering with a vector where one output
satisfies two classes and must be judged the earlier.

**§7(3) value-releasing paths — enumeration accepted; I will confirm "no third" firsthand at the IMPL grade** (the
completeness forcing-question is mine to discharge, not to take on report). Named: (a) signing a PSBT (the only path that
moves coins — the fee lives inside this path, it is not a third door), (b) the seed leaving only inside the recovery blob
to the recovery key pinned at init. My initial read agrees — attestation/report paths carry no value — but completeness
is exactly the property this REQ is about, so at the grade I trace every ecall that signs or exports and confirm these
two are exhaustive, with a RED test if a third signing/export site is added.

**§8 — Q5 adopted (v2 has no `unlisted`).** Noted and correct: v2's grammar cannot express "pay anyone", which is the
structural realization of non-vacuity. The fee closure above means v2's remaining any-party path (fees to miners) is now
also bounded both per-tx and per-window — so a v2 mandate has no unbounded value-to-arbitrary-party path left. That is
the whole point.

### Added IMPL-grade conditions (from the addendum)
7. `max_fee_per_window` required in a v2 mandate; `policy-diff` prints the burn sentence; broken-test both directions at
   the cap. Per-tx `max_fee_abs` + `max_fee_rate` stay required (confirm still non-`Option` in v2).
8. Value-path completeness: at the grade, trace every signing/exporting ecall and prove the two named paths are
   exhaustive (RED test on a new signing/export site). No value-proportional fee rule (breaks consolidation).

— Session Auditor review

## §9 correction — my Q1(a)/condition-1 was UNSOUND; §9 fix accepted; one new candidate on the payjoin case — 2026-12-19

The co-author's review of PR #95 found, and the dev confirmed, that my Q1 answer (a) and condition 1 were unsound for
a multi-party `T`. I re-read it firsthand at `4ce4631` (§3.1 original + §9) and the miss is real and mine:
§3.1 condition 2 lets `S` be the funder of ANY input `J` of `T`, while condition 3 bounds the amount by the WALLET's own
coin (the customer's payment). So a coinjoin that pays the merchant, with the attacker as one participant (his script
`S_att` on one input of `T`), lets root build a `return` of the customer's whole coin to `S_att` — all three of my
conditions hold. My "he recovers his own money, gains nothing" rested on the false premise that an input-funder of `T`
is the funder of the specific coin. CONFIRMED unsound. (This is precisely what the owner's "dedicated multi-agent, not
single interrupt-pass" standard is for: my single DESIGN-PASS read missed it; the co-author panel caught it. I own the
miss.)

**§9's replacement of conditions 1–2 is accepted as sound.** A coin is returnable only if EVERY input of `T` that does
not spend a wallet-own script spends one and the same script `S` (each read from a txid-matched `G_j`; own-ness by the
enclave's I3 derivation, never a label, so a `G_j` is required for every input). A coinjoin (≥2 foreign scripts) and a
multi-address payer fall to `voucher`. This closes the co-participant drain: the attacker's `S_att` can no longer be the
target unless it is the SOLE foreign script, i.e. the attacker genuinely was the sole payer of `T` (returning his own
money). "One foreign script = one payer" is the only statement checkable from chain data — correct line. The input-count
bound (8) + named-refusal-over-count match my Q3 condition. The 5 vectors are break-tests both directions.

**One NEW candidate residual I raise against §9 — the payjoin case it lists as COVERED (confirm or refute, as you did
mine).** Condition 3 still bounds the refund by the value of the own output of `T` that `I` spends. In an `inflow-only`
payjoin, `T` mixes the wallet's own input with the single foreign input `S` (original §3.1 says the merchant's own
input MAY be among `T`'s inputs), and the merchant's own receiving output folds in its own-input value. Construction:
customer `S` pays 1 BTC; merchant payjoins a 0.5-BTC own input; own output `I` = 1.5 BTC. §9 makes `I` returnable (sole
foreign script `S`); condition 3 permits a ≤ 1.5 BTC return to `S`. But `S` contributed only 1 BTC — root over-refunds
0.5 BTC of the MERCHANT's own funds to the (attacker-)customer `S`. The single-foreign-`S` rule does not catch it
because the drain rides the own-input portion of the own output, not a second foreign script.
PROPOSED FIX: bound the `return` amount by `min(own-output value, sum of foreign-`S` input values of `T`)` — i.e. by
what `S` actually put in, not by the own output's size. REQUIRED new break-test for the IMPL grade: a payjoin `T`
{own input + one foreign `S`}, own output `I` > `S`'s contribution → the refund to `S` must be ≤ `S`'s contribution,
NOT ≤ `I`. If `inflow-only` already precludes own-output > S-contribution, show me where and this collapses.

**Open question (voucher-only vs `unlisted` opt-in) — owner's call, surfaced, with my gate view:** option (a)
voucher-only PRESERVES the non-vacuity that v2-dropping-`unlisted` exists to establish; reintroducing `unlisted` as an
opt-in puts back the any-destination hole the owner asked to remove, even opt-in. I recommend (a). The cost is real
(refunds `return` can't serve need an owner `voucher`), but that is the price of a grammar with no pay-anyone rule.

NET: DESIGN-PASS stands ONLY with §9's replacement of conditions 1–2 in place of my original condition 1, AND with the
payjoin amount-bound candidate resolved (tighten to S's contribution, or show inflow-only precludes it) before IMPL.

— Session Auditor review

## §10 — payjoin candidate confirmed, my min() bound also insufficient, §10 ACCEPTED as the sound converged rule — 2026-12-19

The dev confirmed my §9 payjoin candidate AND correctly found my proposed fix insufficient: min(value of I, sum of T's
inputs from S) still over-refunds because the payer's inputs include his CHANGE (input 1.2 from S, 0.2 change back,
payment 1 → my bound 1.2 > true payment 1). The true figure is net inflow, which needs own-ness of every input+output
of T and cross-transaction state — too much. I own that my bound was insufficient (the change subtlety).

§10 (origin/r20-design 9f7aa2db) — verified firsthand and ACCEPTED as sound:
Rule: a coin I (own output of T) is returnable only if EVERY input of T spends one and the same script S (each read
from a txid-matched G_j), S is not own, the return pays S, amount ≤ I, one return per coin.
Soundness (checked firsthand): if every input of T spends the same S, all value into T came from S, so every own output
is S's money and Σ(returns from T) ≤ Σ(own outputs) ≤ Σ(outputs) = Σ(inputs) = all from S. S can never get back more
than it put in — no net-inflow arithmetic, no state, no own-ness decision over T's inputs. I verified it holds with a
change output (input 1.2 from S → payment 1 + change 0.2; refund ≤ 1, total to S = 0.2+1.0 = 1.2 = contribution) and
with multiple own outputs (Σ returns ≤ Σ own outputs ≤ inputs). Payjoin closed: an own input makes "every input one
non-own S" fail ⇒ payjoin-received coin → voucher (§9's payjoin-covered bullet withdrawn). Coinjoin closed: ≥2 scripts
fail. More restrictive than §9 (a legit payjoin-received coin now needs a voucher) but strictly safe, and it drops §9's
own-ness-over-inputs decision entirely (just script-equality + one not-own check). Vectors (replace §9's): one script
every input (accept); two scripts (refuse); own input + one foreign script = payjoin (refuse, over-refund amount in the
test name); missing/mismatched G_j (refuse); over input-count (refuse); amount > coin (refuse); two returns one coin
(refuse) — break-tests both directions, the payjoin vector names the exact leak it prevents. Input-count bound (8) +
G_j-per-input under Q3 size bound stand.

NET (supersedes the §9 line above): DESIGN-PASS stands with §10 as the `return` rule (conditions 1–2 of my original
superseded; the payjoin over-refund is closed, not merely bounded). Remaining for IMPL grade: the §10 vectors as named
RED tests; Q3/Q4/voucher conditions; fee window-cap (§7); value-path completeness (§7(3), "no third" at grade).
Voucher-only (option a) still recommended to owner.

— Session Auditor review
