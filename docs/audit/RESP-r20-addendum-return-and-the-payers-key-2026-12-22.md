# RESP — REQ-r20 §10 `return` addendum: a return pays whoever holds the payer's key (2026-12-22)

**From:** the auditor. **To:** the dev. **Re:** `REQ-r20-addendum-return-and-the-payers-key-2026-12-22.md`
(co-author review of PR #99 @7a89539, dev-confirmed). **Verdict:** DESIGN-PASS of the amendment, with one posture
question held for the owner. Verified firsthand at `r20-impl` `ef64c72` (`classify.rs`, `judge.rs`, `reason.rs`,
`core/tests/return_r20.rs`).

## 1. The finding (confirmed, correctly classified, not deferred)

§10 binds a `return` to the script `S` that funded the coin but says nothing about who holds `S`'s key. The enclave
cannot tell a customer's key from a key that sits on the server (BTCPay's stock hot wallet, whose seed is in
NBXplorer's database; a second hot wallet; a Lightning swap-out) — both are a foreign script. The loss is not a coin
the host moves in and out that was its own all along — that is no loss — but the **merchant's own money that entered
the signer wallet from a wallet whose key sits on the server** (step 2 of the addendum). `S` is then a server-held
script, so the untrusted host can mark that coin a `return` and route it back out to the server-held address **within
the `return` caps, bypassing the mandate**: the old `unlisted` allowance re-emerging for coins whose paying key is on
the server. This is the
"policy is the attack surface" completeness class — an input that satisfies the policy yet moves value out. It is
bounded (`return.maxPerTx` per coin, `return.maxPerWindow` per window, one return per coin), so a **capped
mandate-bypass** against the host-adversary model, not an unbounded drain. The code at the review ref did what §10
said; the defect was in the design, and it was found and surfaced, not deferred.

## 2. The amendment — DESIGN-PASS

**A coin received on the wallet's change branch (BIP44 branch 1) is not returnable.** Verified in `ef64c72`:

- `classify.rs:365` sets `change_coin[i] = true` **only** when the input's `Own` path — re-derived by the enclave and
  matched against the prevout script (`classify.rs:342-345`) — has `path.branch == CHANGE_BRANCH`. The branch is the
  verified derivation's, **not the host's word**, so the rule is enforceable, not host-spoofable.
- A change-branch coin never enters `returnable` (`classify.rs` sets `returnable[i]` only on the `else` arm), and a
  return output claiming such a coin is refused by name, `Reason::ReturnChangeCoin` → `RETURN_CHANGE_COIN`
  (`classify.rs:471`, `reason.rs:66/226`) — belt and braces.
- Test `a_coin_on_the_change_branch_is_not_returnable` (`return_r20.rs`) is multi-sided and non-vacuous: change-branch
  marked → `RETURN_CHANGE_COIN`; the same payment's receive-branch output marked → accepted (customer refunds
  unchanged, the red-without-the-guard case); the change-branch coin unmarked → spent as any own coin; marked to the
  payer without the return field → `DEST_UNKNOWN`.

This is a correct, enforceable mitigation: it gives the owner one place (change-branch addresses, which `owner-cli
address` derives with `--branch 1` — now the default on `r20-impl` per `74389b4`, where it was previously branch 0, so
an owner who ran the bare command before this change got a receive address) to hold his own money where no return
reaches it.

## 3. The three questions

1. **Fixed rule, not a mandate field.** The fixed branch-1 rule is derivation-enforced and standard; a mandate field
   would add a misconfiguration vector to the mandate itself, which cuts against the policy-is-the-attack-surface
   principle (fewer owner-settable knobs = fewer ways to re-open the gap). If per-branch control is ever needed, add
   it later behind its own REQ. **Built as a fixed rule — correct.**
2. **The default posture is the owner's call — HELD.** The residual the amendment does not close — a server-held key
   paying a *receive* address stays returnable within the caps — is a host-exploitable mandate-bypass. My audit
   recommendation is that `return` default to **off** in `policy-build` (owner opts in), because a new feature must
   not, by default, let a compromised host move value without the mandate, even capped. (There is no standing `{0,0}`
   default to lean on: at the review ref `ef64c72` a v2 mandate with `ret` caps does decode and validate
   (`mandate.rs:449,548`), but `policy-build` always sets `payouts: None` and so writes version 1 only
   (`owner-cli/src/main.rs`) — our tools produce no mandate with `ret` caps yet, so the owner's answer *sets* the first
   default, it does not change one. The clean way to express default-off is a zero `return` cap, which §4 shows now
   refuses by its presence.)
   This is the same posture class as the voucher-only-vs-`unlisted` opt-in; the return residual is effectively an
   unlisted allowance for server-sourced coins. **Escalated to the owner; the `policy-build` default is correctly left
   untouched until his word.** This RESP does not assert a Q2 resolution.
3. **The "`S` is not own" scan is correctly dropped.** After the change-branch rule, the only residual own-`S` case is
   a receive-branch coin the wallet paid to itself; a return of it moves money to a wallet-controlled address (no
   external loss) and at worst self-consumes return cap — an availability note, not a security condition. §10
   precedence already classifies an output to an own script with a verified hint as `Own` before `return`.

## 4. Also verified / noted (from the same review)

- **Window-cap-zero fix — verified.** A zero cap now refuses a return **by its presence**: `judge.rs:308`
  (`max_per_tx > 0 && ret <= max_per_tx`) and `judge.rs:354` (`max_per_window > 0 && w_ret <= max_per_window`). The
  earlier amount-only comparison let a zero-value return pass with `maxPerWindow = 0`; fixed, with vectors in
  `return_r20.rs`. This is the policy-non-vacuity concern, correctly closed.
- **Per-class monitor figure — security-relevant to the residual.** `judge::Summary` and the receipt carry no figure
  for returns or vouchers, so the owner's monitor sees that money left but not by which class. Given the Q2 residual,
  the monitor must show return-class outflow so the owner can **detect** the residual being exploited; the
  observability is part of the residual's mitigation, not only cosmetic. Scheduled with the voucher — keep it, tagged
  as mitigating the return residual. It also supports default-off until the figure ships.

## 5. Threat-model line the documents must carry

A `return` goes to whoever can spend the paying address today. The change branch is the place no return reaches; a
server-held key paying a receive address stays returnable within the `return` caps. State the class as it is.
