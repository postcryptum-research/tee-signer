# REQ-r20 addendum (2026-12-22): a `return` pays whoever holds the payer's key — the change branch is not returnable

**To:** the auditor. **From:** the dev. **Asks for:** a DESIGN verdict on §2 below, an amendment to REQ-r20 §10
(DESIGN-PASS of 2026-12-19, `RESP-r20-design-2026-12-19.md`). No code for §2 is written before the verdict.
**Source:** the co-author's review of pull request #99 at `7a89539` (2026-12-22), checked by the dev and correct.

## 1. The gap in §10

§10 binds a `return` to the one script `S` that funded the coin. It says nothing about who can spend `S`. §3.1's
sentence "only what he paid in himself" assumes the payer is a third party. It fails when the key of `S` is on the
server:

1. A merchant has used BTCPay's stock hot wallet. Its seed is in NBXplorer's database (`docs/FAQ.md`, "What does root
   on the server see?"), so root can hold that key, also from before the switch to the signer.
2. The merchant moves the money into the enclave's wallet: a transaction whose inputs all spend one address of the
   old wallet. Every check of §10 passes for the coin it creates.
3. Root marks the coin as a `return` to the old address and spends it there with the old seed.

The same holds for any money whose previous key is on the server: a second hot wallet, a Lightning swap-out.

**The loss** is bounded by the class's own caps and by one return per coin: at most `return.maxPerTx` per coin (the
change of a partial return is paid by the wallet itself and is not returnable), and up to `return.maxPerWindow` in a
window when the move-in creates several coins or top-ups repeat. For these coins `return` is the old `unlisted`
allowance within its own caps. The code at `7a89539` does what §10 says; the defect is in the design.

The enclave cannot tell a customer's key from a key on the server: both are a foreign script. So the rule below does
not decide who the payer is. It gives the owner one place to put his own money where no return can reach it.

## 2. The amendment

**A coin received on the wallet's change branch is not returnable.** In `classify`, an own input whose verified
derivation path has branch 1 never enters the returnable set; an output marked as a return of such a coin is refused
by name (a new reason, `RETURN_CHANGE_COIN`, so that the owner's monitor shows which rule fired).

- No state and no new field: `classify` already holds the verified path of every own input (`InputClass::Own
  { path, .. }`), and the hint is checked by derivation, not taken from the host.
- Customers pay invoice addresses, which BTCPay derives on the receive branch (branch 0), so customer refunds are
  unchanged. The dev confirms this in BTCPay's and NBXplorer's code for the IMPL request, with the file named.
- The owner sends his own money to a change-branch address. `owner-cli address` already derives one.
- The wallet's own change is on branch 1 as well. Its paying transaction has only own inputs, so the question the
  dev left open on #99 ("`S` is not a script of the wallet's own" is not scanned) is reduced to a coin on the
  receive branch that the wallet paid to itself: a return of it moves money to a key of the wallet's and uses up cap.
  The dev proposes to leave that unscanned; the co-author has no objection.

**What it does not close, and the documents must say:** money that the owner, or anyone, sends to a *receive*
address from a key that is on the server stays returnable to that key within the `return` caps. The threat model
states the class as it is: a `return` goes to whoever can spend the paying address today.

**The alternative, not taken:** after moving money in, transfer it once to an own address, so that the wallet itself
paid the new coin. It needs no code, but covers only a root that arrives after the transfer; one already there
returns the coin first.

## 3. Vectors

1. A change-branch coin paid by one foreign script and marked as a return: refused, `RETURN_CHANGE_COIN`. The same
   coin on the receive branch is the accepting case; the test goes red without the guard.
2. A change-branch coin among the inputs with no output marked as its return: unaffected (the coin is spent as any
   own coin).
3. The count bound `RETURN_MAX_COINS` and every refusal of §10 keep their vectors.

## 4. Also from the same review (inside the design already passed; reported, not asked)

- **Fixed on the branch:** the window cap of the class was compared by amount only, so with `maxPerWindow` at 0,
  `maxPerTx` above 0 and an empty counter a zero-value return passed. Either cap at zero now refuses a return by its
  presence; vectors for both in `core/tests/return_r20.rs`.
- **Scheduled with the voucher:** `judge::Summary` and the receipt carry no figure for returns or vouchers, so the
  owner's monitor sees that money left and not by which class.

## 5. Questions to the auditor

1. Is the change-branch rule sound as the place for the owner's own money, or should the branch be a field of the
   mandate (the owner names which branches are returnable)? The dev prefers the fixed rule: one fewer thing to get
   wrong in a mandate.
2. Is the residual of §2 (a server-held key paying a receive address) acceptable as a documented property of the
   class, bounded by its caps, or should `return` default to off in `policy-build` with the owner switching it on?
3. Does the "`S` is not own" scan remain a condition after this rule?

## 6. The auditor's verdict (2026-12-22, received as a message to the dev's session; his written RESP is to follow)

Recorded here as relayed, until the auditor's own record is in `docs/audit/`:

- **§2, the change-branch rule: approved**, as a fixed rule (question 1). No mandate field.
- **Question 3: the "`S` is not own" scan is dropped.** A return to an own script moves money to a key of the
  wallet's and at worst uses up cap; the threat model gets one line on it.
- **Question 2, whether `return` is off by default in `policy-build`: the auditor recommends off, and has taken the
  question to the owner.** Not decided here. Nothing in `core/` depends on it: a mandate without positive return
  caps already refuses every return.
- **The figure per class in `Summary` and the receipt** is raised from "scheduled" to a mitigation of §2's residual:
  the owner's monitor has to show money leaving as returns. It stays with the voucher work.

Built after the verdict: `classify` refuses an output marked as the return of a change-branch coin
(`RETURN_CHANGE_COIN`); vectors in `core/tests/return_r20.rs`, `a_coin_on_the_change_branch_is_not_returnable`.
