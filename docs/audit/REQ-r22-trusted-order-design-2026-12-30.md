# REQ-r22 — a tightening keeps the order of the trusted entries — design — 2026-12-30

**To the auditor. Design only: no line of `core/` is written before a DESIGN-PASS.** Issue #159, found by the
co-author and confirmed by the dev by a run. It can wait its turn behind the full audit that issue #150 asks for;
§6 asks where you want it.

## 1. What holds today, read at `main` (`e7f14c2`)

- A payment's output is matched against `destinations.trusted` in list order, and the first entry that covers the
  script decides its class, its caps and the usage counter (`docs/DESIGN.md:184`).
- `validate` (`core/src/mandate.rs:582-590`) refuses a duplicated label. It does not refuse two entries that cover
  the same script: an `address` entry and a `descriptor` entry whose range contains that address are both valid.
- `compare` (`core/src/mandate.rs:695-713`) calls an update a tightening when every new entry exists in the
  installed list under the same label with an identical matcher and caps that did not rise, and every installed
  entry still exists. It looks entries up by label. Position is not compared.

So an update that only swaps two entries is a tightening in both directions and applies at once.

## 2. The finding

With two entries that cover one address, a swap moves that address to the other entry. The other entry's caps apply
from that moment, and what was paid under the first label no longer counts for it. That is a change of class at
once, which REQ-r17 §1 excludes ("in a tightening every script keeps its class and its label").

Worth to an attacker: Low, as the co-author rates it. A thief of the owner key raises at once a cap that should
wait for the timelock, in which the recovery key can cancel. The money still goes to an address the owner listed as
trusted, and the wallet-wide limits (`limits.maxPerTx`, `limits.window.maxOutflow`) hold. An owner can also do it
by accident when sorting the file; `owner-cli policy-sign` compares by label, prints "ok" for every line and calls
the change a tightening.

Not affected: a mandate without two entries that cover one script. The mandate installed on the project's T2 node
has no trusted entry at all.

## 3. The reproducer

The co-author's test, as posted in #159, run by the dev on 2026-12-30 as `fuzz/tests/swap_159.rs` in a scratch
worktree of `e7f14c2` (`cargo test --no-default-features --test swap_159`): **1 passed**, that is, the swap is
classified `Tightening` both ways, installs with nothing pending, and a payment of 50,000,000 sat that
`CAP_TRUSTED_TX("tight")` refused before the swap is accepted after it at the same height. The file is not
committed: it asserts the defect. Its inverse is vector 1 of §5.

```rust
use signer_core::classify::classify;
use signer_core::judge::{judge, Verdict};
use signer_core::mandate::{compare, Change, Matcher, TrustedDest};
use signer_core::reason::Reason;
use signer_core::state::State;
use signer_core::update::Message;
use tee_signer_fuzz::fixtures::*;

fn pay(s: &State, w: &Wallet, cold: &Wallet, amount: u64) -> Verdict {
    let own = 60_000_000;
    let p = build_psbt(
        w,
        &[In::Own { branch: 0, index: 5, amount: own, hint: true }],
        &[
            Out { spk: cold.spk(0, 0), amount, hint: None },
            Out { spk: w.spk(1, 0), amount: own - amount - 1_000, hint: Some((1, 0)) },
        ],
        2,
        false,
    );
    let c = classify(&secp(), &p.psbt.serialize(), &w.account, &s.mandate, s.own_index_bound).unwrap();
    judge(s, &c, None)
}

#[test]
fn a_swap_of_two_trusted_entries_applies_at_once() {
    let (w, cold, k) = (wallet(0x01), wallet(0x02), keys());
    let mut installed = base_mandate(&w, &cold);
    let one_address = TrustedDest {
        label: "tight".into(),
        matcher: Matcher::Address { script_pubkey: cold.spk(0, 0).to_bytes() },
        max_per_tx: 100_000,
        max_per_window: 100_000,
    };
    installed.destinations.trusted.insert(0, one_address);
    let mut swapped = installed.clone();
    swapped.destinations.trusted.swap(0, 1);
    assert_eq!((installed.validate(), swapped.validate()), (Ok(()), Ok(())));
    assert_eq!(compare(&installed, &swapped), Ok(Change::Tightening));
    assert_eq!(compare(&swapped, &installed), Ok(Change::Tightening));

    let mut s = init_state(installed, &k, 250_000);
    set_best(&mut s, 250_100);
    let Verdict::Accept { state: s, .. } = pay(&s, &w, &cold, 50_000) else { panic!("inside the tight cap") };
    let Verdict::Refuse { refusal, .. } = pay(&s, &w, &cold, 50_000_000) else { panic!("the tight cap did not hold") };
    assert!(refusal.0.contains(&Reason::CapTrustedTx("tight".into())));

    let mut m = Message::PolicyUpdate { enclave_id: ENCLAVE_ID, nonce: 1, mandate: swapped.encode(), sig: [0; 64] };
    k.owner.sign(&mut m);
    let s = s.apply_message(&m).unwrap();
    assert!(s.pending.is_none(), "no timelock");
    assert!(matches!(pay(&s, &w, &cold, 50_000_000), Verdict::Accept { .. }));
}
```

`fuzz/src/targets.rs:340-342` already holds the property that catches it (C-R10-5: two distinct mandates must not
classify as mutual tightenings). `mutate_mandate` (`:109-144`) adds, removes and changes entries and never swaps
two, so the fuzzer has not met the pair.

## 4. The proposed rule

In `compare`, a tightening also needs the two lists to carry **the same labels in the same order**: equal length,
and for every position `i`, `new.trusted[i].label == installed.trusted[i].label`. With the existing checks (same
matcher, caps not raised) this makes "tightening" mean: the same entries at the same positions, caps equal or
lower. Any reordering is a loosening and waits for the timelock.

The two label loops then collapse into one walk by position; the request is for the rule, the shape of the code is
for the implementation round. No new `Reason`, no change to the mandate encoding, no change to `validate`.

Considered and not proposed:

- **Refuse overlapping entries in `validate`.** An address against a descriptor needs the derivation over the
  entry's gap inside `validate`, and two descriptors need range reasoning. It costs much more code in the enclave
  than the order rule and would also refuse mandates that are installed and legitimate today.
- **Carry usage across labels.** It changes what the counters mean and still leaves the caps moving at once.

## 5. Vectors

1. Installed `[tight(address A, 100,000), cold(descriptor ∋ A, 1 BTC)]`, new = the same two swapped:
   `compare` → `Loosening` in both directions; `apply_message` leaves it pending; at the same height the payment of
   50,000,000 sat to A is still refused with `CAP_TRUSTED_TX("tight")`; after `timelockBlocks` it is accepted.
2. The same swap with every cap lowered as well: `Loosening`.
3. Same order, one cap lowered: `Tightening`, applies at once (unchanged behaviour).
4. Same order, an entry removed from the middle: `Loosening` (unchanged; now also by position).
5. Three entries rotated (no two adjacent swapped): `Loosening`.
6. Fuzz: a swap of two entries as one more step of `mutate_mandate`, and the pair of vector 1 as a seed of
   `mandate_compare`; the target must stay green with the fix and fail without it.
7. Two entries that do **not** overlap, swapped: `Loosening`. This is the owner who only sorts the file. The
   tool's line for it: only the order changed, and this waits for the timelock.

**The harness's class property, restated (the co-author's review of this request, PR #161).** He ran two pairs
through `mandate_compare` at `e7f14c2`: the plain swap fails with C-R10-5, but the swap with one cap lowered by
1 sat is a tightening in one direction only and stays green, because C-R10-5 needs both directions and the class
property looks entries up by label as `compare` does (`fuzz/src/targets.rs:290-291`). The property is therefore
stated on the entry that decides: **for every script that an installed entry covers, the first entry that covers
it carries the same label in both lists whenever `compare` says `Tightening`.** With it the harness catches both
pairs, and a later slip in `compare`. He also looked for a second way in which a tightening moves a script to
another class and found none (`ownIndexGap` lowered: refused as `CHANGE_INDEX_BEYOND_GAP`, no fall into another
class; `return` and `voucher` cannot appear or disappear in a tightening; the wallet cannot change; a move between
versions always waits).

Host side, same pull request as the code: `owner-cli`'s difference prints a line of its own when the order of the
trusted entries changed, and `docs/POLICY.md` §5 names the order in its table.

## 6. Questions

1. Is the order rule the right one, or do you want overlap refused in `validate` in addition?
2. Where does it travel: before the full audit of #150 as a one-rule fix, or with the code of REQ-r21 so that one
   new measurement carries both? The dev's preference is the second: the worth is Low and nothing deployed is
   affected.
3. The fuzz step (vector 6) makes `mandate_compare` fail on `main` until the fix is in. It is therefore held back
   to the pull request of the fix. Is that acceptable to you, or do you want the failing target recorded first?
