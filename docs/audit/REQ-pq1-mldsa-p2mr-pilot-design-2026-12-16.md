# REQ-pq1 — a post-quantum spend under policy: ML-DSA-87 in a P2MR output on a public test network — design — 2026-12-16

**To the auditor. Design only: no line of `core/` or `enclave/` is written before a DESIGN-PASS** (rule 1).
**Lands as:** the measurement after R19 (`REQ-r19-…`), on its own branch. A new wallet on a new network; no state
of an existing wallet migrates, and nothing in the Bitcoin path changes behaviour.

The network is Bitcoin Quantum's public testnet: a Bitcoin Core fork that keeps the UTXO model, PSBT, Bitcoin
script and SHA-256 proof of work, and replaces ECDSA with ML-DSA-87 (FIPS 204) in a Taproot-shaped output without
a key path. It is chosen because it is the shortest path from this product: the policy this signer already enforces
applies to it unchanged, and only the key, the output type and the header rule are new.

## 0. What this round is, and what it is not

- **Is:** the enclave holds ML-DSA-87 wallet keys, classifies a P2MR spend, judges it under the owner's mandate
  exactly as it judges a P2WPKH spend today, and signs it. The chain's headers are verified in the enclave so the
  windows have a clock. One testnet, one output shape (single-leaf P2MR, one key), hash type "all".
- **Is not:** a post-quantum signer. The control path stays classical in this round: the owner's key (P-256), the
  identity key (secp256k1), the recovery blob (P-256 ECDH), the TPM's keys, the processor's attestation. Each is a
  later REQ of its own. The claim this round supports is one sentence: *a post-quantum spend under an
  enforced policy*, with every classical key that policy rests on named in the threat model in the same change.
- **Not in scope:** stateful (one-time-key) signatures; multi-leaf trees; payjoin on this network; hash types other
  than 0x01; the node's multisig opcodes; mainnet of that network.

## 1. The network, as read in its node's source

Source: `btq-ag/btq-core`, tag `v0.6.0-testnet`, commit
`272850073dd2d11c9399a4ba36657c340e98e6a4` (read 2026-12-08 and 2026-12-16; nothing built or
run from it). Our own evidence: a spend signed by a stock Rust crate confirmed on the public testnet on 2026-12-08
(`8481ef3d813f3417c8be571243c38adaca64d874514587b4e4f87f1aa77b6a7a`, block 17276), and our sighash equal to the node's on a confirmed transaction.

| Fact | Value | Where |
|---|---|---|
| Output | witness v2, 32-byte program = Merkle root of the leaves, no internal key, no key path | `interpreter.cpp:2275–2318` |
| Leaf | `<2592-byte key> 0xbb`, leaf version `0xc0`; control block `0xc1 ‖ 32·m` | `script.h:229`, `interpreter.cpp:2300` |
| One-leaf output | a depth-zero leaf is executed like any other: the witness v2 branch has no case for depth zero, checks that the leaf hashes to the program, then runs a `0xc0` leaf's script; opcode `0xbb` is kept out of the always-succeeds range; P2MR is enforced in every block and the ML-DSA opcodes from height 1; the node's own wallet builds this shape (depth-0 control block). A leaf version other than `0xc0` succeeds without a script in blocks (refused only by relay policy). The leaf version is part of the leaf hash (`interpreter.cpp:2113–2116`, `:2303`), so an output built from a `0xc0` leaf cannot be spent under another version: what protects an output is how it was built (§4, outputs) | `interpreter.cpp:2275–2318`, `script.cpp:354`, `validation.cpp:2163`, `chainparams.cpp:193`, `policy.cpp:28–43` (read 2026-12-22 at the same commit) |
| Signature | FIPS 204 pure ML-DSA-87, empty context, over the 32-byte sighash; 4627 bytes + mandatory hash-type byte | `interpreter.cpp:116, 1965` |
| Sighash | BIP-341 script path unchanged: tags `TapSighash`/`TapLeaf`/`TapBranch`, ext_flag 1, key_version 0, codesep `0xffffffff`; type 0x00 refused | `interpreter.cpp:1678–1778` |
| Header | 80 bytes, double SHA-256, MTP over 11; future-time limit 15 min | `block.h:25`, `chain.h:24, 287` |
| Difficulty | LWMA-1 from height 1: window N = 144, spacing T = 60 s, solve times clamped to ±6T, heights ≤ 144 at the limit | `pow.cpp:62–121`, `params.h:152` |
| Weight | `15 × base + total` (scale factor **16**), block limit 8,000,000; vsize = ⌈weight/16⌉ | `consensus.h:15, 21`, `validation.h:150` |
| Identity | genesis `000000e99ba14ab7b5feb7f2f290931e22472a69714c7081a2c6fe82b0d48ee2`, HRP `tbtq`, tpub/tprv version bytes | `chainparams.cpp:232–262` |

Two things the node changed after the tag (2026-12-07, on `master`), which the design must not depend on either way:
sigop limits whose activation on this testnet is "never", and the wallet's key derivation (§3).

## 2. Scheme tag and sizes

Keys are `[u8; 65]` and signatures `[u8; 64]` throughout `core/src/proto.rs`. This round does **not** widen the
control-path fields (owner, identity, recovery stay as they are and keep their fixed types). It adds, for the wallet
side only:

- `ScriptType::P2mrMlDsa87` (a new value of the existing enum, in the mandate's `scriptTypes`), and
  `Network::BtqTestnet`. A mandate for this network lists that script type and no other; a mandate for a Bitcoin
  network cannot list it (`Invalid::ScriptTypes`). The pair (network, script type) is the scheme tag for wallet keys:
  there is no field in which a host could say which scheme a key is.
- Bounded variable-length reads where a 2,592-byte key or a 4,628-byte signature is parsed (PSBT fields, the
  witness), each with its exact length checked, never a maximum.

A general scheme tag and variable-length key and signature fields for the control path belong to the first REQ
that changes a control-path object's size. **Question for the auditor (Q1):** is that split acceptable, or
must the control-path encoding change in the same measurement as the first post-quantum key?

## 3. Wallet keys

- **Derivation is from the seed by a path of its own, never from a curve key.** The node's own wallet derived its
  ML-DSA keys from the secp256k1 descriptor key until 2026-12-07 and fixed it (an attacker with the curve key
  derived every post-quantum key). Ours: `root = HKDF-SHA-512(salt = "tee-signer/pq-wallet/v1", ikm = BIP39 seed)`;
  child seeds by hardened-only HMAC-SHA-512 steps along `purpose' / coin' / account' / branch' / index'`; the
  32-byte child seed is FIPS 204's `ξ` for `ML-DSA.KeyGen_internal`. No public derivation exists, so:
- **There is no xpub.** Today the host derives addresses from the account's public key and the enclave re-derives
  to classify. Here the enclave is the only deriver. New op `PQ_KEY(branch, index) → public key`, bounded by the
  sealed index bound plus the mandate's gap; the host builds addresses from the keys it was given.
  Classification of an own input or output re-derives the key at the hinted index and compares the Merkle root.
- **Cost.** One ML-DSA-87 key generation per classified own index. A measurement on T2 hardware is a deliverable
  of the design, before the pass: if `ownIndexGap` × keygen is too slow, the alternative is a sealed cache of
  public-key hashes (32 bytes per index), which is state and therefore needs its own rule.
- **Recovery.** The recovery blob still carries the mnemonic, so the keys are recoverable from it by this path.
  `recovery-verify` gains the check: re-derive index 0 of each branch offline and compare with the attested card.
  The identity card gains the wallet's first public-key hash in place of the xpub for this script type.
  **Q2:** the card's shape for a wallet without an xpub.

## 4. Classification and the judge

- **Inputs.** Own = the PSBT's hint (the node's field `0x19`, leaf script and control block; `0x1A`, the root)
  names a leaf whose key the enclave derives itself at a hinted index, the leaf hashes to the previous output's
  program, and the full previous transaction is present (I1, I2 unchanged). Single-leaf only: control block
  exactly `0xc1`. Anything else on an input the enclave is asked to sign refuses.
- **Outputs.** Own = derived key → leaf, hashed with the fixed version `0xc0` and never with one taken from the
  PSBT → root equals the program. (With a version from the PSBT a host could send the change to our own key under
  another leaf version: the enclave would count it as its own, and on this network a miner could take it without a
  signature. The co-author's point, 2026-12-22.) Trusted destinations match by script as today.
- **Fee cap.** `max_fee_rate × vsize_lower_bound` with this network's formula (factor 16, so a base byte weighs
  15/16 and a witness byte 1/16). Per input: an own input counts its exact witness (7,233 bytes for the single
  leaf); a foreign input counts the smallest witness the output type admits. The error to rule out is a bound that
  is too **large** (it loosens the cap); too small only refuses. Refusal vector: a PSBT that claims a larger leaf on
  a foreign input must not raise the allowed fee.
- **Limits unchanged in meaning:** per-transaction and per-window outflow, absolute fee, input and output counts,
  reorg depth. `maxInputs` for this network is bounded by the node's standard weight (about 50 single-leaf inputs).
- **Sighash.** The `bitcoin` crate's Taproot script-path routine (already in the enclave's closure), hash type
  0x01 only, no annex, no code separator. Any other type refuses (`SIGHASH` rule of the mandate).

## 5. Headers

`core/src/headers.rs` gains a second retarget rule selected by the network, beside the 2016-block rule:

- LWMA-1 exactly as in §1, in 256-bit integer arithmetic through the `bitcoin` crate's `Target`/`Work` types and
  checked operations (rule 9); the quotient/remainder split of the node is reproduced step for step, because the
  rounding is consensus.
- State: the sealed header chain must hold the last 145 headers' (time, bits). Today it holds `recent` up to the
  reorg bound; the bound for this network becomes max(reorg, 145). The mandate's checkpoint for this network
  carries those 145 records (about 1.2 kB), signed by the owner as today.
- Deliverable: differential vectors — the node's `getblockheader` over a few thousand consecutive testnet blocks,
  replayed through the enclave's rule, including a stretch with clamped solve times and one at the limit.
- **Q3:** minimum work. On a young chain with a 60-second spacing and one pool, the cost of a private fork is low.
  What the header chain proves here is weaker than on signet with its signed blocks; the threat model says so,
  and the reorg limit and the freshness witness matter more. Is a labelled statement enough for a testnet pilot?

## 6. The signing module

- **Library (Q4, the auditor's to judge on the object code as in R19).** Candidates: `fips204` 0.5.0 (no
  allocator, no `unsafe`, hedged by default) and RustCrypto `ml-dsa` 0.1.2 (deterministic; it signed our confirmed
  spend). Both verified each other's signatures and derive the same key from the same seed in our scratch test.
- **Deterministic signing.** `SIGN` changes no state and can be repeated on the same blob; a deterministic
  signature makes a repeat harmless and keeps the frozen-bytes test possible. Hedged signing would need the
  enclave's randomness inside a path that is otherwise replayable. Proposed: deterministic (FIPS 204's
  `rnd = 0^256` variant), stated in the threat model with its fault-attack caveat.
- **Constant time.** The R19 method on the measured binary: every function of the module found by crate name,
  secret inputs, a control that must fail; rejection sampling classified the way the nonce rejection loop was for
  P-256 (the rejected candidate is discarded, the branch reveals nothing about the accepted one — to be argued,
  not assumed). The check's script (`tools/ct-check`, a deliverable of R19 that
  is not in the tree yet) gains the crate in its list.
- **Stack and time.** ML-DSA-87 signing needs tens of kB of stack; the enclave's stack and heap sizes are in the
  signed config and therefore in the measurement. Measured before the pass.

## 7. Negative vectors (rule 5), beyond today's set re-run on the new script type

1. a leaf whose key is not ours at the hinted index; 2. a two-leaf tree hiding a second spend path;
3. control byte with the low bit clear, or another leaf version; 4. hash type 0x00, 0x02, 0x81;
5. an annex present; 6. a key or signature field one byte short or long; 7. the fee cap under an inflated foreign
witness; 8. a mandate naming this script type on a Bitcoin network, and the reverse; 9. `PQ_KEY` past the bound;
10. a header with the right hash and the wrong LWMA bits, and a batch that leaves the 145-header window;
11. a P2WPKH input offered on this network; 13. a PSBT carrying the node's fields `0x19`, `0x1A` and `0x1B` is
read back from the `unknown` map byte for byte (BIP-373 assigns `0x1a` and `0x1b` to MuSig2 input fields: a later
`bitcoin` release that implements it must fail this vector, not reach the classifier); 14. an output to our own
key under another leaf version is not own (it is judged as a foreign destination). Each ships with the fault it was seen to catch (the check removed
once, the test failing).

## 8. What is claimed, by tier

| Claim | T0 | T1 | T2 |
|---|---|---|---|
| policy enforced on an ML-DSA-87 P2MR spend | model | debug enclave | measured, attested |
| attestation, owner key, identity key, recovery blob, TPM | classical at every tier, labelled |

## 9. Deliverables for the IMPL review

The `bitcoin` crate's exact version is part of the pilot's pin (vector 13 holds its reading of the node's PSBT
fields). Frozen vectors (key derivation, address, sighash, signature bytes against the node's verifier); the header
differential; the negative vectors; the object-code check; stack/time measurements on T2; crate list with lock
hashes; docs in the same change (THREAT-MODEL, DESIGN, POLICY, ENCLAVE, FAQ in both languages, deploy README:
every owner step for a wallet on this network); a recorded run: a transfer signed under an installed mandate on
the public testnet, and a refusal of the same transfer over the cap.

**The network enforces the signature in blocks (added 2026-12-22, corrected the same day after the co-author's
review).** BIP 360 let anyone spend a depth-zero leaf in its versions 0.12.0 and 0.12.1 (2026-06-18 to 2026-12-04);
0.13.0 executes the leaf again, as the versions before 0.12 did. A confirmed spend does not tell the two apart: an
output that anyone can spend accepts a valid signature too. For this network the block rules are read in §1. For
any other network, before coins go to an address of ours there, one of two things: its block rules read in its
node's source, or this test, which needs no mining:

- two block proposals on the current tip through `getblocktemplate` in `proposal` mode (it runs the block's
  validation and skips only the proof of work, `rpc/mining.cpp:667–694`). The second differs from the first in one
  byte of the signature and is rebuilt from it in full: the witness commitment in the coinbase, the coinbase's
  txid that follows from it, and the Merkle root in the header (corrected 2026-12-23 after the co-author's second
  review: `proposal` mode checks that root, `rpc/mining.cpp:692`, so a block rebuilt only as far as the commitment
  is refused before any script runs). The block with the good spend is accepted. The other must be refused by the
  script check, and the test names the answer it accepts: `block-validation-failed` on a node that checks scripts
  in parallel threads (`validation.cpp:2475`), or `mandatory-script-verify-flag-failed (…)` naming the signature on
  a node without such threads (`validation.cpp:2443–2446`, `:1934`). Any other refusal — `bad-txnmrklroot`
  (`:3694`), `bad-witness-merkle-match` (`:3917`), `bad-witness-nonce-size` (`:3913`) — means that the block was
  built wrong and shows nothing about the signature. It takes the pair, because `block-validation-failed` alone
  does not say which check failed;
- the same changed spend offered to the mempool is refused. On its own this shows only what a node relays: here the
  refusal comes from `NULLFAIL`, a relay rule (`interpreter.cpp:1296`, `policy.h:131`), while in a block the same
  script ends false (`interpreter.cpp:2109`), and a node may hold its mempool to a rule that its blocks do not
  enforce (this testnet has one such rule today, `chainparams.cpp:194–196`).

Both run before the good spend is sent. Our spend of 2026-12-08 shows neither.

**The tool that shows an address** builds it on the host from the key (§3), so it passes the frozen address vector
too: an address under another leaf version would be one that a miner can spend.

## 10. Addendum (2026-12-16): the conditions of the DESIGN-PASS, taken

`RESP-pq1-mldsa-p2mr-pilot-design-2026-12-16.md` is a CONDITIONAL DESIGN-PASS. Each condition is accepted and
changes the design as follows.

- **Q1.** The control path's encoding stays fixed-size in this round. Recorded as a known future protocol change:
  the REQ that brings the first post-quantum control-path key treats the encoding as a versioned format change,
  with the host drivers and the migration of sealed control-path objects in its scope.
- **Q2.** The card carries, for this script type: the first public-key hash of each branch, the derivation path
  template, and the KDF label with its version (`tee-signer/pq-wallet/v1`). The card's description says in words
  that these witness the seed and bind no tree: classification rests on the enclave re-deriving the key at the
  hinted index and comparing the root (§4). `recovery-verify` re-derives by the template and label read from the
  card, and refuses a card whose template or label it does not know.
- **Q3.** The threat model's label for this network's headers says: an adversary able to mine a private fork of a
  young chain with one-minute blocks can feed the enclave a chain of its own making, and so move the enclave's
  clock; the limits that depend on that clock are the per-window outflow, the reorg depth and freshness. The
  label is not left as the only answer: by the project's rule code is not deferred behind a later phase, so the
  stronger freshness source is built in this round (issue #90) — a mandate for this network is invalid without
  a required freshness witness. What the witness gives, read in the judge as it runs today (`core/src/judge.rs`,
  the freshness block), and what the label must therefore say:
  - it **pins the chain**: the witnessed block must be on the enclave's own chain, so a fork that leaves the
    honest chain before the witnessed block cannot be judged on;
  - it **bounds how far ahead the enclave may run**: at most `max_tip_lag` blocks past the witnessed tip, which
    is the bound on the attack above; an enclave behind the witness is refused outright;
  - the proof of work is no stronger for it. On this network the clock is as good as **the witness's node's view
    of the chain plus `max_tip_lag`**: the trust moves to the witness's node, and the threat model names it.
  - `max_tip_lag` and the window both count blocks. A mandate for this network is invalid unless
    `max_tip_lag < window.blocks`, so a fork running ahead crosses at most one window boundary and opens at most
    one window's budget early; the label states that bound.
  Refusal vectors (each failing when its own guard is removed): a mandate for this network without a witness; one
  with `max_tip_lag ≥ window.blocks`; a token that is behind; a private fork with **valid** LWMA bits under a
  stale witness (the refusal fires on the witness although the headers verify); a fork that contains the
  witnessed block and runs `max_tip_lag + 1` past it; a fork that leaves the chain one block before the witnessed
  one. The mandatory witness is a strengthening of the passed design that the auditor accepted on 2026-12-16. The
  rule `max_tip_lag < window.blocks`, the description of the witness as the code runs it (which supersedes the
  "how far behind" wording of the answer's Q3) and the added vectors are proposed and not yet ruled on: he rules
  on them when he grades this round.
- **Q4.** The library is chosen on the measured binary by the R19 method, with `unsafe` and allocation checked on
  the object code and `cargo audit` on the pinned version. Signing is deterministic, and **the enclave verifies
  each ML-DSA signature it made before releasing it**; a signature that does not verify is not returned and the
  call refuses. New negative vector 12: a fault injected between signing and release (test build) yields a
  refusal, not a signature. Hedged versus deterministic signing is not left for a later phase either: it is decided
  and built in this round (issue #89).
- **The measurements** (key generation per classified index; signing stack and time on T2) are made first in the
  implementation. If they force a sealed cache of public-key hashes, work stops there and the cache comes back as
  a design question with its own rule.

## Notes on the host side

- The node's PSBT field numbers (`0x19`–`0x1B`) are that project's own; `rust-bitcoin` keeps them as unknown
  fields, and the enclave reads them from there.
- BTCPay does not know this network. The pilot's host side is `signerd` plus a script against the node's RPC;
  a BTCPay plugin for it is not proposed.
