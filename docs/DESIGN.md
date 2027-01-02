# Design

**Status:** DESIGN-PASS (CONDITIONAL), `audit/RESP-design-2026-11-03.md`, 2026-11-03. Conditions
are worked in `audit/CONDITIONS.md`; implementation proceeds on branches per round.

## 1. Components

```
 merchant's box (T1: cheap SGX1 bare metal · T2: FLC/DCAP)        merchant's pocket / desk
 ┌──────────────────────────────────────────────────────────┐    ┌───────────────────────┐
 │ btcpayserver-docker                                      │    │ owner-cli             │
 │  ┌───────────┐  watch-only xpub   ┌──────────────┐        │    │  hw-signer: YubiKey / │
 │  │ BTCPay    │ ────────────────▶ │ NBXplorer    │        │    │  TPM / Secure Enclave │
 │  │ + plugin  │                    └──────────────┘        │    │  builds, diffs, SIGNS │
 │  │           │  PSBT ──▶ /v1/sign ─────────┐              │    │  the mandate          │
 │  └───────────┘  ◀── signed PSBT + receipt  │              │    └──────────┬────────────┘
 │                                             ▼              │               │ signed policy,
 │  ┌──────────────────────────────────────────────────────┐ │               │ freeze/cancel,
 │  │ signerd (Rust, untrusted)   ◀── headers ── bitcoind  │ │◀──────────────┘ rotate
 │  │   loads the enclave, HTTP API, header feed,          │ │
 │  │   receipt log, sealed-state file I/O                  │ │
 │  │   ┌─────────────────────────────────────────────────┐ │ │
 │  │   │ signer-enclave (SGX)                            │ │ │
 │  │   │  C shell: ecalls, sgx_seal, RDRAND, tcrypto     │ │ │
 │  │   │  signer-core (no_std Rust):                     │ │ │
 │  │   │   PSBT parse · derivation · classification ·    │ │ │
 │  │   │   policy engine · header verifier · receipts ·  │ │ │
 │  │   │   canonical encodings · owner-sig verify (P-256)│ │ │
 │  │   └─────────────────────────────────────────────────┘ │ │
 │  └──────────────────────────────────────────────────────┘ │
 └──────────────────────────────────────────────────────────┘
```

| Component | Trust | Language | Notes |
|---|---|---|---|
| `signer-core` | **trusted** (in the measurement) | Rust `no_std` + `alloc` | pure modules; every function also runs on the host under test |
| `signer-enclave` | **trusted** | C (Intel SGX SDK) + linked `signer-core` | the thinnest possible shell: EDL, sealing, randomness, memory |
| `signerd` | untrusted | Rust | transport and storage only; cannot authorise anything |
| BTCPay plugin | untrusted | C# | TEE payout processor + Send-page action + status page; wallet stays cold (§9) |
| `owner-cli` | trusted by the owner, runs on the owner's machine | Rust | reuses TPM_sign `hw-signer` backends for the owner and recovery keys |
| `vectors/` | — | data | positive + refusal suites from signet |

## 2. Key lifecycle

1. **Init (once, by the owner, on a clean box).** `owner-cli init` sends the enclave the owner's
   public key (P-256, from the owner device), the recovery public key (P-256, generated offline and
   kept cold) and the initial mandate (signed). The enclave: draws 256 bits from RDRAND → BIP39
   mnemonic (24 words) → BIP32 master; derives the account at `m/84'/coin'/0'` (P2WPKH, v1; P2TR
   `m/86'` later); seals `{seed, owner_pk, recovery_pk, mandate, nonce=0, state}`; returns the
   account xpub, master fingerprint, the derivation path, the enclave identity public key, a
   signed **identity card** `{MRENCLAVE, xpub, fingerprint, identity_pk, tier}` the owner stores
   (TOFU made checkable: a swapped enclave cannot unseal the seed, so the card stops matching), and
   the **recovery blob** (mnemonic encrypted to the recovery key: ephemeral P-256 ECDH + HKDF-SHA256 +
   AES-256-GCM, AAD = fingerprint ‖ xpub). The ephemeral scalar comes from in-enclave RDRAND and is
   zeroized after the key agreement; the GCM nonce is a constant because the key is used exactly
   once — a fresh ephemeral gives a fresh HKDF output, so nonce uniqueness is structural, not a
   counter to get wrong (auditor R8). The recovery blob is produced **once**, at init; no later
   ecall can produce it or anything derived from the seed except signatures and public keys, and a
   vector proves it (C-R8c).
2. **Owner verifies off-box.** `owner-cli` on the owner's machine checks that the blob decrypts to
   a mnemonic whose `m/84'/coin'/0'` xpub equals the one the enclave returned (the decryption runs
   there too, with the recovery key read from its own medium), records the xpub and fingerprint,
   and on T2 verifies the DCAP quote binding the enclave identity key and the xpub. On T1 this is
   trust-on-first-use, said plainly.
3. **BTCPay import.** The plugin (or the merchant, by hand) creates the store wallet from
   `[fingerprint/84'/coin'/0']xpub` as watch-only. Receiving needs nothing from the enclave.
4. **Signing** — §4.
5. **Mandate changes** — §6. **Owner rotation / recovery** — §7.
6. **Decommission / migration.** The merchant sweeps to cold storage (a trusted destination —
   automatic), or restores the mnemonic from the recovery blob into any BIP84 wallet.

## 3. Sealed state

One blob, sealed with `sgx_seal_data` (MRENCLAVE policy on T1 — a different enclave cannot open it;
on T2 MRSIGNER+ISVSVN policy with explicit upgrade rules is a later REQ), versioned, written by
`signerd` to disk after every state change and read at load. **At load the blob is untrusted host
input**: the seal MAC is verified before a byte of it is used, a failed unseal refuses every
operation, and a *valid but older* blob is exactly what the freshness witness exists to catch
(auditor R7). Since R11 (C-EXT1-3) a blob that opens but whose mandate fails `validate` refuses
`STATE_INVALID` at the same door — before any gate reads a bound and before a counter proof is
consumed: every bound was validated at its write site and the seal preserved it, so the re-check
names that invariant where a reader looks for it, and in the MAC-less test build it is the guard.
Contents (the first version; what is sealed today is in `ENCLAVE.md` §2 and `SPENDING-RULES.md` §2):

```
SealedState v1 {
  seed[32], owner_pk[65], recovery_pk[65], enclave_identity_sk[32],
  mandate: Mandate (canonical bytes) + owner signature, nonce: u64,
  pending: Option<{ mandate, signature, nonce, activation_height }>,
  frozen: bool,
  chain: { checkpoint: header+height, best: header+height, cumulative_work, last_n_headers[maxReorg] },
  window: { start_height, outflow_total, outflow_unlisted, per_destination_usage[] },
  own_index_bound: { receive: u32, change: u32 },
  seq: u64,                      // receipt sequence
  last_signed_txids[ring]        // for the RBF/duplicate heuristic (advisory, never loosens)
}
```

Order of operations on sign: **verify → update state → seal → hand the sealed blob to the host →
sign → return signature + receipt**. The host may crash between seal and sign; then the budget was
charged and no signature exists — the conservative failure. The opposite order would let a crash
produce a signature the state does not remember.

Rollback (host presents an older blob): not preventable by the enclave alone on any SGX (no
monotonic counter, no clock; the sealed state proves authorship, never recency). Re-read on
2026-11-05 with the auditor: without the third layer below the rollback is **repeatable** — root
restores the file, restarts, and re-pays the window; the header feed can be pinned, freeze rolls
back with the state, and a captured witness token keeps passing — so there is no loss bound, only
the hot wallet's balance (`THREAT-MODEL.md §5`). Three layers; the third is what the product
relies on, the first two are developer and audit tooling:

- **Detection** (always on): the receipt sequence inside the blob; the owner's monitor sees `seq`
  go backwards. Bound without the next layer: one window's budget for every window begun since the copy and the state it replaces parted, and at least one, per rollback (the headers that already exist can be fed one window at a time, #138).
- **Prevention as a liveness pause** (`freshness.required = true` in the mandate): a **freshness
  witness** — the owner's monitor, off the box, holding a low-privilege P-256 key — periodically
  signs a token `{tip_hash, tip_height, last_seen_seq, nonce}`. The enclave signs a transaction
  only if it holds a token whose tip is in its verified chain within `freshness.maxTipLag` blocks of
  its best header **and** whose `last_seen_seq ≤ own seq`. A rolled-back enclave remembers a lower
  `seq` than the witness has seen, so every fresh token fails the second check and the enclave
  refuses until the owner re-arms it (an owner-signed `Rearm { enclave_id, nonce, seq }` — with the
  owner nonce, so a captured Rearm cannot re-enable a later rollback; auditor R13). An old token
  replayed after a rollback fails the first check only once the enclave's chain has moved more than
  `maxTipLag` blocks past its tip; **a token whose `last_seen_seq` equals the rolled-back sequence passes
  on every cycle, and an attacker who also pins the header feed keeps its tip fresh indefinitely** (the
  judge disarms only on a token *ahead* of the enclave; `THREAT-MODEL.md §5`, the row on a replayed
  witness token — the earlier wording here, "passes once", was wrong and is withdrawn, issue #92). So
  this layer is detection and bar-raising, not a bound: it stops the rollback that does not also
  replay a token and pin the feed. The witness key can pause signing or
  hide a rollback; it can never loosen the mandate or sign — so a hosted "watchtower" can hold it.
- **No signature after a restart until the owner arms this load (R7, `audit/REQ-r7-arm-after-restart-design-2026-11-05.md`).**
  Every rollback is a restart: within a process the session high-water mark (§4a of `ENCLAVE.md`)
  refuses an older blob, so an older blob can only be loaded by a new process — and a new process
  is **unarmed**: `JUDGE` and `SIGN` refuse `NOT_ARMED` until the owner's `Arm { enclave_id, nonce,
  boot_challenge, seq_seen, ops_seen, expected_policy }` arrives, signed by the owner key over the 32-byte challenge the enclave
  drew from in-enclave RDRAND at that load and keeps in enclave memory only — never sealed (a
  sealed flag would roll back with the blob; the witness's sealed `s.armed` is a different field
  and never aliases it). A replayed `Arm` carries another load's challenge (`ARM_CHALLENGE`); an
  `Arm` whose `seq_seen` exceeds the enclave's sequence names a rollback (`ARM_SEQ_BEHIND`); since R12
  (F-2026-12-01-01) the same for `ops_seen` against the sealed **operation count** — advanced by every seal but
  the header feed, so a tightening, a freeze or a rotation undone shows as `ARM_OPS_BEHIND` even with no signing
  in between — and the owner's `expected_policy` (the digest of the mandate, the freeze flag, the pending items,
  the keys and the TPM binding their record holds) is compared with the loaded blob's FIRST: a reverted or
  substituted policy is `ARM_POLICY_MISMATCH` whatever the counts say, so no reading of a host-relayed status is
  the last link (the status itself is signed by the identity key; the owner's tool refuses one that is not). The
  nonce is consumed; a successful `Arm` ratchets the session mark to the armed blob's sequence, so
  an armed process can never be handed a blob older than the one it was armed on. Nobody has to be
  awake: a rollback at night yields an enclave that is up and silent. (Without a TPM this holds from the build with REQ-r23 on, `21c11dca…`, which the project's node runs since 2027-01-01. Before it the arm is bound to the operation count and the TPM, not to the wallet, so an `INIT` of any other wallet arms the load too, #166, and an approved load takes states that another load sealed, #171. `v0.1.0` and the build of 2026-12-27 do not have the fix.)
  Owner messages other than
  `Arm` are accepted while unarmed (a cancel or a tightening must not need an extra signature in
  an emergency; a loosening still waits its timelock, a freeze persists into the armed state).
  `owner-cli arm` keeps the highest sequence the owner has seen in the wallet record **on the
  owner's machine** and refuses to arm an enclave that remembers less, with a loud, logged,
  explicit override. The approval belongs to one running enclave and has no end of its own: on a wallet without a
  TPM, an earlier approved enclave that root left running keeps signing beside the newly approved one, each with
  its own window and budget (#141); the chain index of R18 is what leaves one of them. Residual, per start the owner approves over a rollback they did not notice: one window's
  budget for every window begun since the copy and the state it replaces parted, and at least one (#138: the approval compares
  counts, not the block height, and the existing headers can then be fed one window at a time). Opt-out only at build time (`AUTO_ARM=1`: the pause compiled out, its own
  MRENCLAVE, `auto_arm` in the card and status, never ceremony-signed); never a runtime switch.
  The chain-anchored budget (a control coin every signed transaction spends and recreates, so a
  rolled-back enclave can only sign double-spends) is on record as the zero-liveness-cost
  alternative, with serialized payouts as its price.

## 4. Signing flow

`POST /v1/sign { psbt }` → `signerd` → `ecall_sign(psbt_bytes, headers_since_last)`:

1. **Parse** the PSBT (BIP174, v0; v2 later) with the `bitcoin` crate in `no_std`. Unknown
   proprietary fields are ignored only if they are in the "may ignore" class; any field that affects
   the sighash or script semantics and is unknown ⇒ refuse.
2. **Classify inputs.** For **every** input, own or foreign: require `non_witness_utxo`; recompute
   its txid; require equality with the outpoint; take the amount and `scriptPubKey` from it (a
   `witness_utxo` that disagrees with it refuses). An input is **own** only through a
   `bip32_derivation` hint naming our fingerprint and a path `account/{0|1}/i` whose in-enclave
   derivation reproduces both the hinted key and `scriptPubKey == P2WPKH(pubkey)`; a hint that does
   not reproduce them refuses. An input without such a hint is *foreign* (payjoin): it is never
   signed, so misclassifying our own coin as foreign can only make the transaction unspendable,
   never cheaper. (R1 refinement: no bounded search for own inputs — the hint is the pointer.)
3. **Classify outputs.** Own = a verified hint on branch 0/1 with index < bound + `ownIndexGap`
   (a hint whose derivation does not reproduce the script refuses; **a missing hint makes the
   output unlisted**, the safe direction — it is charged to the budget); trusted = mandate address
   or descriptor-derived within gap; unlisted = everything else. OP_RETURN outputs with value 0
   are allowed if the mandate permits; otherwise refused. The trusted match is **one pass per PSBT**
   (R11, C-EXT1-4): each descriptor's candidate keys are derived once and compared against every
   output still unmatched — `Σ branches × gap` derivations whatever the output count, the first
   destination in list order wins — under a derivation bound of 128 000 (`MAX_TRUSTED × MAX_BRANCHES ×
   MAX_GAP`, the validated worst case; 3.9 s measured in release on the dev laptop) that refuses
   `POLICY_TOO_EXPENSIVE` during the scan — unreachable for a mandate that passed `validate`.
4. **Judge.** Invariants I5–I8 (`THREAT-MODEL.md §4`): per-tx caps, window budgets (a sliding
   window of `window.blocks`, `POLICY.md` §3, rolled forward with the verified best height), fee bounds
   (the fee-rate check uses a **lower-bound** vsize: own P2WPKH exact, foreign inputs at P2TR
   key-path size, shortest DER — a smaller vsize means a higher computed rate, so the estimate can
   only refuse more, never less), sighash, version, script types, payjoin rule. All arithmetic is
   checked `u64`; overflow refuses. Own outputs raise the sealed index bounds to the index they use; own inputs raise them too, by at most
   `ownIndexGap` above the bound the state held when the payment came in (REQ-r23 D2).
5. **Commit.** Update window usage, bump `own_index_bound` if change used a new index, `seq += 1`,
   seal, return the blob to the host (ocall-free: the blob comes back as an `[out]` buffer and the
   host writes it; the enclave keeps the new state in memory as the only state).
6. **Sign** every own input (ECDSA secp256k1, RFC6979, low-s, `SIGHASH_ALL`, BIP143) and fill
   `partial_sigs`. Return the PSBT and a **receipt**: `{seq, txid, net_outflow, per_class,
   fee, height, mandate_hash, policy_nonce}` signed by the enclave identity key.
7. `signerd` returns both to the plugin; the plugin finalises and broadcasts through BTCPay as it
   would for any externally signed PSBT.

Refusals return a machine-readable reason list and are logged; nothing is charged to the budget.

## 5. The block clock

The enclave keeps a header chain from an **owner-pinned checkpoint** in the mandate
(`chain.checkpoint = {hash, height, target}`): each new header must link, meet the target, follow
the retarget rule for the network, and the accepted chain is the one with most cumulative work.
The enclave exposes `best_height`; windows, validity and timelocks are heights. `signerd` feeds
headers from the merchant's own `bitcoind` (already present in btcpayserver-docker). A withheld
feed cannot loosen anything by itself (with the owner key it shortens the timelock: a loosening submitted after the
feed stood still activates as soon as the withheld headers arrive, THREAT-MODEL V5): windows stop rolling, the budget of the current window is all
that remains while the feed is withheld, and the owner's monitor sees `best_height` standing still. When the held headers arrive, every window they begin brings its budget, within minutes; the rate holds (never more than one budget per window that has passed), the owner's time to react does not. There is no in-enclave
notion of "stale" because there is no in-enclave time; staleness is a monitoring concern.

Port shape: trust-bridge `enclave/src/btc_spv.cpp` (C++) proves the verifier shape in this stack;
`signer-core` reimplements the header-chain part in Rust (≈ 300 lines, SHA256d + target math), with
provenance recorded. Merkle inclusion is **not** needed in v1.

Network parameters (mainnet / testnet4 / signet, including signet's trivial PoW and testnet's
20-minute rule) are compiled into the enclave and selected by the mandate's `network`. The signet
label states that the block clock is only as strong as signet's work.

## 6. Mandate updates (the rare, expensive path)

Wire message `PolicyUpdate v1 { enclave_id[32], nonce: u64, canonical_mandate, sig: P-256 ECDSA
over SHA-256("tee-signer/policy/v1" ‖ enclave_id ‖ nonce ‖ canonical_mandate) }`.

**No blind signing** (carried ruling): the owner signs the mandate with its fields shown. With a
YubiKey the display is `owner-cli` on the owner's machine (`policy diff` is mandatory before
`policy sign`, and the digest signed is derived from the shown canonical bytes); the residual —
that machine is trusted for what-you-see-is-what-you-sign — is labeled in `THREAT-MODEL.md §5`. A
device with its own display removes it: the TPM_sign phone owner app, or a Bitcoin hardware wallet
signing the canonical mandate as a message (secp256k1, BIP137/BIP322 — the enclave already carries
secp256k1). Both are later rounds; v1 is P-256 through `hw-signer`.

1. `owner-cli policy-sign` takes the installed mandate from `signerd` (or from the file
   `signerd policy --out` wrote) and accepts it as the basis only if its hash is the `mandate_hash`
   of the status **attested under the enclave's identity key** — the wallet record is required for
   that; it then shows the diff with the new file (JSON → canonical bytes, unknown fields are an
   error) and core's classification. A loosening is signed only on a confirmation of its own; while a
   change is pending nothing is signed; an install (nonce 0) over a record that already holds a
   policy is signed only when asked for with `--nonce 0`. `policy-show` prints the same diff
   without a key, as an unverified preview.
   **Limit:** the install check rests on the record holding history. A record without any (a copy made
   right after `init`, restored later) is indistinguishable from a wallet before its first install;
   a wallet born bound to a TPM is backstopped by the enclave (an install over an installed state fails
   the counter proof and the chain index), a wallet without a TPM is not — it has no monotonic anchor
   (C-R14's open residual, the C-R13-1 family). What narrows it there is on the owner's side: a copy of the record
   made after the install carries the history, and at nonce 0 the tool prints that the signer claims a first install,
   which the owner can contradict. The project's position (the owner's decision of 2026-12-30): this stays a
   documented limit; the recommended wallet is one born with the TPM's chain index (a later `anchor` gives the
   counter alone and cannot add it), and a wallet without a TPM binding is run at its owner's own risk.
2. It then signs with the owner device (PIN + touch on a YubiKey), nonce = installed + 1.
3. `signerd` submits; the enclave verifies: signature, `enclave_id` match, nonce, network and wallet match,
   a changed checkpoint only to a header it has verified itself (`POLICY.md` §3, `chain`).
4. **Tightening** (every field moves in the restrictive direction — defined field by field in
   `POLICY.md §5`; the classifier fails toward loosening on any field it cannot prove, auditor R6)
   applies at once. **Loosening** becomes `pending` with `activation_height =
   best_height + timelock` (timelock from the *installed* mandate). While pending, the installed
   mandate stays in force; `GET /v1/policy` and every receipt carry the pending hash.
5. **Cancel**: a signed `Cancel { enclave_id, nonce }` by the owner **or** the recovery key clears
   the pending mandate and the pending owner key, unless their height has come (a due mandate that a frozen chain
   holds back is still cleared). **Freeze**: `POST /v1/freeze` needs the server program's token but no signature
   (fail-closed); **unfreeze**
   needs the owner's signature with a nonce. While a mandate is pending, **every** further update
   refuses (`POLICY_PENDING`, tightening included) — one mandate change in flight keeps the timelock
   linear (a new owner key can wait beside it); the owner's answer to a malicious pending is therefore
   **freeze + cancel**, never a
   tightening over it (auditor, RESP-r1 D-7).
6. When `best_height ≥ activation_height`, the pending mandate is in force from the next payment, signature or
   owner message on. Headers alone do not install it, and while the chain is frozen nothing does.

The same family carries `Arm { boot_challenge, seq_seen, ops_seen, expected_policy }` (owner; §3, R7 and R12:
approves one enclave load, verified against the challenge the enclave shell hands the pure core as data, the two
counts the owner saw and the policy their record expects).
The same message family carries `RotateOwner { new_owner_pk }` (signed by the owner — tightening?
no: treated as **loosening**, timelocked) and `Recover { new_owner_pk }` (signed by the **recovery
key** — immediate, because the recovery key is the stronger factor and a thief with it already has
the blob path).

## 7. Owner and recovery keys

Both are P-256 so that TPM_sign's `hw-signer` backends apply unchanged: `yubikey-piv` (PIN + touch),
`tpm` (Linux TPM 2.0 — the owner's laptop qualifies), `secure-enclave`, `windows-tpm`, `tropic01`.
**Owner decision D3, ruled by the auditor (RESP-design supplement, carried verbatim):**

> A **plaintext** software owner key is refused outside a test-only build. An **encrypted
> off-box keyfile** meeting KEY_POLICY rule-5 — scrypt N ≥ 2^18 + AEAD at rest, decrypted ONLY off
> the box, and **never present on the BTCPay box** — is the permitted FLOOR. A hardware backend
> (YubiKey PIV / Linux-or-Windows TPM 2.0 / Secure Enclave / TROPIC01) is preferred.

**This reasoning is for a mandate without the `voucher` class.** With vouchers on (version 2, REQ-r20) the owner
key signs payments: together with access to the server it pays up to `voucher.maxPerWindow` per window at once,
with no timelock and no cancel (THREAT-MODEL V5). The owner's decision of 2026-12-23 (recorded in
`docs/audit/RESP-r20-impl-2026-12-23.md`): a file-based owner key stays the accepted floor for such a mandate too.
What a stolen file-based owner key can take at once is then bounded by `voucher.maxPerWindow` per window **when
the thief has no root on the server**; with root as well it is bounded by the wallet's balance, because the same key
signs the `Anchor` that re-arms a rolled-back state with an empty window (THREAT-MODEL V5; the decision was taken
with the cap named as the ceiling in both cases and is with the owner again). The class is off unless the mandate
turns it on. `owner-cli` prints this before it signs a mandate with the class on;
nothing refuses a file-based key. A hardware owner key takes that power from a thief of the file. So would a
separate voucher key, which the core supports, but `owner-cli` writes no such key today (THREAT-MODEL V5).

Why the floor is sound: the owner key is not a theft-capable key on its own — a thief with it can
only submit a loosening (timelocked, cancellable by the cold recovery key) or a tightening (DoS),
so its compromise is bounded by the same timelock + recovery backstop as V5 whichever backend holds
it. **That timelock holds only while the signer keeps up with the chain** (THREAT-MODEL V5, corrected 2026-12-27):
against a thief who is also root on the server, or on a signer that stood still for a timelock, the loosening is in
force at once and the floor is not sound. The label the file option carries: *a file-based owner key is extractable on a compromised
owner signing machine, so a persistent compromise of that machine can forge future owner
signatures silently; a hardware backend with touch requires per-use presence. With a file key a
compromise of the owner's machine breaks both WYSIWYS and key secrecy at once; hardware + touch
splits them.* The test-only plaintext feature is compile-gated and provably absent from release
builds (C-R9). **The recovery key is held separately from the owner key — on a medium of its own; a separate
machine is not required (the owner's decision, 2026-12-27; THREAT-MODEL, the row on the two keys)** — because it is the backstop that makes a file-based owner key tolerable
(C-D3b). Rules carried from
TPM_sign `KEY_POLICY.md`: the owner key never lives on the merchant's BTCPay box; the recovery
key is cold (encrypted keyfile on removable media, decrypted only off the box); the agent (here:
the enclave) never opens the owner key — the enclave only holds the *public* keys.

Why the enclave verifies P-256 rather than secp256k1 for the owner: it is what every consumer
secure element speaks (the TPM_sign pivot). The transaction key stays secp256k1 inside the
enclave; the two never mix.

## 8. Runtime and TCB — decided (lab 2026-11-03)

**Decision:** a `no_std` Rust staticlib (`signer-core`) linked into a minimal Intel SGX SDK C
enclave; stable toolchain (1.92), target `x86_64-unknown-linux-gnu`, `panic = "abort"`, allocator
over `sgx_tstdc` `malloc`/`free`/`memalign`. Proven on the T1 box in
`docs/studies/NOSTD-ENCLAVE-LAB-2026-11-03.md`: the staticlib links and runs in HW mode;
`bitcoin` 0.32 + `secp256k1` 0.29 (`alloc`, `lowmemory`) parse a PSBT, compute a BIP143 sighash
and produce an RFC6979 ECDSA signature inside the enclave that a host-side verifier accepts
byte-for-byte. Enclave `.so` 411 KB with the whole closure; `sgx_sign` required memory 4.2 MB.

Crate closure inside the enclave (each a provenance line, each a REQ to change):
`bitcoin` (no-std), `secp256k1` + `secp256k1-sys` (C, built by `cc` with
`USE_EXTERNAL_DEFAULT_CALLBACKS`, no libc I/O, links clean under `--no-undefined`), `sha2`
(**software backend**), `hmac`, `pbkdf2` (BIP39), `p256` (owner and witness signature verify, the
chain index's key, the recovery blob's ECDH) over an exactly pinned `crypto-bigint`, `aes-gcm` +
`hkdf` (recovery blob). The full list with versions and lock hashes is `core/PROVENANCE.md`. Host-side `base64` is **not** in the enclave: the PSBT crosses
the ecall as bytes; `signerd` decodes text forms.

Build rules the lab paid for (all enforced by the Makefile, each with a check; the auditor made
1, 3, 4 and 9–11 **hard build gates**, C-R10a–d):
1. **No runtime CPU detection inside the enclave.** `cpuid` is `#UD` in an enclave; `sha2`'s
   `cpufeatures` path crashed the first run (`0x1006`). Every hash/crypto crate is built with its
   software path (compiler flags in the build's `RUSTFLAGS`: `aes_force_soft`, `polyval_force_soft`,
   `sha2_backend="soft"`; the enclave crate refuses to compile without the last) **and the build asserts `objdump -d enclave.so | grep -c cpuid`
   is 0** — the assertion, not the feature flag, is the gate, because a transitive dependency can
   reintroduce a runtime probe.
   (trust-bridge reached the same rule from the other side: its Teaclave patch 2 replaces
   `is_x86_feature_detected!` with a compile-time constant.)
2. **`lto = true`, `codegen-units = 1`** in the release profile: removes the sysroot's
   `rust_eh_personality` reference without a dummy symbol or nightly flags.
3. **No `--allow-multiple-definition`, ever.** `compiler_builtins` on this target exports no
   `mem*` symbols; its libm-style symbols are weak against `sgx_tstdc`'s strong ones. The build
   asserts no duplicate strong symbols.
4. **No TEXTREL** (PIC is rustc's default here; the build asserts `TEXTREL` count 0 after link).
5. **edger8r outputs are make prerequisites** of their objects, or a stale ecall table links
   silently after an EDL edit (`0x1001`).
6. **secp256k1 context randomization** needs the `rand` feature wired to `sgx_read_rand`; it is
   off in the lab and is a REQ line for R2 (side-channel blinding, T2 matters).
7. **Heap is fixed at build time** (no EDMM on SGX1). The mandate's `maxInputs`/`maxOutputs`
   bound the PSBT; the heap is sized from the measured peak of the largest allowed PSBT, with
   headroom, and the number is written into `Enclave.config.xml` with its derivation.
8. **Panic = abort = `0x1006`** to the host, which `signerd` reports as a refusal with
   `ENCLAVE_CRASHED`; the budget is never charged on that path (commit happens before signing, but
   a panic before commit leaves state untouched, and a panic after commit loses nothing but a
   signature).
9. **Every enclave crate is exact-version pinned** (`=x.y.z`), `Cargo.lock` committed, builds
   `--locked`, and `core/PROVENANCE.md` carries one line per crate: version, source, why it is in
   the TCB. Changing the closure is a REQ.
10. **Reproducible enclave build**: a pinned container image, pinned toolchain, `--locked`,
    `SOURCE_DATE_EPOCH`, no path-dependent output; two independent builds must give the same
    MRENCLAVE. Required for T2 (DCAP attests a MRENCLAVE the owner must tie to audited source),
    recommended for T1 (lets a careful owner recompute the identity card's MRENCLAVE).
11. **secp256k1 context randomization** wired to `sgx_read_rand` is a T2 gate (side-channel
    blinding), scheduled in R2, not optional.
12. **The test-only software owner key** is behind a cargo feature that the release build script
    refuses, and the build asserts the symbol is absent from the release artifacts (C-R9).
13. **No new C in the enclave; nothing in C formats or copies text** (#57). The class this rule exists
    for: text accumulated into a fixed buffer, `off += snprintf(buf + off, sizeof(buf) - off, …)` with no
    bound on `off` — `snprintf` returns the length it wanted, `off` passes the buffer, `size_t − int`
    wraps, and the next call writes out of bounds inside the TCB. Here anything that parses, formats or
    copies is Rust behind the one ecall; our C in the enclave is `Enclave.c`, eleven lines that forward the
    ecall's arguments. The rule is held by tools, not by review: `scripts/c-surface.sh` in CI (the tracked
    C sources are exactly `Enclave.c` and the untrusted `docker/dcap-quote-helper.c`; no `sprintf`/`strcpy`
    family, no `memcpy`, no size computed as `sizeof − offset`; `Enclave.c` has no array and no call but `rcore_call`;
    `scripts/c-surface-test.sh` proves each refusal), `-Werror` on both files, the Makefile's gate 9 (no
    such symbol linked into `enclave.so`, which also covers `secp256k1-sys` and the generated bridge),
    `enclave/rcore/tests/ecall_edge.rs` for the one place a host-supplied length meets a raw pointer, and
    for the helper `scripts/quote-helper-test.sh`: `gcc -fanalyzer`, `cppcheck`, `clang-tidy`, and a run under
    AddressSanitizer and UBSan at the largest quote it accepts. If C in the enclave ever becomes
    unavoidable it is a REQ, with one bounded appender instead of raw accumulation.

Why not Teaclave's `sgx_tstd` (trust-bridge's prover route): it exists for crates that need `std`
(Orchard); nothing here does, and its sysroot adds 17 crates to the TCB that no cargo listing
shows. Why not Gramine: it needs the in-kernel driver and FLC — absent on T1 hardware. The
fallback, if a later crate forces `std`, is Teaclave with trust-bridge's pinned fork and patches.

Enclave configuration: `DisableDebug=1` in the signed config on T2 builds; on T1 the launch is
debug (`SGX_DEBUG=1`) by hardware necessity and the binary **says so** at `GET /v1/status`
(`tier: T1-debug`), so no deployment can mistake one for the other. The C side of a T1 build is
compiled with the release flags regardless of `SGX_DEBUG` (the lab's `-O0 -g` is a sample-Makefile
default, not a choice).

## 9. BTCPay integration

Decided from the seam study (`docs/studies/BTCPAY-SIGNING-SEAMS-2026-11-03.md`, BTCPay 2.4.7).
Facts that fix the shape:

- BTCPay keeps no private key itself; a hot wallet's `Mnemonic` / `MasterHDKey` / `AccountHDKey`
  sit **in NBXplorer's Postgres** (`nbxv1_metadata`, plaintext JSONB), which the BTCPay container
  can read directly (`POSTGRES_HOST_AUTH_METHOD: trust` + `BTCPAY_EXPLORERPOSTGRES` in the stock
  docker deployment). **So the seed must never be generated through NBXplorer at all** — not even
  with `savePrivateKeys=false`, since the API response still carries the mnemonic.
- Exactly four in-process signing sites exist (UI send via `HotwalletSafe`; Greenfield
  `signWithSeed`; the automated payout processor; the PayJoin receiver). All four are structurally
  disabled when the store wallet is `IsHotWallet=false`. There is no signer interface and no plugin
  hook in any signing path; plugins may, however, register new services (a new
  `IPayoutProcessorFactory`) and add UI from the `onchain-wallet-send` extension point, and the
  stock `WalletSendVault` / `WalletPSBTReady` endpoints accept any signed PSBT.
- BTCPay's own incident statement (2026-11-02): *"Funds in wallets whose spending keys are held
  off the server, including hardware wallets, were unaffected by these thefts."* This project is
  that recommendation made automatic.

**v1 shape — a plugin, no fork (seam option B):**

1. The store wallet is imported from the enclave's `[fingerprint/84'/coin'/0']xpub` as a **cold
   wallet** (`IsHotWallet=false`). NBXplorer holds public material only. "View seed", PayJoin
   advertisement and the stock payout processor switch themselves off.
2. `BTCPayServer.Plugins.TeeSigner` (C#) registers:
   - a **TEE payout processor** (`IPayoutProcessorFactory` + a subclass of
     `BaseAutomatedPayoutProcessor<OnChainAutomatedPayoutBlob>` overriding `Process`): builds the
     payout PSBT through NBXplorer `CreatePSBT` (as the Send UI does), posts it to `signerd`
     `/v1/sign`, broadcasts the finalised transaction through NBXplorer and records the payout
     proof exactly as the stock processor does;
   - a **"Sign with TEE signer"** action on the Send page (extension point `onchain-wallet-send`):
     takes the `SigningContext` PSBT, posts it to `signerd`, and hands the signed PSBT to
     `WalletPSBTReady` for finalisation and broadcast;
   - a **store settings page**: `signerd` URL + bearer token, live status (tier, measurement,
     installed mandate hash, pending mandate, window usage, last receipt sequence) and the receipt
     log, read-only. Nothing on this page can change the mandate.
3. `signerd` runs as a sidecar in btcpayserver-docker via a custom fragment
   (`opt-add-tee-signer.custom.yml`): `devices: /dev/isgx` on T1 or `/dev/sgx_enclave` +
   `/dev/sgx_provision` and the AESM socket on T2; a dedicated volume for the sealed state; the
   header feed from the stack's own `bitcoind`.
4. The bearer token lets BTCPay *request* signatures; it is not a secret in the threat model
   (a V1 attacker holds it and is still bound by the mandate). It exists for rate limiting and so
   that a stray container cannot spam the enclave.

**Not in v1:** the PayJoin receiver (BIP78 signs synchronously inside the sender's request and
needs the fork path), the Greenfield `signWithSeed` path (returns 503 on a cold wallet; callers
use the plugin's processor or the PSBT round trip). `rules.payjoin` in the mandate is therefore
`none` in v1, and under `none` the enclave refuses every foreign input, whatever the plugin sends.

**Fallbacks and the upstream path:** seam option A (`signerd --greenfield`: the sidecar drives a
stock BTCPay through its Greenfield API for payouts and the PSBT round trip for sends) needs no
plugin and is kept as a documented mode; option C — an `IOnChainSigner` abstraction at the four
call sites, letting a TEE-backed wallet keep `IsHotWallet` semantics including PayJoin — is the
proposal to bring upstream once v1 runs, since the four sites are the entire surface.

## 10. Roadmap

| Round | Deliverable | Gate |
|---|---|---|
| R0 | this design + `POLICY.md` + `THREAT-MODEL.md`; lab result; seam study | DESIGN-PASS on `REQ-design` |
| R1 | `signer-core`: PSBT parse, derivation, classification, policy engine, canonical encodings, receipts; host tests; refusal vectors from signet | **IMPL-PASS 2026-11-03** |
| R2 | `signer-enclave` + `signerd`: init, seal, sign, recovery blob; `owner-cli` with the encrypted keyfile (D3; hardware backends follow); the header verifier (pulled from R4); build gates; first live signet signature | **IMPL-PASS 2026-11-03** (reproducible build → R5) |
| R3 | BTCPay plugin + docker fragment; e2e on signet with a BTCPay instance, including the vector that asserts `IsHotWallet=false` end to end and zero key material in `nbxv1_metadata` (C-R11c) | **IMPL-PASS 2026-11-03** |
| R4 | the owner's monitor: receipt authenticity, `(session, seq)` fork detection, chain observation primary, feed stall, witness tokens, freeze reflex (block clock, timelocked updates, freeze/cancel, receipts landed in R1/R2) | **IMPL-PASS 2026-11-03** |
| R5 | T2: reproducible pinned build, `DisableDebug=1` launched non-debug on Azure DCsv3, DCAP-attested identity card (`REPORT` op), `owner-cli attest` with the ledgered TCB policy | **IMPL-PASS 2026-11-03** |
| R6 | owner key in the operator's TPM 2.0 (`tpm:` locator), ceremony enclave-signing key with two-step signing and gate 7, fused `init` (verifier before the record) | **IMPL-PASS 2026-11-03** |
| R6b | owner key on a YubiKey 5 PIV slot (`piv:` locator): PIN + touch per signature, owner slots accepted only with PIN ALWAYS + touch ALWAYS, and a slot becomes owner only through its attestation verified to Yubico's pinned root (`init --owner` / `rotate-owner --new-owner` / `recover --new-owner` take locators, never raw keys) | **IMPL-PASS 2026-11-04** (code; the live T2 custody transition is C-R6b-1) |
| R7 | no signature after a restart until the owner arms this enclave load (`Arm` over an in-enclave challenge); build-time opt-out `AUTO_ARM` labeled, never ceremony-signed | **SOURCE IMPL-PASS 2026-11-05**; deployment facet carried (C-R7-11..13) |
| R8 | no tunnel: the owner's steps as files (`signerd status|submit|init|quote|policy|freeze --out`, `owner-cli --status-file/--out`), the FAQ in three places | **SOURCE IMPL-PASS 2026-11-05** |
| **2029 horizon — SGX or a VM-level TEE** (study for the auditor, 2026-11-11, `docs/studies/SGX-VS-TDX-2026-11-11.md`) | Azure retires DCsv3 (the last SGX VMs) on 2029-10-31; successors are TDX/SEV-SNP confidential VMs, which protect a VM from the provider but **not** the signer from root inside the VM — our adversary of record. Options stated with honest labels: (1) SGX on the operator's own FLC hardware (unchanged label, strongest); (2) the signer as an attested **appliance** CVM (image measurement instead of MRENCLAVE, vTPM sealing + R9 counter built in, two VMs); (3) a confidential container. A shared CVM with BTCPay is rejected (protects against the party we already trust). `signer-core` is TEE-agnostic and carries over untouched. No decision taken; nothing started | owner's decision, no date |
| **2029 horizon — the platforms** (study, 2026-12-01, `docs/studies/POST-SGX-PLATFORMS-2026-12-01.md`, owner's ask) | the fact sheet under the appliance architecture: Azure TDX CVMs (GA 2026-02, OpenHCL paravisor vTPM inside the TEE, VMGS with the disk → the control-plane column unchanged, two VMs), AWS Nitro Enclaves (one instance again, NitroTPM state not in EBS snapshots, but a stateless enclave → seed custody at every start is the open design question), TDX on bare metal (attestation stack unfinished on Ubuntu, Intel's vTPM-TD archived, the same Xeon runs SGX FLC → route 1 dominates). Six needs × five platforms in §5; two additions to "what can be done now": a seed-custody REQ skeleton on the owner's ask, keep the next hardware TDX-capable | a study, no decision; the owner decides the product form by ~2028; the auditor's answers go into §7's record |
| **freshness roadmap** (owner's decision 2026-11-05, `docs/studies/FRESHNESS-SOURCES-2026-11-05.md`) | for the current hardware the product stays on R7 (the owner arms each restart). Next: **(a) the operator's own FLC server with a physical TPM** — an NV monotonic counter certified with the enclave's nonce as the freshness source; unattended restarts, bound kept, no provider in the picture ("solves everything"); **(b) for the known Azure hardware, Trusted Launch** — check whether the existing VM can be switched on, or create one more DCsv3 VM with Trusted Launch so the hypervisor vTPM serves as the counter (the provider accepted as a residual, THREAT-MODEL V7). The chain-anchored control coin is **not** pursued — too complex (owner, 2026-11-05); it stays in the study only as the record of what else exists. **R9 (agreed 2026-11-05, next):** the TPM counter as the freshness source on the enclave side — the TPM's P-256 attestation key sealed at `init`, the expected counter in the state, a `TPM2_NV_Certify` over the enclave's nonce required at every blob-reading ecall and `+1` before every seal, mismatch → `STATE_STALE` with the owner's `Arm` as the attended override; developed and tested against the owner's laptop TPM through a reverse tunnel as a **development stand-in** (a two-operation agent: increment, certify), the transport being host-side only — the real TPM (physical or vTPM) is a transport swap, not an enclave change | **DESIGN-PASS + IMPL-PASS 2026-11-10** (`RESP-r9-tpm-counter-{design,impl}-2026-11-10.md`; C-R9-A…D discharged, E carried), **merged**: core verifier + anchor, enclave proof per state change, auto-arm on a fresh proof, software stand-in, owner `anchor`; T0 + e2e evidence. **Product path = a TPM in front of the node:** the owner froze the laptop-TPM dev agent (2026-11-10); [issue #1](https://github.com/postcryptum-research/tee-signer/issues/1) states what enabling a vTPM on the Azure SGX node (Trusted Launch on `sgx-node-3`, or a +1 counter VM) requires per Microsoft's docs, incl. the 2029-10-31 DCsv3 retirement; the local `tss` transport **exists** (2026-11-11, host-side, `host/signerd/src/tpm_tss.rs`, explicit handles + refuse-if-occupied per C-R9-E; run against the laptop's Intel PTT: a real `TPMS_ATTEST` through the enclave's parser, anchor, counter equality, auto-arm, rollback refused, teardown leaves the TPM as found — `scripts/e2e-tss-local.sh`); the T2 image recipe with it is prepared (2026-11-11, gate 5: `enclave.so` byte-identical under the old and the libtss2 build image, MRENCLAVE `c7c5d8ef…` = current `main`); **T2 moved to that build on 2026-11-12** (ceremony-signed, owner-run migration, new wallet `cc685457`, R7 pause + `arm` drilled live on the new measurement; unanchored until the vTPM); the product path now waits only for the vTPM (issue #1) → `tpm-setup`, the compose overlay, `anchor`; **2026-11-17:** enabling it re-places the VM, and sealing is CPU-bound (§3), so the live state is expected `STATE_UNSEALABLE` on the new host → a new wallet on the same MRENCLAVE with `tpm-setup` before `init`, anchored from its first seal; the old wallet via the recovery blob (CONTINUITY §1); **2026-11-18: R9 LIVE on T2 (signet)** — `sgx-node-3` converted (Trusted Launch vTPM, MSFT 1.38), `tpm-setup` at `0x81000200`/`0x01800200`, new wallet `7180f2b6` on the same MRENCLAVE (owner-run, quote verified), mandate, anchored. The first anchor exposed the **anchor-window race with the daemon's own header feed** (`STATE_STALE` 2 s after a legitimate anchor — THREAT-MODEL row, REQ-r9 §2 row 5, fix REQ-r9a: the Anchor pins the live deposited counter, verified against the sealed TPM identity — **DESIGN-PASS 2026-11-18 + IMPL-PASS 2026-11-19**, `RESP-r9a-anchor-live-counter-{2026-11-18,impl-2026-11-19}.md`, merged to `main`; **on T2 since 2026-11-19**: ceremony-signed build `2073c234…` (the auditor's decorrelated build = the deploy-content gate), new wallet `735e6acd` (owner-run, quote 7/7), first anchor clean 140 → 141 with no `STATE_STALE`, unattended restart re-armed on block 331560; `7180f2b6` retired at 0 sat); the re-anchor from `STATE_STALE` applied clean (race-free there: the feed is refused), and the unattended-restart drill armed itself on the next block (17:15Z, no owner) |
| **R10 — fuzzing** (owner's ask 2026-11-20: fuzzing next to the test coverage) | coverage-guided fuzzing of the critical sections: every host-facing decoder in `signer-core` (proto, mandate, owner message, state, `TPMS_ATTEST`, headers, PSBT classification, the policy engine's accept invariants), the `nosgx` ecall dispatcher as op sequences, then owner-cli's attestation parsers; a `fuzz/` crate outside the TCB (cargo-fuzz, a pinned nightly for the fuzz build only — the gates stay on 1.92.0), corpus + regression reproducers replayed on stable as a CI gate; runs on the laptop, never on the shared machines | **DESIGN-PASS (CONDITIONAL) 2026-11-20** (`RESP-r10-fuzzing-design-2026-11-20.md`: C-R10-1…7 — cross-type confusion oracle, strict canonicality on fuzzer-found inputs, signature covers the full canonical encoding, `disarms` exact both ways, `compare` a partial order, header work no-wrap, hollow-harness guard with the auditor's own injected-defect check; forward: fuzz-replay joins the IMPL-PASS bar, every new parser ratchets a target). **Phase 1 on `main` 2026-11-21, IMPL-PASS the same day** (`REQ-r10-fuzzing-impl-2026-11-20.md` → `RESP-r10-fuzzing-impl-2026-11-20.md` at `9e2d2fc`, the auditor's own run incl. his own decorrelated injected defect, caught): ten targets — every raw-byte decoder of `signer-core`, `TPMS_ATTEST`, `compare`, the cross-type oracle — one-hour runs clean on nine, and the tenth found **F-2026-11-20-01**: `compare` classifies a same-height checkpoint with different content as tightening in both directions, so a checkpoint-content change skips the installed mandate's timelock; the auditor ruled it a DEFECT with a second leg at install (`time`/`bits`/period fields not validated against the enclave's own header record). Fix as its own REQ (`REQ-r10-f01-checkpoint-impl-2026-11-20.md`, **DESIGN-PASS CONDITIONAL 2026-11-21**: unfrozen legs as drafted; a frozen re-pin applies at once — the block-height timelock cannot run while the chain is frozen, so timelocking it would brick the signer — checkpoint-only, residual V5 ∧ frozen labelled; `new_at_init` returns `Result`; POLICY §5 spelled out) — **IMPL-PASS 2026-11-21** (`RESP-r10-f01-checkpoint-impl-2026-11-21.md`, clean at `10f6770`, every protection site mutation-reddened, `scripts/hollow-f01.sh` 7/7), merged via PR #2; **deployed on T2 2026-11-21** as `2ae88422…` (build of `fae6a84`, auditor's decorrelated build equal); the finding is no longer in the deployed measurement. **Same day, later:** O01 (while frozen, a policy update is a re-pin or refused) and F02 (Arm/Anchor verified against the owner at the operation; `timelockBlocks ≤ 52 560`) — both IMPL-PASS, merged, and **deployed on T2 2026-11-21 17:11Z** as `9a18d5a8…` (build of `9139e49`); fuzzing phase 2 design DESIGN-PASS, pass (i) `state_ops`/`headers`/`work_add` IMPL-PASS and merged (it found F-2026-11-21-01, fixed in F02); passes (ii) and (iii) next. Phase 2 (structured ops, headers, PSBT, the policy engine, the dispatcher) next |
| **ext1 — external review** (2026-11-25; an independent review of `main` @ `2ff937e`, owner-received) | host side only, four PRs: the monitor's FREEZE reflex survives every later failure and the node source re-walks reorganised blocks (#13 #14, PR A); SafeMath lints and conversion of `signerd`/`owner-cli` (#15 #18, PR B); `signerd` persist-failure visibility and deadlines on bitcoind / the quote helper / the remote TPM (#16 #17, PR C); hardening (#19–#22, PR D); no signing while a persist failure stands — the owner's ruling on the auditor's question (PR E). TCB clean per the reviewer and the auditor; the TCB's own lint gap closes in the next core round (C-EXT1-1) | one RESP per PR (`RESP-ext1-*`), merge only on IMPL-PASS |
| **R11 — TCB hardening** (owner's word 2026-11-25) | SafeMath lints and `overflow-checks` in the TCB with every site converted (C-EXT1-1); the `ensure()` TCS invariant named (C-EXT1-2); validate-on-open, `STATE_INVALID` (C-EXT1-3); the descriptor scan derive-once with a derivation cap at the bounds product, `POLICY_TOO_EXPENSIVE` (C-EXT1-4); the fuzz ratchet (C-R10P2-3); one ceremony-signed build, the T2 migration owner-run | DESIGN-PASS 2026-11-25; **IMPL-PASS 2026-11-26** (`RESP-r11-tcb-hardening-impl-2026-11-26.md`, merged `e797f6e`); the ceremony-signed build done (`a4388862…`, four-way reproduced), loaded on the node 2026-11-25, the worst-case scan measured on its real SGX (12–18 s per signing at the bounds; deploy row); the T2 migration DONE 2026-11-25 23:21Z (owner-run, new wallet `13c4a8da`; deploy row) |
| **R13 — the full re-audit of 2026-12-02** (two Critical, two High, one Medium, six Low; issue #33; owner's go 2026-12-02 «приступи к фиксам вместе с аудитором») | `recovery_pk` and `owner_pk` in the signed identity card (v2) and compared by the owner's tool; the arm bound to the blob that armed it and the session mark on the operation count raised at every open; INSTALL refused after an anchored blob was opened and checked against the mark; a tpm-less blob refused in such a process; activation before classification and a fail-closed trusted index; the status attestation over the canonical response (domain v2) and the owner's tool reading only attested bytes; `OPS_REGRESSION` an alarm; the build pinned by digest; the Low fixes. `REQ-r13-reaudit-design-2026-12-02.md` → DESIGN-PASS 2026-12-02 (C-R13-1…4; the genesis-proof rule on keys-only INSTALL scheduled as R14) | implemented on `r13-reaudit` 2026-12-02 (every crate's gate green, e2e-local and e2e-tss-local OK, the six reproducers inverted red→green, the fuzz model mirrors the four rules); **IMPL-PASS 2026-12-03 at `0a85869`** (`RESP-r13-reaudit-impl-2026-12-03.md`, PR #34; the auditor's own runs; Q1–Q5 answered; follow-ups C-R13-5/6); merged 2026-12-02 (`2a4a875`); three pinned `NO_CACHE=1` builds, the auditor's reproduction (MATCH), the ceremony signature and the owner-run T2 migration as a NEW wallet (the v2 card) — **deployed 2026-12-03 11:58Z**, `cd19586d…`, wallet `b61cc144` (`deploy/README.md`) |
| **R14 — the install-time anchor** (C-R13-4; the auditor's genesis-proof rule) | a keys-only INSTALL on a TPM build carries a fresh counter proof pinned to a genesis expectation (an `Anchor` at install time), so a reinstalled lineage cannot be unanchored by construction; a protocol change for the migration script (the TPM objects before INSTALL) | **IMPL-PASS** — enclave/core 2026-12-03 at `94542c5`, the rest with R15 on 2026-12-04 at `0cff158` (the genesis anchor: a TPM build's wallet is born bound at `init`; part B: the TPM's provenance via the platform's certified key, Microsoft's root pinned); **deployed** on the T2 node 2026-12-05 23:42Z (`b6cf8d05…`, `deploy/README.md`) |
| **R15 — the sliding window** (L-04; the owner's decision 2026-12-03, one measurement with R14) | every per-window cap holds over any `W` consecutive verified heights (a ring of `N + 1` bucket sums; the budget a spend used returns `N·b + 1 … (N + 1)·b` blocks later — the figure corrected by R16); state encoding v4 | **IMPL-PASS** 2026-12-04 at `0cff158` (`docs/audit/RESP-r15-sliding-window-impl-2026-12-04.md`); **deployed** on the T2 node 2026-12-05 23:42Z (`b6cf8d05…`, `deploy/README.md`) |
| **R16 — the usage-list bound, one state version per build** (the co-author's review, issues #40 and #41; one measurement with R14 and R15) | the judge step refuses the payment that would add a 65th trusted label with usage (`TRUSTED_USAGE_FULL`) instead of sealing a state that no longer decodes; `State::decode` refuses every version but the build's own (sealing is bound to the measurement, the migration branches were unreachable trusted code); the window's counting tail stated as `N·b + 1 … (N + 1)·b`; the golden vectors re-issued as version-4 states | **IMPL-PASS** 2026-12-06 at `ef60787` (`docs/audit/RESP-r16-usage-bound-impl-2026-12-06.md`, PR #43); **deployed** on the T2 node 2026-12-05 23:42Z (`b6cf8d05…`, `deploy/README.md`) |
| **R12 — the override sees every operation** (auditor's finding F-2026-12-01-01; owner's go 2026-12-01) | an operation count `ops` in the sealed state, advanced in one place by every seal that changes anything but the chain view (`INIT`, `INSTALL`, every owner message, `FREEZE`, `JUDGE`; never `HEADERS`); `ops_seen` in `Arm`/`Anchor` (domains v2) refused `ARM_OPS_BEHIND` when the enclave remembers fewer operations than the owner saw; one shared helper for the seq/ops comparison; `ops` in status and receipts; owner-cli's record keeps `last_seen_ops`/nonce/mandate hash/frozen/pending and prints the policy diff before the PIN; completeness as a differential invariant over the replay corpus | **DESIGN-PASS 2026-12-01** (`RESP-r12-override-policy-rollback-design-2026-12-01.md`, gate cleared at revision 2: the status attested by the identity key, the owner's expected policy bound into the override → `ARM_POLICY_MISMATCH`); IMPL-PASS 2026-12-01 (`RESP-r12-override-policy-rollback-impl-2026-12-01.md`, PRs #31 + #32); built four ways `d97d41a8…`, ceremony-signed, deployed on T2 2026-12-01 16:06Z as wallet `0e3949aa` — **done** |
| **R18 — the TPM chain index** (issue #63, found 2026-12-09: the counter binds the count, not the blob) | a second TPM object beside the counter: an extend index written only under `TPM2_PolicySigned` by a key the enclave derives from the seed; every seal expects one chain value and authorises one extend, so of the children of one state one opens; the first extend is `init`'s alone; the `Anchor` neither starts nor drops a chain; the owner's tool refuses a born-bound wallet without a chain unless asked (`--counter-only`) and refuses a second child of a state it has seen (`ENCLAVE.md §4d`, `docs/audit/REQ-r18a-…`) | **IMPL-PASS 2026-12-10** at `08df0be` (DESIGN-PASS 2026-12-09 as amended by REQ-r18a §3b); the deploy-gate condition on the index across a restart (c4) is discharged: a run on a throwaway VM with a vTPM whose fixed properties equal the node's (`docs/audit/r18-c4-vtpm-retention-2026-12-10.md`) |
| later | P2TR (`m/86'`), PSBTv2, RBF-aware accounting, phone owner app (TPM_sign mobile owner), hardware-wallet owner key with display, PayJoin via the upstream `IOnChainSigner` path | — |
