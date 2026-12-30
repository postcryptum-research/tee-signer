# The enclave shell (R2) — seal envelope, ecall surface, two-phase signing, build gates

**Status:** design supplement for round R2 (2026-11-03), written under the DESIGN-PASS of
`audit/RESP-design-2026-11-03.md`; ruled with the R2 IMPL REQ at its commit.

## 1. Shape

```
host (signerd, untrusted)                      enclave (signer-enclave)
  sealed blob on disk  ──(bytes in)──▶  ┌─────────────────────────────────────────┐
  PSBT / messages / headers             │ C: edger8r glue only (Enclave.c)        │
                                        │ Rust FFI crate `rcore` (staticlib):     │
  ◀──(sealed blob out, results)──       │   unseal → core → reseal, randomness,   │
                                        │   BIP39, recovery blob, identity key    │
  writes blob (fsync, rename) BEFORE    │ `signer-core`: forbid(unsafe), pure     │
  acting on any result                  └─────────────────────────────────────────┘
```

**Stateless ecalls.** Every ecall takes the sealed blob in and returns a new sealed blob out; the
enclave keeps no persistent state between ecalls. Consequences: nothing inside the enclave races
(concurrency is the host's serialization, and a concurrent call on a stale blob simply produces a
sibling blob the host must not persist — `signerd` holds one mutex around every ecall and persists
in order); a host rollback is "present an older blob", which is exactly what the freshness witness
and the receipt sequence are for; and the enclave can be restarted at will.

## 2. Seal envelope

```
Envelope v2 since R14 (canonical encoding, then sgx_seal_data, MRENCLAVE policy on T1):
  version        u16  = 4   (R18: the genesis may name a chain index; R17: the judged mandate's hash in
                        last_judged; a build decodes its own version only)
  network        u8
  seed           [32]   BIP39 entropy (256 bits) from sgx_read_rand — the only copy
  identity_sk    [32]   secp256k1 secret for receipts and the identity card; from sgx_read_rand,
                        NEVER derived from the seed (C-R1-2)
  genesis        Option<TpmAnchor>  R14: the TPM the wallet was born bound to at `init` and the birth counter
                        (frozen; a born-bound INSTALL is proven at birth + 1); R18: with a chain index, its
                        handle and its birth value as well (§4d)
  state          bytes  signer_core::state::State::encode() — state encoding v6 since R20 (returns and
                        vouchers; v5, R18: the TPM chain; v4, R15: the window as a ring of N + 1
                        bucket sums); R16: a build decodes its own version only
  last_judged    Option<{ psbt_hash[32], txid[32], seq u64, mandate_hash[32], receipt }>   the record the two-phase sign checks (§4)
AAD = "tee-signer/envelope/v1" ‖ MRENCLAVE-policy marker
```

`sgx_seal_data` with `SGX_KEYPOLICY_MRENCLAVE` on T1: a different enclave cannot open the blob,
which is what pins the identity card. T2 (MRSIGNER + ISVSVN with an explicit upgrade path) is a
later REQ. The account xpriv is derived from the seed at every ecall that needs it and dropped
before return; nothing derived from the seed is cached across ecalls.

## 3. Ecall surface (`enclave/Enclave.edl`)

| ecall | in | out | effect |
|---|---|---|---|
| `init` | network, owner_pk, recovery_pk | keys-only sealed blob, xpub (78 B), fingerprint, identity_pk (33 B), identity card (**v3 since R14**: the owner and recovery keys the enclave bound, and the genesis TPM with its birth counter, `tee-signer/identity/v3`); with a genesis TPM identity in the request the enclave verifies the deposited proof and the wallet is born bound + its signature, recovery blob | generates seed and identity key, binds owner and recovery keys; the recovery blob is produced here and **nowhere else** (I12). No mandate yet: the mandate names the fingerprint, which exists only now |
| `install` | keys-only sealed blob, mandate bytes, owner sig (as `PolicyUpdate` nonce 0 for this enclave id) | full sealed blob | verifies the signature against the **bound** owner, `validate`, network and wallet (fingerprint, `84'/coin'/0'`, P2WPKH) against the derived ones, `State::new_at_init`. A keys-only blob can only ever become a full one under a mandate the bound owner signed; **R13 (F-2026-12-02-02):** refused `INSTALL_AFTER_ANCHOR` in a load that has verified a counter proof of an anchored lineage, and `STATE_ROLLBACK` when the load's operation mark is above zero (§4a) — the kept keys-only INIT blob starts no second lineage inside a process that has worked on the wallet's |
| `status` | sealed blob | public status (tier, measurement, network, xpub, nonce, seq, frozen, armed, best height, window usage, mandate hash, pending hash + activation, chain labels) | none; since R12 signed by the identity key, **since R13 over the WHOLE canonical response** (`status-attest/v2`, F-2026-12-02-04) and relayed by `signerd` as `attested_hex` — the owner's tool reads only those bytes (§4b) |
| `policy` | sealed blob | installed mandate bytes + sig, pending mandate bytes + sig + activation | none |
| `apply_message` | sealed blob, message bytes | sealed blob | `State::apply_message` |
| `freeze` | sealed blob | sealed blob | `State::freeze` (unauthenticated) |
| `headers` | sealed blob, N × 80-byte headers | sealed blob, accepted count | header verifier (§6) |
| `judge` | sealed blob, PSBT, optional witness token | sealed blob (charged), summary, or refusal (+ sealed blob if disarmed) | `classify` + `judge`; records `last_judged` |
| `sign` | **charged** sealed blob, PSBT | signed PSBT, receipt + identity signature | signs only if `last_judged` names this PSBT's bytes, `last_judged.seq == state.seq` and `last_judged.mandate_hash` is the hash of the mandate in force (§4) |
| `tpm_nonce` (R9) | — | 32 random bytes | the nonce the next state-changing or signing call's counter proof must carry; single-use, a new one forgets the old one and any deposited proof |
| `tpm_proof` (R9) | `TPMS_ATTEST` bytes + P-256 signature | ok | deposited unverified for the live nonce; the next state-changing or signing call verifies it against the blob it is handed (§4c) |
| `chain_nonce` (R18) | 32 bytes: the nonce of a TPM policy session the host just started | ok | kept for the ONE next call; a call that seals a state with a chain signs its one extend for that session, and refuses `TPM_NONCE` without it (§4d) |
| `chain_auth` (R18) | — | r (32 B), K's signature (64 B), K's public key (65 B) | the authorisation of the extend the last seal expects; taken once (§4d) |

Test-only ops `TEST_INIT` (known seed and identity key, a ready state) and `TEST_RESET_SESSION`
(forget the volatile session mark) exist behind the `rcore` feature `test-init` so the vector
runner can replay `vectors/r1` through the real ecalls with the known test wallet and prove the
fork refusal; the release build refuses the feature and asserts the symbols are absent (same bar
as `hollow-test`, C-R9). All operations go through **one** ecall, `ecall_call(op, in, out)`, with
canonical request and response bytes defined once in `signer_core::proto` for both sides.

## 4. Two-phase signing — the ordering the enclave enforces

`judge` charges the state (window usage, index bounds, `seq`), records `last_judged = {txid,
seq}`, and returns the **charged** blob. `sign` takes a blob and a PSBT and signs **only** if the
blob's `last_judged` names this PSBT's txid and the blob's `seq`. So:

- no signature can exist unless the host first obtained — and therefore can persist — the charged
  blob (`signerd` persists it before calling `sign`; a crash between the two leaves a charged
  budget and no signature, the conservative failure of `DESIGN.md §4`);
- re-signing the same PSBT with the same charged blob is idempotent (RFC6979 gives the same
  signature; nothing is charged twice);
- a different PSBT against the same blob refuses — and "different" means **different bytes**:
  `last_judged` carries `SHA-256(PSBT bytes)`, not only the txid, so a PSBT with the same
  transaction but altered hints (which could change which inputs are classified as own) is a new
  request and needs a new `judge`;
- the hollow-test `commit_before_sign` (core) plus this rule (shell) together close I11.
- `sign` re-reads the liveness gates `judge` refuses on, from the blob it is handed (R17, `liveness_gate` in
  `core/src/judge.rs`, one function for both): the owner's freeze (`FROZEN`), the rollback disarm
  (`FRESHNESS_SEQ_BEHIND`), the deep-reorg freeze (`CHAIN_REORG`), no best header (`CHAIN_STALE`), the mandate's
  expiry (`MANDATE_EXPIRED`). A payout judged before any of them is not signed after it. The freshness witness is
  not repeated: its token is the host's input and would replay unchanged; what it leaves in the state is the
  disarm, which is read. `sign` takes no third request field and refuses one that is present.
- `sign` signs only under the mandate the judgement was made under (R17): `judge` records `Mandate::hash()` in
  `last_judged`, and `sign`, after its own `activate_pending`, refuses `PSBT_PARSE` when the mandate in force
  hashes to anything else. `sign` checks no cap — the caps were `judge`'s — so without this a payment judged before
  the owner's tightening, or before a pending change matured, was signed after it. One comparison covers every way
  a mandate can change, including an operation that does not exist yet; the owner's key and the window are not
  in the hash, so a rotation or a charge does not end a judgement.

## 4a. The seq-fork — what stateless ecalls cost on SGX1, stated (auditor objection, R2)

Because the enclave keeps no persistent high-water mark, a host that holds a sealed blob can feed
**two** `judge` calls the **same** base blob: `judge(base@N, A) → blobA@N+1` and `judge(base@N, B)
→ blobB@N+1`, then `sign(blobA, A)` and `sign(blobB, B)` — two signed transactions, each charged
against the same base window, each under the caps, together over them. `last_judged` does not
stop it (each blob matches its own transaction), and the freshness witness does not stop it (both
judges run at seq N and one token with `last_seen_seq ≤ N` serves both). This is the SGX1
no-monotonic-counter limit of Q3 in its sharpest form.

- **Reachability, in two layers (auditor).** With an **honest** `signerd` V1 cannot fork: V1
  (BTCPay admin, plugin RCE) only ever sees the HTTP API, never a blob; `signerd` runs as its own
  user, keeps the blob at mode `0600`, and serializes every ecall behind one mutex — that mutex
  prevents an *accidental* fork under concurrent requests and nothing more. `signerd` is untrusted
  in this design ("transport and storage only"), so **no security claim rests on it**: a
  compromised signerd user (V2) or root (V3) can fork, and what still catches that is the two
  mechanisms below.
- **In-enclave session high-water mark — prevents the fork within one enclave lifetime.** `rcore`
  keeps, in enclave memory for the life of the loaded enclave, the highest `seq` it has produced
  and refuses any input blob below it (`SEQ_BEHIND_SESSION`). Because the blob is MRENCLAVE-sealed,
  an attacker can only replay a *real* past blob, never forge one at a higher seq, so the
  second-judge-from-base is refused outright. A host restart resets the volatile mark and is the
  only way across it — and every load draws a random **`session_id`** that goes into `status` and
  into every receipt. A bare session change is **not** an alarm (a crash-restart is legitimate);
  the alarm is seq duplication across sessions, or a chain spend without a receipt (below).
- **The operation mark — a second volatile mark, on the sealed operation count (R13, F-2026-12-02-02 (d), L-01).**
  The seq mark counts signings only: a tightening, a freeze or a header batch leaves it, so within one load an older blob
  at the same seq could be replayed (L-01 of the 2026-12-02 re-audit, masked until then by the unconditional TPM bump).
  Since R13 the shell also keeps the highest **`ops`** (the sealed operation count of R12) it has sealed: the one seal
  helper raises it at every seal, headers included, and every state-changing or signing call refuses a blob below it,
  `STATE_ROLLBACK` (the freshness flag reads false after such a refusal: the op did not apply). A consequence, encoded in
  the replay tests: once a load has sealed a proven op, the superseded blob is a rollback for the rest of the load, even
  at the same seq. `FREEZE` checks both marks like every other op (REQ-r23 B, issue #163): until that fix it checked none and still
  raised the blob's count, so an older blob could be frozen until its count had caught up. Across a restart both marks are 0; that is the boot-arm's job (§4b) and the counter's (§4c).
- **The owner-message mark — a third volatile mark, on `nonce` (REQ-r23 B2, issue #163).** `FREEZE` needs no
  signature and adds one to a blob's operation count, in any load. In a load nobody has approved the marks are 0, so
  an older blob can be frozen there until its count is past the current one's, and the operation mark of the next,
  approved load does not refuse it. The shell therefore keeps the highest **`nonce`** it has sealed as well, raised
  and checked together with the operation mark (`check_ops(ops, nonce, blob)` — the blob is B3's argument, below — and `raise_ops(ops, nonce)`): `APPLY_MESSAGE`,
  `FREEZE`, `HEADERS`, `JUDGE` and `SIGN` refuse a blob below it with `STATE_ROLLBACK`, and `INSTALL` presents 0.
  A state's `nonce` moves only with a verified signature of the owner's key or the recovery key, and an `Arm` uses
  one up, so a load the owner approved is one past every state from before that approval, whatever was done to
  those states' counts. An honest server never meets the mark: every message that raises `nonce` raises the count
  too. Not covered, and the owner's tool's to catch: an `unfreeze` the owner signs anew for an older state
  (`owner-cli unfreeze` compares the status with the wallet record). Not covered by this mark either: a state
  that another copy sealed AFTER this load's approval — a copy the owner approved later, or an `unfreeze` applied
  elsewhere to the same message number — carries a number that is not below the mark (#171). The next rule closes that. And the mark is this load's memory: it refuses
  an older state in a load that has sealed a later message, whichever load froze that state; it does nothing in a
  load started fresh on the older state alone, which is the boot-arm's job (§4b) and the TPM's (§4c, §4d).
- **After its first seal a load works only on the blob it sealed last (REQ-r23 B3, issue #171).** The marks say that
  a blob is not older than this load's work. They do not say which load sealed it: another load of the same enclave —
  a copy root started beside this one and the owner approved as an ordinary restart, or a load nobody approved — can
  seal a state with counts as high or higher, in which almost nothing of the budget is used, or in which an old
  `unfreeze` was applied to the same message number. So the shell keeps the SHA-256 of the blob it sealed last
  (`note_sealed`, called at the one place a blob is sealed, `seal_or`), and `check_ops` takes the presented blob as a
  third argument: before the load's first seal every blob passes, as before; after it `APPLY_MESSAGE`, `FREEZE`,
  `HEADERS`, `JUDGE`, `SIGN` and `INSTALL` refuse every other blob with `STATE_ROLLBACK`. One exception: a header
  update does not raise the count, and a daemon that could not write its result goes on with the blob it had; so the
  blob the last header update was made on stays good beside the update's result, until the next seal of any kind.
  That blob had to pass the same check itself, so the exception cannot bring in a foreign one. `INIT` is a seal too:
  in a running load it makes that load's wallet `STATE_ROLLBACK` until a restart (fail-closed; root can stop the signer
  in many ways). The two hashes live in the session and are cleared by a reload; nothing sealed changes. The three
  marks stay as a second line (the auditor's answer B3-2). For the states of one wallet this rule implies them after
  the load's first seal, so a test build reads the two that refuse with the same code directly
  (`test_support::marks`). For a second wallet in the load it does not (the next point). What the rule leaves: a load
  before its first seal takes any blob — a rollback across a restart the owner does not notice (#138), and each
  approved copy on its own lineage (#141). Only a TPM binding ends those, the chain index fully.
- **One load serves one wallet, and the marks are the load's, not a wallet's (stated with REQ-r23, the auditor's
  ruling of 2026-12-30).** The three marks are the highest sequence, operation count and owner-message number of the
  states this load has sealed. If a host creates a second wallet in such a load, every state of the first is refused
  from then on, whatever its counts (B3, before the approval is asked for). The `INSTALL` of the second is refused as
  well, by the marks, which B3 does not imply here. So the load serves neither until a restart. The approval names the
  wallet — the arm identity is `SHA-256("tee-signer/arm-id/v1" ‖ enclave id ‖ the TPM's identity, or 32 zero bytes)`
  (REQ-r23 A, issue #166) — so it refuses another wallet's state whatever the marks say. Nothing may come to rely on
  a load that serves several wallets.
- **Detection is the monitor's, and the chain is the ground truth.** A host that forks blobs will
  also withhold receipts, so receipt forwarding is a convenience, not detection. The owner's
  monitor (R4 spec) watches the wallet's UTXOs on-chain (it has the xpub) and alarms on **any spend
  with no matching receipt** — that is the primary detection; receipts are keyed by `(session_id,
  seq)` and additionally alarm on seq regression and **seq duplication** (within or across
  sessions); a session change with seq continuity across it is logged as a benign restart. The
  witness token carries the tip, so a fork across a block boundary is visible too.
- **The bound, stated.** Until detection: k forked transactions at the same seq, each within the
  per-transaction caps and each charged against the same base window — k × the remaining window
  budget, amplified by detection latency. `freshness.required` **detects** this through the monitor;
  it does not prevent it. Prevention needs a monotonic counter SGX1 does not have; a counter
  service or an external anchor on T2 is a later REQ.

## 4c. The TPM counter — freshness without the owner (R9, merged 2026-11-10; on the project's T2 node, its vTPM, since 2026-11-18)

When the sealed state carries a `TpmAnchor` (an attestation key, a `TPMA_NV_COUNTER` index Name and the
counter value this blob expects — set by the owner's `Anchor` message), every ecall that changes state or
signs (`install`, `apply_message`, `freeze`, `headers`, `judge`, `sign`) opens the blob only against a
`TPM2_NV_Certify` proof the host deposited for the nonce the enclave issued just before: the fixed-layout
attestation must name the pinned index, carry that nonce as `extraData`, verify under the pinned key, and
certify `counter == expected`; otherwise `TPM_REQUIRED` / `TPM_PARSE` / `TPM_NONCE` / `TPM_INDEX` /
`TPM_SIG` / `STATE_STALE`. Every seal stores `expected + 1` (one helper, `seal_or`), and the host increments
the counter after persisting the blob. A fresh proof also arms the load (§4b's pause satisfied by the
counter instead of the owner): an unattended restart with the bound kept. The pure reads `status`, `policy`,
`report` need no proof and are labeled possibly stale. The `Anchor` message is the attended override and
the one message whose proof is not compared with the value the blob expects. It still needs a live proof of the
bound TPM, and a rolled-back or desynchronised blob can be re-anchored only by the owner (signature, next nonce,
this load's challenge, `seq_seen`, and since R12 `ops_seen` and the
owner's `expected_policy` — the policy first, `ARM_POLICY_MISMATCH`). Honest scope: the bound holds
against root inside the VM; against the provider who owns a virtual TPM it reverts to the hot float. **R13 (F-2026-12-02-02, the auditor's PoC):**
once a load has verified a proof of an anchored lineage, a blob WITHOUT an anchor is refused `TPM_REQUIRED` like a
missing proof (rule 4) and `INSTALL` refuses `INSTALL_AFTER_ANCHOR` (rule 3; and `STATE_ROLLBACK` when the operation
mark is above zero) — the keys-only INIT blob the host kept cannot start a second, unanchored lineage inside that
process and sign proof-less from it. A fresh process has no such memory: that is the stated residual **C-R13-1**
(`THREAT-MODEL.md §5`) — on the PAUSE build the reinstalled lineage is `NOT_ARMED` until the owner's `Arm` (on a build before REQ-r23 an `INIT` of any other wallet armed it too, #166), and the
owner's tool refuses that `Arm` fail-closed on the operations, `tpm_bound` and policy regressions against its record
(C-R13-2); the mechanical belt, a counter proof at INSTALL time, is R14 (C-R13-4).

**Host side (untrusted plumbing, `host/signerd/src/tpm.rs`, `tpm_tss.rs`).** `SIGNERD_TPM` selects the
transport: `software:<file>` (the T0 bench, with `SIGNERD_TPM_LIE=` switches for the negative vectors),
`remote:<http://…>` (a two-operation agent on a private network — the +1-VM option of issue #1), or
`tss:<tcti>?ak=0x81……&nv=0x01……` (a local TPM 2.0 through libtss2, build feature `tss`; written and run
against a real TPM on 2026-11-11, `scripts/e2e-tss-local.sh`). The `tss` objects are created **once, on
the TPM's machine, at handles the operator names**: `signerd tpm-setup --ak-handle 0x… --nv-index 0x…
--out tpm-setup.json` makes a *restricted* P-256 attestation key (the TPM signs only structures it
generated itself — no host can get this key's signature over a forged `TPMS_ATTEST`) and a
`TPMA_NV_COUNTER` index (8 bytes, auth-read/write, `NO_DA`, hybrid `ORDERLY` by default, `--no-orderly`
for a plain one). An occupied handle or index is **refused, never evicted** (C-R9-E); `signerd
tpm-teardown --setup-file tpm-setup.json` removes exactly the two objects that file records (the key's
public point and the index Name must match what sits at the named handles — a destructive operation
resolves its exact target, RESP-r9 Q8) and only if they also match `tpm-setup`'s templates.
`SIGNERD_TPM_AUTH=<any string>` (optional; SHA-256 → the authValue of both objects) keeps a co-tenant of a
shared TPM from incrementing the counter (a liveness denial, never a rollback) or asking for certifies —
set it on the product path. The T2 build recipe carries it since 2026-11-11 (`docker/Dockerfile.enclave-build`:
`libtss2-dev`, daemon built with `--features sgx,tss`; `Dockerfile.signerd-t2`: the libtss2 runtime libraries;
the opt-in compose overlay `opt-add-tee-signer-tpm.custom`): gate 5 on the Hetzner box, same sources under the
old and the new build image → `enclave.so` byte-identical, MRENCLAVE `c7c5d8ef…` — nothing of libtss2 enters
the enclave. That measurement is the current `main` with R9 inside; the live T2 enclave `ca5c1a6a…` predates
R9, so the product path is a new, ceremony-signed build and therefore a new wallet (FAQ "How do I move to a
new enclave build"). Two TPM facts the operator sees: a new counter does **not** start at 0 (the
TPM seeds it above the last value of any counter ever deleted on it — only equality with the sealed
expectation matters), and a hybrid counter **jumps forward** after an unorderly shutdown (power loss, a
hard reset of the VM), which the enclave reports as `STATE_STALE` until the owner re-anchors — a virtual
TPM has no flash to spare and may prefer `--no-orderly`.

## 4d. The TPM chain index — one child per state (R18, issue #63)

The counter of §4c says how many times the state was written; it does not say **which** blob was written. Root
could run several loads of the enclave on one state, keep each child, then increment the counter once: every
child expected that value, and every child signed within the policy (issue #63). The chain index closes that.

**The second object.** Beside the counter the TPM holds an *extend* index (32 bytes; attributes
`POLICYWRITE | NT=EXTEND | OWNERREAD | AUTHREAD | NO_DA`, never orderly): its value only ever becomes
SHA-256(old value ‖ data), and its policy is `TPM2_PolicySigned` by one P-256 key **K**. K is derived inside the
enclave from the wallet's seed (HKDF-SHA256, a label of its own; used for nothing else) and never leaves it. The
enclave computes the key's Name, the policy digest, the index's Name (before and after the first extend) and the
command hash itself (`core/src/tpm_chain.rs`; the values are checked in its tests against a physical TPM's) —
none of them is an input.

**One seal, one extend.** A state with a chain expects a pair: the counter value c and the chain value v. Every
seal draws a fresh r, stores the child's expectation (c + 1, SHA-256(v ‖ r)) and signs **one** authorisation
with K: for the `TPM2_NV_Extend` of this index by this r, in the policy session whose nonce the host deposited
(`chain_nonce`; 32 bytes, expiration 0). The host persists the blob, takes the authorisation (`chain_auth`),
has the TPM check it and extend, then increments the counter. Two children of one parent expect two different
chain values; the index reaches one of them. A blob opens only when **both** attestations — in one deposit, over
one nonce — match its expectations (`STATE_STALE` otherwise; an unwritten index cannot be attested:
`TPM_REQUIRED`). The claim against multiplied and rolled-back states rests on the chain alone: the counter stays
as an independent coarse net, and nothing depends on the two attestations being one reading.

**Birth.** The first extend is over the index's *unwritten* Name, and an unwritten index cannot be attested —
so that authorisation is issued by `init` alone, once per K (one function, one call site, held by a test; a
release build has no other way to it — the `nm` gate of §7 keeps `TEST_INIT` out). The keys-only blob and the
identity card (v4) record the birth value v₀; a born-bound `install` opens on counter = birth + 1 **and** chain
= v₀. The `Anchor` message never starts a chain and never drops one: on a state with a chain it must name the
chain's handle (signed), and the enclave takes the live value from the TPM's attestation.

**What it costs.** A stop between the write of the blob and the extend leaves the blob one step ahead of the
index: `STATE_STALE` until the owner anchors, as with the counter. **A chain index that is deleted cannot be
brought back** — nothing signs over an unwritten Name again — so a wallet whose index is gone (deleted by root or
re-provisioned, while the attestation key and the counter stand) does not open on that server any more and is
recovered from the seed. (A cleared or replaced TPM was a recovery before R18 as well: the attestation key is a
primary of the owner hierarchy, and a bound state accepts no `Anchor` for another key.) Root
could always stop the wallet by deleting its state file; this adds no power to root, it removes the owner's
`Anchor` as the way back from that one event. A wallet without a chain (born before R18, born unbound and
anchored later, or born on a transport without a chain index) is bound to the counter alone; the attested card
and status say which binding a wallet has, and the owner's tool takes that tier only when it is asked for in
writing, once, recorded: `init --counter-only` for a born-bound card without a chain, `anchor --counter-only`
for the anchor that would bind a state without one.

**Host side.** `SIGNERD_TPM=tss:<tcti>?ak=0x81……&nv=0x01……&chain=0x01……`; the `software` transport carries a
chain index in a new file; the `remote` agent has none (the counter alone). `tpm-setup --chain-index 0x…` only
checks that the handle is free: the daemon defines the index at `init`, from the key the card names, and refuses
a handle that is already defined. `tpm-teardown --chain-index 0x…` removes it only by a `tpm-info` record taken
after `init` (the index's Name); with `--chain-only` it removes the chain index alone and leaves the key and the
counter (issue #75). Run against a physical TPM: `scripts/e2e-tss-local.sh` (birth, restart,
rollback, the anchor with the chain) and the daemon's two `real_tpm_…` tests — the TPM accepts the enclave's
authorisation, refuses another wallet's, and of three children of one parent exactly one opens.

## 4b. The boot-arm — no signature after a restart until the owner arms this load (R7)

§4a's session mark stops a fork **within** one enclave lifetime; a restart resets it, and a restart
is exactly what a rollback needs (`DESIGN.md §3`, re-read 2026-11-05: repeatable, no loss bound
by itself). R7 makes the restart itself the gate:

- `session.rs` draws, with the session id, a 32-byte **boot challenge** from in-enclave
  `sgx_read_rand` (C-R7-1; never an OCALL) and keeps a volatile **armed** flag, false at every
  load, never sealed (C-R7-0, C-R7-2; the witness's sealed `s.armed` is a different field).
- `JUDGE` and `SIGN` refuse `NOT_ARMED` until armed (C-R7-4 — the only two ecalls that charge or
  sign; every PSBT path, payout, fee-bump, consolidation, sweep or recovery spend included, is a
  `JUDGE`+`SIGN` pair; `INIT`/`INSTALL` sign the identity card with the stamp, which moves no value).
- `APPLY_MESSAGE` with `Message::Arm`: `State::apply_arm(msg, session::challenge())` — the pure core
  gets the challenge as data and checks signature, next nonce (consumed), challenge equality
  (`ARM_CHALLENGE`), then (R12) `expected_policy == policy_digest()` (`ARM_POLICY_MISMATCH`), `seq_seen ≤ seq`
  (`ARM_SEQ_BEHIND`) and `ops_seen ≤ ops` (`ARM_OPS_BEHIND`) in one shared helper; on success the shell ratchets the
  session mark to the armed blob's sequence and sets armed (C-R7-3: an armed process is never
  handed a blob older than the one it armed on). `INIT` arms the process it runs in. **Since R13 (F-2026-12-02-02, rule 1) the arm is not a flag but a binding to the
  blob that armed it** — its operation count and its anchor identity (the digest of the TPM attestation key and index
  Name; zero for an unanchored state): `JUDGE`/`SIGN` ask `armed_for(ops, anchor)`, and a blob behind that count or
  bound to another TPM is `NOT_ARMED`. Since REQ-r23 A the identity carries the wallet's enclave id as well (§ "One load serves one wallet" above), so an arm for one unanchored wallet is not an arm for another. Before it all unanchored states shared the zero identity, and an `INIT`, which needs no signature, armed the load for every one of them (#166). A
  verified counter proof arms the load for the blob it opened (§4c), an accepted
  `Arm`/`Anchor` for the blob it sealed, `INIT` for the keys-only blob at count 0. (From outside, rule 1 is shadowed by
  the operation mark and the tpm-less refusal; its own vectors are the `session.rs` unit tests.)
- `STATUS` carries `boot_armed`, `boot_challenge`, `auto_arm`, and since R12 `ops`, `policy_digest` and `attest_sig`
  — the identity key's signature over the status: under `tee-signer/status-attest/v1` in R12 over a subset of the
  fields, **since R13 under `tee-signer/status-attest/v2` over every field of the canonical response** (F-2026-12-02-04:
  the displayed `mandate_hash`, `frozen` and `pending` were outside the v1 digest and read unverified). `signerd` relays
  the canonical bytes as `attested_hex`; the owner's tool decodes them, verifies the signature under the identity key of
  its record, recomputes the policy digest from the attested parts (`STATUS_DIGEST_MISMATCH`), and once a wallet record
  exists reads **nothing else** — the daemon's own fields come back labeled under `host_unattested`; a missing or failing
  attestation, or a daemon reporting `initialised:false` over a recorded wallet, is `STATUS_UNATTESTED` and touches no
  record (the JSON is a human convenience the tool never trusts; it is not signed a second time, RESP-r13 Q4). The tier string carries
  `/AUTO_ARM` when the build compiled the pause out (`AUTO_ARM=1`, rcore feature `auto-arm`: own
  MRENCLAVE, refused with `CEREMONY=1`, C-R7-8). No runtime switch exists.
- `nosgx` stand-in: the deterministic randomness stream starts from a per-process value so a
  restarted T0 daemon draws a fresh challenge, as hardware does.

## 5. Randomness and the recovery blob

`sgx_read_rand` (RDRAND inside the enclave) is the only source: the seed, the identity key, the
recovery blob's ephemeral scalar, and the secp256k1 context randomization at every enclave entry
(C-R10c). Recovery blob: ephemeral P-256 scalar → ECDH with `recovery_pk` → HKDF-SHA256(salt =
"tee-signer/recovery/v1", info = fingerprint ‖ xpub) → AES-256-GCM, nonce `0^12` (the key is used
exactly once by construction: fresh ephemeral ⇒ fresh key), AAD = fingerprint ‖ xpub, plaintext =
the 24-word mnemonic's entropy (32 bytes). Output = ephemeral pubkey (65) ‖ ciphertext ‖ tag. The
ephemeral scalar and the seed copies are zeroized before return.

**Identity card** = canonical `{MRENCLAVE[32], network, xpub[78], fingerprint[4], identity_pk[33],
tier, owner_pk[65], recovery_pk[65], genesis Option<(ak_pk, nv_name, birth counter)>}` signed by the identity key over
`domain_digest("tee-signer/identity/v3", card)` (**v3 since R14**: the genesis anchor; `CARD_ANCHOR_MISMATCH`,
`GENESIS_COUNTER_BEHIND` in the owner's tool)
(**v2 since R13**, F-2026-12-02-01: the keys the enclave bound at `init` are in the attested card, so the owner's tool
compares them with the keys *it* sent before anything is recorded — `CARD_KEYS_MISMATCH` — and `recovery-verify` checks the
blob against the attested recovery key, `RECOVERY_KEY_MISMATCH`; a v1 card does not decode, so a v1 wallet is a new
wallet on the R13 build). **The card is the birth binding, not the current owner:** it is signed once, at `init`, and
names the keys the enclave was initialised with; after an owner rotation the **status** (attested whole since R13) names
the current owner while the card still names the first one — that is not an attack sign; owner messages are verified
against the state's owner key, never the card's. The recovery key cannot rotate, so the card's is authoritative for the
wallet's life (RESP-r13 impl, Q3). MRENCLAVE
is read from the enclave's own report (`sgx_create_report` with a null target).

## 6. Header verifier (pulled from R4 into R2: nothing signs without a chain view)

`signer_core::headers`: a header is accepted if it links to the best (or to a recent header, a
fork), its hash ≤ its target, its target is the one the network rules require at that height
(mainnet / signet: retarget every 2016 blocks from the period's first timestamp, clamped ×4 / ÷4,
capped at the pow limit; regtest: pow limit; testnet4: as mainnet plus the 20-minute
min-difficulty rule and the walk-back to the last non-min-difficulty header), and its timestamp is
greater than the median of the previous 11 (a header-validity rule consuming only header
timestamps; **no policy decision — window, timelock, validity, freshness — consults any time**;
all of those are heights). Forks are chosen by cumulative work (the `bitcoin` crate's `Work`);
a reorg deeper than `maxReorg` freezes (`CHAIN_REORG`) — only after the offered chain passed every check and has strictly more work than the best one (R17): bytes that are not a valid chain are `HEADER_INVALID`, a fork that would not win is ignored, and neither freezes. A batch that changes nothing returns no blob. The checkpoint's target and the period's
first timestamp are part of the mandate's checkpoint (`chain.checkpoint` gains `bits` and
`periodStartTime`) so the verifier never needs headers before the checkpoint. There is no
future-time rule (no clock). Signet's cheap PoW and regtest's absent PoW are labeled at `status`.

## 7. Build gates (`enclave/Makefile`, each a hard failure)

1. **No `cpuid` in our code** — `objdump -d librcore.a` and the enclave's own objects count 0 —
   **and** the final `enclave.so` counts exactly the pinned SDK baseline (C-R10a, refined by the
   first hardware build): the Intel SDK's trusted runtime itself carries `cpuid` sites
   (`sgx_trts` calls `sgx_init_crypto_lib`; `libsgx_tcrypto`'s IPP dispatcher probes the CPU),
   emulated by the runtime's exception handler from tables the **host** supplies at enclave
   creation. They cannot be removed without dropping the SDK runtime (the same residual
   trust-bridge's Teaclave patch names), so they are counted, pinned (`SDK_CPUID_BASELINE`) and
   labeled; a change in the count — a Rust dependency growing a runtime probe, or an SDK update —
   fails the build and is a REQ. Our own code reaches zero by three compiler flags in the build's
   `RUSTFLAGS`: `aes_force_soft`, `polyval_force_soft` (the first hardware build caught `aes` and
   `polyval` probing, exactly the case the gate exists for) and, since REQ-r19, `sha2_backend="soft"`
   — `sha2` 0.11 chooses its software backend by that flag and no longer by a cargo feature. A build
   without it would still compile, with the probing backend; so `rcore` refuses to compile for the
   enclave unless the flag is present and spelled exactly (`src/lib.rs`), and this gate is the second
   guard behind that one.
2. `nm enclave.so` has no symbol from `hollow-test` or `test-init` in a release build (C-R9,
   `RELEASE=1` refuses the features and asserts).
3. `cargo build --locked --release` for `rcore`; no `--allow-multiple-definition`; no TEXTREL
   (`readelf -d enclave.so | grep -c TEXTREL` == 0).
4. `sgx_sign` with `DisableDebug=1` in the config for release; on T1 the launch is debug by
   hardware necessity and `status.tier = "T1-debug"`.
   Measured 2026-11-03 on the T1 box: `make RELEASE=1` builds and passes every gate (`DisableDebug=1`,
   no test symbols); launching that enclave fails with debug=0 (`sgx_create_enclave` 0x4004
   `SGX_ERROR_SERVICE_INVALID_PRIVILEGE`: Intel's Launch Enclave issues no token for a non-whitelisted
   MRSIGNER on non-FLC hardware) and with debug=1 (0x2004 `SGX_ERROR_INVALID_ATTRIBUTE`). The build
   is the Makefile's choice; the launch mode is the platform's — FLC hardware lifts it (R5).
   The non-FLC path (an Intel-whitelisted signing key under a commercial licence, PSW ≤ 2.26) is
   closed going forward: PSW 2.28 removed the legacy Launch Enclave and whitelist management.
5. Reproducibility (C-R1-3): two builds in the pinned container compare equal on MRENCLAVE and
   every SIGSTRUCT field except `header.date` and its signature (`sgx_sign dump`), never on the
   `.so` hash.
6. **One TCS** (R11, C-R11-2): `Enclave.config.xml` says `TCSNum 1`, `TCSPolicy 1`, or the build
   fails (gate 8; CI runs the same check). `session::ensure()` draws the session id and the boot
   challenge with a plain load/store on first use and rests on the runtime admitting one ecall at a
   time; a config that admits more must first make `ensure()` a proper once-init.
7. **No text formatting and no unbounded string copy in the enclave** (gate 9, #57): `nm enclave.so` names
   no `sprintf`/`snprintf` family, no `strcpy`/`strncpy`/`stpcpy`, no `strcat`/`strncat`, no `gets`, no
   `sscanf`, in the plain, the fortified (`__…_chk`) or the wide-character form (`swprintf`, `wcscpy`,
   `wcscat`) — whoever would pull one in: our C, a crate's C (`secp256k1-sys`), the generated bridge. The
   gate first checks that the symbol table is there (`rcore_call`), so it cannot pass on a stripped file.
   Our own C in the enclave, `Enclave/Enclave.c`, is a forwarder of the one ecall and builds with `-Werror`;
   `scripts/c-surface.sh` (CI) keeps it one, and keeps the repository's C at the two files it lists.

**Arithmetic (R11, C-EXT1-1).** `enclave/rcore/Cargo.toml` is the root manifest of the enclave build
(gate 3), so its profiles govern `signer-core` compiled into the enclave as well: the SafeMath lints of
hard rule 9 (`arithmetic_side_effects`, `cast_possible_truncation`, `cast_sign_loss` as `deny`) are
enforced by clippy on both crates in CI, and `overflow-checks = true` is the runtime net — an overflow
the conversion missed panics, `panic = "abort"` turns the panic into `abort()`, the ecall dies with
`SGX_ERROR_ENCLAVE_CRASHED` (0x1006), nothing is charged, and the enclave is unusable until the daemon
reloads it (a reload comes up NOT ARMED until the REQ-r9 counter arms it). The real-SGX arms of `sgx.rs`
(`cfg(not(feature = "nosgx"))`) are the one code no linter reaches under the host target: their arithmetic
is listed by hand in the R11 impl REQ and read by the auditor, with `overflow-checks` behind them.
