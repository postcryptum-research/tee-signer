# REQ-r19 — the curve stack off `crypto-bigint` 0.5, and a quote that covers the whole card — design — 2026-12-15

**To the auditor. Design only: no line of `core/` or `enclave/` is written before a DESIGN-PASS.** One measurement
carries both parts, because each of them is a new measurement and a new wallet anyway.

- **Part A** discharges C-R18-11 (`docs/audit/CONDITIONS.md`): RUSTSEC-2026-0387, `crypto-bigint` 0.5.5 in the enclave
  through `p256` 0.13 (issue #76). A hard gate before real funds.
- **Part B** is the enclave's part of issue #78 with the two conditions of `RESP-78-attest-chain-card-2026-12-15.md` §3:
  `REPORT` reproduces the card of `INIT`, and a test on the `nosgx` build holds the two cards equal for both kinds of
  wallet.

What is established below was read in the code at `main` (`880f8a0` and later; `core/` and `enclave/` are as at
`fcdd5be`), in the measured binary (`enclave.so` sha256 `7b65cc0257f904fc4d82007eefc5bdbbf387147d22672d726800a6904aa41414`,
the build of `7aab5535…`), and in a scratch copy of `core/` on the build box. Probes are marked as probes; nothing
of them is in the tree.

## A. The curve stack

### A1. The advisory, from its own page

RUSTSEC-2026-0387 (issued 2026-10-23, last modified 2026-12-04): "Several operations intended to be constant-time
could execute secret-dependent branches, depending on the compiler and target CPU. These include subtraction, zero
counting, division, and Montgomery multiplication." Also `UintRef` equality and `BoxedMontyForm::invert`. The
resolution: "Upgrade to v0.7.9 or later. The fix first shipped in v0.7.6 … v0.7.6-v0.7.8 were later yanked for an
unrelated breaking change." So the floor is **0.7.9**, not 0.7.6. No 0.5.x carries the fix.

### A2. Which secrets pass through it in the enclave

Two P-256 secrets exist inside the enclave, and one use of the curve that holds no secret (the Bitcoin keys and
the identity key are secp256k1, in libsecp256k1, and are not concerned):

| Secret | Where | What it does | If it leaked |
|---|---|---|---|
| the ephemeral scalar of the recovery blob | `enclave/rcore/src/recovery.rs`, `encrypt`, once at `INIT` | one key agreement with the owner's recovery key; the shared secret encrypts the **seed** | the blob, which the host keeps, decrypts to the seed. **The worst of the three**, and it is a single run |
| the chain key K | `core/src/tpm_chain.rs`, `ChainKey::derive` (from the seed, HKDF) and `ChainKey::sign` (one ECDSA per seal) | authorises each extend of the chain index | root can extend the index himself: the wallet falls back to the counter-only tier, i.e. issue #63 returns for it. No key of the wallet is exposed |
| (verification only) the owner's key in `core/src/update.rs` | `verify_p256` | public data | nothing |

In `p256` 0.13.2 the scalar type is `crypto-bigint`'s `U256`: its addition and subtraction are `add_mod`/`sub_mod`,
its multiplication is `mul_wide` followed by `p256`'s own Barrett reduction, its inversion an exponentiation over
that multiplication. A secret key is decoded through `elliptic-curve`'s `ScalarPrimitive`, whose range check is a
constant-time comparison of `crypto-bigint`. The field arithmetic under the point multiplication is `p256`'s own
(the co-author's read on #76, which I repeated).

So the answer to "do secret scalars reach the affected operations" is **yes, in the source**: subtraction is on the
path of all three uses (the range check at decoding, the modular reduction inside `add_mod`), for the ephemeral
scalar as well as for K. Montgomery multiplication and division are not on any of these paths.

### A3. What the measured binary does (a first read, not the whole of it)

The advisory's condition is "depending on the compiler and target CPU", so the question is what `rustc` 1.92.0 made
of it for our target. Read from the disassembly of the measured `enclave.so`:

| Function in the binary | Instructions | Conditional jumps | What they test |
|---|---|---|---|
| `<Scalar as Add>::add` (`add_mod` inlined) | 74 | 0 | — |
| `<Scalar as Reduce<U256>>::reduce_bytes` | 86 | 0 | — |
| `<Scalar as PrimeField>::from_repr` | 57 | 0 | — |
| `Scalar::multiply` (`mul_wide` inlined) | 284 | 4 | the loop index against the constants 3, 5 and 7; no operand |
| `scalar_impl::q1_times_mu_shift_five` | 199 | 0 | — |
| `<Scalar as ConditionallySelectable>::conditional_select` | 33 | 0 | — |
| `Scalar::invert_unchecked` | 153 | 7 | **not read yet** (an exponentiation by a fixed public exponent is expected) |
| `elliptic_curve::ecdh::diffie_hellman` | 94 | 0 | — |
| `ProjectivePoint::mul` | 336 | 4 | **not read yet** |
| `signer_core::tpm_chain::ChainKey::sign` | 1214 | 32 | **not read yet**: the ECDSA body with much inlined into it |
| `signer_core::tpm_chain::ChainKey::derive` | 568 | 12 | **not read yet** |
| `rcore::recovery::encrypt` | 561 | 19 | **not read yet** |

**What this shows and what it does not.** In the functions read to the end, the compiler emitted no branch on an
operand: the reductions are done with masks. That is evidence for these functions in this binary and nothing wider.
The five rows marked "not read yet" hold the inlined decoding of the secrets and the signing itself, and they are
the ones that matter. A count of conditional jumps is also not a proof: a secret-dependent memory access or a
variable-time instruction would not show in it.

**I do not propose to argue the finding away.** The enclave's adversary is root on the host, who can single-step an
enclave and measure each step; "practical exploitability depends on … an attacker's ability to observe the side
channel", and ours can observe more than a network attacker. The upgrade is done whatever the read shows.

**The exploitability read, as a deliverable of this REQ's implementation stage** (so that the record says what the
deployed `7aab5535…` was exposed to, not only that it was replaced):
1. Every function of the measured binary that a P-256 secret enters, listed from the call graph (the five rows above
   and whatever they call), each conditional jump classified by what sets its flags: a loop bound, public data, or a
   value derived from a secret.
2. The same read of the new build's binary.
3. A dynamic check on the `nosgx` build: the three operations run under a constant-time checker on fixed against
   random secrets (question Q4 on which tool).
4. The result is written into the RESP's evidence and into `docs/THREAT-MODEL.md` as a row for the builds up to
   `7aab5535…`, labeled with what was and was not established.

### A4. The move

The fixed line comes only with the next generation of the RustCrypto curve crates. Current versions (crates.io,
2026-12-15): `p256` 0.14.0, `ecdsa` 0.17.1 (0.17.0 is yanked), `elliptic-curve` 0.14.3, `primeorder` 0.14.0,
`crypto-bigint` 0.7.12, `rfc6979` 0.6.0.

**Probe (a scratch copy of `core/` on the build box, `p256 = "=0.14.0"`, nothing else changed):**
- the resolver takes `ecdsa` 0.17.1, `elliptic-curve` 0.14.3, `primeorder` 0.14.0, `crypto-bigint` 0.7.12;
- `cargo check --no-default-features` stops on **one** error: `to_encoded_point` on a `VerifyingKey`
  (`core/src/tpm_chain.rs:71`). The API surface we use is small: `SigningKey::from_slice`, `sign_prehash`,
  `VerifyingKey::from_sec1_bytes`, `verify_prehash`, `Signature::from_slice`, and in `recovery.rs`
  `SecretKey::from_slice`, `PublicKey::from_sec1_bytes`, `ecdh::diffie_hellman`, `to_encoded_point`;
- **the closure grows by a second generation of the hash crates.** The new stack brings `digest` 0.11, `sha2`
  0.11.3 and `hmac` 0.13.0 (through `rfc6979`), next to our pinned `sha2` 0.10.9, `hmac` 0.12.1, `hkdf` 0.12.4,
  `pbkdf2` 0.12.2, which stay on `digest` 0.10. New crates that enter the enclave: `ctutils`, `hybrid-array`,
  `wnaf`, `rand_core` 0.10, `cpufeatures` 0.3, `block-buffer` 0.12, `spki` 0.8.

**Proposed:**
1. `p256 = "=0.14.0"`, with `crypto-bigint` pinned by name in both manifests at the then-current 0.7.x (≥ 0.7.9), the
   way `zeroize` is named for R17 — so that the floor is a line of ours and not the resolver's choice.
2. **One generation of the hash crates in the enclave, not two** (Q1): move `sha2`, `hmac`, `hkdf` and `pbkdf2` to
   the `digest` 0.11 generation in the same step. Two SHA-256 implementations in one enclave is twice the code under
   the `CPUID` gate and two places for a `force-soft` mistake. This rests on a probe not yet made: that `sha2` 0.11
   has an equivalent of `force-soft` (no runtime CPU detection; gate 1 of the build pins the set of `CPUID` sites
   and would catch a new one). If it has none, the fallback is two generations with the new `sha2` configured so
   that gate 1 still passes, and I say so in the implementation REQ before writing it.
3. Every crate that enters the enclave's closure is listed in the implementation REQ with its version, its hash in
   the lock file and what it is for (hard rule 6). The list above is the probe's, to be redone on the final tree.
4. **What must not change:** the bytes. The chain key's derivation (HKDF label, the retry counter), the DER/compact
   form of its signatures, the TPM Names and command hashes, the recovery blob's format. Held by the existing
   vectors — the `tpm_chain` vectors checked against a physical TPM's values, the recovery blob round trip with a
   blob made by the old build — plus one new one: a signature of the old build verifies under the new and the
   reverse (RFC 6979 makes them equal byte for byte; the test asserts that).
5. The host side follows in the same pull request where it shares the crates (`signerd` and `owner-cli` use
   `signer-core`); `scripts/advisories-accepted.tsv` loses its six `crypto-bigint` lines, and the advisory check
   fails if one is left (PR #81).

## B. A quote that covers the whole card

### B1. The defect

`INIT` builds the identity card with `chain_birth = (K's public key, the chain's birth value)` and signs it
(`enclave/rcore/src/ops.rs`, the card of `init`). `REPORT` builds the card again from the sealed envelope with
`chain_birth: None` and hashes that into `report_data`. For a wallet born with a chain the quote therefore covers
every field of the card but the last. The owner's tool closes the gap through the identity signature (PR #79,
PASS as an interim); the enclave should not need the detour.

**Why it happened structurally:** the card is assembled in two places from the same envelope, field by field. A
field added in one place was not added in the other, and nothing compared the results.

### B2. The fix

1. **One function builds the card**, from the envelope and nothing else, and both `INIT` and `REPORT` call it. No
   second literal of `IdentityCard` remains in `ops.rs` (a test greps for it, as the single call site of the
   birth authorisation is held today).
2. **The envelope keeps the chain's birth value.** K's public key is derived from the seed on demand, as today. The
   birth value is known only at `INIT` (it is SHA-256(0³² ‖ r₀) for the r₀ drawn there); the keys-only blob holds it
   as its expectation, and the lineage loses it at the first seal. So the envelope gets one field,
   `chain_birth_value: Option<[u8; 32]>`, set at `INIT` and never written again. **Envelope version 4 → 5**: not
   state-compatible, which costs nothing here because the measurement changes anyway.
3. `REPORT` on a wallet with a chain and no birth value in its envelope cannot occur after the version change; the
   code refuses it (`ENCODING`) instead of falling back to `None` — a card that silently lacks a field is the defect.
4. The card format (v4 domain) does not change: the same bytes as `INIT` signs today.

### B3. The tests that would have caught it

- **`nosgx`, for each kind of wallet** (born with a chain; born bound to the counter alone; born without a TPM):
  the card returned by `INIT` is byte-equal to the card returned by `REPORT` on the keys-only blob, and again on
  the installed state after a seal and after ten. `report_data` equals SHA-256(domain ‖ nonce ‖ that card).
- **The rule behind it, stated for the implementation REQ:** an operation that only an SGX build can run end to end
  (a report needs the hardware) has its pure part tested on `nosgx`, including equality with whatever another
  operation claims about the same object. I will list the operations this applies to (`REPORT`, the status
  attestation, the sealing key derivation) and what each is compared with.
- The fuzz model's wallet gets the same invariant at the end of a run (it rides with the chain model of issue #68).

### B4. The owner's tool

Once a build's `REPORT` returns the full card, byte equality is the only accepted form for it. The relaxed branch
of PR #79 is then **limited to the measurement `7aab5535…`**, by value, and removed when no wallet of that
measurement is left (the co-author's point on #79). That is `owner/`, not the enclave; it lands with the
implementation.

## C. Deployment (for the record; nothing is asked now)

A new measurement, the owner's ceremony, a new wallet on the next free chain handle `0x01800202`. The index
`0x01800201` of today's wallet stays in the vTPM, identified by the kept record, unless issue #75 (a chain-only
`tpm-teardown`) lands first and the owner chooses to remove it. The independent measurement is the
`enclave-measure` workflow on the commit of the build.

## D. Questions

- **Q1.** One generation of the hash crates in the enclave (move `sha2`/`hmac`/`hkdf`/`pbkdf2` with the curve
  stack), or the smallest change (two generations)? My lean is one, conditional on the `force-soft` probe.
- **Q2.** `crypto-bigint` named in the manifests with an exact pin (as every other crate of the enclave), accepting
  that a later advisory means a new measurement — agreed?
- **Q3.** The birth value as a new envelope field (B2), against the alternative of dropping `chain_birth` from the
  card and proving the birth another way. I prefer the field: the card stays what `INIT` signs and what the owner
  recorded, and no record format moves.
- **Q4.** The dynamic constant-time check of A3: is a statistical test on the `nosgx` build (fixed against random
  secrets) enough for the record, or do you want a binary-level checker on the enclave's own object code? The
  crate's own fix adds BINSEC-based checks upstream; I can run the same class of tool on our three functions if
  you ask for it.
- **Q5.** Is the severity order of A2 (the recovery blob's ephemeral scalar first, K second) the one you hold? It
  decides what the exploitability read looks at first and how the row in `THREAT-MODEL.md` is worded.
- **Q6.** Anything of R19 you would rather split into a second measurement. My view: no — one ceremony, one wallet.

## E. Addendum, 2026-12-15, after the DESIGN-PASS (the probe Q1 waited on; the co-author's review of the request)

Nothing in A or B changes; these are facts for the implementation REQ.

- **`sha2` 0.11 has no `force-soft` feature.** Read in the crate's source (0.11.3) by the co-author and by me
  independently: its features are `alloc`, `oid` and `zeroize`, `cpufeatures` 0.3 is a non-optional dependency, and
  the software backend is selected by a compiler flag, `--cfg sha2_backend="soft"` (`src/sha256.rs`; the crate's
  README). With the flag set, the run-time detection is not compiled.
- **So the single generation of Q1 is possible, and the switch moves from the manifest into the build recipe**
  (the enclave's `RUSTFLAGS`, in `enclave/Makefile` or the Dockerfile): it is part of what the auditor reads as the
  recipe, and it shows in neither `Cargo.toml` nor the lock file.
- **A build without the flag still compiles**, with the detecting backend, and today only gate 1 (the `CPUID`
  sites) would stop it. A second guard, from the co-author: the flag reaches every crate, so `rcore` carries
  `#[cfg(not(sha2_backend = "soft"))] compile_error!(…)` for the enclave build, with the cfg declared under
  `[lints.rust] unexpected_cfgs`. Both guards go into the implementation.
- **Crates the list of A4 did not name:** `crypto-bigint` 0.7.12 depends on `cpubits`, `ctutils` and `num-traits`,
  and `ctutils` 0.4 brings `cmov`, which is inline assembly on x86. None of them is in `enclave/rcore/Cargo.lock`
  today. They are part of the list redone on the final tree, `cmov`'s assembly read as such.
- **For Q2:** `rfc6979` 0.6.0 asks for `crypto-bigint` `^0.7.5`, a range that contains the yanked 0.7.6 to 0.7.8.
  The exact pin by name is what holds the 0.7.9 floor.

