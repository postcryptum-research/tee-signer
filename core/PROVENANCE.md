# core/PROVENANCE.md — every crate inside the enclave TCB

One line per crate that reaches the enclave through `signer-core` and the shell (first measured with
`cargo tree -e normal --no-default-features`, 2026-11-03; the curve and hash stack re-measured 2026-12-16, REQ-r19). Changing a line is a REQ
(`CLAUDE.md` rule 6, `CONDITIONS.md` C-R10b). Direct dependencies are exact (`=`) in `Cargo.toml`;
`Cargo.lock` is committed; builds are `--locked`.

## Direct

| Crate | Version | Source | Why it is in the TCB | Features (enclave build) |
|---|---|---|---|---|
| `bitcoin` | =0.32.102 | crates.io (rust-bitcoin) | PSBT (BIP174) parse, transaction model, BIP32 derivation, BIP143 sighash, script types | none (`default-features = false`) |
| `secp256k1` | =0.29.1 | crates.io (rust-bitcoin) | ECDSA signing (RFC6979, low-s), pubkey derivation, receipt signatures | `alloc`, `lowmemory`; context randomization wired in R2 (C-R10c) |
| `sha2` | =0.11.3 | crates.io (RustCrypto) | SHA-256 for canonical hashes and domain-separated digests | none; the software backend is the compiler flag `--cfg sha2_backend="soft"` (0.11 has no `force-soft` feature) — `rcore` refuses the enclave build without it, and the build asserts no `cpuid` (C-R10a) |
| `p256` | =0.14.0 | crates.io (RustCrypto) | verify owner / recovery / witness P-256 ECDSA signatures; sign with K, the chain index's key (R18); the recovery blob's ECDH (the shell, `ecdh`) | `ecdsa`, `arithmetic` |
| `crypto-bigint` | =0.7.12 | crates.io (RustCrypto) | the big-integer arithmetic under every P-256 scalar and field element. Not used by name: pinned exactly because it is where RUSTSEC-2026-0387 was (0.5.5), so its version is a line someone read, not a range resolved (REQ-r19 A, C-R18-11) | none |
| `hmac`, `hkdf`, `pbkdf2` | =0.13.0 each | crates.io (RustCrypto) | BIP39 seed (PBKDF2-HMAC-SHA512); K and the recovery blob's key (HKDF-SHA256) | `pbkdf2`: `hmac` |
| `zeroize` | =1.9.1 | crates.io (RustCrypto) | erase derived child keys after signing and the mnemonic's bit buffer (R17; in the closure before R17 through `p256`, named directly since) | `alloc` |

## Transitive (as locked)

The curve and hash stack as of REQ-r19 (2026-12-16): every crate of it that is compiled into the enclave, with the
hash the lock file holds for it (`enclave/rcore/Cargo.lock`; measured with `cargo tree --locked -e normal --target
x86_64-unknown-linux-gnu` in `enclave/rcore`, no features). **new** marks a crate that was not in the enclave before.

| Crate | Version | sha256 in the lock | Pulled by | Role |
|---|---|---|---|---|
| `p256` | 0.14.0 | `d2c9239b2dbc807adbbe147e8cf72ea7450c3a0aabe62cb8e75ff4ec22e1f72a` | direct | see above |
| `crypto-bigint` | 0.7.12 | `c20ddcb723ddbfd26159cd407e040dcfd3b07b1021a0d9548a8a63d3bdd47ddd` | direct | see above |
| `sha2` | 0.11.3 | `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` | direct | see above |
| `hmac` | 0.13.0 | `6303bc9732ae41b04cb554b844a762b4115a61bfaa81e3e83050991eeb56863f` | direct | see above |
| `hkdf` | 0.13.0 | `4aaa26c720c68b866f2c96ef5c1264b3e6f473fe5d4ce61cd44bbe913e553018` | direct | see above |
| `pbkdf2` | 0.13.0 | `112d82ceb8c5bf524d9af484d4e4970c9fd5a0cc15ba14ad93dccd28873b0629` | direct | see above |
| `ecdsa` | 0.17.1 | `b31635845eb6b8be1cc614f7362b617641f5cac177e88da15cc759461c832d53` | p256 | ECDSA sign (K, RFC 6979) and verify |
| `elliptic-curve` | 0.14.3 | `900f37e7e18d74a2347389af6cd69e3a30d5cc9e697f40004865679aa75e9c7c` | p256 / ecdsa | curve traits, scalars, ECDH |
| `primeorder` | 0.14.0 | `5c9f42978c78a00e3d68f69fc03e57a234debae69da4020a4fb588fcdcd07b06` | p256 | point arithmetic for prime-order curves (complete formulas) |
| `primefield` | 0.14.0 | `c555a6e4eb7d4e158fcb028c835c3b8642206ddc279b5c6b202ef9a8bdb592f4` | p256 / primeorder | **new.** field-element types over `crypto-bigint`; `forbid(unsafe_code)` |
| `wnaf` | 0.14.1 | `795ca18b3fdb5e62bf982199278341ddcf7ebf7d32e25e212ad05d496e95f6fa` | primeorder | **new.** variable-time scalar multiplication (wNAF), `forbid(unsafe_code)`. Called from the `*_vartime` entry points only; in this tree that is ECDSA **verification** (`ecdsa::hazmat::verify_prehashed`), whose inputs are public. Signing and ECDH use the constant-time multiplication — held by the object-code check of the build (REQ-r19 A3) |
| `rfc6979` | 0.6.0 | `b4a459cddafb3fe76b31fd8f1108007566c40301feb64dc7b54656eb7388172b` | ecdsa | deterministic nonces for K's signatures |
| `ff` | 0.14.0 | `a1f686ab92a9fb0eaf188f6c6c87b89490baa6fdb0db4544ba4dc47f7942489f` | elliptic-curve | field traits |
| `group` | 0.14.0 | `7fd1a1c7a5206c5b7a3f5a0d7ccd3ff85d0c8f5133d62a02680255b0004af5f4` | elliptic-curve | group traits |
| `sec1` | 0.8.1 | `d56d437c2f19203ce5f7122e507831de96f3d2d4d3be5af44a0b0a09d8a80e4d` | elliptic-curve | SEC1 point encoding and parsing |
| `der` | 0.8.3 | `6a996a108feb8b427a6e12fcf6af4aa83409b79d72c15337d7741368131ee004` | sec1 / ecdsa | DER types (lengths, OIDs); no signature is DER-encoded in the enclave |
| `const-oid` | 0.10.3 | `be95d4a884358a21a199689323c29e9256b4a1b315e22f183d155422041d3a9a` | der / digest | object identifiers as constants |
| `base16ct` | 1.0.0 | `fd307490d624467aa6f74b0eabb77633d1f758a7b25f12bceb0b22e08d9726f6` | elliptic-curve | constant-time hex |
| `signature` | 3.0.0 | `28d567dcbaf0049cb8ac2608a76cd95ff9e4412e1899d389ee400918ca7537f5` | ecdsa | the signer and verifier traits |
| `digest` | 0.11.3 | `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2` | sha2 / hmac / ecdsa | hash traits — the one generation in the enclave |
| `block-buffer` | 0.12.2 | `b0f73270c90b44a606fe795a9343b4dcdde2ba004e100a2657480afc6c70dfd7` | digest | block buffering for SHA-2 |
| `crypto-common` | 0.2.2 | `ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453` | digest / elliptic-curve | common traits (new generation); 0.1.7 stays beside it for `aes-gcm` |
| `hybrid-array` | 0.4.16 | `bddab54b28b8a2c2c8b5c976a5a325b3f166910cf5b0f64f0a415e9317072a89` | digest / crypto-bigint / sec1 | **new.** fixed-size arrays of the new trait generation (what `generic-array` is to `aes-gcm`); contains `unsafe` (array casts) |
| `ctutils` | 0.4.9 | `46e5308b8efe0682b61acf9a49226e64aadfad52dfe9d6e21566550b0bc3ae13` | crypto-bigint / digest / sec1 | **new.** constant-time selection and equality (beside `subtle`) |
| `cmov` | 0.5.4 | `0c9ea0ac24bc397ab3c98583a3c9ba74fa56b09a4449bbe172b9b1ddb016027a` | ctutils | **new.** conditional move that the compiler may not turn into a branch — **inline x86 assembly** (`src/backends/x86.rs`: `cmovz`/`cmovnz`); the one new assembly in the TCB, read for the IMPL review |
| `cpubits` | 0.1.1 | `15b85f9c39137c3a891689859392b1bd49812121d0d61c9caf00d46ed5ce06ae` | crypto-bigint | **new.** compile-time choice of the word size (`macro_rules!`, no code at run time) |
| `num-traits` | 0.2.19 | `071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841` | crypto-bigint | **new.** numeric traits; `autocfg` is its build script's helper and is not linked |
| `rand_core` | 0.10.1 | `63b8176103e19a2643978565ca18b50549f6101881c443590420e4dc998a3c69` | elliptic-curve / signature / crypto-bigint | random-source traits only; no `getrandom` — the enclave's randomness is the SDK's `sgx_read_rand` |
| `cpufeatures` | 0.3.2 | `792875f53bfca91efff5671af88fdc4e2522c9f2252002f23045316c3aaaba4f` | sha2 | run-time CPU detection — **inert** under `sha2_backend="soft"`: its `cpuid` path must not be linked, and gate 1 of the build is the proof. `cpufeatures` 0.2.17 stays beside it for `aes` and `polyval`, inert under their `force_soft` flags |

Unchanged by REQ-r19:

| Crate | Version | Pulled by | Role |
|---|---|---|---|
| `secp256k1-sys` | 0.10.1 | secp256k1 | libsecp256k1 C sources, built by `cc` with `USE_EXTERNAL_DEFAULT_CALLBACKS`, `-Dprintf(...)=`, `lowmemory` tables |
| `bitcoin_hashes` | 0.14.101 | bitcoin | SHA256d, HASH160, tagged hashes |
| `bitcoin-io`, `bitcoin-units`, `base58ck`, `bech32`, `hex-conservative`, `hex_lit` | as locked | bitcoin | encoding helpers |
| `aes-gcm` 0.10.3 with `aes`, `aead`, `cipher`, `ctr`, `ghash`, `polyval`, `universal-hash`, `inout`, `opaque-debug`, `generic-array`, `crypto-common` 0.1.7, `cpufeatures` 0.2.17 | as locked | the shell (recovery blob) | AES-256-GCM on the earlier trait generation; software AES and POLYVAL by `aes_force_soft` / `polyval_force_soft`. Not a hash crate and not on the curve path: left where it is by REQ-r19 |
| `subtle`, `typenum`, `zeroize` | as locked | several | constant-time primitives, type-level numbers, erasure |
| `cfg-if`, `arrayvec` | as locked | misc | build-time cfg, fixed-capacity vectors |

Left the enclave with REQ-r19: `crypto-bigint` 0.5.5, `digest` 0.10, `block-buffer` 0.10 (and the earlier
generation of every crate in the first table).

Not in the enclave: `hex`, `serde`, `serde_json` (dev-dependencies), anything behind `std` or
`hollow-test`. **R2 additions (each a REQ line):** `hmac` + `pbkdf2` (BIP39), `hkdf` + `aes-gcm`
(recovery blob).

## Cost note (RESP-r1 D-11, C-R1-1)

Trusted-descriptor matching (`wallet::matches_trusted`) derives up to `branches × gap` child keys
per output that is neither own nor an exact-address match — the dominant per-transaction EC cost
(≤ `branches × gap × candidates` scalar multiplications; `gap ≤ 1000`). Own-output and own-input
classification cost one derivation per hinted path. R2 measures this on T1 hardware and sizes
`maxOutputs × gap` to the enclave's time and heap budget.
