# ct-check — a constant-time check of the enclave's own object code

`ct-check.sh <enclave.so> [seconds per function]` runs [BINSEC](https://binsec.github.io)'s `checkct` on the
functions of a built enclave: the binary that is measured, not a rebuild made for the purpose. For each function
every byte reachable through its arguments is declared secret, and the tool reports any conditional jump or memory
address that depends on a secret. It runs on the build host (docker, `objdump`, `python3`); the container has no
network, the binary is mounted read-only, the work runs at the lowest priority on two cores.

```bash
KEEP=records/<measurement> tools/ct-check/ct-check.sh /path/to/enclave.so 900 4500
```

The two numbers are the time limits per function: for the plain pass, and for the pass under the overflow
assumption (the constant-time modular inversion alone needs about half an hour of solver time there, its callers
more; a full run on a measurement of the 0.14 curve stack takes several hours). `KEEP` keeps what the run rests on: the list of overflow-check sites and the tool's raw output per function.
`ONLY=<regex>` repeats a subset.

## What a run says

1. **The control.** `…Invert>::invert_vartime` is variable-time by its name and its source. It must come out
   `insecure`; if it does not, the run stops, because a setup that cannot see a known leak proves nothing.
2. **Every function of the curve stack in the binary**, found by crate name (`p256`, `primeorder`, `primefield`,
   `crypto_bigint`, `elliptic_curve`, `ecdsa`, `rfc6979`, `wnaf`, `ctutils`, `cmov`), plus the SHA-256 block
   function, the software AES-256 and the software POLYVAL multiplication. A function that a later build adds is
   checked without anyone adding it to a list. Each gets one of:

| verdict | meaning |
|---|---|
| `secure` | every path explored, every jump and memory access independent of the secrets |
| `secure*` | not provable as it stands; `secure` under the one assumption below |
| `outcome` | the only secret-dependent jump is a declared validity result (below) |
| `public` | not checked: the function's name matches a pattern for code that takes public values only in this enclave (signature verification, parsing and formatting of public keys and signatures, the `*_vartime` entry points that verification alone reaches) |
| `public` by reach | checked, not secure on secret inputs, and referred to by public-input code alone (the variable-time instance of a generic function, which only the `*_vartime` entry point calls); the callers are printed |
| `insecure` | a leak, printed with its instruction |
| `unknown` | the time ran out |

The run passes only if every function is `secure`, `secure*`, `outcome` or `public`.

## The three things the script decides, and where to read them

**The assumption behind `secure*`.** This project builds with `overflow-checks = true`, and that reaches the
libraries: their `+`, `-`, `*`, `<<` carry a jump to a block that calls `panic_const_<op>_overflow`. The jump is
never taken unless the library's arithmetic is wrong, but the tool has to *prove* that, and a carry bound through a
chain of 64×64 multiplications (the Montgomery multiplication) is beyond any time limit we can give it. So a
function that is not `secure` as it stands is run a second time with, at each such jump in the binary, the
assumption "not taken". `overflow-sites.py` finds the jumps from the disassembly and prints them (address, flag
condition, kind, function); `KEEP` stores the list. What the assumption is worth: if one of those checks fired, the
enclave would abort — an event, visible, fail-closed — and not a quiet difference in timing. What it is not: a
proof that the checks never fire. A function that is `secure` without the assumption does not get it.

**The declared outcomes (`DECLASS` in the script).** `SecretKey::from_slice` and `ScalarValue::from_slice` answer
"are these 32 bytes a scalar in [1, n)" as `Ok`/`Err`, so they must branch on it once. The script accepts exactly
that jump — the one that follows the library's `subtle::black_box(flag)` call — in exactly the functions the table
names, each with its reason; any other leak in the same function still fails the run. In this enclave the two
callers on a secret (`ChainKey::derive`, the recovery blob's ephemeral key) drop a refused candidate and draw the
next one, about once in 2³² tries.

**The arguments that are not secret pointers (`ARGS` in the script).** By default every argument register points
at 512 secret bytes. A length, a count or a shift amount is public and is set to what this enclave passes (32-byte
scalars, 4 limbs, a shift below the width); for `rfc6979::bits2int` the modulus argument is the curve's group
order. Without this the tool takes a pointer's value for a length and never finishes.

The binary's read-only data is loaded from the file. Without it a constant mask is an unknown value to the tool and
an overflow check behind it looks reachable when it is not.

## Whole operations, in parts (`records/b4a68619/whole/`)

A function-by-function run says nothing about the code between the functions: the caller's own jumps, loops and
memory accesses. For the R19 binary the three operations that handle a secret, and two functions inside them, are
checked whole in a second way: the operation is run from entry to return with its heavy callees replaced by
stubs that return fresh secret bytes, each callee having its own line in the record. Everything not stubbed runs
as it is in the binary.

| operation (address) | stubbed (each has its own line in the record) | run as it is | paths | flagged jumps | memory checks |
|---|---|---|---|---|---|
| `ChainKey::derive` (0x53b80) | `sha2::compress256`, `mul_by_generator`, `to_affine` | the HKDF glue, `finalize_fixed`, `memcpy`, the scalar decoding and its comparisons, `black_box` | 3, all finished | 2: `541f0`, `5424a` | 1289 of 1289 |
| `ChainKey::sign` (0x52c80) | `sha2::compress256`, `HmacDrbg::update_v`, `Scalar::invert`, `mul_by_generator`, `to_affine`, the two `Scalar` multiplications, `Scalar` add and reduce, the two scalar-to-bytes conversions | the RFC 6979 glue (`bits2int`, `HmacDrbg::update`), `from_repr`, `conditional_select`, `ct_eq`, `ScalarValue::from_slice`, the shift, the limb decoding, the reduction of R.x written inline | 7, all finished | 5: `5322b`, `534e6`, `55c53`, `53878`, `538be` | 5230 of 5230 |
| `recovery::encrypt` (0x347f0) | `sgx_read_rand` (32 fresh secret bytes), `PublicKey::from_sec1_bytes` (a public point), `ProjectivePoint::mul`, `to_affine` (the ephemeral PUBLIC key, so public), `diffie_hellman`, `recovery::kdf`, the allocator (a bump stub) | `SecretKey::from_slice`, the AES-256 key schedule, AES-GCM whole (`aes256_encrypt`, the keystream, POLYVAL, the tag), the output's assembly | 4, all finished | 2: `20e78`, `20ece` | 13424 of 13424 |
| `recovery::kdf` (0x34230) | `sha2::compress256`, the allocator | HKDF extract and expand | 1 | 0 (`secure`) | 925 of 925 |
| `ecdh::diffie_hellman` (0x20f80) | `ProjectivePoint::mul`, `to_affine` | `black_box`, the three `conditional_select`, the reduction written inline | 1 | 0 (`secure`) | 208 of 208 |

**The flagged jumps, one by one.** Every one is a jump on whether a freshly drawn value is usable, or the
consequence of a stub; none depends on the key beyond that one bit, and none on the message.

- `derive` `541f0`, `5424a`: the HKDF output is, or is not, a valid scalar (non-zero and below the order). An
  invalid one takes the next `try`; the source says so. Once in about 2³² draws.
- `sign` `5322b`: the RFC 6979 candidate is zero or not below the order, and the generator is asked again.
  `53878`, `538be`: r or s is zero and the nonce is drawn again. `55c53`: the flag-to-result conversion inside
  `ScalarValue::from_slice` (the record's `outcome` line for that function). `534e6`: the `unwrap` of k⁻¹ — flagged
  only because the stub returns the "is some" flag as a fresh secret; in the binary the flag is 1 for every
  candidate that passed `5322b` (a non-zero k has an inverse), which is the reading recorded in the request.
- `encrypt` `20e78`, `20ece`: the flag-to-result conversion inside `SecretKey::from_slice` on the 32 random
  bytes (the record's `outcome` line): the draw is, or is not, a valid scalar, and an invalid one is drawn again.

**What this form assumes, and where it is weaker than a whole run.**
- A callee behaves on the values this caller gives it as it does on any values (each was checked with every byte
  of its inputs secret), and writes only the result buffer the stub writes. The stubs' sizes are read from the
  caller's code (32 bytes for a scalar or a hash state, 72 for an affine point, 96 for a projective one).
- **One attempt of each retry loop.** `derive` (up to 256 tries), `sign` (the RFC 6979 loop and the retries on a
  zero r or s) and `encrypt` (16 tries) are cut at the loop's back edge: the attempts run the same instructions on
  fresh values, and the tool does not finish 256 of them.
- A public input is left unconstrained and public (`nondet`): the session nonce and `cpHash` in `sign`, the
  recovery key, fingerprint and xpub in `encrypt`. The SHA-256 of the public message in `sign` comes out of the
  stub as secret, which only checks more.
- `diffie_hellman` got no verdict as one piece (no leak reported), so its line in the full run stays `unknown` and
  the two-part check above is what there is. **Why, measured on 2026-12-19: memory, not time.** Run whole, the
  tool's memory grows linearly at about 4 GiB a minute, with and without the overflow assumption, and its
  `-sse-cse` and `-sse-qmerge` options do not change that; under a 6 GiB limit both passes were killed by the
  kernel within minutes (`records/b4a68619/whole/diffie_hellman-whole-run-2026-12-19.txt`). Earlier text here and
  in `REQ-r19-impl` said "the solver did not finish in 900 s, 6000 s and then six hours": those runs printed
  `unknown` and I took that for a timeout without checking how they ended; the script prints `unknown` for a killed
  run too. **Measured again on 2026-12-28, on `c5329419` on the build box under a 16 GiB limit**
  (`records/c5329419/diffie_hellman-memory-2026-12-28/`, the container's memory sampled every 30 s): the pass with
  no assumption was killed after about five minutes and the pass under the overflow assumption after about nineteen,
  both at the limit. In the record run of `c5329419` the script was started with no memory limit on a machine with
  62 GiB and swap, and there the time limits (900 s and 6000 s) ended the two passes instead, which is why that log
  says "the time limit"; how much memory they took was not measured. So: no verdict in 100 minutes without a limit,
  and none within 16 GiB. Whether more of both would give one is not known. On a shared machine set `MEMORY`.
- These are hand-written scripts tied to this binary's addresses, not a mode of `ct-check.sh`. Rerun one with:
  `binsec -sse -sse-depth 50000000 -smt-timeout 20 -checkct -checkct-features control-flow,memory-access
  -checkct-leak-info instr -sse-script <name>.cfg enclave.so` in the pinned image. The `.log` beside each script
  is that command's result lines.
- Two forms of loop bound did not work in this tool version and are not used: a cut conditioned on a counter kept
  in memory by a stub, and a computed jump out of a stub. `sign.cfg` bounds its inner loop by `cut at 0x530e0 if
  al = 0`: `al` is zero there only on the back edge.

## Multiplications on secret operands (`records/b4a68619/mul/`)

The same script, the same binary, with `FEATURES=control-flow,memory-access,multiplication` (limits 300 s and
300 s; 2026-12-18 07:58Z to 09:55Z). The tool then flags every multiply instruction with a secret-dependent
operand, so this run is a list and not a verdict: its `insecure` lines mean "multiplies a secret", which the curve
arithmetic must. It is the input to the question of data-dependent multiply timing on the processor (the request's
§5.5), which no run of this tool answers.

`mul-sites.txt` maps the 75 flagged instructions (203 reports) to their functions in the disassembly
(`mul-sites.py`): ten leaf functions.

| function | flagged | multiply instructions in the function |
|---|---|---|
| `polyval::backend::soft::U64x2::mul` (0x3a310) | 8 | 96 |
| `FieldElement::from_repr` (0x59c90) | 7 | 7 |
| `widening_mul_fixed` (0x5c450) | 7 | 7 |
| `mul_montgomery_form` (0x5c610) | 8 | 9 |
| `square_montgomery_form` (0x5c960) | 8 | 18 |
| `SignedInt::lincomb_int` (0x5cf80) | 8 | 8 |
| `field_impl::montgomery_reduce` (0x5e780) | 5 | 5 |
| `scalar_impl::barrett_reduce` (0x5ed70) | 8 | 32 |
| `FieldElement::retrieve` (0x60480) | 8 | 10 |
| `invert_mod_u64` (0x61100) | 8 | 8 |

Every other `insecure` line of that log is a caller that reaches one of these. What the list is not: complete per
function. In four functions the tool flagged fewer instructions than the function has (8 of 96 in POLYVAL's
multiply, 8 of 32 in the Barrett reduction), and we have not established why (a limit of the tool on reports per
run, operands it resolved as public, or code it did not reach in the time). Read it as "at least these". With this
feature on, the lines `by reach` also differ from the record run's, since a multiply makes a function `insecure`;
the record run above is the one to read for control flow and memory access.

## What a run does not say

- **Whole operations as one piece.** `ct-check.sh` checks functions one at a time. `ChainKey::sign`,
  `ChainKey::derive` and `recovery::encrypt` are followed from entry to return only in the stubbed form of the
  section above, with its assumptions; for the binary `7aab5535` (retired 2026-12-27) no such scripts exist.
- **Instructions whose time depends on their operands.** A jump-free, table-free function can still use `div`, or
  `mul` on a processor outside Intel's list of data-operand-independent timing. The tool does not list such
  instructions yet.
- **Speculation.** A never-taken overflow jump can still be mispredicted; the enclave's build mitigates
  load-value injection (`lfence` after loads, the thunks seen in the disassembly), and that is all it claims.
- **The model's inputs.** "Every byte secret" includes inputs no caller can produce (a field element above the
  modulus); a function is checked on more than it will ever see through its pointers. It is checked on LESS wherever an
  argument is a value and is not declared (next point).

- **Arguments that are secret values.** The model hands a function six pointers to secret bytes. A secret passed
  by value in a register (a selection flag, a table index, a 128-bit pair) is secret only if the script's `ARGS`
  table declares it, from the signature and the function's first instructions; five are declared today.

## Records

`records/<first 8 hex digits of MRENCLAVE>/` holds, per measured binary: `ct-check.log` (the run), `overflow-sites.txt`,
`raw.txt` (the tool's output and the script per function), and `BUILD` (the full MRENCLAVE, the commit and the
runner's run with the same measurement). The node ran `c5329419` (R19 and R20) from 2026-12-27 to 2027-01-01. Since 2027-01-01 it runs `21c11dca` (the fix round of 2026-12-30 on top of R19 and R20), and no record was made for that binary: the records remain those of `c5329419` and earlier. What was checked for it is the lock files alone: `git diff 29113da 68017c3 -- core/Cargo.lock enclave/rcore/Cargo.lock` is empty, so every dependency is at the same version in the two commits; the object code of `21c11dca` was not run through the script and not compared with `c5329419`'s. The record of `c5329419` is one complete run of the same script
(2026-12-27 19:48Z to 2026-12-28 05:04Z), function by function only: the whole-operation scripts and the multiplication
pass below are tied to `b4a68619`'s addresses and were not repeated on it. What ties the two builds instead is `compare-builds.py` (this directory): it compares the instructions of the checked crates' functions, and of any function named after them, between two `enclave.so`, with addresses normalised; its output for the two builds is `records/c5329419/compare-builds.txt`, the command in `BUILD`. The two earlier records are one complete run each of the script as committed
(2026-12-17 21:26Z to 2026-12-18 06:54Z, limits 900 s and 6000 s); the earlier logs, made while the script was
still changing and patched by partial reruns, are in the branch's history only.

| | `7aab5535` (R18, on the node until 2026-12-27) | `b4a68619` (R19, never on the node) | `c5329419` (R19 and R20, on the node 2026-12-27 → 2027-01-01) |
|---|---|---|---|
| addresses checked | 43 | 63 | 63 |
| `secure` | 43 | 50 | 50 |
| `secure*` | 0 | 9 | 9 |
| `outcome` | 0 | 2 | 2 |
| public-input by reach | 0 | 1 | 1 |
| `unknown` | 0 | 1 (`diffie_hellman`; its two-part check is `whole/diffie_hellman.*`) | 1 (`diffie_hellman`; no two-part check on this binary) |
| public-input by name (not run) | 4 | 6 | 6 |
| result line | every checked function is secure | NOT CLEAN, for the one `unknown` | NOT CLEAN, for the one `unknown` |
