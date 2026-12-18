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

## A function the tool cannot finish whole: `diffie_hellman`, checked in two parts

`elliptic_curve::ecdh::diffie_hellman` of the R19 binary got no verdict as one piece: no leak reported, and the
solver still not finished after 900 s, 4500 s and then six hours (`unknown`; the scalar multiplication's result
feeds the inversion inside `to_affine`, and the formula for the two together is beyond the solver). It is checked
in two parts instead:

- its two heavy callees each have their own verdict in the record: `ProjectivePoint::mul` `secure`, `to_affine`
  `secure*`;
- the function itself is run with those two calls replaced by stubs that fill the result with fresh secret bytes
  (`records/b4a68619/dh-composed.cfg`; `black_box` and the three `conditional_select` calls are run as they are):
  one path, no branching point, 11 of 11 control-flow checks and 208 of 208 memory-access checks pass, `secure`
  (`records/b4a68619/dh-composed.log`).

What the two-part form assumes: that the callees behave on the values this caller gives them as they do on any
values (they were checked with every byte of their inputs secret), and that a callee writes only its result buffer.
It is one hand-written script tied to this binary's addresses (0x20f80, 0x38ea0, 0x389f0), not a mode of
`ct-check.sh`; the full run's line for this function stays `unknown`.

## What a run does not say

- **Whole operations.** It checks functions one at a time. It does not follow `ChainKey::sign`, `ChainKey::derive`
  or `recovery::encrypt` from entry to return: the rejection loops and the hash calls need stubs tied to one
  binary's addresses. Such scripts are not written yet; until they are, the whole-operation claim rests on reading
  the callers, not on this tool.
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
runner's run with the same measurement). Both records are one complete run each of the script as committed
(2026-12-17 21:26Z to 2026-12-18 06:54Z, limits 900 s and 6000 s); the earlier logs, made while the script was
still changing and patched by partial reruns, are in the branch's history only.

| | `7aab5535` (deployed, R18) | `b4a68619` (R19) |
|---|---|---|
| addresses checked | 43 | 63 |
| `secure` | 43 | 50 |
| `secure*` | 0 | 9 |
| `outcome` | 0 | 2 |
| public-input by reach | 0 | 1 |
| `unknown` | 0 | 1 (`diffie_hellman`; its two-part check is above, `dh-composed.*`) |
| public-input by name (not run) | 4 | 6 |
| result line | every checked function is secure | NOT CLEAN, for the one `unknown` |
