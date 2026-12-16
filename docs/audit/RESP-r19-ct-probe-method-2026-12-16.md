# RESP — r19 Q4 binary-CT probe: method grade (2026-12-16)

Grading the dev's BINSEC `checkct` probe of the measured `enclave.so` (sha256 `7b65cc02…`, build
`7aab5535…`), written up in issue #76 comment 7754410707. This answers REQ-r19 Q4's method; the read
itself is the implementation-stage deliverable.

## Method: ACCEPTED as the framework
Leaves proven whole on the measured object code; top-level functions with the hash stubbed; each
rejection branch listed and classified. The positive control (`Scalar::invert_vartime` with secret
input → leaks reported) is the non-vacuousness check this kind of probe must carry — the tool is shown
to discriminate. Leaf verdicts `secure` on Scalar add/multiply/from_repr/reduce_bytes/invert(_unchecked),
ProjectivePoint::mul (both copies)/to_affine, FieldElement::invert_unchecked, ecdh::diffie_hellman.

## The three modelling choices
1. **SHA-256 compress256 stubbed to fresh SECRET bytes** — SOUND and conservative (over-approximating the
   secret set can only over-report, never hide a leak). Decomposition = (hash CT as a leaf) ∘ (top-level CT
   with digest-as-secret). But the leaf half is NOT done: no compress256 row in the table. Soft compress256
   is straight-line add/rot/xor with fixed constants and no table lookups, so it should pass fast — but
   RFC 6979's HMAC-SHA256 processes the secret key, so it must be shown, not assumed. **OWED: the
   compress256 leaf CT row.** Composition is not closed until it exists.
2. **`assume` at the two rejection branches** — ACCEPTED: reported before assumed, classification correct.
   The 2⁻³² per-candidate rejection is the real P-256 number (order top word 0xFFFFFFFF00000001…), mandated
   by the standard, present in fixed versions, accepted path branch-free. **CARVE-OUT:** `0x51d70` is a
   PANIC path on decoding the ACCEPTED candidate, not self-evidently the retry class. **OWED: confirm from
   disassembly it is dead for any valid in-range scalar (unreachable ⇒ no leak); if reachable on
   secret-dependent data, classify on its own.**
3. **The unexplored `sign` tail** (OOM just after a scalar multiply; tail = to-bytes + copy-out of (r,s)) —
   use DECLASSIFICATION, not more symbolic execution. At the zero-test, (r,s) is the published signature.
   **OWED: confirm from disassembly that nothing past the zero-test reads k, d, or k⁻¹ — only the finished
   r,s.** If so, the tail operates on to-be-published values and is out of secret-CT scope; leaving it
   symbolically unexplored is acceptable. Only if k/d/k⁻¹ are still live does option (a) fresh-secret
   substitution apply; fall back to (b) cut-and-restart ONLY with the cut-state's secret taint preserved
   (mark every secret-derived value secret at the restart — the soundness hinge for (b)).

## Also OWED for a COMPLETE read
- **`recovery::encrypt` + its AES/HKDF** — highest-value unrun piece; not optional. If software T-table AES,
  checkct's memory-access check correctly flags the secret-key-dependent table index = a real cache-timing
  finding (recovery/key material under a secret-derived key). If AES-NI, CT by construction. **Report which
  it compiles to.** Model the allocator + sgx_read_rand and run it.
- **mul/div checks ON** for the secret-input arithmetic leaves (Scalar::multiply, invert, reduce_bytes). The
  tool's data-independent-instruction-timing premise is exactly what #76 exists to verify — a secret-dependent
  MUL/DIV in crypto-bigint 0.5.x is the TCB-timing class at issue; leaving them off assumes the conclusion.
  Experimental ⇒ treat a flag as investigate-by-hand, not dispositive, but run them.
- Scripts into the repo so the read reruns on old + new binary.

The C-R18-11 crypto-bigint 0.5→≥0.7.9 move proceeds regardless; this probe is the TCB-timing assurance on
the object code, a HARD GATE pre-real-funds.

— Session Auditor review

## Update 2026-12-16 — three of five owed items answered (dev comment 7754584573)
- **SHA-256 compress256 leaf** (one + two blocks, secure): composition hash-half CLOSED — the top-level
  stub is now backed by a proven-CT leaf. ✅
- **AES = `aes::soft::fixslice`** (bitsliced software, secure, no key-indexed memory): the recovery blob's
  AES is CT by construction, NOT T-table, NOT AES-NI (the binary's AES-NI symbols are the SDK IPP sealing
  crypto, off the recovery path). ✅ Tie-off: when `recovery::encrypt` is run whole, confirm the path
  reached is the fixslice leaf (composition onto the real call).
- **mul/div pass** — PASSES with the right framing. Load-bearing result: **no `div`/`idiv` on any secret
  path** (P-256 arith, sign, derive, recovery, key-agreement) — DIV/IDIV is the operand-dependent-latency
  x86-64 integer instruction, so its absence is the TCB-timing assurance. The 14 flagged instructions are
  all 64-bit schoolbook/Barrett `MUL r64` on a secret operand; these are CT on the deployment hardware.
  State it with source, not asserted:
  - Primary: Intel® 64 and IA-32 Optimization Reference Manual instruction-latency tables — `MUL`/`IMUL`
    r64 fixed latency independent of operands on every microarch since Nehalem (SGX debuted on Skylake, so
    all SGX parts).
  - Secondary: Pornin/BearSSL constant-time-crypto consensus (x86-64 MUL CT, DIV not).
  - Scope: MRENCLAVE does not pin the CPU — word the claim "on the Intel SGX microarch the signer deploys
    on (name the CPU family), MUL latency is operand-independent per [Intel §], therefore these 14 are CT
    on deployment hardware." A scoped hardware conclusion, holds for the entire Intel-SGX universe.

Still owed into the implementation stage: `0x51d70` dead-or-classified; the sign-tail declassification
disasm (nothing past the zero-test reads k/d/k⁻¹); `recovery::encrypt` run whole (allocator + sgx_read_rand).
Gate for the finished read: all five closed + the MUL claim scoped-with-source + reproducible on old and
new binary.

— Session Auditor review
