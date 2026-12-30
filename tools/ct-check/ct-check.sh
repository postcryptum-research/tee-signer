#!/usr/bin/env bash
# Constant-time check of the enclave's OWN object code (REQ-r19 A3; the method the auditor accepted in
# docs/audit/RESP-r19-ct-probe-method-2026-12-16.md). Runs BINSEC's checkct on functions of a built enclave.so:
# every byte reachable through the arguments is secret, and the tool reports a secret-dependent branch or memory
# address. It reads the binary that is measured, not a rebuild for the purpose.
#
#   tools/ct-check/ct-check.sh <enclave.so> [seconds per function, default 600] [seconds for the second pass]
#   MRENCLAVE=<64 hex> COMMIT=<the commit that was built> in the environment are printed into the log's header:
#   the script cannot read either from enclave.so, and a record without them cannot be tied to a build.
#
# The second pass (the one under the overflow assumption, see `secure*` below) may need far longer than the first:
# the constant-time modular inversion takes about half an hour of solver time, and whatever calls it takes more.
#
# Run it on the build host. It needs docker and the pinned image below; the container has no network, the binary is
# mounted read-only, the work runs at the lowest priority on two cores.
#
# What it does, in order:
#   1. the CONTROL: a function that is variable-time by its name and its source (`…invert_vartime`) must be
#      reported insecure. A setup that cannot see that leak proves nothing about the others, so the run stops.
#   2. EVERY function of the curve stack that the binary contains (found by crate name, not by a list of
#      functions), except those the PUBLIC patterns name: signature verification, parsing and formatting of public
#      values, and the `*_vartime` entry points that only verification reaches. Plus the hash, cipher and
#      authenticator leaves. `secure` = every explored path finished and every check passed. `insecure` = a leak,
#      printed with its instruction. `unknown` = the time ran out. A function that a later build adds is checked
#      without anyone adding it to a list; the run fails unless every one of them is secure or `secure*`.
#      `secure*` = not secure as it stands, and secure under ONE named assumption: the compiler's own arithmetic
#      overflow checks do not fire (overflow-sites.py lists them; the list is printed into the record with -v via
#      KEEP). The tool cannot prove a carry bound through a chain of 64x64 multiplications in any time we can
#      give it; if such a check did fire, the enclave would abort, which is an event and not a quiet leak.
#      `outcome` = the only secret-dependent jump is the library's conversion of a validity flag into Ok/Err, in a
#      function the DECLASS table names with the reason that outcome is not a secret here.
#
# What it does NOT do: follow `ChainKey::sign`, `ChainKey::derive` or `recovery::encrypt` from entry to return (the
# hash calls and the rejection loops need stubs tied to one binary's addresses — such scripts are not written yet),
# and it says nothing about instructions whose time depends on their
# operands (`div`; `mul` on processors outside Intel's data-operand-independent list) — README.md has both.
set -euo pipefail
IMAGE=binsec/binsec@sha256:2a51e455f055874d71cbf030a778e8be19455876bcd57c1845c163fed6fc482f
SO=$(readlink -f "${1:?usage: ct-check.sh <enclave.so> [seconds per function]}")
FEATURES=${FEATURES:-control-flow,memory-access}   # add multiplication,dividend,divisor for the experimental operand checks
T=${2:-600}; T2=${3:-$T}
# MEMORY=<docker size, e.g. 6g> limits the container's memory (no swap beyond it); unset = no limit
MEMORY=${MEMORY:-}
# ONLY=<regex> limits step 2 to the functions whose name matches (to repeat one that ran out of time, with a longer limit)
ONLY=${ONLY:-.}
# KEEP=<directory> keeps what the run rests on: the overflow-check sites, and the tool's raw output per function
KEEP=${KEEP:-}
HERE=$(dirname "$(readlink -f "$0")")
[ -s "$SO" ] || { echo "no such file: $SO"; exit 2; }

# name patterns (extended regex over `nm -C`), one per line
# (the trait's path differs between the stack generations: elliptic_curve::ops::Invert, then crypto_bigint::traits::Invert)
CONTROL='Scalar as [a-z_:]*Invert>::invert_vartime$'
# beside the curve stack (all of which is checked, see STACK): the hash, the cipher and the authenticator that run
# on a secret in the same operations
EXTRA='
sha2::sha256::.*compress
aes::soft::fixslice::aes256_key_schedule$
aes::soft::fixslice::aes256_encrypt$
polyval::backend::soft::.*Mul>::mul$
'
# curve-stack functions that take public values only in this enclave (signature VERIFICATION, parsing of public
# keys and signatures, formatting) or are variable-time by contract and reached from verification alone
PUBLIC='
_vartime
ecdsa::hazmat::verify
verify_prehash
VerifyingKey<[^>]*>::(from_sec1|from_affine|from_encoded|to_|as_affine|verify)
Verifier<.*> for .*VerifyingKey
PublicKey<[^>]*>::(from_sec1|from_affine|from_encoded|to_|as_affine)
from_sec1
Sec1Point
EncodedPoint
decompress
AffinePoint.*(DecompressPoint|FromSec1Point|ToSec1Point|from_encoded|to_encoded)
Signature<.*>::(from_|try_from|to_bytes|r$|s$|split)
core::fmt::
ProjectivePoint.*lincomb
LinearCombination
wnaf::
'
# Arguments that are NOT pointers to secret bytes. By default every argument register points at 512 secret bytes;
# a function that takes a length, a count or a shift amount gets that register set here, to the value its callers
# in this enclave pass (a length is public: 32-byte scalars, 4 limbs). One line: <name regex> TAB <script lines, `;` between>.
# A function's arguments are modelled as POINTERS to secret bytes. An argument that is itself a secret VALUE in a
# register (a flag, a table index, a 128-bit pair) must be declared here as `<register> := secret`, from the
# function's signature and its first instructions; undeclared, the function is checked with a constant there.
ARGS='
elliptic_curve::(scalar::value::ScalarValue|secret_key::SecretKey)<C>::from_slice$	rdx := 32
rfc6979::bits2int$	@[0x30002000, 32] := 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
crypto_bigint::uint::shr::.*::shr$	rdx := nondet;assume rdx < 256
crypto_bigint::modular::safegcd::SignedInt<_>::lincomb_int_reduce_shift_mod$	r9 := nondet;assume r9 < 63;assume r9 > 0;@[rsp + 8, 8] := 0x30005000
crypto_bigint::modular::safegcd::shr_in_place_wide$	rdx := nondet;assume rdx < 64;assume rdx > 0
rfc6979::hmac_drbg::HmacDrbg<D>::update$	rdx := 3;@[0x30001000, 8] := 0x30002000;@[0x30001008, 8] := 32;@[0x30001010, 8] := 0x30002100;@[0x30001018, 8] := 32;@[0x30001020, 8] := 0x30003000;@[0x30001028, 8] := 32
crypto_bigint::uint::encoding::fill_limbs_from_be_slice_truncated$	rsi := 32;rcx := 4;r8 := 256
UintRef>::leading_zeros$	rsi := 4
CtEqSlice for crypto_bigint::limb::Limb>::ct_eq_slice$	rsi := 4;rcx := 4
polyval::backend::soft::.*Mul>::mul$	rdi := secret;rsi := secret;rdx := secret;rcx := secret
subtle::ConditionallySelectable>::conditional_select$	rcx := secret
primeorder::tables::lookup::LookupTable<Point>::select$	rdx := secret
crypto_bigint::modular::safegcd::SignedInt<_>::norm$	rdx := secret
From<crypto_bigint::ct_choice::CtChoice> for subtle::Choice>::from$	rdi := secret
'
# Functions whose RESULT says whether a secret value is valid, and whose caller hands that on as Ok/Err. The one
# secret-dependent branch allowed in them is the library's own conversion of a constant-time flag into that result:
# a call of subtle::black_box and the jump on what it returns (overflow-sites.py --declass finds those jumps in the
# binary). Any other leak in the same function still fails. One line: <name regex> TAB <what the outcome is and why
# it is not a secret here>. The verdict is printed as `outcome`, with the addresses.
DECLASS='
elliptic_curve::(scalar::value::ScalarValue|secret_key::SecretKey)<C>::from_slice$	whether 32 candidate bytes are a scalar in [1, n), returned as Ok/Err. The two callers on a secret (ChainKey::derive, the ephemeral key of the recovery blob) drop a refused candidate and draw the next (2^-32 a try): the jump tells that a discarded candidate was out of range, and of the key in use only that it is in range, which is true of every key
'
# the curve stack: EVERY function of these crates found in the binary is checked, unless PUBLIC names it
STACK='(^|[ <(&])(p256|primeorder|primefield|crypto_bigint|elliptic_curve|ecdsa|rfc6979|wnaf|ctutils|cmov)::'

W=$(mktemp -d "${TMPDIR:-/tmp}/ct-check.XXXXXX"); trap 'rm -rf "$W"' EXIT
chmod 755 "$W"
nm -C "$SO" | awk '$2 ~ /^[tT]$/' > "$W/syms"
BASE=$(nm "$SO" | awk '$3=="g_enclave_base"{print "0x"$1}'); SIZE=$(nm "$SO" | awk '$3=="g_enclave_size"{print "0x"$1}')
[ -n "$BASE" ] && [ -n "$SIZE" ] || { echo "g_enclave_base / g_enclave_size not found: not an enclave.so of this project?"; exit 2; }
# the compiler's overflow checks in this binary, as assumptions "not taken" (see the header and overflow-sites.py)
objdump -d -C --no-show-raw-insn "$SO" > "$W/dis"
python3 "$HERE/overflow-sites.py" "$W/dis" > "$W/sites" || { echo "overflow-sites.py: a jump it cannot turn into an assumption (the lines with ?):"; grep -P '\t\?\t' "$W/sites" | head; exit 2; }
awk -F'\t' '{print "at 0x"$1" assume "$2}' "$W/sites" > "$W/assume"
python3 "$HERE/overflow-sites.py" "$W/dis" --declass > "$W/declass"
# who refers to what: <target address> TAB <the function the reference is in> (direct calls, and the address loads
# that feed the hardened indirect-call thunk)
awk '/^[0-9a-f]+ <.*>:$/ {fn=$0; sub(/^[0-9a-f]+ </,"",fn); sub(/>:$/,"",fn); next}
     match($0, /call +[0-9a-f]+ </) {t=substr($0,RSTART,RLENGTH); gsub(/call +| <|</,"",t); print t "\t" fn; next}
     match($0, /lea .*# [0-9a-f]+ </) {t=substr($0,RSTART,RLENGTH); sub(/.*# /,"",t); sub(/ <.*/,"",t); print t "\t" fn}' "$W/dis" | sort -u > "$W/refs"
[ -z "$KEEP" ] || { mkdir -p "$KEEP"; cp "$W/sites" "$KEEP/overflow-sites.txt"; }
echo "binary: $(basename "$SO")"; echo "MRENCLAVE: ${MRENCLAVE:-not given}"; echo "commit: ${COMMIT:-not given}"; echo "sha256: $(sha256sum "$SO" | cut -d' ' -f1)"; echo "image:  $IMAGE"; echo "memory: ${MEMORY:-no limit}"; echo "limit:  $T s per function, $T2 s for the pass under the overflow assumption"; echo "overflow checks in the binary: $(wc -l < "$W/sites") jumps"

# The binary's constants are loaded from the file. Without them a mask such as 0x0f0f… read from .rodata is an
# unknown value to the tool, and an overflow check behind it (this project builds with overflow checks on, so the
# libraries' own arithmetic carries them) looks reachable when it is not: that was the first run's false alarm on
# the scalar's digit recoding in the new stack.
# one function: every one of the six argument registers points at 512 secret bytes inside the enclave's range (the SDK's memcpy
# asks sgx_is_within_enclave; outside it takes a path with an instruction the tool does not model)
check() { # $1 address (hex, no 0x), $2 the function's name, $3 = assume to add the overflow assumptions  -> prints secure|insecure|unknown and the leak lines
  # the third argument is a pointer to secret bytes, except for the hash's block function, where it is the NUMBER of
  # blocks: a pointer's value there would ask for a billion blocks. One block is the whole function.
  local t=$T; [ "${3:-}" != assume ] || t=$T2
  local rdx=0x30002000; case "${2:-}" in *sha2::*compress*) rdx=1 ;; esac
  local args; args=$(echo "$ARGS" | awk -F'\t' -v n="${2:-}" 'NF==2 && n ~ $1 {print $2}' | head -1 | tr ';' '\n')
  { cat <<CFG
starting from 0x$1
load sections .rodata, .data.rel.ro from file
rsp := 0x38000000
@[$BASE, 8] := 0
@[$SIZE, 8] := 0x40000000
rdi := 0x30000000
rsi := 0x30001000
rdx := $rdx
rcx := 0x30003000
r8 := 0x30004000
r9 := 0x30005000
@[0x30004000, 512] := secret as e
@[0x30005000, 512] := secret as f
@[0x30000000, 512] := secret as d
@[0x30001000, 512] := secret as a
@[0x30002000, 512] := secret as b
@[0x30003000, 512] := secret as c
$args
@[rsp, 8] := 0xdead0000 as return_address
halt at return_address
explore all
CFG
  [ "${3:-}" != assume ] || cat "$W/assume"; } > "$W/f.cfg"
  chmod 644 "$W/f.cfg"
  local rc=0
  nice -n 19 docker run --rm --network none --cpus 2 ${MEMORY:+--memory "$MEMORY" --memory-swap "$MEMORY"} -v "$SO":/w/enclave.so:ro -v "$W/f.cfg":/w/f.cfg:ro --entrypoint sh "$IMAGE" -c \
    "cd /w && timeout $t binsec -sse -sse-depth 50000000 -smt-timeout 20 -checkct -checkct-features $FEATURES -checkct-leak-info instr -sse-script f.cfg enclave.so 2>&1" > "$W/out" || rc=$?
  [ -z "$KEEP" ] || { { echo "### $1 ${2:-} ${3:-}"; grep -v -E '^at 0x|^$' "$W/f.cfg" | sed 's/^/  script: /'; tail -40 "$W/out"; echo; } >> "$KEEP/raw.txt"; }
  # a reported leak is a leak whether or not the exploration finished inside the time limit
  if grep -q -E 'Program status is : insecure|checkct:result\] Instruction .* has .* leak' "$W/out"; then echo insecure; { grep -E 'checkct:result.*(leak|Instruction)' "$W/out" | grep -v 'Program status' | sed 's/^/      /' | head -8; } || true
  elif grep -q 'Program status is : secure' "$W/out"; then echo secure
  else echo unknown
    # how the run ended is in the container's exit status, not in its output (the co-author's review of #100)
    case $rc in
      124) echo "      the time limit ($t s) ended the run";;
      137) echo "      the run was killed (exit 137): out of memory, most likely";;
      0) ;;
      *) echo "      the run ended with exit status $rc";;
    esac
    { grep -E '\[sse:(error|fatal)|rror|denied|No such' "$W/out" | sed 's/^/      /' | head -3; } || true; fi
}

fail=0
echo; echo "== 1. control (must be insecure)"
c=$(grep -E "$CONTROL" "$W/syms" | head -1 || true)
if [ -z "$c" ]; then echo "  the control function is not in this binary: choose another *_vartime function and say so in the record"; exit 3; fi
r=$(check "${c%% *}" "${c#* ? }"); echo "  ${c#* ? }: ${r%%$'\n'*}"
[ "${r%%$'\n'*}" = insecure ] || { echo "  THE SETUP DOES NOT DETECT A KNOWN LEAK — nothing below would mean anything"; exit 3; }

pub=$(echo "$PUBLIC" | grep -v '^$' | paste -sd'|')
extra=$(echo "$EXTRA" | grep -v '^$' | paste -sd'|')
grep -E "$STACK" "$W/syms" | grep -v 'bitcoin::' > "$W/stack" || true
grep -E "$extra" "$W/syms" > "$W/extra" || true
while IFS= read -r pat; do
  [ -z "$pat" ] || grep -q -E "$pat" "$W/syms" || { echo "  absent in this binary: $pat"; fail=1; }
done <<< "$EXTRA"

echo; echo "== 2. every function of the curve stack that is not public-input, and the hash / cipher leaves"
: > "$W/checked"; n_pub=0; n_reach=0; n_star=0; n_out=0
while IFS= read -r line; do
  a=${line%% *}; n=${line#* ? }
  if echo "$n" | grep -q -E "$pub"; then n_pub=$((n_pub+1)); printf '  %-9s %s  %s\n' public "$a" "$n"; continue; fi
  grep -q "^$a\$" "$W/checked" && continue; echo "$a" >> "$W/checked"
  r=$(check "$a" "$n"); v=${r%%$'\n'*}
  if [ "$v" != secure ]; then
    r2=$(check "$a" "$n" assume)
    if [ "${r2%%$'\n'*}" = secure ]; then v='secure*'; r=$v; n_star=$((n_star+1)); else r=$r2; v=${r2%%$'\n'*}; fi
  fi
  if [ "$v" = insecure ]; then
    why=$(echo "$DECLASS" | awk -F'\t' -v n="$n" 'NF==2 && n ~ $1 {print $2}' | head -1)
    leaks=$(grep -o -E 'Instruction 0x[0-9a-f]+' "$W/out" | sed 's/.*0x0*//' | sort -u)
    # every leak is one of the library's flag-to-result jumps, and the exploration finished (the statistics are printed)
    if [ -n "$why" ] && [ -n "$leaks" ] && grep -q 'pending paths  *0$' "$W/out" && ! echo "$leaks" | grep -v -x -F -f <(cut -f1 "$W/declass") | grep -q .; then
      v=outcome; r="$v"$'\n'"      the only secret-dependent jumps are the library's flag-to-result conversion, at: $(echo $leaks)"$'\n'"      the outcome: $why"; n_out=$((n_out+1))
    fi
  fi
  if [ "$v" = insecure ] || [ "$v" = unknown ]; then
    # a copy that only public-input code refers to (the variable-time instance of a generic function, called by
    # the *_vartime entry point alone): public by reach. At least one reference, and every one from a PUBLIC name.
    from=$(awk -F'\t' -v t="$(echo "$a" | sed 's/^0*//')" '$1==t {print $2}' "$W/refs" | sort -u)
    if [ -n "$from" ] && ! echo "$from" | grep -v -E "$pub" | grep -q .; then
      was=$v; v=public; r="$v"$'\n'"      by reach ($was on secret inputs, and nothing but public-input code refers to it): $(echo "$from" | paste -sd';' | cut -c1-200)"; n_reach=$((n_reach+1))
    fi
  fi
  printf '  %-9s %s  %s\n' "$v" "$a" "$n"; [ "$r" = "$v" ] || echo "${r#*$'\n'}"
  [ "$v" = secure ] || [ "$v" = 'secure*' ] || [ "$v" = outcome ] || [ "$v" = public ] || fail=1
done < <(sort -k3 "$W/stack" "$W/extra" | uniq | grep -E "$ONLY")
echo; echo "checked: $(wc -l < "$W/checked") addresses; public-input by name: $n_pub, by reach: $n_reach"
echo "secure* (secure under the assumption that the compiler's overflow checks do not fire): $n_star"
echo "outcome (the one secret-dependent jump is a declared validity result): $n_out"
[ "$fail" = 0 ] && echo "RESULT: every checked function is secure, secure* or outcome" || echo "RESULT: NOT CLEAN — see the lines marked insecure, unknown or absent"
exit $fail
