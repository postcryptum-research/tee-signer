#!/usr/bin/env bash
# docker/dcap-quote-helper.c under the tools (#57): the release flag set with warnings as errors, gcc's static
# analyzer, cppcheck and clang-tidy where they are installed (CI has both), and a run under AddressSanitizer + UBSan against a stand-in for
# libsgx_dcap_ql — the largest quote the helper accepts, the sizes it must refuse, a report that arrives one byte
# at a time and one that ends early. The stand-in is generated here, in a temporary directory: it is a test
# fixture, never built into anything, and is why it is not a tracked C file (scripts/c-surface.sh).
# The compiler here is the runner's; the image builds the helper with its own, older gcc and the same flags, so
# the image build (docker/Dockerfile.enclave-build) stays the -Werror check that decides.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=$ROOT/docker/dcap-quote-helper.c
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok() { echo "  PASS $1"; }; bad() { echo "  FAIL $1"; exit 1; }
# the flags of docker/Dockerfile.enclave-build, read from it so the two cannot drift
FLAGS=$(sed -n 's/^ARG HELPER_CFLAGS="\(.*\)"$/\1/p' "$ROOT/docker/Dockerfile.enclave-build")
[ -n "$FLAGS" ] || bad "HELPER_CFLAGS not found in docker/Dockerfile.enclave-build"
case " $FLAGS " in *" -Werror "*) ;; *) bad "HELPER_CFLAGS lacks -Werror";; esac

gcc $FLAGS -fanalyzer -o "$T/helper" "$SRC" -ldl && ok "builds clean with the release flags and gcc -fanalyzer" || bad "release flags / analyzer"
if command -v cppcheck >/dev/null; then
    cppcheck --quiet --enable=warning,portability --error-exitcode=1 --inline-suppr "$SRC" 2>"$T/cppcheck" && ok "cppcheck (warning, portability)" || { cat "$T/cppcheck"; bad "cppcheck"; }
elif [ -n "${CI:-}" ]; then bad "cppcheck is not installed on the CI runner"
else echo "  SKIP cppcheck (not installed here; CI runs it)"; fi
if command -v clang-tidy >/dev/null; then
    clang-tidy --quiet --warnings-as-errors='*' \
        --checks='-*,bugprone-*,cert-*,clang-analyzer-*,-bugprone-easily-swappable-parameters,-cert-err33-c,-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling' \
        "$SRC" -- -std=gnu11 >"$T/tidy" 2>&1 && ok "clang-tidy (bugprone, cert, clang-analyzer)" || { cat "$T/tidy"; bad "clang-tidy"; }
elif [ -n "${CI:-}" ]; then bad "clang-tidy is not installed on the CI runner"
else echo "  SKIP clang-tidy (not installed here; CI runs it)"; fi

cat > "$T/stub.c" <<'STUB'
/* stand-in for libsgx_dcap_ql.so.1: sizes from the environment, bytes by a fixed rule */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
unsigned int sgx_qe_get_target_info(void *ti) { memset(ti, 0xA5, 512); return 0; }
unsigned int sgx_qe_get_quote_size(uint32_t *n) { *n = (uint32_t)strtoul(getenv("STUB_QSIZE"), 0, 10); return 0; }
unsigned int sgx_qe_get_quote(const void *report, uint32_t n, uint8_t *q) {
    const uint8_t *r = report;
    if (getenv("STUB_FAIL")) return 0xe001;
    for (uint32_t i = 0; i < 432; i++) if (r[i] != (uint8_t)(i * 7u + 3u)) return 0xe002; /* the report arrived whole */
    for (uint32_t i = 0; i < n; i++) q[i] = (uint8_t)(i * 13u + 1u);                     /* every byte of the size it named */
    return 0;
}
STUB
gcc -shared -fPIC -O1 -o "$T/libsgx_dcap_ql.so.1" "$T/stub.c"
gcc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -o "$T/helper-san" "$SRC" -ldl
export LD_LIBRARY_PATH="$T" ASAN_OPTIONS=exitcode=99:detect_leaks=1 UBSAN_OPTIONS=exitcode=99:print_stacktrace=1

report() { python3 -c 'import sys; sys.stdout.buffer.write(bytes((i*7+3)&255 for i in range(int(sys.argv[1]))))' "$1"; }
dribble() { python3 -c '
import sys
for i in range(432): sys.stdout.buffer.write(bytes([(i*7+3)&255])); sys.stdout.buffer.flush()'; }
expect() { python3 -c '
import sys
n=int(sys.argv[2]); d=open(sys.argv[1],"rb").read()
want=bytes([0xA5])*512 + n.to_bytes(4,"little") + bytes((i*13+1)&255 for i in range(n))
sys.exit(0 if d==want else 1)' "$1" "$2"; }
run() { local r=0; STUB_QSIZE=$1 "$T/helper-san" >"$T/out" 2>"$T/err" || r=$?; echo "$r" >"$T/rc"; }   # stdin: the caller's pipe
clean() { rc=$(cat "$T/rc"); [ "$rc" != 99 ] && ! grep -qE 'Sanitizer|runtime error' "$T/err"; }
accepts() { clean && [ "$rc" = 0 ] && expect "$T/out" "$2" && ok "$1" || { cat "$T/err"; bad "$1 (rc=$rc)"; }; }
refuses() { clean && [ "$rc" = 1 ] && [ "$(stat -c %s "$T/out")" = 512 ] && ok "$1" || { cat "$T/err"; bad "$1 (rc=$rc, $(stat -c %s "$T/out") bytes out)"; }; }

report 432 | run 4600;     accepts "a quote of the usual size" 4600
report 432 | run 1048576;  accepts "the largest quote accepted (1 MiB)" 1048576
dribble    | run 1048576;  accepts "the report delivered one byte at a time" 1048576
report 432 | run 1;        accepts "a one-byte quote" 1
report 432 | run 1048577;  refuses "a quote one byte over the limit: refused, nothing after target_info"
report 432 | run 4294967295; refuses "a quote size of 2^32-1: refused"
report 432 | run 0;        refuses "a quote size of zero: refused"
report 431 | run 4600;     refuses "a report that ends one byte early: refused"
: | run 4600;              refuses "no report at all: refused"
report 432 | STUB_FAIL=1 run 4600; refuses "the quoting library fails: refused, no length written"
# the run is not vacuous: the same helper with its quote buffer one byte short must be caught by the sanitizer
sed 's/calloc(1, qsize)/calloc(1, qsize - 1)/' "$SRC" > "$T/short.c"; ! cmp -s "$SRC" "$T/short.c" || bad "the mutation did not apply"
gcc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -o "$T/helper-san" "$T/short.c" -ldl
report 432 | run 4600; rc=$(cat "$T/rc")
[ "$rc" = 99 ] && grep -q 'heap-buffer-overflow' "$T/err" && ok "a buffer one byte short is caught (the sanitizer run sees the write)" || bad "the short buffer went unnoticed (rc=$rc)"
echo "quote-helper: ALL PASS"
