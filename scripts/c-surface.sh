#!/usr/bin/env bash
# The C surface of the repository, held by a tool (#57). Three checks, each fails the build:
#   1. the tracked C/C++ sources are exactly the two listed here — new C arrives only by editing this list;
#   2. none of them accumulates formatted text into a buffer or copies a string unbounded: no sprintf/snprintf
#      family, no strcpy/strcat family, no memcpy/memmove, no gets, no alloca, no `+= ...printf(`, no `sizeof ... -` (a size argument
#      computed by subtraction is how `size_t - int` wraps);
#   3. enclave/Enclave/Enclave.c stays a forwarder: no array, no call but rcore_call.
# What check 2 does not see: a size written as `N - off` or `cap - off` with a macro or a variable on the left.
# With every formatting and copying call banned there is nothing left to pass such a size to, short of a
# hand-written formatter; the helper's sanitizer run (scripts/quote-helper-test.sh) is the net under that.
# Comments are stripped by the compiler before the search, so a comment neither trips nor hides anything.
# Usage: scripts/c-surface.sh [repo-root]      (scripts/c-surface-test.sh proves each check refuses)
set -euo pipefail
ROOT=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$ROOT"
ENCLAVE_C=enclave/Enclave/Enclave.c
ALLOWED=$(printf '%s\n' docker/dcap-quote-helper.c "$ENCLAVE_C" | LC_ALL=C sort)
fail() { echo "c-surface: $*" >&2; exit 1; }

FOUND=$(git ls-files | grep -Ei '\.(c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|inl)$' | LC_ALL=C sort || true)
[ "$FOUND" = "$ALLOWED" ] || fail "the tracked C/C++ sources are not the allowed two:
$(diff <(echo "$ALLOWED") <(echo "$FOUND") | grep '^[<>]' || true)"

code() { gcc -fpreprocessed -dD -E -P "$1"; }     # the file without its comments; includes are not expanded
BANNED='\b(mem(p?cpy|move)|v?sn?printf|v?asprintf|strn?cpy|stpn?cpy|strn?cat|gets|alloca|v?s?scanf)[[:space:]]*\('
for f in $ALLOWED; do
    c=$(code "$f")
    if hit=$(grep -nE "$BANNED" <<<"$c"); then fail "$f: a banned call: $hit"; fi
    if hit=$(grep -nE '[+]=[^;]*printf[[:space:]]*\(' <<<"$c"); then fail "$f: an offset accumulated from a printf: $hit"; fi
    if hit=$(grep -nE 'sizeof[^,;]*-' <<<"$c"); then fail "$f: a size computed by subtraction from sizeof: $hit"; fi
done

c=$(code "$ENCLAVE_C")
if hit=$(grep -n '\[' <<<"$c"); then fail "$ENCLAVE_C: an array: $hit"; fi
CALLS=$(grep -oE '\b[A-Za-z_][A-Za-z0-9_]*[[:space:]]*\(' <<<"$c" | tr -d ' \t(' | LC_ALL=C sort -u | tr '\n' ' ')
[ "$CALLS" = "ecall_call rcore_call " ] || fail "$ENCLAVE_C: more than the forwarder (names before a parenthesis: $CALLS)"
echo "c-surface: OK ($(echo "$ALLOWED" | wc -l) C files, $(cat $ALLOWED | wc -l) lines)"
