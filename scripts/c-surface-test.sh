#!/usr/bin/env bash
# The cases of scripts/c-surface.sh, in a throwaway clone: the tree as it is passes, and each defect the gate exists
# for is refused for its own reason — so the gate cannot pass because it looks at nothing.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
git clone -q "$ROOT" "$T/r"
for f in docker/dcap-quote-helper.c enclave/Enclave/Enclave.c scripts/c-surface.sh; do cp "$ROOT/$f" "$T/r/$f"; done
cd "$T/r"; git add -A
H=docker/dcap-quote-helper.c; E=enclave/Enclave/Enclave.c
ok() { echo "  PASS $1"; }; bad() { echo "  FAIL $1"; exit 1; }
reset() { git reset -q --hard HEAD; git clean -qfd; }
refuses() { if scripts/c-surface.sh "$T/r" >/dev/null 2>"$T/err"; then bad "$1 (accepted)"; else grep -q "$2" "$T/err" && ok "$1" || bad "$1 (wrong reason: $(cat "$T/err"))"; fi; reset; }
add() { printf '%s\n' "$2" >> "$1"; git add -A; }
git -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -qm "the tree under test" --allow-empty

scripts/c-surface.sh "$T/r" >/dev/null && ok "the tree as it is passes" || bad "the tree as it is"

add "$H" 'static void f(int n){char buf[64];int off=0;for(int i=0;i<n;i++)off+=snprintf(buf+off,sizeof(buf)-off,"%d,",i);}'
refuses "the accumulation loop: off += snprintf(buf + off, sizeof(buf) - off, ...)" "a banned call"
add "$H" 'static void f(char*b,int off){my_fmt(b+off,sizeof(b)-off);}'
refuses "a size argument computed as sizeof - offset" "subtraction from sizeof"
add "$H" 'static int f(FILE*o){int off=0;off+=fprintf(o,"x");return off;}'
refuses "an offset accumulated from a printf" "accumulated from a printf"
add "$H" 'static void f(char*d,const char*s){strcpy(d,s);}'
refuses "strcpy" "a banned call"
add "$H" 'static void f(char*d,const char*s){strncat (d,s,4);}'
refuses "strncat, with a space before the parenthesis" "a banned call"
add "$H" 'static void f(uint8_t*b,size_t o,const uint8_t*s,size_t n){memcpy(b+o,s,n);}'
refuses "memcpy at an offset, the length unchecked against what is left" "a banned call"
add "$H" '/* snprintf(buf + off, sizeof(buf) - off) in a comment is not code */'
scripts/c-surface.sh "$T/r" >/dev/null && ok "a comment does not trip the gate" || bad "comment"; reset
echo 'int x;' > enclave/Enclave/extra.c; git add -A
refuses "a third C file" "not the allowed two"
echo 'int x;' > host/signerd/shim.CPP; git add -A
refuses "a C++ file, extension in capitals" "not the allowed two"
echo '#define N 4' > core/x.h; git add -A
refuses "a header" "not the allowed two"
git rm -q "$H"
refuses "a listed file gone (the list is exact, not an upper bound)" "not the allowed two"
add "$E" 'static uint8_t scratch[32];'
refuses "an array in Enclave.c" "an array"
add "$E" 'int ecall_two(void){return other_call();}'
refuses "a second function or call in Enclave.c" "more than the forwarder"
echo "c-surface: ALL PASS"
