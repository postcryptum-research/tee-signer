#!/usr/bin/env bash
# scripts/fuzz-run-test.sh — the resource rules of fuzz/run.sh, each proven by a run of the script itself
# (the owner's ruling of 2026-12-09: discovery runs move to the shared build box and must not starve it).
# No fuzzer is built: the checks before the start are exercised with FUZZ_PREFLIGHT_ONLY, the watch with a
# plain `sleep` in the fuzzer's place.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN="$ROOT/fuzz/run.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail=0
mem() { printf 'MemTotal:       64000000 kB\nMemAvailable:   %d kB\n' "$(( $1 * 1024 ))" > "$T/meminfo"; }
load() { echo "$1 0.00 0.00 1/100 1" > "$T/loadavg"; }
# expect <name> <wanted exit code> <wanted text> -- <env and command>
expect() {
  local name=$1 want=$2 text=$3; shift 4
  local out rc
  out=$(env FUZZ_MEMINFO="$T/meminfo" FUZZ_LOADAVG="$T/loadavg" FUZZ_CORES=8 FUZZ_DISK_FLOOR_MB=1 "$@" 2>&1); rc=$?
  if [ "$rc" -eq "$want" ] && grep -q -- "$text" <<<"$out"; then echo "ok   $name"
  else echo "FAIL $name: exit $rc (want $want), output: $out"; fail=1; fi
}

mem 8000; load 0.50
expect "enough of everything passes the check"        0 "resources: 8000 MB available" -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4
expect "an unknown target is refused"                 2 "unknown target"               -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" nosuch 60 4
expect "a non-numeric worker count is refused"        2 "jobs must be"                 -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 many
mem 6143   # 4 workers need 4*1024 + 2048 = 6144
expect "one MB short of the need is refused"          3 "REFUSED: 6143 MB available"   -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4
mem 6144
expect "exactly the need passes"                      0 "resources: 6144 MB"           -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4
: > "$T/meminfo"
expect "an unreadable memory figure is refused"       3 "cannot read MemAvailable"     -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4
mem 8000; load 5.20   # 5 + 4 workers > 8 cores
expect "a busy box is refused"                        3 "REFUSED: load average 5"      -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4
load 4.90             # 4 + 4 = 8 cores
expect "load that leaves room for the workers passes" 0 "load 4 of 8 cores"            -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4
load 0.10
expect "too little disk is refused"                   3 "MB free on disk"              -- FUZZ_DISK_FLOOR_MB=999999999 FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4

# the watch: memory falls below the floor during the run -> our process is stopped, exit 4, nothing left behind
mem 8000
printf 'echo $$ > "%s/pid"; exec sleep 600\n' "$T" > "$T/victim.sh"   # stands in for the fuzzer; records its pid
( sleep 2; mem 500 ) &
expect "the watch stops the run when memory falls"    4 "STOPPED by the resource watch: 500 MB" -- FUZZ_WATCH_SECS=1 FUZZ_TEST_CMD="sh $T/victim.sh" "$RUN" bip39 60 1
wait
if [ -s "$T/pid" ] && ! kill -0 "$(cat "$T/pid")" 2>/dev/null; then echo "ok   the stopped run left no process behind"
else echo "FAIL the stopped run left its process behind (or never started)"; fail=1; [ -s "$T/pid" ] && kill "$(cat "$T/pid")" 2>/dev/null; fi
# and the command's own exit code comes through when nothing is wrong
mem 8000
expect "a clean run returns the fuzzer's exit code"   0 "resources:"                   -- FUZZ_WATCH_SECS=1 FUZZ_TEST_CMD="true" "$RUN" bip39 60 1
expect "a failing run returns the fuzzer's exit code" 1 "resources:"                   -- FUZZ_WATCH_SECS=1 FUZZ_TEST_CMD="false" "$RUN" bip39 60 1

[ "$fail" -eq 0 ] && echo "fuzz-run-test: all cases pass" || { echo "fuzz-run-test: FAILED"; exit 1; }
