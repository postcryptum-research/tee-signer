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
# written beside and moved over: the watch reads this file once a second and must never see it half-written
mem() { printf 'MemTotal:       64000000 kB\nMemAvailable:   %d kB\n' "$(( $1 * 1024 ))" > "$T/meminfo.new"; mv "$T/meminfo.new" "$T/meminfo"; }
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
mem 8000; load 5.20   # rounded up to 6; 6 + 4 workers > 8 cores
expect "a busy box is refused"                        3 "REFUSED: load average 6"      -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4
load 4.00             # 4 + 4 = 8 cores
expect "load that leaves a core per worker passes"    0 "load 4 of 8 cores"            -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4
load 4.01             # rounded up: 5 + 4 > 8
expect "a fraction over is rounded up and refused"    3 "REFUSED: load average 5"      -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4
load 7.99
expect "a full box refuses even one worker"           3 "REFUSED: load average 8"      -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 1
: > "$T/loadavg"
expect "an empty load reading is refused"             3 "cannot read the load average" -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 1
echo "n/a 0 0" > "$T/loadavg"
expect "a garbled load reading is refused"            3 "cannot read the load average" -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 1
rm -f "$T/loadavg"
expect "a missing load file is refused"               3 "cannot read the load average" -- FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 1
load 0.10
expect "too little disk is refused"                   3 "MB free on disk"              -- FUZZ_DISK_FLOOR_MB=999999999 FUZZ_PREFLIGHT_ONLY=1 "$RUN" bip39 60 4

# --- the run never outlives the script, and the watch stops it ---------------------------------------------------
printf 'echo $$ > "%s/pid"; exec sleep 600\n' "$T" > "$T/victim.sh"   # stands in for the fuzzer; records its pid
gone() {   # <name>: the stand-in must have started and must be gone
  local i; for i in 1 2 3 4 5 6 7 8 9 10; do [ -s "$T/pid" ] && ! kill -0 "$(cat "$T/pid")" 2>/dev/null && break; sleep 0.3; done
  if [ -s "$T/pid" ] && ! kill -0 "$(cat "$T/pid")" 2>/dev/null; then echo "ok   $1"
  else echo "FAIL $1 (the stand-in is still running, or never started)"; fail=1; [ -s "$T/pid" ] && kill "$(cat "$T/pid")" 2>/dev/null; fi
  rm -f "$T/pid"
}
mem 8000
( sleep 2; mem 500 ) &
expect "the watch stops the run when memory falls"    4 "STOPPED by the resource watch: 500 MB" -- FUZZ_WATCH_SECS=1 FUZZ_TEST_CMD="sh $T/victim.sh" "$RUN" bip39 60 1
wait; gone "  ... and leaves no process behind"
mem 8000
( sleep 2; rm -f "$T/meminfo" ) &
expect "a reading that fails during the run stops it" 4 "STOPPED by the resource watch: -1 MB"  -- FUZZ_WATCH_SECS=1 FUZZ_TEST_CMD="sh $T/victim.sh" "$RUN" bip39 60 1
wait; gone "  ... and leaves no process behind"
# a signal to the script: the run must end with it. HUP is what a dropped SSH session sends. (INT is trapped the
# same way but cannot be sent here: a shell starts its background commands with INT ignored.)
for sig in HUP TERM; do
  mem 8000
  env FUZZ_MEMINFO="$T/meminfo" FUZZ_LOADAVG="$T/loadavg" FUZZ_CORES=8 FUZZ_DISK_FLOOR_MB=1 FUZZ_WATCH_SECS=30 \
      FUZZ_TEST_CMD="sh $T/victim.sh" setsid "$RUN" bip39 60 1 > "$T/sig.out" 2>&1 &
  spid=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do [ -s "$T/pid" ] && break; sleep 0.3; done
  kill -s "$sig" "$spid"; wait "$spid"; rc=$?
  if [ "$rc" -eq 130 ]; then echo "ok   $sig to the script exits 130"; else echo "FAIL $sig to the script: exit $rc (want 130)"; fail=1; fi
  gone "  ... and the run ends with it"
done
# the script returns when the fuzzer ends, not at the next look
mem 8000
start=$(date +%s)
expect "a clean run under a 30 s watch returns at once" 0 "resources:"                 -- FUZZ_WATCH_SECS=30 FUZZ_TEST_CMD="true" "$RUN" bip39 60 1
took=$(( $(date +%s) - start ))
if [ "$took" -le 5 ]; then echo "ok   ... in $took s"; else echo "FAIL the script waited $took s for a run that ended at once"; fail=1; fi
# and the command's own exit code comes through when nothing is wrong
mem 8000
expect "a clean run returns the fuzzer's exit code"   0 "resources:"                   -- FUZZ_WATCH_SECS=1 FUZZ_TEST_CMD="true" "$RUN" bip39 60 1
expect "a failing run returns the fuzzer's exit code" 1 "resources:"                   -- FUZZ_WATCH_SECS=1 FUZZ_TEST_CMD="false" "$RUN" bip39 60 1

[ "$fail" -eq 0 ] && echo "fuzz-run-test: all cases pass" || { echo "fuzz-run-test: FAILED"; exit 1; }
