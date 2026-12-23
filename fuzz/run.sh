#!/usr/bin/env bash
# fuzz/run.sh <target> [seconds=3600] [jobs=4] — a discovery run with the pinned nightly (REQ-r10 §3/§4).
# Limits per target: -max_len from the proto bounds the type lives under, -malloc_limit_mb BELOW the bound
# (an allocating untrusted length is a V2 DoS finding, RESP-r10), -timeout, -rss_limit. The corpus dir is the
# first argument to libFuzzer (new inputs land there); regressions are read, never written. Logs: fuzz-*.log.
# Where (the owner's rulings of 2026-12-09, which replace REQ-r10 §4's "laptop only"): the dev laptop, or the build
# box in this project's own directory (~/tee-signer-fuzz). Never the node. Fuzzing wants processor cores and little memory (a worker is capped at
# 1024 MB and has peaked under 400): the laptop has idle cores and scarce memory, the box the reverse — so the
# laptop is the usual place, and what ran it out of memory was builds, which stay on the box. Either machine is
# shared with other work, so the run is polite by construction:
#   - a check before the start: memory for every worker (jobs x 1024 MB, the -rss_limit) plus a reserve, and
#     free disk — otherwise exit 3, nothing started;
#   - everything, the build included, under `nice -n 19` (and idle I/O class where ionice exists). A busy machine
#     is NOT a reason to refuse (the owner, 2026-12-09: lower the priority, do not stay out): at the lowest
#     priority the run takes almost only the processor time nobody else wants (weight 15 against 1024 for a
#     default-priority thread — about 1.4 % of a contended core). It is then slow, so the per-input time limit
#     is 60 s of wall time, not libFuzzer's usual 10 — a starved worker is not a timeout finding;
#   - a watch every FUZZ_WATCH_SECS (30): available memory below the floor, disk below its floor, or a reading
#     that fails, stops OUR process group and exits 4. Only this run is ever stopped — no other process is touched;
#   - the run never outlives this script: INT, TERM, HUP (a dropped SSH session) or any error here stops it;
#   - the build is held to the same worker count (CARGO_BUILD_JOBS), and the run raises its own OOM score
#     (choom), so that if memory does run out the kernel takes this run before a neighbour's process.
# Nothing built here ships.
set -euo pipefail
NIGHTLY=nightly-2026-06-21
cd "$(dirname "$0")"
t=${1:?target name (see Cargo.toml [[bin]] or `ls fuzz_targets`)}; secs=${2:-3600}; jobs=${3:-4}
case "$t" in
  proto_decode|state_decode)              maxlen=65536; malloc=64 ;;
  mandate_decode|mandate_compare|message_decode|receipt_decode|encoding_dec|cross_type) maxlen=8192; malloc=16 ;;
  tpm_attest)                             maxlen=1024;  malloc=16 ;;
  bip39)                                  maxlen=512;   malloc=16 ;;
  headers)                                maxlen=8192;  malloc=64 ;;   # a mode byte + up to 64 raw headers, or a script
  state_ops)                              maxlen=256;   malloc=16 ;;   # 24 eight-byte step records + slack
  work_add)                               maxlen=64;    malloc=16 ;;
  classify)                               maxlen=65536; malloc=64 ;;   # raw PSBTs (the proto bound is 256 KiB; 64 KiB keeps the fuzzer fast) or a 48-byte script
  payouts)                                maxlen=65536; malloc=64 ;;   # REQ-r20: a voucher, a raw PSBT under a version 2 mandate, or an 8-byte script
  judge)                                  maxlen=256;   malloc=16 ;;   # 7 knob bytes + a PSBT script
  dispatch)                               maxlen=16384; malloc=64 ;;   # a mode byte + 16 eight-byte steps, or a raw request carrying a blob
  *) echo "unknown target $t"; exit 2 ;;
esac
# --- resources (the box is shared) -----------------------------------------------------------------------------
# FUZZ_MEMINFO names the file read (the test points it at its own); the floors are in MB. Linux only: the
# script reads /proc/meminfo and uses setsid; elsewhere the memory reading fails and the run is refused.
meminfo=${FUZZ_MEMINFO:-/proc/meminfo}
reserve_mb=${FUZZ_RESERVE_MB:-2048}; floor_mb=${FUZZ_FLOOR_MB:-1024}; disk_floor_mb=${FUZZ_DISK_FLOOR_MB:-2048}
mem_avail_mb() { awk '/^MemAvailable:/ {printf "%d", $2/1024; f=1} END {if (!f) print -1}' "$meminfo" 2>/dev/null || echo -1; }
disk_avail_mb() { df -Pm . | awk 'NR==2 {print $4}'; }
case "$jobs" in ''|*[!0-9]*|0) echo "jobs must be a positive number, got '$jobs'"; exit 2 ;; esac
need_mb=$(( jobs * 1024 + reserve_mb ))
have_mb=$(mem_avail_mb)
if [ "$have_mb" -lt 0 ]; then echo "REFUSED: cannot read MemAvailable from $meminfo"; exit 3; fi
if [ "$have_mb" -lt "$need_mb" ]; then
  echo "REFUSED: $have_mb MB available, $jobs worker(s) need $need_mb MB (1024 each + $reserve_mb reserve)"; exit 3
fi
disk_mb=$(disk_avail_mb)
if [ "$disk_mb" -lt "$disk_floor_mb" ]; then echo "REFUSED: $disk_mb MB free on disk, floor $disk_floor_mb MB"; exit 3; fi
# One per-input time limit for every discovery run, on any machine and at any load: 60 s of wall time. The run goes
# at the lowest priority, so on a busy machine a worker may get a small share of a core, and libFuzzer's -timeout
# measures wall time; at 10 s a starved worker was reported as a timeout (the server run of 2026-11-24). Nothing is
# read to pick it, so nothing can pick it wrongly. A slow input stays visible: libFuzzer still writes slow-unit-*
# at its own default of 10 s; only a true hang is reported 50 s later.
unit_timeout=60
echo "resources: $have_mb MB available (need $need_mb), $disk_mb MB disk, $jobs worker(s), timeout ${unit_timeout} s"
[ "${FUZZ_PREFLIGHT_ONLY:-0}" = 1 ] && exit 0

dirs=("corpus/$t"); flags=()                      # first dir = where libFuzzer writes new inputs
[ -d "seeds/$t" ] && dirs+=("seeds/$t")            # hand-written seeds (tests/replay.rs write_seeds), read-only here
[ -d "regressions/$t" ] && dirs+=("regressions/$t")
[ -f "dict/$t.dict" ] && flags+=("-dict=dict/$t.dict")
mkdir -p "corpus/$t"
# jobs>1: libFuzzer fork mode — one parent, N workers, everything on stdout (so several targets can run side
# by side, each redirected to its own log); the parent exits non-zero on the first crash unless
# FUZZ_IGNORE_CRASHES=1, which keeps exploring past a known OPEN finding while still writing every crash.
# jobs=1: a single foreground process; the exit code is the crash status (CI smoke).
if [ "$jobs" -gt 1 ] || [ "${FUZZ_IGNORE_CRASHES:-0}" = 1 ]; then flags+=("-fork=$jobs"); fi   # -ignore_crashes needs fork mode
[ "${FUZZ_IGNORE_CRASHES:-0}" = 1 ] && flags+=("-ignore_crashes=1")
cmd=(cargo "+$NIGHTLY" fuzz run --fuzz-dir . "$t" "${dirs[@]}" -- \
  -max_len="$maxlen" -timeout="$unit_timeout" -rss_limit_mb=1024 -malloc_limit_mb="$malloc" \
  -max_total_time="$secs" -print_final_stats=1 "${flags[@]}")
# the test replaces the fuzzer with a plain command to exercise the watch without a build
[ -n "${FUZZ_TEST_CMD:-}" ] && read -r -a cmd <<<"$FUZZ_TEST_CMD"
polite=(nice -n 19); command -v ionice >/dev/null 2>&1 && polite+=(ionice -c 3)
# if the box does run out of memory between two looks, the kernel takes THIS run first, not a neighbour's process
# (raising one's own score needs no privilege; children inherit it)
command -v choom >/dev/null 2>&1 && polite+=(choom -n 1000 --)
# the check granted memory and cores for $jobs workers; the build must not start a compiler per core of the box
export CARGO_BUILD_JOBS="$jobs"
# own session = own process group: the watch and a signal stop the fuzzer and its workers, and nothing else
setsid "${polite[@]}" "${cmd[@]}" &
pid=$!; running=1
stop() { [ "$running" = 1 ] && kill -TERM -- "-$pid" 2>/dev/null; running=0; return 0; }
# whatever ends this script — a signal, a dropped SSH session (HUP), an error in the watch itself — ends the run:
# a run that nobody watches does not go on. (KILL cannot be trapped; choom above is the net under it.)
trap stop EXIT
trap 'exit 130' INT TERM HUP
watch=${FUZZ_WATCH_SECS:-30}; tick=0
while kill -0 "$pid" 2>/dev/null; do
  sleep 1 & wait $! || true                       # one-second steps: the script returns as soon as the fuzzer ends
  tick=$(( tick + 1 )); [ "$tick" -lt "$watch" ] && continue
  tick=0
  kill -0 "$pid" 2>/dev/null || break
  have_mb=$(mem_avail_mb 2>/dev/null) || have_mb=-1   # a reading that fails counts as below the floor
  disk_mb=$(disk_avail_mb 2>/dev/null) || disk_mb=-1
  if [ "${have_mb:--1}" -lt "$floor_mb" ] || [ "${disk_mb:--1}" -lt "$disk_floor_mb" ]; then
    echo "STOPPED by the resource watch: ${have_mb:--1} MB available (floor $floor_mb), ${disk_mb:--1} MB disk (floor $disk_floor_mb)"
    stop; wait "$pid" 2>/dev/null || true; exit 4
  fi
done
rc=0; wait "$pid" || rc=$?   # the fuzzer's own exit code: with jobs=1 it is the crash status (CI smoke)
running=0
exit "$rc"
