#!/usr/bin/env bash
# RESP-r18 c4, the deploy gate of the chain index (issue #63): do the wallet's two TPM anchors — the counter and the
# chain index — keep their values across a restart of the machine, and does the wallet OPEN and seal again after it?
# Run on a real TPM whose machine can be restarted (a throwaway VM with a vTPM), in phases with the restart between:
#
#   vtpm-retention.sh setup            tpm-setup (--no-orderly, as on the node), a wallet born bound with a chain,
#                                      two sealing operations; the two values are recorded; the daemon is stopped
#   <restart the machine: reboot, a reset without a shutdown, a re-placement on another host, …>
#   vtpm-retention.sh check <label>    the two values read from the TPM equal the record; the daemon starts on the
#                                      state as it is, the first fresh call opens it, two more operations seal;
#                                      the new values are recorded for the next round
#   vtpm-retention.sh contrast-setup | contrast-check     an ORDERLY counter beside it (tpm2-tools): what it reads
#                                      after a restart — the documented forward jump, a NOTE and never a verdict
#   vtpm-retention.sh teardown         removes what setup made, by its records; the handle lists are compared
#
# The binaries are the product's own, built without SGX: (cd host/signerd && cargo build --features nosgx,tss) and
# (cd owner/owner-cli && cargo build). Handles (must be FREE; nothing is ever evicted): TSS_AK 0x81000200,
# TSS_NV 0x01800200, TSS_CHAIN 0x01800201, TSS_CONTRAST 0x01800263. State: $RET_DIR (default ~/tee-signer-retention).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
S=${RET_DIR:-$HOME/tee-signer-retention}
SD=$ROOT/host/signerd/target/debug/signerd; OC=$ROOT/owner/owner-cli/target/debug/owner-cli
AK=${TSS_AK:-0x81000200}; NV=${TSS_NV:-0x01800200}; CH=${TSS_CHAIN:-0x01800201}; CT=${TSS_CONTRAST:-0x01800263}
TCTI=${TSS_TCTI:-device:/dev/tpmrm0}; URL=http://127.0.0.1:7393
[ -x "$SD" ] && [ -x "$OC" ] || { echo "build first (see the header)"; exit 1; }
[ -w /dev/tpmrm0 ] || { echo "no writable /dev/tpmrm0 (group tss?)"; exit 1; }
unset SIGNERD_TPM_AUTH                       # a throwaway machine: empty authorisation
export TPM2TOOLS_TCTI=$TCTI SIGNERD_TPM="tss:$TCTI?ak=$AK&nv=$NV&chain=$CH" SIGNERD_URL=$URL OWNER_PASSPHRASE=test-passphrase-123
export SIGNERD_TOKEN_FILE=$S/state/token
OCW=("$OC" --wallet-record "$S/wallet.json")
norm() { printf '0x%x' "$1"; }
handles() { tpm2_getcap handles-persistent; tpm2_getcap handles-nv-index; }
counter() { tpm2_nvread -C "$1" -s 8 "$1" | xxd -p -c 64; }      # read under the index's own (empty) authorisation
chain()   { tpm2_nvread -C "$CH" -s 32 "$CH" | xxd -p -c 64; }
SDPID=
stop() { [ -n "$SDPID" ] && { kill "$SDPID" 2>/dev/null || true; wait "$SDPID" 2>/dev/null || true; SDPID=; }; return 0; }
trap stop EXIT
start() { "$SD" run --state-dir "$S/state" --listen 127.0.0.1:7393 >> "$S/signerd.log" 2>&1 & SDPID=$!; sleep 1.5; }
two_seals() { "$OC" freeze >/dev/null; "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null; }
record() { printf '%s\n%s\n' "$(counter "$NV")" "$(chain)" > "$S/values.txt"; }
where() { echo "boot $(cat /proc/sys/kernel/random/boot_id), up since $(uptime -s), $(date -u +%FT%TZ)"; }

case "${1:-}" in
setup)
  [ ! -e "$S" ] || { echo "REFUSED: $S exists — teardown first"; exit 1; }
  mkdir -p "$S/state"; handles > "$S/handles-before.txt"
  for h in "$AK" "$NV" "$CH"; do
    ! grep -qi "^- $(norm "$h")$" "$S/handles-before.txt" || { echo "REFUSED: $h is in use on this TPM"; rmdir "$S/state" "$S" 2>/dev/null; exit 1; }
  done
  where; tpm2_getcap properties-fixed > "$S/properties-fixed.txt"
  "$SD" tpm-setup --tcti "$TCTI" --ak-handle "$AK" --nv-index "$NV" --chain-index "$CH" --no-orderly --out "$S/tpm-setup.json" 2>/dev/null
  start
  "$OC" keygen --out "$S/owner.key" --role owner >/dev/null; "$OC" keygen --out "$S/recovery.key" --role recovery >/dev/null
  "$SD" tpm-info --state-dir "$S/state" --url $URL --out "$S/tpm-info.json"
  openssl rand -hex 32 > "$S/tpm-nonce.txt"
  "$SD" tpm-certify --state-dir "$S/state" --url $URL --nonce-file "$S/tpm-nonce.txt" --out "$S/tpm-proof.json"
  "$OC" init --network regtest --owner "$S/owner.key" --recovery-pk "$("$OC" pubkey --key "$S/recovery.key")" --out "$S/wallet.json" \
    --tpm-info-file "$S/tpm-info.json" --tpm-proof-file "$S/tpm-proof.json" --tpm-proof-nonce-file "$S/tpm-nonce.txt" --tpm-provenance none 2>&1 | grep -E "tier|genesis|chain" || true
  "$SD" tpm-info --state-dir "$S/state" --url $URL --out "$S/tpm-chain-record.json.tmp"
  python3 -c "
import json;c=json.load(open('$S/wallet.json'))['genesis']['chain'];i=json.load(open('$S/tpm-chain-record.json.tmp'))['response']
assert i['chain_handle']==int('$CH',16) and i['chain_name_hex']==c['name'], (c,i)
json.dump(i,open('$S/tpm-chain-record.json','w')); print('born with a chain: index', c['handle'], 'Name', c['name'])"
  rm "$S/tpm-chain-record.json.tmp"
  FP=$(python3 -c "import json;print(json.load(open('$S/wallet.json'))['fingerprint'])")
  cat > "$S/mandate.json" <<JSON
{ "version": 1, "network": "regtest",
  "wallet": { "fingerprint": "$FP", "account": "84'/1'/0'", "scriptTypes": ["p2wpkh"] },
  "destinations": { "trusted": [], "unlisted": { "maxPerTx": 1000000, "maxPerWindow": 5000000 } },
  "limits": { "maxPerTx": 100000000, "window": { "blocks": 144, "maxOutflow": 500000000 }, "maxFeeAbs": 100000, "maxFeeRate": 100, "maxInputs": 64, "maxOutputs": 32, "ownIndexGap": 100, "maxReorg": 6 },
  "rules": { "sighash": "ALL", "payjoin": "none", "opReturn": "none", "rbf": true },
  "chain": { "checkpoint": { "hash": "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206", "height": 0, "time": 1296688602, "bits": "207fffff", "periodStartTime": 1296688602, "periodBits": "207fffff" } },
  "freshness": { "required": false, "maxTipLag": 6 },
  "validity": { "notAfterHeight": 100000 }, "timelockBlocks": 144 }
JSON
  "${OCW[@]}" policy-sign --json "$S/mandate.json" --key "$S/owner.key" | tail -1
  two_seals; stop; record
  echo "recorded: counter $(sed -n 1p "$S/values.txt") chain $(sed -n 2p "$S/values.txt")"
  echo "SETUP OK — restart the machine, then: $0 check <label>" ;;
check)
  L=${2:?a label for this round}; where
  C=$(counter "$NV"); V=$(chain); C0=$(sed -n 1p "$S/values.txt"); V0=$(sed -n 2p "$S/values.txt")
  echo "[$L] counter: recorded $C0, the TPM reads $C"; echo "[$L] chain:   recorded $V0, the TPM reads $V"
  [ "$C" = "$C0" ] || { echo "[$L] FAIL: the counter moved across the restart"; exit 1; }
  [ "$V" = "$V0" ] || { echo "[$L] FAIL: the chain index does not hold its value"; exit 1; }
  echo "[$L] PASS: both values are exactly as recorded"
  start
  "${OCW[@]}" status | python3 -c "import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is False and d['tpm_bound'] is True, d"
  out=$("$OC" freeze 2>&1) || { echo "[$L] FAIL: the first fresh call after the restart was refused: $out"; exit 1; }
  "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null
  "${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin)
assert d['boot_armed'] is True and d['tpm_last_fresh'] is True and d['frozen'] is False and int(d['tpm_chain']['handle'],16)==int('$CH',16), d
print('[$L] PASS: the state opened on the first fresh call and sealed twice:', {k:d[k] for k in ['boot_armed','tpm_last_fresh','tpm_expected']})"
  stop; record
  [ "$(printf '%d' "0x$(sed -n 1p "$S/values.txt")")" = "$(( $(printf '%d' "0x$C0") + 2 ))" ] || { echo "[$L] FAIL: two seals did not move the counter by two"; exit 1; }
  [ "$(sed -n 2p "$S/values.txt")" != "$V0" ] || { echo "[$L] FAIL: two seals left the chain value where it was"; exit 1; }
  echo "[$L] recorded for the next round: counter $(sed -n 1p "$S/values.txt") chain $(sed -n 2p "$S/values.txt")" ;;
contrast-setup)
  ! handles | grep -qi "^- $(norm "$CT")$" || { echo "REFUSED: $CT is in use on this TPM"; exit 1; }
  : > "$S/contrast.defining"                 # said before the index exists, so a teardown after a failure here removes it
  tpm2_nvdefine -C o -s 8 -a "authread|authwrite|no_da|nt=counter|orderly" "$CT" >/dev/null
  tpm2_nvincrement -C "$CT" "$CT"; tpm2_nvincrement -C "$CT" "$CT"
  counter "$CT" > "$S/contrast.txt"; echo "contrast (orderly counter at $CT): $(cat "$S/contrast.txt")" ;;
contrast-check)
  L=${2:?a label}; X=$(counter "$CT" 2>/dev/null || true); X0=$(cat "$S/contrast.txt")
  if [ "$X" = "$X0" ]; then echo "[$L] NOTE: the ORDERLY counter reads the same ($X)"
  else echo "[$L] NOTE: the ORDERLY counter held $X0 and reads '${X:-unreadable}' — a wallet on it would be STATE_STALE until the owner anchors"; fi
  [ -n "$X" ] && echo "$X" > "$S/contrast.txt" || true ;;
teardown)
  "$SD" tpm-teardown --tcti "$TCTI" --ak-handle "$AK" --nv-index "$NV" --chain-index "$CH" --setup-file "$S/tpm-chain-record.json"
  if [ -e "$S/contrast.defining" ] && handles | grep -qi "^- $(norm "$CT")$"; then tpm2_nvundefine -C o "$CT" >/dev/null; fi
  handles > "$S/handles-after.txt"
  # a leftover is a failure, and the records stay for whoever removes it by hand
  if ! diff -u "$S/handles-before.txt" "$S/handles-after.txt"; then echo "TEARDOWN FAILED: the TPM's handle lists differ from before (records kept in $S)"; exit 1; fi
  echo "TPM handle lists: identical to before"
  rm -rf "$S" ;;
*) sed -n 2,17p "$0"; exit 2 ;;
esac
