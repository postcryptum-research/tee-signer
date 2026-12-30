#!/usr/bin/env bash
# REQ-r9, the `tss` transport against a REAL local TPM (a laptop's PTT/dTPM or a VM's vTPM), nosgx
# daemon: tpm-setup at explicit handles (refusals for occupied ones), anchor from an attested
# certify, counter follows the seals, unattended restart auto-arms, a rolled-back state is
# STATE_STALE, re-anchor, tpm-teardown by the explicit handles — and the TPM's handle lists are
# bit-for-bit what they were before (nothing of anyone else's touched, nothing of ours left).
#
# Needs: /dev/tpmrm0 (group tss), tpm2-tools (for the before/after snapshots only),
#   (cd host/signerd && cargo build --features nosgx,tss) and (cd owner/owner-cli && cargo build).
# Handles: TSS_AK (default 0x81000200) and TSS_NV (default 0x01800200) must be FREE on this TPM —
#   the script refuses to run otherwise (it never evicts). Pick others with these two variables.
#   TSS_CHAIN (default 0x01800201) is the NV index of the chain (REQ-r18): free as well; the daemon defines it at
#   the born-bound wallet's init and the script's teardown removes it by the record taken after that init.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
S=${E2E_DIR:-/tmp/tee-signer-e2e-tss}; rm -rf "$S"; mkdir -p "$S/state"
SD=$ROOT/host/signerd/target/debug/signerd; OC=$ROOT/owner/owner-cli/target/debug/owner-cli
OCW=("$OC" --wallet-record "$S/wallet.json")   # the owner's commands with the record: the counts and the policy follow (REQ-r12)
AK=${TSS_AK:-0x81000200}; NV=${TSS_NV:-0x01800200}; CH=${TSS_CHAIN:-0x01800201}; TCTI=${TSS_TCTI:-device:/dev/tpmrm0}
[ -x "$SD" ] || { echo "build first: (cd host/signerd && cargo build --features nosgx,tss)"; exit 1; }
[ -x "$OC" ] || { echo "build first: (cd owner/owner-cli && cargo build)"; exit 1; }
[ -w /dev/tpmrm0 ] || { echo "no writable /dev/tpmrm0 (group tss?)"; exit 1; }
unset SIGNERD_TPM_AUTH   # the isolated-test configuration: empty auth (a shared TPM sets it)

echo "=== before: the TPM's persistent handles and NV indices (must be unchanged at the end) ==="
tpm2_getcap handles-persistent > "$S/handles-before.txt"; tpm2_getcap handles-nv-index >> "$S/handles-before.txt"
# tpm2_getcap prints 0x1800200 (no leading zeros); normalise both sides for the occupancy check
norm() { printf '0x%x' "$1"; }
if grep -qi "^- $(norm "$AK")$" "$S/handles-before.txt" || grep -qi "^- $(norm "$NV")$" "$S/handles-before.txt" || grep -qi "^- $(norm "$CH")$" "$S/handles-before.txt"; then
  echo "REFUSING to run: $AK, $NV or $CH is already in use on this TPM — set TSS_AK/TSS_NV/TSS_CHAIN to free handles"; exit 1
fi
tr '\n' ' ' < "$S/handles-before.txt"; echo

SDPID=
cleanup() {
  [ -n "$SDPID" ] && { kill "$SDPID" 2>/dev/null || true; wait "$SDPID" 2>/dev/null || true; }
  echo "--- teardown by the explicit handles ---"
  # the chain index exists only after the born-bound wallet's init: removed by the record taken then (its Name)
  TD=(--tcti "$TCTI" --ak-handle "$AK" --nv-index "$NV" --setup-file "$S/tpm-setup.json")
  [ -s "$S/tpm-chain-record.json" ] && TD=(--tcti "$TCTI" --ak-handle "$AK" --nv-index "$NV" --chain-index "$CH" --setup-file "$S/tpm-chain-record.json")
  "$SD" tpm-teardown "${TD[@]}" 2>/dev/null || echo "TEARDOWN FAILED — remove by hand: tpm2_nvundefine $CH; tpm2_nvundefine $NV; tpm2_evictcontrol -C o -c $AK"
  tpm2_getcap handles-persistent > "$S/handles-after.txt"; tpm2_getcap handles-nv-index >> "$S/handles-after.txt"
  if diff -u "$S/handles-before.txt" "$S/handles-after.txt" >/dev/null; then echo "  TPM handle lists: identical to before ✓"; else echo "  TPM HANDLE LISTS DIFFER:"; diff -u "$S/handles-before.txt" "$S/handles-after.txt" || true; exit 1; fi
}
trap cleanup EXIT

echo "=== tpm-setup: refusals first (nothing is created by a refused call) ==="
if out=$("$SD" tpm-setup --tcti "$TCTI" --ak-handle 0x81000100 --nv-index "$NV" --out "$S/never.json" 2>&1); then echo "UNEXPECTED: setup on an OCCUPIED ak handle accepted: $out"; exit 1; fi
case "$out" in *REFUSED*"already in use"*) echo "  occupied ak handle (0x81000100 = the owner's key on this laptop) → refused ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
if out=$("$SD" tpm-setup --tcti "$TCTI" --ak-handle "$AK" --nv-index 0x01c00002 --out "$S/never.json" 2>&1); then echo "UNEXPECTED: setup on an OCCUPIED nv index accepted: $out"; exit 1; fi
case "$out" in *REFUSED*"already defined"*) echo "  occupied nv index (0x01c00002 = the EK certificate) → refused ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
tpm2_getcap handles-persistent > "$S/h.txt"; tpm2_getcap handles-nv-index >> "$S/h.txt"; diff -q "$S/handles-before.txt" "$S/h.txt" >/dev/null && echo "  refusals created nothing ✓"
if out=$("$SD" tpm-setup --tcti "$TCTI" --ak-handle "$AK" --nv-index "$NV" --chain-index 0x01c00002 --out "$S/never.json" 2>&1); then echo "UNEXPECTED: setup with an OCCUPIED chain index accepted: $out"; exit 1; fi
case "$out" in *REFUSED*"named for the chain"*) echo "  occupied chain index → refused, and nothing was created ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
tpm2_getcap handles-persistent > "$S/h.txt"; tpm2_getcap handles-nv-index >> "$S/h.txt"; diff -q "$S/handles-before.txt" "$S/h.txt" >/dev/null || { echo "UNEXPECTED: a refused setup left something"; exit 1; }
echo "=== tpm-setup at $AK / $NV, the chain handle $CH checked free (the FAQ's command form) ==="
"$SD" tpm-setup --tcti "$TCTI" --ak-handle "$AK" --nv-index "$NV" --chain-index "$CH" --out "$S/tpm-setup.json" 2>/dev/null
grep -qi "^- $(norm "$CH")$" <(tpm2_getcap handles-nv-index) && { echo "UNEXPECTED: tpm-setup defined the chain index"; exit 1; } || echo "  the chain index is not created by tpm-setup ✓"
# a new counter index does not start at 0: the TPM seeds it above the last value of any counter ever
# deleted on it (monotonic across define/undefine, TPM 2.0 part 1) — only equality with the sealed
# expectation ever matters, the absolute value is opaque
python3 -c "import json;d=json.load(open('$S/tpm-setup.json'));assert d['counter']>=1 and len(d['ak_pk_hex'])==130 and len(d['nv_name_hex'])==68, d;print('  created:', {k:(v[:20]+'…' if isinstance(v,str) and len(v)>24 else v) for k,v in d.items()})"
if out=$("$SD" tpm-setup --tcti "$TCTI" --ak-handle "$AK" --nv-index "$NV" --out "$S/never.json" 2>&1); then echo "UNEXPECTED: a second setup on our own handles accepted: $out"; exit 1; fi
[ ! -e "$S/never.json" ] || { echo "UNEXPECTED: a refused setup wrote its --out"; exit 1; }
echo "  a second setup on the same handles → refused (occupied) ✓"
echo "=== teardown resolves its EXACT target (RESP-r9 Q8): a foreign key at the ak handle, a wrong record, no record — all refused, nothing touched ==="
if out=$("$SD" tpm-teardown --tcti "$TCTI" --ak-handle 0x81000100 --nv-index 0x01800201 --setup-file "$S/tpm-setup.json" 2>&1); then echo "UNEXPECTED: teardown of a foreign key accepted: $out"; exit 1; fi
case "$out" in *REFUSED*"public key differs"*) echo "  foreign key (the owner's 0x81000100) → refused: not the recorded key ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
python3 -c "import json;d=json.load(open('$S/tpm-setup.json'));d['nv_name_hex']='000b'+'ab'*32;json.dump(d,open('$S/tpm-setup-wrong.json','w'))"
if out=$("$SD" tpm-teardown --tcti "$TCTI" --ak-handle "$AK" --nv-index "$NV" --setup-file "$S/tpm-setup-wrong.json" 2>&1); then echo "UNEXPECTED: teardown with a wrong record accepted: $out"; exit 1; fi
case "$out" in *REFUSED*"its Name differs"*) echo "  our handles but a record naming another index → refused ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
if out=$("$SD" tpm-teardown --tcti "$TCTI" --ak-handle "$AK" --nv-index "$NV" --setup-file "$S/does-not-exist.json" 2>&1); then echo "UNEXPECTED: teardown without a record accepted: $out"; exit 1; fi
echo "  no record file → refused ✓"
tpm2_getcap handles-persistent > "$S/h2.txt"; tpm2_getcap handles-nv-index >> "$S/h2.txt"
grep -qi "^- $(norm "$AK")$" "$S/h2.txt" && grep -qi "^- $(norm "$NV")$" "$S/h2.txt" && echo "  our two objects still there ✓"

echo "=== the daemon with SIGNERD_TPM=tss:… from the first start ==="
export SIGNERD_TPM="tss:$TCTI?ak=$AK&nv=$NV"
"$SD" run --state-dir "$S/state" --listen 127.0.0.1:7393 > "$S/signerd.log" 2>&1 &
SDPID=$!; sleep 1.5
export SIGNERD_URL=http://127.0.0.1:7393 SIGNERD_TOKEN_FILE=$S/state/token OWNER_PASSPHRASE=test-passphrase-123
"$OC" keygen --out "$S/owner.key" --role owner >/dev/null; "$OC" keygen --out "$S/recovery.key" --role recovery >/dev/null
RPK=$("$OC" pubkey --key "$S/recovery.key")
"$OC" init --network regtest --owner "$S/owner.key" --recovery-pk "$RPK" --out "$S/wallet.json" | grep -E "tier|fingerprint"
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
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['tpm_bound'] is False and d['host_unattested']['tpm_transport'].startswith('tss:'), d
print('  installed, unanchored:', {k:d[k] for k in ['installed','tpm_bound']} | {'tpm_transport': d['host_unattested']['tpm_transport']})"

echo "--- the owner anchors from an ATTESTED certify over the owner's nonce (C-R9-D; a real TPMS_ATTEST through the fixed-layout parser) ---"
"$SD" tpm-info --state-dir "$S/state" --url http://127.0.0.1:7393 --out "$S/tpm-info.json"
openssl rand -hex 32 > "$S/anchor-nonce.txt"
"$SD" tpm-certify --state-dir "$S/state" --url http://127.0.0.1:7393 --nonce-file "$S/anchor-nonce.txt" --out "$S/anchor-proof.json"
python3 -c "import json;d=json.load(open('$S/anchor-proof.json'))['response'];print('  real TPMS_ATTEST:', len(d['attest_hex'])//2, 'bytes (magic', d['attest_hex'][:8], 'type', d['attest_hex'][8:12] + '), sig', len(d['sig_hex'])//2, 'bytes')"
echo "--- REQ-r9a, the 2026-11-18 case against the real TPM: two state writes between the owner's certify and the anchor's apply; the anchor pins the LIVE counter ---"
"$OC" freeze >/dev/null; "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null   # two persists → the PTT counter is 2 past the attested value
# REQ-r18: this wallet was born unbound, so the anchor binds it to the counter ALONE — refused until asked for in writing
if out=$("${OCW[@]}" anchor --key "$S/owner.key" --tpm-info-file "$S/tpm-info.json" --proof-file "$S/anchor-proof.json" --proof-nonce-file "$S/anchor-nonce.txt" 2>&1); then echo "UNEXPECTED: a counter-only anchor accepted without --counter-only: $out"; exit 1; fi
case "$out" in *"REFUSED to anchor"*"--counter-only"*) echo "  an anchor to the counter alone → refused until --counter-only";; *) echo "UNEXPECTED: $out"; exit 1;; esac
"${OCW[@]}" anchor --key "$S/owner.key" --tpm-info-file "$S/tpm-info.json" --proof-file "$S/anchor-proof.json" --proof-nonce-file "$S/anchor-nonce.txt" --counter-only | grep -E "attested counter|anchored"
C0=$(python3 -c "import json;print(json.load(open('$S/tpm-info.json'))['response']['counter'])")
"$SD" tpm-info --state-dir "$S/state" --url http://127.0.0.1:7393 --out "$S/tpm-info-anchored.json"
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); t=json.load(open('$S/tpm-info-anchored.json'))['response']
assert d['tpm_bound'] is True and d['tpm_expected'] == $C0 + 3 and t['counter'] == d['tpm_expected'], (d, t)
print('  anchored (REQ-r9a): attested', $C0, '+ 2 persists in the window + 1 = expects', d['tpm_expected'], '== TPM counter', t['counter'], '✓')
print('  anchored:', {k:d[k] for k in ['tpm_bound','tpm_expected','tpm_last_fresh','boot_armed']})"
echo "--- every seal: nonce → NV_Certify → deposit → call, then NV_Increment; the TPM's counter equals the blob's expectation ---"
"$OC" freeze >/dev/null; "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null
"$SD" tpm-info --state-dir "$S/state" --url http://127.0.0.1:7393 --out "$S/tpm-info2.json"
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); t=json.load(open('$S/tpm-info2.json'))['response']
assert d['tpm_expected'] == $C0 + 5 and d['tpm_last_fresh'] is True and t['counter'] == d['tpm_expected'], (d, t)
print('  after freeze+unfreeze: expected', d['tpm_expected'], '== TPM counter', t['counter'], '✓')"
echo "--- an UNATTENDED restart: the fresh counter arms the load, no owner ---"
kill $SDPID; wait $SDPID 2>/dev/null || true
"$SD" run --state-dir "$S/state" --listen 127.0.0.1:7393 >> "$S/signerd.log" 2>&1 &
SDPID=$!; sleep 1.5
"${OCW[@]}" status | python3 -c "import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is False; print('  after restart: boot_armed', d['boot_armed'])"
"$OC" freeze >/dev/null
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is True and d['tpm_last_fresh'] is True and d['frozen'] is True, d
print('  after one fresh call:', {k:d[k] for k in ['boot_armed','tpm_last_fresh','tpm_expected']})"
"${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null
echo "--- the ROLLBACK: an older state file restored, restart — STATE_STALE against the real counter, no auto-arm ---"
cp "$S/state/state.sealed" "$S/state.sealed.old"
"$OC" freeze >/dev/null; "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null
"${OCW[@]}" status >/dev/null 2>&1   # the record saw both operations (REQ-r12)
kill $SDPID; wait $SDPID 2>/dev/null || true
cp "$S/state.sealed.old" "$S/state/state.sealed"
"$SD" run --state-dir "$S/state" --listen 127.0.0.1:7393 >> "$S/signerd.log" 2>&1 &
SDPID=$!; sleep 1.5
if out=$("$OC" freeze 2>&1); then echo "UNEXPECTED: a rolled-back state was accepted: $out"; exit 1; fi
case "$out" in *STATE_STALE*) echo "  refused: STATE_STALE ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is False and d['tpm_last_fresh'] is False, d
print('  rolled back:', {k:d[k] for k in ['boot_armed','tpm_last_fresh','tpm_expected']})"
echo "--- the owner re-anchors (attended override) — this time the R8 FILE-EXCHANGE form, exactly as the FAQ describes it for the server: status file in, anchor.msg out, signerd submit ---"
"$SD" status --state-dir "$S/state" --url http://127.0.0.1:7393 --out "$S/status.json"
openssl rand -hex 32 > "$S/anchor-nonce2.txt"
"$SD" tpm-certify --state-dir "$S/state" --url http://127.0.0.1:7393 --nonce-file "$S/anchor-nonce2.txt" --out "$S/anchor-proof2.json"
# REQ-r12: the tool refuses the override over the count regression (ops behind, seq equal) until the owner says they investigated — offline too
if out=$(unset SIGNERD_URL SIGNERD_TOKEN_FILE; "$OC" --status-file "$S/status.json" --wallet-record "$S/wallet.json" --out "$S/anchor2.msg" anchor --key "$S/owner.key" --tpm-info-file "$S/tpm-info.json" --proof-file "$S/anchor-proof2.json" --proof-nonce-file "$S/anchor-nonce2.txt" 2>&1); then echo "UNEXPECTED: anchor over a rollback signature accepted: $out"; exit 1; fi
case "$out" in *"ROLLBACK SIGNATURE: ops "*"REFUSED to anchor over a rollback signature"*) echo "  refused: ops behind ✓ (the owner investigates, then repeats with --i-have-investigated)";; *) echo "UNEXPECTED: $out"; exit 1;; esac
(unset SIGNERD_URL SIGNERD_TOKEN_FILE; "$OC" --status-file "$S/status.json" --wallet-record "$S/wallet.json" --out "$S/anchor2.msg" anchor --key "$S/owner.key" --tpm-info-file "$S/tpm-info.json" --proof-file "$S/anchor-proof2.json" --proof-nonce-file "$S/anchor-nonce2.txt" --i-have-investigated | grep -E "attested counter|after .signerd submit")
[ -s "$S/anchor2.msg" ] || { echo "UNEXPECTED: no anchor2.msg written"; exit 1; }
"$SD" submit --state-dir "$S/state" --url http://127.0.0.1:7393 --file "$S/anchor2.msg" --out "$S/anchor2.result.json"
python3 -c "import json;d=json.load(open('$S/anchor2.result.json'));assert d['ok'] is True, d;print('  submit:', {k:d[k] for k in ['ok','http_status']})"
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is True and d['tpm_bound'] is True, d; print('  re-anchored (file exchange):', {k:d[k] for k in ['boot_armed','tpm_expected']})"
"$OC" freeze >/dev/null; "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null

echo "=== REQ-r18: a wallet born bound to the counter ALONE is refused by the owner's tool unless asked for in writing ==="
kill "$SDPID"; wait "$SDPID" 2>/dev/null || true; SDPID=
G0=$S/genesis-counter-only; mkdir -p "$G0/state"
"$SD" run --state-dir "$G0/state" --listen 127.0.0.1:7393 > "$G0/signerd.log" 2>&1 &   # SIGNERD_TPM still names no chain
SDPID=$!; sleep 1.5
export SIGNERD_TOKEN_FILE=$G0/state/token
"$SD" tpm-info --state-dir "$G0/state" --url http://127.0.0.1:7393 --out "$G0/tpm-info.json"
openssl rand -hex 32 > "$G0/tpm-nonce.txt"
"$SD" tpm-certify --state-dir "$G0/state" --url http://127.0.0.1:7393 --nonce-file "$G0/tpm-nonce.txt" --out "$G0/tpm-proof.json"
if out=$("$OC" init --network regtest --owner "$S/owner.key" --recovery-pk "$RPK" --out "$G0/wallet.json" --tpm-info-file "$G0/tpm-info.json" --tpm-proof-file "$G0/tpm-proof.json" --tpm-proof-nonce-file "$G0/tpm-nonce.txt" --tpm-provenance none 2>&1); then echo "UNEXPECTED: a counter-only wallet recorded without --counter-only: $out"; exit 1; fi
case "$out" in *CARD_NO_CHAIN*"--counter-only"*) echo "  the card names no chain → refused, nothing recorded ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
[ ! -e "$G0/wallet.json" ] || { echo "UNEXPECTED: a record was written by a refused init"; exit 1; }

echo "=== R14 + REQ-r18: a wallet BORN BOUND to the same TPM, counter AND chain (genesis anchor; no separate anchor step) ==="
kill "$SDPID"; wait "$SDPID" 2>/dev/null || true; SDPID=
export SIGNERD_TPM="tss:$TCTI?ak=$AK&nv=$NV&chain=$CH"
G=$S/genesis; mkdir -p "$G/state"
"$SD" run --state-dir "$G/state" --listen 127.0.0.1:7393 > "$G/signerd.log" 2>&1 &
SDPID=$!; sleep 1.5
export SIGNERD_TOKEN_FILE=$G/state/token
OCG=("$OC" --wallet-record "$G/wallet.json")
"$SD" tpm-info --state-dir "$G/state" --url http://127.0.0.1:7393 --out "$G/tpm-info.json"
openssl rand -hex 32 > "$G/tpm-nonce.txt"
"$SD" tpm-certify --state-dir "$G/state" --url http://127.0.0.1:7393 --nonce-file "$G/tpm-nonce.txt" --out "$G/tpm-proof.json"
GA=(--tpm-info-file "$G/tpm-info.json" --tpm-proof-file "$G/tpm-proof.json" --tpm-proof-nonce-file "$G/tpm-nonce.txt")
# part B is fail-closed: a TPM without a provenance statement is refused before anything is sent
if out=$("$OC" init --network regtest --owner "$S/owner.key" --recovery-pk "$RPK" --out "$G/wallet.json" "${GA[@]}" 2>&1); then echo "UNEXPECTED: init with a TPM but no --tpm-provenance accepted: $out"; exit 1; fi
case "$out" in *"--tpm-provenance"*) echo "  no provenance statement → refused ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
[ ! -e "$G/wallet.json" ] || { echo "UNEXPECTED: a record was written by a refused init"; exit 1; }
# the laptop's PTT has no certified platform key: the owner states `none`, and the record says so
"$OC" init --network regtest --owner "$S/owner.key" --recovery-pk "$RPK" --out "$G/wallet.json" "${GA[@]}" --tpm-provenance none 2>&1 | grep -E "tier|fingerprint|genesis|provenance|WARNING" || true
python3 -c "
import json;r=json.load(open('$G/wallet.json'));g=r['genesis'];i=json.load(open('$G/tpm-info.json'))['response']
assert g['ak_pk']==i['ak_pk_hex'] and g['nv_name']==i['nv_name_hex'], (g,i)
assert g['counter_at_init']>=g['owner_read'] and g['provenance']=='none', g
print('  born bound: birth counter', g['counter_at_init'], '>= the owner\'s attested read', g['owner_read'], '; provenance', g['provenance'], '✓')"
# REQ-r18: the daemon defined the chain index from the card's key and the TPM took the enclave's first authorisation;
# the Name the TPM reports is the one the owner's tool computed from the attested card
"$SD" tpm-info --state-dir "$G/state" --url http://127.0.0.1:7393 --out "$G/tpm-info-born.json"
python3 -c "
import json;c=json.load(open('$G/wallet.json'))['genesis']['chain'];i=json.load(open('$G/tpm-info-born.json'))['response']
assert int(c['handle'],16)==int('$CH',16) and i['chain_handle']==int('$CH',16), (c,i)
assert i['chain_name_hex']==c['name'], (c,i)
json.dump(i,open('$S/tpm-chain-record.json','w'))
print('  born with a chain: index', c['handle'], '— the TPM reports the Name computed from the card ✓')"
"${OCG[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['tpm_bound'] is True and d['installed'] is False, d
assert int(d['tpm_chain']['handle'],16)==int('$CH',16) and d['tpm_chain']['value']==json.load(open('$G/wallet.json'))['genesis']['chain']['birth_value'], d
print('  keys-only, already bound:', {k:d[k] for k in ['installed','tpm_bound','tpm_expected']}, 'chain at its birth value ✓')"
FPG=$(python3 -c "import json;print(json.load(open('$G/wallet.json'))['fingerprint'])")
sed "s/$FP/$FPG/" "$S/mandate.json" > "$G/mandate.json"
"${OCG[@]}" policy-sign --json "$G/mandate.json" --key "$S/owner.key" | tail -1
if "${OCG[@]}" status 2>&1 | grep -q "POLICY DIFFERS"; then echo "UNEXPECTED: the born-bound record reads the enclave's binding as a difference"; exit 1; fi
"${OCG[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['installed'] is True and d['tpm_bound'] is True and d['boot_armed'] is True, d
print('  installed born bound, no anchor step:', {k:d[k] for k in ['installed','tpm_bound','tpm_expected','boot_armed']})"
echo "--- unattended restart: the first fresh call arms the born-bound load, no owner, no anchor ---"
kill "$SDPID"; wait "$SDPID" 2>/dev/null || true
"$SD" run --state-dir "$G/state" --listen 127.0.0.1:7393 >> "$G/signerd.log" 2>&1 &
SDPID=$!; sleep 1.5
"${OCG[@]}" status | python3 -c "import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is False; print('  after restart: boot_armed', d['boot_armed'])"
"$OC" freeze >/dev/null
"${OCG[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is True and d['tpm_last_fresh'] is True and d['tpm_bound'] is True, d
print('  after one fresh call:', {k:d[k] for k in ['boot_armed','tpm_last_fresh','tpm_expected']})"
"${OCG[@]}" unfreeze --key "$S/owner.key" >/dev/null
echo "--- REQ-r18: the ROLLBACK on the chained wallet — STATE_STALE — and the owner's anchor WITH the chain ---"
cp "$G/state/state.sealed" "$G/state.sealed.old"
"$OC" freeze >/dev/null; "${OCG[@]}" unfreeze --key "$S/owner.key" >/dev/null
"${OCG[@]}" status >/dev/null 2>&1   # the record saw both operations
kill "$SDPID"; wait "$SDPID" 2>/dev/null || true
cp "$G/state.sealed.old" "$G/state/state.sealed"
"$SD" run --state-dir "$G/state" --listen 127.0.0.1:7393 >> "$G/signerd.log" 2>&1 &
SDPID=$!; sleep 1.5
if out=$("$OC" freeze 2>&1); then echo "UNEXPECTED: a rolled-back chained state was accepted: $out"; exit 1; fi
case "$out" in *STATE_STALE*) echo "  refused: STATE_STALE ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
openssl rand -hex 32 > "$G/anchor-nonce.txt"
"$SD" tpm-certify --state-dir "$G/state" --url http://127.0.0.1:7393 --nonce-file "$G/anchor-nonce.txt" --out "$G/anchor-proof.json"
GAN=(anchor --key "$S/owner.key" --tpm-info-file "$G/tpm-info.json" --proof-file "$G/anchor-proof.json" --proof-nonce-file "$G/anchor-nonce.txt")
if out=$("${OCG[@]}" "${GAN[@]}" 2>&1); then echo "UNEXPECTED: anchor over a rollback signature accepted: $out"; exit 1; fi
case "$out" in *"REFUSED to anchor over a rollback signature"*) echo "  refused: ops behind ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
"${OCG[@]}" "${GAN[@]}" --i-have-investigated 2>/dev/null | grep -E "^chain:|anchored" | cut -c1-150
"${OCG[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is True and d['tpm_bound'] is True and int(d['tpm_chain']['handle'],16)==int('$CH',16), d
print('  re-anchored with the chain:', {k:d[k] for k in ['boot_armed','tpm_expected']})"
"$OC" freeze >/dev/null; "${OCG[@]}" unfreeze --key "$S/owner.key" >/dev/null
"${OCG[@]}" status | python3 -c "import json,sys;d=json.load(sys.stdin); assert d['tpm_last_fresh'] is True and d['frozen'] is False, d; print('  and it serves again ✓')"
echo "=== issue #75: tpm-teardown --chain-only removes the chain index ALONE (the FAQ's command form); the key and the counter stay ==="
if out=$("$SD" tpm-teardown --tcti "$TCTI" --chain-only --chain-index "$CH" --setup-file "$S/tpm-setup.json" 2>&1); then echo "UNEXPECTED: chain-only teardown by a record without a chain accepted: $out"; exit 1; fi
case "$out" in *REFUSED*"does not record a chain index"*) echo "  a record taken before init (no chain in it) → refused ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
python3 -c "import json;d=json.load(open('$S/tpm-chain-record.json'));d['chain_name_hex']='000b'+'cd'*32;json.dump(d,open('$S/tpm-chain-record-wrong.json','w'))"
if out=$("$SD" tpm-teardown --tcti "$TCTI" --chain-only --chain-index "$CH" --setup-file "$S/tpm-chain-record-wrong.json" 2>&1); then echo "UNEXPECTED: chain-only teardown by a record naming another index accepted: $out"; exit 1; fi
case "$out" in *REFUSED*"its Name differs"*) echo "  a record naming another chain index → refused ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
if out=$("$SD" tpm-teardown --tcti "$TCTI" --chain-only --chain-index "$NV" --setup-file "$S/tpm-chain-record.json" 2>&1); then echo "UNEXPECTED: chain-only teardown aimed at the COUNTER accepted: $out"; exit 1; fi
case "$out" in *REFUSED*"not a tee-signer chain index"*) echo "  the counter's handle given as the chain index → refused: not a chain index ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
if out=$("$SD" tpm-teardown --tcti "$TCTI" --chain-only --chain-index "$CH" --ak-handle "$AK" --nv-index "$NV" --setup-file "$S/tpm-chain-record.json" 2>&1); then echo "UNEXPECTED: --chain-only together with the key and the counter accepted: $out"; exit 1; fi
echo "  --chain-only together with --ak-handle/--nv-index → refused by the command line ✓"
if out=$("$SD" tpm-teardown --tcti "$TCTI" --chain-only --setup-file "$S/tpm-chain-record.json" 2>&1); then echo "UNEXPECTED: --chain-only without --chain-index accepted: $out"; exit 1; fi
echo "  --chain-only without --chain-index → refused by the command line ✓"
tpm2_getcap handles-persistent > "$S/h3.txt"; tpm2_getcap handles-nv-index >> "$S/h3.txt"
grep -qi "^- $(norm "$AK")$" "$S/h3.txt" && grep -qi "^- $(norm "$NV")$" "$S/h3.txt" && grep -qi "^- $(norm "$CH")$" "$S/h3.txt" || { echo "UNEXPECTED: a refused chain-only teardown removed something"; exit 1; }
echo "  the refusals removed nothing ✓"
# the TPM library logs its "Closing context" lines on stdout: the command's own lines are the ones without its tag
out=$("$SD" tpm-teardown --tcti "$TCTI" --chain-only --chain-index "$CH" --setup-file "$S/tpm-chain-record.json" 2>/dev/null | grep -v 'tss_esapi::')
case "$out" in "undefined chain index "*) echo "  $out ✓";; *) echo "UNEXPECTED: $out"; exit 1;; esac
[ "$(printf '%s\n' "$out" | wc -l)" = 1 ] || { echo "UNEXPECTED: chain-only teardown reported more than the chain index: $out"; exit 1; }
tpm2_getcap handles-persistent > "$S/h4.txt"; tpm2_getcap handles-nv-index >> "$S/h4.txt"
if grep -qi "^- $(norm "$CH")$" "$S/h4.txt"; then echo "UNEXPECTED: the chain index is still defined"; exit 1; fi
grep -qi "^- $(norm "$AK")$" "$S/h4.txt" && grep -qi "^- $(norm "$NV")$" "$S/h4.txt" || { echo "UNEXPECTED: chain-only teardown removed the key or the counter"; exit 1; }
echo "  the chain index is gone; the attestation key and the counter are still there ✓"
echo "e2e-tss-local: OK (REQ-r9 against a real TPM, REQ-r12 the override over a count regression, R14 a wallet born bound, REQ-r18 its chain index, #75 the chain-only teardown; proofs: $S)"
