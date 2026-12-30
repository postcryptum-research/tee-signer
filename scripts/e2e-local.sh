#!/usr/bin/env bash
# Owner flow end to end against a simulated signerd (nosgx): keys, init, recovery check, install,
# tighten (applies), loosen (pending) + cancel by the recovery key, freeze/unfreeze; REQ-r7 arm after a
# restart; REQ-r9 the TPM counter (software stand-in); REQ-r12 the override bindings — the owner's record
# follows every owner operation (every owner command carries --wallet-record, as the FAQ tells the owner).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
S=${E2E_DIR:-/tmp/tee-signer-e2e-local}; rm -rf "$S"; mkdir -p "$S/state"
SD=$ROOT/host/signerd/target/debug/signerd; OC=$ROOT/owner/owner-cli/target/debug/owner-cli
OCW=("$OC" --wallet-record "$S/wallet.json")   # the owner's commands with the record: the counts and the policy follow (REQ-r12)
"$SD" run --state-dir "$S/state" --listen 127.0.0.1:7391 > "$S/signerd.log" 2>&1 &
SDPID=$!; trap 'kill $SDPID 2>/dev/null || true' EXIT; sleep 1.5
export SIGNERD_URL=http://127.0.0.1:7391 SIGNERD_TOKEN_FILE=$S/state/token OWNER_PASSPHRASE=test-passphrase-123
"$OC" keygen --out "$S/owner.key" --role owner >/dev/null; "$OC" keygen --out "$S/recovery.key" --role recovery >/dev/null
OPK=$("$OC" pubkey --key "$S/owner.key"); RPK=$("$OC" pubkey --key "$S/recovery.key")
"$OC" init --network regtest --owner "$S/owner.key" --recovery-pk "$RPK" --out "$S/wallet.json" | grep -E "tier|xpub|fingerprint"
# init never writes over a record: the file may hold the only copy of another wallet's recovery blob (#132)
if "$OC" init --network regtest --owner "$S/owner.key" --recovery-pk "$RPK" --out "$S/wallet.json" > "$S/refused.txt" 2>&1; then echo "UNEXPECTED: init wrote over a record"; exit 1; fi
grep -q "REFUSED: .*wallet.json exists" "$S/refused.txt" || { echo "UNEXPECTED refusal:"; cat "$S/refused.txt"; exit 1; }; echo "  refused: a second init over the record"
"$OC" recovery-verify --wallet "$S/wallet.json" --recovery-key "$S/recovery.key"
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
"$OC" policy-build --json "$S/mandate.json" | grep -E "^  hash"
"${OCW[@]}" policy-sign --json "$S/mandate.json" --key "$S/owner.key" | tail -1
st() { "${OCW[@]}" status | python3 -c "import json,sys;d=json.load(sys.stdin);print('  status:', {k:d[k] for k in ['installed','nonce','seq','frozen','best_height','pending']})"; }
st
python3 - <<PY
import json;d=json.load(open('$S/mandate.json'));d['destinations']['unlisted']['maxPerTx']=500000;json.dump(d,open('$S/mandate2.json','w'))
d=json.load(open('$S/mandate.json'));d['destinations']['unlisted']['maxPerTx']=2000000;json.dump(d,open('$S/mandate3.json','w'))
PY
echo "--- #125: an update without the record, and a loosening without its confirmation, sign nothing ---"
if "$OC" policy-sign --json "$S/mandate2.json" --key "$S/owner.key" > "$S/refused.txt" 2>&1; then echo "UNEXPECTED: an update signed without the record"; exit 1; fi
grep -q POLICY_UPDATE_UNVERIFIED "$S/refused.txt" || { echo "UNEXPECTED refusal:"; cat "$S/refused.txt"; exit 1; }; echo "  refused: POLICY_UPDATE_UNVERIFIED"
if "${OCW[@]}" policy-sign --json "$S/mandate3.json" --key "$S/owner.key" < /dev/null > "$S/refused.txt" 2>&1; then echo "UNEXPECTED: a loosening signed unconfirmed"; exit 1; fi
grep -q LOOSENING_UNCONFIRMED "$S/refused.txt" || { echo "UNEXPECTED refusal:"; cat "$S/refused.txt"; exit 1; }; echo "  refused: LOOSENING_UNCONFIRMED"
echo "--- tighten ---"; "$OC" policy-show --json "$S/mandate2.json" | grep -E "DIFF|classification"; "${OCW[@]}" policy-sign --json "$S/mandate2.json" --key "$S/owner.key" | tail -1; st
echo "--- loosen (pending) then cancel with the RECOVERY key ---"; "${OCW[@]}" policy-sign --json "$S/mandate3.json" --key "$S/owner.key" --confirm-loosening | tail -1; st; "${OCW[@]}" cancel --key "$S/recovery.key"; st
echo "--- freeze (unauthenticated) / unfreeze (owner) ---"; "$OC" freeze; st
# issue #163: a record that has seen more owner messages than the enclave remembers (as when root presents an older,
# frozen state) refuses the unfreeze; a copy of the record stands in for it, so the real one is not touched
python3 -c "
import json; d=json.load(open('$S/wallet.json')); d['last_seen_nonce']=d.get('last_seen_nonce',0)+5
json.dump(d,open('$S/wallet-ahead.json','w'))"
if "$OC" --wallet-record "$S/wallet-ahead.json" unfreeze --key "$S/owner.key" > "$S/refused.txt" 2>&1; then echo "UNEXPECTED: an older state unfrozen"; exit 1; fi
grep -q "REFUSED to unfreeze over a rollback signature" "$S/refused.txt" || { echo "UNEXPECTED refusal:"; cat "$S/refused.txt"; exit 1; }; echo "  refused: unfreeze over a rollback signature"
"${OCW[@]}" status 2>/dev/null | python3 -c "import json,sys; assert json.load(sys.stdin)['frozen'] is True, 'the refused unfreeze changed the state'"
"${OCW[@]}" unfreeze --key "$S/owner.key"; st
echo "--- REQ-r7: a loosening pending, the signer frozen, then a RESTART = a pause until the owner arms this load ---"
"${OCW[@]}" policy-sign --json "$S/mandate3.json" --key "$S/owner.key" --confirm-loosening | tail -1; st
PENDING_BEFORE=$("${OCW[@]}" status 2>/dev/null | python3 -c "import json,sys;print(json.dumps(json.load(sys.stdin)['pending']))")
"$OC" freeze >/dev/null
kill $SDPID; wait $SDPID 2>/dev/null || true
"$SD" run --state-dir "$S/state" --listen 127.0.0.1:7391 >> "$S/signerd.log" 2>&1 &
SDPID=$!; trap 'kill $SDPID 2>/dev/null || true' EXIT; sleep 1.5
"${OCW[@]}" status 2>/dev/null | python3 -c "
import json,sys;d=json.load(sys.stdin)
assert d['boot_armed'] is False, 'a restarted enclave must be unarmed'
assert d['frozen'] is True, 'a freeze taken before the restart persists'
assert json.dumps(d['pending']) == '$PENDING_BEFORE', 'a pending loosening keeps its activation height across the restart'
assert d['auto_arm'] is False
print('  after restart:', {k:d[k] for k in ['boot_armed','frozen','pending','seq','nonce']})"
echo "--- the owner arms this load (the record on this machine: last_seen_seq $(python3 -c "import json;print(json.load(open('$S/wallet.json')).get('last_seen_seq'))")) ---"
"${OCW[@]}" arm --key "$S/owner.key"
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin)
assert d['boot_armed'] is True
assert d['frozen'] is True, 'arming does not unfreeze'
assert json.dumps(d['pending']) == '$PENDING_BEFORE', 'arming does not accelerate a pending loosening'
print('  after arm:', {k:d[k] for k in ['boot_armed','frozen','pending','seq','nonce']})"
echo "--- a second arm for the same load is refused (the nonce was spent; nothing to do) ---"
if out=$("${OCW[@]}" arm --key "$S/owner.key" 2>&1); then echo "UNEXPECTED: second arm accepted: $out"; exit 1; fi
case "$out" in *"already armed"*) echo "  refused: already armed";; *) echo "UNEXPECTED: $out"; exit 1;; esac
"${OCW[@]}" unfreeze --key "$S/owner.key"; "${OCW[@]}" cancel --key "$S/recovery.key"; st

echo "=== REQ-r9: the TPM counter as the freshness source (software stand-in: SIGNERD_TPM=software:FILE) ==="
# the daemon restarts WITH a TPM transport; the state is still unanchored, so nothing changes yet
kill $SDPID; wait $SDPID 2>/dev/null || true
export SIGNERD_TPM=software:$S/tpm.json
"$SD" run --state-dir "$S/state" --listen 127.0.0.1:7391 >> "$S/signerd.log" 2>&1 &
SDPID=$!; trap 'kill $SDPID 2>/dev/null || true' EXIT; sleep 1.5
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin)
assert d['tpm_bound'] is False and d['boot_armed'] is False, d
print('  unanchored after restart:', {k:d[k] for k in ['tpm_bound','tpm_expected','boot_armed']} | {'tpm_transport': d['host_unattested']['tpm_transport']})"
"${OCW[@]}" arm --key "$S/owner.key" >/dev/null
echo "--- the owner anchors: tpm-info + an attested certify over the owner's nonce (C-R9-D) ---"
"$SD" tpm-info --state-dir "$S/state" --url http://127.0.0.1:7391 --out "$S/tpm-info.json"
openssl rand -hex 32 > "$S/anchor-nonce.txt"
"$SD" tpm-certify --state-dir "$S/state" --url http://127.0.0.1:7391 --nonce-file "$S/anchor-nonce.txt" --out "$S/anchor-proof.json"
echo "--- REQ-r9a, the 2026-11-18 case: two state writes land between the owner's certify and the anchor's apply (the feed persisting blocks); the anchor must pin the LIVE counter, not the owner's snapshot ---"
"$OC" freeze >/dev/null; "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null   # two persists → the counter is 2 past the attested value
# REQ-r18: this wallet was born unbound, so the anchor binds it to the counter ALONE — refused until asked for in writing
if out=$("${OCW[@]}" anchor --key "$S/owner.key" --tpm-info-file "$S/tpm-info.json" --proof-file "$S/anchor-proof.json" --proof-nonce-file "$S/anchor-nonce.txt" 2>&1); then echo "UNEXPECTED: a counter-only anchor accepted without --counter-only: $out"; exit 1; fi
case "$out" in *"REFUSED to anchor"*"--counter-only"*) echo "  an anchor to the counter alone → refused until --counter-only";; *) echo "UNEXPECTED: $out"; exit 1;; esac
"${OCW[@]}" anchor --key "$S/owner.key" --tpm-info-file "$S/tpm-info.json" --proof-file "$S/anchor-proof.json" --proof-nonce-file "$S/anchor-nonce.txt" --counter-only
"$SD" tpm-info --state-dir "$S/state" --url http://127.0.0.1:7391 --out "$S/tpm-info-after.json"
python3 -c "import json;d=json.load(open('$S/tpm-info-after.json'))['response'];import urllib.request;s=json.load(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:7391/v1/status',headers={'Authorization':'Bearer '+open('$S/state/token').read().strip()})));assert s['tpm_expected']==d['counter'], ('REQ-r9a: blob expects', s['tpm_expected'], 'TPM at', d['counter']);print('  REQ-r9a: blob expects', s['tpm_expected'], '== TPM counter', d['counter'], '(attested value + 2 persists + 1) ✓')"
C0=$(python3 -c "import json;print(json.load(open('$S/tpm.json'))['counter'])")
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin)
assert d['tpm_bound'] is True and d['tpm_expected'] == $C0, d
print('  anchored:', {k:d[k] for k in ['tpm_bound','tpm_expected','tpm_last_fresh','boot_armed','nonce']})"
echo "--- every state change now carries a proof (the daemon does nonce → certify → deposit → call), and the counter follows ---"
"$OC" freeze >/dev/null; "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin)
assert d['tpm_expected'] == $C0 + 2 and d['tpm_last_fresh'] is True, d
print('  after freeze+unfreeze:', {k:d[k] for k in ['tpm_expected','tpm_last_fresh','frozen','nonce']})"
echo "--- an UNATTENDED restart: no owner, the fresh counter arms the load by itself ---"
kill $SDPID; wait $SDPID 2>/dev/null || true
"$SD" run --state-dir "$S/state" --listen 127.0.0.1:7391 >> "$S/signerd.log" 2>&1 &
SDPID=$!; trap 'kill $SDPID 2>/dev/null || true' EXIT; sleep 1.5
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is False, 'a reload starts unarmed'; print('  after restart:', {k:d[k] for k in ['boot_armed','tpm_last_fresh']})"
"$OC" freeze >/dev/null   # the first state-changing call: the proof is fresh → armed without the owner
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin)
assert d['boot_armed'] is True and d['tpm_last_fresh'] is True and d['frozen'] is True, d
print('  after one fresh call:', {k:d[k] for k in ['boot_armed','tpm_last_fresh','tpm_expected']})"
"${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null
echo "--- the ROLLBACK: root restores an older state file and restarts — STATE_STALE, no auto-arm, until the owner anchors ---"
cp "$S/state/state.sealed" "$S/state.sealed.old"
"$OC" freeze >/dev/null; "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null   # two more seals: the counter is 2 ahead of the old file
"${OCW[@]}" status >/dev/null 2>&1   # the record saw both operations
kill $SDPID; wait $SDPID 2>/dev/null || true
cp "$S/state.sealed.old" "$S/state/state.sealed"
"$SD" run --state-dir "$S/state" --listen 127.0.0.1:7391 >> "$S/signerd.log" 2>&1 &
SDPID=$!; trap 'kill $SDPID 2>/dev/null || true' EXIT; sleep 1.5
if out=$("$OC" freeze 2>&1); then echo "UNEXPECTED: a rolled-back state was accepted: $out"; exit 1; fi
case "$out" in *STATE_STALE*) echo "  refused: STATE_STALE";; *) echo "UNEXPECTED: $out"; exit 1;; esac
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin)
assert d['boot_armed'] is False and d['tpm_last_fresh'] is False, 'a stale proof never arms'
print('  rolled back:', {k:d[k] for k in ['boot_armed','tpm_last_fresh','tpm_expected']})"
echo "--- the owner's Anchor is the attended override; REQ-r12: the tool sees the count regression (seq is not behind — ops is) and refuses until the owner says they investigated ---"
openssl rand -hex 32 > "$S/anchor-nonce2.txt"
"$SD" tpm-certify --state-dir "$S/state" --url http://127.0.0.1:7391 --nonce-file "$S/anchor-nonce2.txt" --out "$S/anchor-proof2.json"
A2=(anchor --key "$S/owner.key" --tpm-info-file "$S/tpm-info.json" --proof-file "$S/anchor-proof2.json" --proof-nonce-file "$S/anchor-nonce2.txt")
if out=$("${OCW[@]}" "${A2[@]}" 2>&1); then echo "UNEXPECTED: anchor over a rollback signature accepted: $out"; exit 1; fi
case "$out" in *"ROLLBACK SIGNATURE: ops "*"REFUSED to anchor over a rollback signature"*) echo "  refused: ops behind (2 operations undone), seq equal";; *) echo "UNEXPECTED: $out"; exit 1;; esac
"${OCW[@]}" "${A2[@]}" --i-have-investigated 2>&1 | grep -E "ACCEPTED BY THE OWNER|^\{" | cut -c1-160
python3 -c "import json;a=json.load(open('$S/wallet.json'))['rollback_acceptances'];assert len(a)==1 and 'ops ' in a[0], a;print('  logged in the record:', a[0][:60]+'…')"
"${OCW[@]}" status | python3 -c "
import json,sys;d=json.load(sys.stdin); assert d['boot_armed'] is True and d['tpm_bound'] is True, d; print('  re-anchored:', {k:d[k] for k in ['boot_armed','tpm_expected','nonce']})"
echo "--- a lying host (the transport certifies a stale value / a foreign key): refused by name, nothing signs ---"
for LIE in stale sig nonce index parse; do
  kill $SDPID; wait $SDPID 2>/dev/null || true
  SIGNERD_TPM_LIE=$LIE "$SD" run --state-dir "$S/state" --listen 127.0.0.1:7391 >> "$S/signerd.log" 2>&1 &
  SDPID=$!; trap 'kill $SDPID 2>/dev/null || true' EXIT; sleep 1.5
  if out=$("$OC" freeze 2>&1); then echo "UNEXPECTED: lie=$LIE accepted: $out"; exit 1; fi
  case "$LIE:$out" in stale:*STATE_STALE*|sig:*TPM_SIG*|nonce:*TPM_NONCE*|index:*TPM_INDEX*|parse:*TPM_PARSE*) echo "  lie=$LIE → refused ${out##*reasons}";; *) echo "UNEXPECTED for lie=$LIE: $out"; exit 1;; esac
done
kill $SDPID; wait $SDPID 2>/dev/null || true
"$SD" run --state-dir "$S/state" --listen 127.0.0.1:7391 >> "$S/signerd.log" 2>&1 &
SDPID=$!; trap 'kill $SDPID 2>/dev/null || true' EXIT; sleep 1.5
"$OC" freeze >/dev/null; "${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null; st

echo "=== REQ-r12 (F-2026-12-01-01): the override sees every operation — a reverted POLICY is refused whatever the counts say ==="
restart_with() { kill $SDPID; wait $SDPID 2>/dev/null || true; cp "$1" "$S/state/state.sealed"; "$SD" run --state-dir "$S/state" --listen 127.0.0.1:7391 >> "$S/signerd.log" 2>&1 & SDPID=$!; trap 'kill $SDPID 2>/dev/null || true' EXIT; sleep 1.5; }
echo "--- (a) the owner tightens (the record follows); root restores the pre-tightening blob ---"
"${OCW[@]}" status >/dev/null 2>&1; cp "$S/state/state.sealed" "$S/state.sealed.pre-tighten"
python3 -c "import json;d=json.load(open('$S/mandate2.json'));d['destinations']['unlisted']['maxPerTx']=250000;json.dump(d,open('$S/mandate4.json','w'))"
M4=$("$OC" policy-build --json "$S/mandate4.json" | grep -E "^  hash" | awk '{print $2}')
"${OCW[@]}" policy-sign --json "$S/mandate4.json" --key "$S/owner.key" | tail -1; st
restart_with "$S/state.sealed.pre-tighten"
if out=$("$OC" freeze 2>&1); then echo "UNEXPECTED: the pre-tightening blob was taken as fresh: $out"; exit 1; fi
case "$out" in *STATE_STALE*) echo "  rolled back to the pre-tightening blob: STATE_STALE (the counter is 1 ahead)";; *) echo "UNEXPECTED: $out"; exit 1;; esac
out=$("${OCW[@]}" status 2>&1 >/dev/null)
case "$out" in *"POLICY DIFFERS"*"mandate: you installed ${M4:0:16}"*"REVERT"*) echo "  status: POLICY DIFFERS — the mandate REVERT is named";; *) echo "UNEXPECTED: $out"; exit 1;; esac
openssl rand -hex 32 > "$S/anchor-nonce3.txt"
"$SD" tpm-certify --state-dir "$S/state" --url http://127.0.0.1:7391 --nonce-file "$S/anchor-nonce3.txt" --out "$S/anchor-proof3.json"
A3=(anchor --key "$S/owner.key" --tpm-info-file "$S/tpm-info.json" --proof-file "$S/anchor-proof3.json" --proof-nonce-file "$S/anchor-nonce3.txt")
echo "--- the tool refuses to build the override: the counts first, then the policy — investigated or not ---"
if out=$("${OCW[@]}" "${A3[@]}" 2>&1); then echo "UNEXPECTED: $out"; exit 1; fi
case "$out" in *"REFUSED to anchor over a rollback signature"*) echo "  refused: ops behind";; *) echo "UNEXPECTED: $out"; exit 1;; esac
if out=$("${OCW[@]}" "${A3[@]}" --i-have-investigated 2>&1); then echo "UNEXPECTED: $out"; exit 1; fi
case "$out" in *"POLICY DIFFERS: mandate: you installed"*"REFUSED to anchor: the policy the enclave holds is not the one your record expects"*) echo "  refused: the policy (mandate REVERT), --i-have-investigated notwithstanding";; *) echo "UNEXPECTED: $out"; exit 1;; esac
if out=$("${OCW[@]}" "${A3[@]}" --accept-policy "$(printf '0%.0s' $(seq 64))" --i-have-investigated 2>&1); then echo "UNEXPECTED: $out"; exit 1; fi
case "$out" in *"is not the digest the enclave attests"*) echo "  refused: --accept-policy with a digest other than the attested one";; *) echo "UNEXPECTED: $out"; exit 1;; esac
echo "--- a record whose digest was tampered (every compared field agrees with the enclave, the digest does not): the tool refuses on its own ---"
# (the enclave's own ARM_POLICY_MISMATCH is unreachable from here with a correct tool: a status is believed only under the
#  identity key's attestation and carries this load's challenge, so the only status the tool can be shown is this load's,
#  which shows the reverted policy — the replay test drives the enclave's check directly)
cp "$S/wallet.json" "$S/wallet.json.bak"
"$OC" status 2>/dev/null > "$S/status-rolled-back.json"
python3 -c "
import json;p='$S/wallet.json';w=json.load(open(p));st=json.load(open('$S/status-rolled-back.json'))
w['policy']['mandate_hash']=st['mandate_hash']; w['policy']['digest']='00'*32
w['last_seen_ops']=st['ops']; w['last_seen_nonce']=st['nonce']; w['last_seen_seq']=st['seq']; json.dump(w,open(p,'w'),indent=2)"
if out=$("${OCW[@]}" "${A3[@]}" 2>&1); then echo "UNEXPECTED: an override was built from a record with a wrong policy digest: $out"; exit 1; fi
case "$out" in *"invisible field changed"*"REFUSED to anchor: the policy"*) echo "  refused: the record's digest disagrees with the attested one while every compared field agrees (an invisible field)";; *) echo "UNEXPECTED: $out"; exit 1;; esac
cp "$S/wallet.json.bak" "$S/wallet.json"
echo "--- the sanctioned path: the attested digest typed back with --i-have-investigated (both digests logged); then the owner re-installs the tightening ---"
DIG=$(python3 -c "import json;print(json.load(open('$S/status-rolled-back.json'))['policy_digest'])")
"${OCW[@]}" "${A3[@]}" --accept-policy "$DIG" --i-have-investigated 2>&1 | grep -E "ACCEPTED BY THE OWNER|^\{" | cut -c1-160
python3 -c "import json;a=json.load(open('$S/wallet.json'))['rollback_acceptances'];assert len(a)==3 and 'with --i-have-investigated over: ops ' in a[1] and 'accepted the enclave\'s policy digest $DIG over the record' in a[2], a;print('  logged: this anchor wrote two lines (the count acceptance, the policy acceptance with both digests); the record now expects the enclave\'s policy')"
"${OCW[@]}" status 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);assert d['boot_armed'] and d['tpm_bound'] and d['mandate_hash']!='$M4', d;print('  re-anchored on the pre-tightening blob by the owner\'s decision')"
"${OCW[@]}" policy-sign --json "$S/mandate4.json" --key "$S/owner.key" | tail -1
"${OCW[@]}" status 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);assert d['mandate_hash']=='$M4', d;print('  tightening re-installed; the record follows it as the owner\'s own act (no POLICY DIFFERS)')"
echo "--- (b) the FREEZE variant: a freeze moves neither seq nor nonce; its revert is caught as a policy difference ---"
cp "$S/state/state.sealed" "$S/state.sealed.pre-freeze"
"$OC" freeze >/dev/null; "${OCW[@]}" status >/dev/null 2>&1   # the record takes the freeze on sight (it only restricts)
restart_with "$S/state.sealed.pre-freeze"
out=$("${OCW[@]}" status 2>&1 >/dev/null)
case "$out" in *"frozen: you froze the signer"*"REVERT of your freeze"*) echo "  status: the freeze REVERT is named";; *) echo "UNEXPECTED: $out"; exit 1;; esac
openssl rand -hex 32 > "$S/anchor-nonce4.txt"
"$SD" tpm-certify --state-dir "$S/state" --url http://127.0.0.1:7391 --nonce-file "$S/anchor-nonce4.txt" --out "$S/anchor-proof4.json"
A4=(anchor --key "$S/owner.key" --tpm-info-file "$S/tpm-info.json" --proof-file "$S/anchor-proof4.json" --proof-nonce-file "$S/anchor-nonce4.txt")
if out=$("${OCW[@]}" "${A4[@]}" --i-have-investigated 2>&1); then echo "UNEXPECTED: $out"; exit 1; fi
case "$out" in *"REVERT of your freeze"*"REFUSED to anchor: the policy"*) echo "  refused: the freeze revert (same seq, same nonce — only the policy and ops tell)";; *) echo "UNEXPECTED: $out"; exit 1;; esac
DIG=$("$OC" status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['policy_digest'])")
"${OCW[@]}" "${A4[@]}" --accept-policy "$DIG" --i-have-investigated >/dev/null 2>&1
"$OC" freeze >/dev/null   # the owner's resolution: re-anchor, then freeze again at once
"${OCW[@]}" status 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);assert d['boot_armed'] and d['frozen'] is True, d;print('  re-anchored and frozen again')"
"${OCW[@]}" unfreeze --key "$S/owner.key" >/dev/null; st
echo "--- R13 (F-2026-12-02-04): with a record the tool reads ONLY the attested bytes — a relay that rewrites the display is ignored; one that touches the attested bytes, or reports no enclave state, is refused ---"
cat > "$S/relay.py" <<'PY'
import json, os, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
UP = "http://127.0.0.1:7391"; MODE = os.environ["RELAY_MODE"]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _fwd(self):
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n) if n else None
        req = urllib.request.Request(UP + self.path, data=body, method=self.command)
        for k in ("Authorization", "Content-Type"):
            if self.headers.get(k): req.add_header(k, self.headers[k])
        try:
            with urllib.request.urlopen(req) as r: code, data, ct = r.status, r.read(), r.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as e: code, data, ct = e.code, e.read(), e.headers.get("Content-Type", "application/json")
        if self.path == "/v1/status" and code == 200:
            d = json.loads(data)
            if MODE == "spoof":   # root rewrites what the owner would read, the attested bytes untouched
                d["mandate_hash"] = "bb" * 32; d["frozen"] = not d.get("frozen", False); d["ops"] = 999; d["seq"] = 999
                d["pending"] = None; d["tpm_bound"] = not d.get("tpm_bound", False); d["policy_digest"] = "00" * 32
            elif MODE == "tamper":  # one nibble of the attested bytes
                h = d["attested_hex"]; d["attested_hex"] = h[:40] + ("0" if h[40] != "0" else "1") + h[41:]
            elif MODE == "uninit":  # the daemon says it has no enclave state at all
                d = {"enclave": "nosgx", "initialised": False, "installed": True, "mandate_hash": d["mandate_hash"], "ops": 999, "seq": 999, "nonce": 999}
            data = json.dumps(d).encode()
        self.send_response(code); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    do_GET = _fwd; do_POST = _fwd
HTTPServer(("127.0.0.1", 7392), H).serve_forever()
PY
relay() { RELAY_MODE=$1 python3 "$S/relay.py" & RPID=$!; sleep 0.8; }
unrelay() { kill $RPID 2>/dev/null || true; wait $RPID 2>/dev/null || true; }
REAL=$("${OCW[@]}" status 2>/dev/null)
relay spoof
SPOOFED=$(SIGNERD_URL=http://127.0.0.1:7392 "${OCW[@]}" status 2>/dev/null)
python3 -c "
import json,sys;a=json.loads(sys.argv[1]);b=json.loads(sys.argv[2])
for k in ['mandate_hash','frozen','ops','seq','pending','tpm_bound','policy_digest']: assert a[k]==b[k], (k,a[k],b[k])
assert b['mandate_hash']!='bb'*32 and 'host_unattested' in b
print('  the display the relay rewrote is not read: mandate_hash, frozen, ops, seq, pending, tpm_bound, policy_digest all as attested')" "$REAL" "$SPOOFED"
unrelay
relay tamper
if out=$(SIGNERD_URL=http://127.0.0.1:7392 "${OCW[@]}" status 2>&1); then echo "UNEXPECTED: a tampered attestation was shown: $out"; exit 1; fi
case "$out" in *STATUS_UNATTESTED*) echo "  tampered attested bytes: STATUS_UNATTESTED";; *) echo "UNEXPECTED: $out"; exit 1;; esac
unrelay
relay uninit
cp "$S/wallet.json" "$S/wallet.json.pre-uninit"
if out=$(SIGNERD_URL=http://127.0.0.1:7392 "${OCW[@]}" status 2>&1); then echo "UNEXPECTED: initialised:false was shown: $out"; exit 1; fi
case "$out" in *STATUS_UNATTESTED*"initialised:false"*) echo "  initialised:false with a record: refused, not believed";; *) echo "UNEXPECTED: $out"; exit 1;; esac
if cmp -s "$S/wallet.json" "$S/wallet.json.pre-uninit"; then echo "  the record is untouched"; else echo "UNEXPECTED: the record changed"; exit 1; fi
unrelay
echo "--- R13 (F-2026-12-02-01): recovery-verify with a key other than the one the enclave attested at init is refused before any decryption ---"
"$OC" keygen --out "$S/recovery2.key" --role recovery >/dev/null
if out=$("$OC" recovery-verify --wallet "$S/wallet.json" --recovery-key "$S/recovery2.key" 2>&1); then echo "UNEXPECTED: $out"; exit 1; fi
case "$out" in *RECOVERY_KEY_MISMATCH*) echo "  refused: RECOVERY_KEY_MISMATCH";; *) echo "UNEXPECTED: $out"; exit 1;; esac
"$OC" recovery-verify --wallet "$S/wallet.json" --recovery-key "$S/recovery.key" | tail -1
echo "e2e-local: OK (incl. REQ-r9 TPM counter, REQ-r12 override bindings, R13 attested-only status and the attested keys)"
