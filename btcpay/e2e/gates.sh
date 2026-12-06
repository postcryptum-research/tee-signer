#!/usr/bin/env bash
# R3 end-to-end on the dev stack (run ON the SGX box). Asserts the auditor's four executable gates:
#  (a) the store wallet is IsHotWallet=false throughout (incl. after a BTCPay restart);
#  (b) nbxv1_metadata holds zero Mnemonic/MasterHDKey/AccountHDKey rows;
#  (c) the four in-process signing sites are inert (Greenfield signWithSeed → 503; no payjoin in
#      the invoice BIP21; the stock payout processor is not configured; the UI path follows (a));
#  (d) the plugin only routes: a payout is paid through the enclave (receipt seq advances), a
#      frozen signer makes the payout wait with the refusal named, charging nothing, and a store
#      whose wallet is not the signer's is refused by name before any PSBT is built (C-R3-4).
#   gates.sh setup   admin, API key, store, COLD wallet, plugin settings + processor, gates (a) and (b)
#   gates.sh run     gates (c) and (d) — needs the stack synced and the wallet's coins indexed
#   SKIP_FREEZE=1 gates.sh run   the same without (d.2)/(d.2b), which leave the signer frozen for the owner to unfreeze
set -euo pipefail
PHASE=${1:-all}
BT=${BTCPAY_URL:-http://127.0.0.1:7392}
SIGNER_TOKEN=$(cat "${SIGNER_TOKEN_FILE:-$HOME/tee-signer-state/token}")
XPUB=${TEE_XPUB:?set TEE_XPUB}; FP=${TEE_FINGERPRINT:?set TEE_FINGERPRINT}
# Payees: BTCPay refuses a second payout to an address already used by another payout
# ("duplicate-destination"), so every payout gets a fresh throwaway P2WPKH outside the wallet
# (random 20-byte program, unspendable: signet coins, labeled as such). PAYEE overrides the first.
throwaway_addr() { python3 - <<'PY'
import os
C="qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def pm(v):
    G=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3]; c=1
    for x in v:
        b=c>>25; c=((c&0x1ffffff)<<5)^x
        for i in range(5): c^=G[i] if (b>>i)&1 else 0
    return c
def cb(d,f,t):
    a=0;b=0;r=[];m=(1<<t)-1
    for x in d:
        a=(a<<f)|x; b+=f
        while b>=t: b-=t; r.append((a>>b)&m)
    if b: r.append((a<<(t-b))&m)
    return r
h=[ord(c)>>5 for c in "tb"]+[0]+[ord(c)&31 for c in "tb"]
d=[0]+cb(os.urandom(20),8,5); x=pm(h+d+[0]*6)^1
print("tb1"+"".join(C[v] for v in d+[(x>>5*(5-i))&31 for i in range(6)]))
PY
}
PAYEE=${PAYEE:-$(throwaway_addr)}
EMAIL=admin@tee.local; PASS=${BTCPAY_PASS:-tee-signer-e2e-Passw0rd!}
S=$HOME/tee-signer-btcpay/e2e; mkdir -p "$S"
pass() { echo "  PASS $1"; }; fail() { echo "  FAIL $1"; exit 1; }
j() { python3 -c "
import json,sys
raw=sys.stdin.read()
try:
    d=json.loads(raw); print($1)
except Exception as e:
    print('  j(): cannot read the field from:', raw[:300], file=sys.stderr); sys.exit(1)
"; }

if [ "$PHASE" = "setup" ] || [ "$PHASE" = "all" ]; then
if [ -f "$S/apikey" ] && [ -f "$S/store" ] && curl -s -o /dev/null -w "%{http_code}" -H "Authorization: token $(cat "$S/apikey")" "$BT/api/v1/stores/$(cat "$S/store")" | grep -q 200; then
  echo "== 1-2. reusing the existing admin API key and store ($(cat "$S/store"))"
  KEY=$(cat "$S/apikey"); STORE=$(cat "$S/store"); H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
else
echo "== 1. admin user + API key"
curl -s -o /dev/null -w "%{http_code}\n" -X POST "$BT/api/v1/users" -H 'content-type: application/json' -d "{\"email\":\"$EMAIL\",\"password\":\"$PASS\",\"isAdministrator\":true}" | sed 's/^/  users: /'
KEY=$(curl -s -u "$EMAIL:$PASS" -X POST "$BT/api/v1/api-keys" -H 'content-type: application/json' -d '{"label":"e2e","permissions":["btcpay.server.canmodifyserversettings","btcpay.store.canmodifystoresettings","btcpay.store.canviewstoresettings","btcpay.store.cancreateinvoice","btcpay.store.canviewinvoices","btcpay.store.canmanagepullpayments","btcpay.store.cancreatepullpayments","btcpay.store.canmanagepayouts","btcpay.store.canviewpayouts","btcpay.store.canmanagewallets","btcpay.store.canviewwallet","btcpay.store.cancreatetransactions","btcpay.store.cansigntransactions","btcpay.store.canbroadcasttransactions"]}' | j "d['apiKey']")
H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
echo "$KEY" > "$S/apikey"

echo "== 2. store + COLD wallet from the enclave xpub"
STORE=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores" -d '{"name":"tee-signer e2e"}' | j "d['id']"); echo "$STORE" > "$S/store"
curl -s "${H[@]}" -X PUT "$BT/api/v1/stores/$STORE/payment-methods/BTC-CHAIN" -d "{\"enabled\":true,\"config\":\"[$FP/84'/1'/0']$XPUB\"}" | j "d['config']['accountDerivation'][:20]" | sed 's/^/  wallet set: /'
fi
echo "== gate (a): IsHotWallet=false in the store record"
HOT=$(docker exec generated_postgres_1 psql -U postgres -d btcpayserversignet -tAc "select \"DerivationStrategies\" from \"Stores\" where \"Id\"='$STORE'")
echo "$HOT" | grep -qi '"IsHotWallet": *true' && fail "wallet flagged hot" || pass "store wallet is cold ($(echo "$HOT" | grep -o '"IsHotWallet":[^,}]*' || echo 'IsHotWallet absent = false'))"

echo "== 3. plugin: signer settings + processor"
curl -s -w " [%{http_code}]" "${H[@]}" -X PUT "$BT/plugins/teesigner/api/$STORE/settings" -d "{\"signerdUrl\":\"http://tee-signer:7390\",\"token\":\"$SIGNER_TOKEN\",\"minConfirmations\":0,\"fallbackFeeRateSatVb\":5}" | sed 's/^/  settings: /'; echo
curl -s "${H[@]}" "$BT/plugins/teesigner/api/$STORE/status" > "$S/status.json"; python3 - "$S/status.json" <<'PY'
import json,sys;d=json.load(open(sys.argv[1]));e=d.get('enclave') or {}
print("  enclave:", {k:e.get(k) for k in ['tier','installed','bestHeight','seq','xpub']}, "xpubMatches:", d.get('xpubMatches'), "walletIsHot:", d.get('walletIsHot'), "error:", d.get('error'))
assert d.get('xpubMatches') is True, "xpub mismatch"
assert d.get('walletIsHot') is False, "hot"
PY
pass "enclave xpub matches the store wallet"
curl -s -w " [%{http_code}]" "${H[@]}" -X POST "$BT/plugins/teesigner/api/$STORE/processor?enable=true" | sed 's/^/  processor: /'; echo

echo "== gate (b): no key material in nbxv1_metadata"
N=$(docker exec generated_postgres_1 psql -U postgres -d nbxplorersignet -tAc "select count(*) from nbxv1_metadata where key in ('Mnemonic','MasterHDKey','AccountHDKey')")
[ "$N" = "0" ] && pass "nbxv1_metadata key rows = 0" || fail "nbxv1_metadata has $N key rows"
fi
if [ "$PHASE" = "run" ] || [ "$PHASE" = "all" ]; then
KEY=$(cat "$S/apikey"); STORE=$(cat "$S/store"); H=(-H "Authorization: token $KEY" -H 'content-type: application/json')

echo "== gate (c): the four in-process signing sites are inert"
CODE=$(curl -s -o "$S/s2.json" -w "%{http_code}" "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/payment-methods/BTC-CHAIN/wallet/transactions" -d "{\"destinations\":[{\"destination\":\"$PAYEE\",\"amount\":\"0.00001\"}],\"feeRate\":2,\"signWithSeed\":true,\"proceedWithBroadcast\":false}")
[ "$CODE" = "503" ] && pass "S2 Greenfield signWithSeed → 503 ($(cat "$S/s2.json" | head -c 120))" || fail "S2 returned $CODE: $(cat "$S/s2.json" | head -c 200)"
INV=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/invoices" -d '{"amount":"0.0001","currency":"BTC"}' | j "d['id']")
PM=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/invoices/$INV/payment-methods")
echo "$PM" | grep -q 'pj=' && fail "S4 payjoin advertised" || pass "S4 payjoin not advertised in the invoice BIP21 (cold wallet)"
PROCS=$(docker exec generated_postgres_1 psql -U postgres -d btcpayserversignet -tAc "select \"Processor\" from \"PayoutProcessors\" where \"StoreId\"='$STORE'")
echo "$PROCS" | grep -q OnChainAutomatedPayoutSenderFactory && fail "S3 stock processor configured" || pass "S3 stock hot-wallet processor absent; configured: $(echo $PROCS)"
echo "$PROCS" | grep -q TeeSignerPayoutProcessor || fail "TEE processor not configured"
pass "S1 (UI seed path) follows from (a): HotwalletSafe.TryUnlock returns null for IsHotWallet=false (study §2b)"

echo "== gate (d.1): a payout through the enclave"
SEQ0=$(curl -s -H "Authorization: Bearer $SIGNER_TOKEN" http://127.0.0.1:7390/v1/status | j "d['seq']"); echo "  enclave seq before: $SEQ0"
PP=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/pull-payments" -d '{"name":"e2e","amount":"0.0001","currency":"BTC","payoutMethods":["BTC-CHAIN"],"autoApproveClaims":true}' | j "d['id']")
PO=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$PAYEE\",\"amount\":\"0.00002\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
echo "  payout $PO created (2000 sat to $PAYEE)"
for i in $(seq 1 24); do
  ST=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts/$PO")
  STATE=$(echo "$ST" | j "d['state']"); [ "$STATE" = "InProgress" ] || [ "$STATE" = "Completed" ] && break; sleep 5
done
PROOF=$(echo "$ST" | python3 -c "import json,sys;d=json.load(sys.stdin);p=d.get('paymentProof') or {};print(p.get('TransactionId') or p.get('transactionId') or '')")
echo "  payout state: $STATE proof txid: $PROOF"
[ "$STATE" = "InProgress" ] || [ "$STATE" = "Completed" ] || fail "payout not paid: $STATE (signerd/btcpay logs)"
SEQ=$(curl -s -H "Authorization: Bearer $SIGNER_TOKEN" http://127.0.0.1:7390/v1/status | j "d['seq']"); echo "  enclave seq now $SEQ"; echo "$SEQ" > "$S/seq-after-payout"
[ "$SEQ" -gt "$SEQ0" ] || fail "receipt seq did not advance ($SEQ0 -> $SEQ)"
RTX=$(curl -s -H "Authorization: Bearer $SIGNER_TOKEN" http://127.0.0.1:7390/v1/receipts | j "d[-1]['txid']")
[ "$RTX" = "$PROOF" ] && pass "the tx BTCPay broadcast is the one the enclave signed (receipt seq $SEQ, txid $RTX)" || fail "receipt txid $RTX != payout proof $PROOF"
docker exec btcpayserver_bitcoind bitcoin-cli -datadir=/data -signet getmempoolentry "$RTX" >/dev/null 2>&1 && pass "node holds $RTX in its mempool" || echo "  (tx not in the local mempool yet/already mined)"
echo "== gate (d.1b): the plugin's fee floor — the signed transaction pays at least 1 sat/vB (2026-11-10 fix: a quiet signet estimate equal to the node's minrelay lost to rounding)"
FEEINFO=$(docker exec btcpayserver_bitcoind bitcoin-cli -datadir=/data -signet getmempoolentry "$RTX" 2>/dev/null)
if [ -n "$FEEINFO" ]; then
  RATE=$(echo "$FEEINFO" | python3 -c "import sys,json;d=json.load(sys.stdin);print(round(d['fees']['base']*1e8/d['vsize'],2))")
  python3 -c "import sys; sys.exit(0 if float('$RATE')>=1.0 else 1)" && pass "fee rate $RATE sat/vB >= 1.0 (floor)" || fail "fee rate $RATE sat/vB below the 1 sat/vB floor"
else
  echo "  (mempool entry gone; fee-floor gate skipped — the tx was mined)"
fi

echo "== gate (d.1c): a refusal that can never clear is COUNTED (CAP_UNLISTED_TX > maxPerTx); the batch poison is cancelled afterwards (2026-11-10 fix)"
PAYEE_BIG=$(throwaway_addr)
POB=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/pull-payments" -d '{"name":"e2e-cap","amount":"0.003","currency":"BTC","payoutMethods":["BTC-CHAIN"],"autoApproveClaims":true}' | j "d['id']")
POBIG=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$POB/payouts" -d "{\"destination\":\"$PAYEE_BIG\",\"amount\":\"0.002\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
echo "  payout $POBIG created (200000 sat > unlisted maxPerTx 100000)"; sleep 75
docker logs --since 2m generated_btcpayserver_1 2>&1 | grep -q "enclave refused the payout batch: CAP_UNLISTED_TX" && pass "refused by name: CAP_UNLISTED_TX (not transient — counted)" || fail "no CAP_UNLISTED_TX refusal logged"
BLOBBIG=$(docker exec generated_postgres_1 psql -U postgres -d btcpayserversignet -tAc "select \"Blob\"::text from \"Payouts\" where \"Id\"='$POBIG'")
echo "$BLOBBIG" | grep -q '"ErrorCount": *[1-9]' && pass "ErrorCount advanced for the poison payout ($(echo "$BLOBBIG" | grep -o '"ErrorCount": *[0-9]*'))" || fail "ErrorCount did not advance: $BLOBBIG"
SEQB=$(curl -s -H "Authorization: Bearer $SIGNER_TOKEN" http://127.0.0.1:7390/v1/status | j "d['seq']"); [ "$SEQB" = "$SEQ" ] && pass "no signature for the refused batch (seq $SEQB)" || fail "seq moved on a refusal: $SEQ -> $SEQB"
curl -s -o /dev/null -w "  poison payout cancelled: [%{http_code}]\n" "${H[@]}" -X DELETE "$BT/api/v1/stores/$STORE/payouts/$POBIG"

# SKIP_FREEZE=1 leaves the two freeze gates out: they end with the signer FROZEN, and only the owner key unfreezes it
if [ "${SKIP_FREEZE:-0}" != 1 ]; then
echo "== gate (d.2): a frozen signer refuses, charges nothing, the payout waits"
curl -s -X POST -H "Authorization: Bearer $SIGNER_TOKEN" http://127.0.0.1:7390/v1/freeze >/dev/null
PAYEE2=$(throwaway_addr)
PO2=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$PAYEE2\",\"amount\":\"0.00001\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
echo "  payout $PO2 created while frozen (1000 sat to $PAYEE2)"
sleep 20
ST2=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts/$PO2" | j "d['state']")
SEQ2=$(curl -s -H "Authorization: Bearer $SIGNER_TOKEN" http://127.0.0.1:7390/v1/status | j "d['seq']")
[ "$ST2" = "AwaitingPayment" ] && [ "$SEQ2" = "$SEQ" ] && pass "frozen: payout $PO2 stays AwaitingPayment, seq unchanged ($SEQ2)" || fail "frozen path: state $ST2 seq $SEQ2"
docker logs --since 2m generated_btcpayserver_1 2>&1 | grep -i "tee-signer" | tail -3 | sed 's/^/  btcpay: /'
docker logs --since 2m generated_btcpayserver_1 2>&1 | grep -q "refused the payout batch: FROZEN" && pass "BTCPay logged the refusal by name (FROZEN)" || fail "no FROZEN refusal in the BTCPay log"
echo "== gate (d.2b): a TRANSIENT refusal (FROZEN) is retried and never counted — the processor is not switched off for the payout (2026-11-10 fix; the T2 stall)"
sleep 70   # a second tick while still frozen
docker logs --since 3m generated_btcpayserver_1 2>&1 | grep -q "FROZEN (transient, will retry)" && pass "the retry is labeled transient in the log" || fail "no 'transient, will retry' label for FROZEN"
BLOB2=$(docker exec generated_postgres_1 psql -U postgres -d btcpayserversignet -tAc "select \"Blob\"::text from \"Payouts\" where \"Id\"='$PO2'")
echo "$BLOB2" | grep -q "DisabledProcessors" && fail "processor disabled for a transient refusal: $BLOB2" || pass "no DisabledProcessors after repeated FROZEN refusals"
echo "$BLOB2" | grep -q '"ErrorCount": *[1-9]' && fail "ErrorCount advanced on a transient refusal: $BLOB2" || pass "ErrorCount not advanced by a transient refusal"

else echo "== gates (d.2), (d.2b) SKIPPED (SKIP_FREEZE=1): the signer is not frozen by this run"; fi

echo "== gate (d.3): a store whose wallet is not the signer's is refused by the plugin before any PSBT (C-R3-4)"
foreign_tpub() { python3 - <<'PY'
import os,hashlib
A="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58(b):
    n=int.from_bytes(b,'big'); s=""
    while n: n,r=divmod(n,58); s=A[r]+s
    return "1"*(len(b)-len(b.lstrip(b"\0")))+s
Gx=bytes.fromhex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")   # a valid point: G
raw=bytes.fromhex("043587cf")+b"\0"*9+os.urandom(32)+b"\x02"+Gx                       # tpub, depth 0, random chain code
print(b58(raw+hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]))
PY
}
ORIG=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payment-methods?includeConfig=true" | python3 -c "import sys,json;l=json.load(sys.stdin);print([m for m in l if m['paymentMethodId']=='BTC-CHAIN'][0]['config']['accountDerivation'])")
FOREIGN=$(foreign_tpub)
curl -s -o /dev/null -w "  foreign cold wallet set on the store: [%{http_code}]\n" "${H[@]}" -X PUT "$BT/api/v1/stores/$STORE/payment-methods/BTC-CHAIN" -d "{\"enabled\":true,\"config\":\"[$FP/84'/1'/0']$FOREIGN\"}"
M=$(curl -s "${H[@]}" "$BT/plugins/teesigner/api/$STORE/status" | j "d['xpubMatches']"); [ "$M" = "False" ] && pass "status reports xpubMatches=false" || fail "xpubMatches=$M with a foreign wallet"
PAYEE3=$(throwaway_addr)
PO3=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$PAYEE3\",\"amount\":\"0.00001\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
sleep 20
ST3=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts/$PO3" | j "d['state']")
SEQ3=$(curl -s -H "Authorization: Bearer $SIGNER_TOKEN" http://127.0.0.1:7390/v1/status | j "d['seq']")
docker logs --since 1m generated_btcpayserver_1 2>&1 | grep -q "does not match the store wallet" && pass "refused by name before any PSBT (xpub mismatch); payout $PO3 $ST3, seq $SEQ3" || fail "no xpub-mismatch refusal in the BTCPay log (payout $PO3 $ST3, seq $SEQ3)"
[ "$ST3" = "AwaitingPayment" ] && [ "$SEQ3" = "$SEQ" ] || fail "mismatch path: state $ST3 seq $SEQ3"
curl -s -o /dev/null -w "  store wallet restored: [%{http_code}]\n" "${H[@]}" -X PUT "$BT/api/v1/stores/$STORE/payment-methods/BTC-CHAIN" -d "{\"enabled\":true,\"config\":\"[$FP/84'/1'/0']$ORIG\"}"
M2=$(curl -s "${H[@]}" "$BT/plugins/teesigner/api/$STORE/status" | j "d['xpubMatches']"); [ "$M2" = "True" ] && pass "xpubMatches=true again with the enclave's wallet" || fail "xpubMatches=$M2 after the restore"

echo "== gate (d.4): the signerd URL of a store is one the server's operator allows (the re-audit of 2026-12-06, F5)"
put_url() { curl -s -o /dev/null -w "%{http_code}" "${H[@]}" -X PUT "$BT/plugins/teesigner/api/$STORE/settings" -d "{\"signerdUrl\":\"$1\",\"token\":\"$SIGNER_TOKEN\",\"minConfirmations\":0,\"fallbackFeeRateSatVb\":5}"; }
for U in "http://169.254.169.254/latest/meta-data/" "http://bitcoind:43782" "http://127.0.0.1:5432" "http://tee-signer:7391" "http://tee-signer:7390/v1/status" "http://user:pw@tee-signer:7390" "file:///etc/passwd"; do
  C=$(put_url "$U"); [ "$C" = "422" ] && pass "refused [$C]: $U" || fail "settings accepted $U [$C]"
done
E=$(curl -s "${H[@]}" "$BT/plugins/teesigner/api/$STORE/status" | j "(d.get('enclave') or {}).get('xpub') is not None and d.get('error') is None"); [ "$E" = "True" ] && pass "the stored URL is untouched by the refused ones: the status still reads the signer" || fail "status after the refused URLs: $E"
C=$(put_url "http://tee-signer:7390"); [ "$C" = "200" ] && pass "the sidecar's URL is accepted [$C]" || fail "the sidecar's URL was refused [$C]"

echo "== gate (a) again after a BTCPay restart"
docker restart generated_btcpayserver_1 >/dev/null; sleep 25
HOT2=$(docker exec generated_postgres_1 psql -U postgres -d btcpayserversignet -tAc "select \"DerivationStrategies\" from \"Stores\" where \"Id\"='$STORE'")
echo "$HOT2" | grep -qi '"IsHotWallet": *true' && fail "wallet flagged hot after restart" || pass "still cold after restart"
N2=$(docker exec generated_postgres_1 psql -U postgres -d nbxplorersignet -tAc "select count(*) from nbxv1_metadata where key in ('Mnemonic','MasterHDKey','AccountHDKey')")
[ "$N2" = "0" ] && pass "nbxv1_metadata key rows still 0" || fail "key rows after restart: $N2"
[ "${SKIP_FREEZE:-0}" = 1 ] && echo "R3 gates: ALL PASS (the freeze gates skipped; the signer is as it was)" || echo "R3 gates: ALL PASS (signer left FROZEN for the operator to unfreeze with the owner key)"
fi
