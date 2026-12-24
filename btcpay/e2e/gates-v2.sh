#!/usr/bin/env bash
# Payouts under a version 2 mandate, end to end through BTCPay (issue #108). Run ON the build box, on the dev stack.
# The dev stack's enclave holds a version 1 mandate and a build without REQ-r20, so the version 2 side is a SIMULATED
# signer (`nosgx`, no enclave) of the current source, started beside it: this script tests the PLUGIN against the
# signer's real classifier, not an enclave. Signet; every key here is a throwaway made by the script.
#   (v1) the new plugin under the OLD signer and a version 1 mandate still pays (and this funds the "customer");
#   (R)  a refund to the address that paid an invoice is signed as a return of that coin, with nothing from the owner;
#   (W)  a payout to any other address is not signed, not counted, and named in the log as waiting for a voucher;
#   (V)  the owner's voucher, handed to the store, pays that payout on the next run and leaves the store.
# On the box:
#   gates-v2.sh up              the simulated signer, BTCPay re-created with it allowed, the built plugin installed
#   gates-v2.sh run             store, customer, gates (v1), (R), (W); ends by printing the voucher the owner is to sign
#   gates-v2.sh voucher <hex>   gate (V)
#   gates-v2.sh down            everything made here is removed, by name; BTCPay back as it was
# On the owner's machine (owner-cli does not build on the box: no smart-card library there), with the box's
# 127.0.0.1:7391 forwarded (ssh -L 7391:127.0.0.1:7391) and the simulated signer's token in $E2E_OWNER_DIR/token:
#   gates-v2.sh owner-init                         throwaway keys, wallet, a version 2 mandate, installed (after `up`)
#   gates-v2.sh owner-voucher <addr> <sat> <height>   prints the voucher hex (after `run`)
# Needs on the box: $V/signerd (this tree, `cargo build --features nosgx`), the plugin DLL in
# ~/tee-signer-btcpay/plugin/ (deploy/README "build the plugin"), gates.sh's store and API key.
set -euo pipefail
PHASE=${1:?up | run | voucher <hex> | down | owner-init | owner-voucher}
HERE=$(cd "$(dirname "$0")" && pwd)
V=${TEE_V2TEST_DIR:-$HOME/tee-signer-v2test}; export TEE_V2TEST_DIR=$V
S=$HOME/tee-signer-btcpay/e2e; W=$V/run; mkdir -p "$W"
BT=${BTCPAY_URL:-http://127.0.0.1:7392}
STACK="$HERE/../docker/stack.sh"
B="docker exec btcpayserver_bitcoind bitcoin-cli -datadir=/data -signet"
CW="$B -rpcwallet=tee-e2e-customer"
OC=${OWNER_CLI:-$HERE/../../owner/owner-cli/target/debug/owner-cli}; O=${E2E_OWNER_DIR:-}
pass() { echo "  PASS $1"; }; fail() { echo "  FAIL $1"; exit 1; }
j() { python3 -c "
import json,sys
raw=sys.stdin.read()
try:
    d=json.loads(raw); print($1)
except Exception as e:
    print('  j(): cannot read the field from:', raw[:300], file=sys.stderr); sys.exit(1)
"; }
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
v2token() { docker exec tee-btcpay-tee-signer-v2-1 cat /var/lib/signerd/token; }
v2status() { curl -s -H "Authorization: Bearer $(v2token)" http://127.0.0.1:7391/v1/status; }
# wait for a payout to be paid; prints its state and proof txid
paid() { # store payout tries
  local st state=""
  for i in $(seq 1 "$3"); do
    st=$(curl -s "${H[@]}" "$BT/api/v1/stores/$1/payouts/$2"); state=$(echo "$st" | j "d['state']")
    [ "$state" = "InProgress" ] || [ "$state" = "Completed" ] && break; sleep 5
  done
  echo "$state $(echo "$st" | python3 -c "import json,sys;d=json.load(sys.stdin);p=d.get('paymentProof') or {};print(p.get('TransactionId') or p.get('transactionId') or '')")"
}

case "$PHASE" in
owner-init)
  [ -n "$O" ] && [ -f "$O/token" ] || fail "set E2E_OWNER_DIR to a private directory holding the simulated signer's token"
  export SIGNERD_URL=http://127.0.0.1:7391 SIGNERD_TOKEN_FILE=$O/token OWNER_PASSPHRASE=throwaway-test-passphrase
  echo "== a throwaway wallet on the simulated signer, a version 2 mandate: no allowance for unknown addresses"
  "$OC" keygen --out "$O/owner.key" --role owner >/dev/null; "$OC" keygen --out "$O/recovery.key" --role recovery >/dev/null
  "$OC" init --network signet --owner "$O/owner.key" --recovery-pk "$("$OC" pubkey --key "$O/recovery.key")" --out "$O/wallet.json" | grep -E "tier|fingerprint"
  FP=$(j "d['fingerprint']" < "$O/wallet.json")
  cat > "$O/mandate.json" <<JSON
{ "version": 2, "network": "signet",
  "wallet": { "fingerprint": "$FP", "account": "84'/1'/0'", "scriptTypes": ["p2wpkh"] },
  "destinations": { "trusted": [], "return": { "maxPerTx": 100000, "maxPerWindow": 300000 }, "voucher": { "maxPerWindow": 100000 } },
  "limits": { "maxPerTx": 1000000, "window": { "blocks": 144, "maxOutflow": 2000000 }, "maxFeeAbs": 5000, "maxFeeRate": 50, "maxFeePerWindow": 50000, "maxInputs": 16, "maxOutputs": 8, "ownIndexGap": 100, "maxReorg": 6 },
  "rules": { "sighash": "ALL", "payjoin": "none", "opReturn": "none", "rbf": true },
  "freshness": { "required": false, "maxTipLag": 6 },
  "validity": { "notAfterHeight": 500000 }, "timelockBlocks": 144 }
JSON
  "$OC" policy-build --json "$O/mandate.json" --esplora "${ESPLORA:-https://mempool.space/signet/api}" --write | grep -E "checkpoint|^  hash"
  "$OC" --wallet-record "$O/wallet.json" policy-sign --json "$O/mandate.json" --key "$O/owner.key" | tail -1;;

owner-voucher)
  [ -n "$O" ] && [ -f "$O/wallet.json" ] || fail "set E2E_OWNER_DIR to the directory owner-init used"
  OWNER_PASSPHRASE=throwaway-test-passphrase "$OC" voucher --wallet "$O/wallet.json" --key "$O/owner.key" --to "$2" --max-amount "$3" --not-after "$4" | sed -n 's/^voucher hex: //p';;

up)
  [ -x "$V/signerd" ] || fail "build signerd (--features nosgx) from this tree into $V first"
  TEE_EXTRA_COMPOSE="$HERE/v2-override.yml" "$STACK" up --no-deps tee-signer-v2 btcpayserver
  sleep 5; docker ps --format '{{.Names}} {{.Image}} {{.Status}}' | grep -E "tee-signer-v2|btcpayserver_1"
  "$STACK" install-plugin
  docker exec generated_btcpayserver_1 printenv TEE_SIGNER_ALLOWED_URLS
  v2status | cut -c1-200; echo;;

run)
  KEY=$(cat "$S/apikey"); STORE1=$(cat "$S/store"); H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
  v2status > "$W/status.json"; [ "$(j "d['installed']" < "$W/status.json")" = "True" ] || fail "the simulated signer has no mandate yet: run owner-init on the owner's machine first"
  FP=$(j "d['fingerprint']" < "$W/status.json"); XPUB=$(j "d['xpub']" < "$W/status.json")
  TIP=$($B getblockcount)
  for i in $(seq 1 30); do BH=$(v2status | j "d['best_height']"); [ "$BH" -ge "$TIP" ] && break; sleep 10; done
  v2status | j "{k:d.get(k) for k in ['enclave','tier','installed','boot_armed','best_height','seq','frozen']}" | sed 's/^/  simulated signer: /'
  [ "$BH" -ge "$TIP" ] || fail "the simulated signer's headers did not reach the tip ($BH < $TIP)"

  if [ ! -f "$W/store" ]; then
  echo "== 2. a second store on that wallet (cold), the plugin pointed at the simulated signer"
  STORE=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores" -d '{"name":"tee-signer e2e v2"}' | j "d['id']"); echo "$STORE" > "$W/store"
  curl -s "${H[@]}" -X PUT "$BT/api/v1/stores/$STORE/payment-methods/BTC-CHAIN" -d "{\"enabled\":true,\"config\":\"[$FP/84'/1'/0']$XPUB\"}" | j "d['config']['accountDerivation'][:20]" | sed 's/^/  wallet set: /'
  curl -s -w " [%{http_code}]\n" "${H[@]}" -X PUT "$BT/plugins/teesigner/api/$STORE/settings" -d "{\"signerdUrl\":\"http://tee-signer-v2:7390\",\"token\":\"$(v2token)\",\"minConfirmations\":0,\"fallbackFeeRateSatVb\":5}" | cut -c1-200 | sed 's/^/  settings: /'
  curl -s -w " [%{http_code}]\n" "${H[@]}" -X POST "$BT/plugins/teesigner/api/$STORE/processor?enable=true" | sed 's/^/  processor: /'
  fi
  STORE=$(cat "$W/store")
  curl -s "${H[@]}" "$BT/plugins/teesigner/api/$STORE/status" | j "(d.get('xpubMatches'), d.get('walletIsHot'), d.get('error'))" | sed 's/^/  xpubMatches, walletIsHot, error: /'

  echo "== 3. the customer: a throwaway hot wallet in the stack's own node"
  $B listwallets | grep -q tee-e2e-customer || $B createwallet tee-e2e-customer >/dev/null 2>&1 || $B loadwallet tee-e2e-customer >/dev/null
  [ -f "$W/a1" ] || $CW getnewaddress "" bech32 > "$W/a1"
  A1=$(cat "$W/a1"); echo "  customer address A1 $A1"

  echo "== gate (v1): the new plugin under the OLD signer and its version 1 mandate still pays — 90 000 sat to the customer"
  T1TOKEN=$(cat "$HOME/tee-signer-state/token")
  if [ ! -f "$W/fund-txid" ]; then
  SEQ0=$(curl -s -H "Authorization: Bearer $T1TOKEN" http://127.0.0.1:7390/v1/status | j "d['seq']")
  PP=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE1/pull-payments" -d '{"name":"e2e-v2-fund","amount":"0.001","currency":"BTC","payoutMethods":["BTC-CHAIN"],"autoApproveClaims":true}' | j "d['id']")
  PO=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$A1\",\"amount\":\"0.0009\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
  read -r STATE TX < <(paid "$STORE1" "$PO" 30)
  [ "$STATE" = "InProgress" ] || [ "$STATE" = "Completed" ] || fail "v1 payout not paid: $STATE"
  SEQ=$(curl -s -H "Authorization: Bearer $T1TOKEN" http://127.0.0.1:7390/v1/status | j "d['seq']")
  [ "$SEQ" -gt "$SEQ0" ] || fail "the enclave's seq did not advance ($SEQ0 -> $SEQ)"
  echo "$TX" > "$W/fund-txid"
  fi
  FUND=$(cat "$W/fund-txid"); pass "version 1 payout $FUND signed by the dev enclave through the new plugin"
  echo "  waiting for its first confirmation (signet, about ten minutes): the plugin must find the payer's funding transaction in a BLOCK, without an index"
  for i in $(seq 1 240); do C=$($CW gettransaction "$FUND" 2>/dev/null | j "d['confirmations']" 2>/dev/null || echo 0); [ "${C:-0}" -ge 1 ] && break; sleep 15; done
  [ "${C:-0}" -ge 1 ] || fail "$FUND not confirmed after an hour"
  FVOUT=$($CW gettransaction "$FUND" | j "[x['vout'] for x in d['details'] if x['category']=='receive'][0]")

  echo "== 4. the customer pays an invoice of the version 2 store from A1 alone (50 000 sat)"
  if [ ! -f "$W/pay-txid" ]; then
  INV=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/invoices" -d '{"amount":"0.0005","currency":"BTC"}' | j "d['id']")
  DEST=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/invoices/$INV/payment-methods" | j "d[0]['destination']")
  PSBT=$($CW walletcreatefundedpsbt "[{\"txid\":\"$FUND\",\"vout\":$FVOUT}]" "[{\"$DEST\":0.0005}]" 0 '{"add_inputs":false,"fee_rate":2}' | j "d['psbt']")
  HEX=$($CW finalizepsbt "$($CW walletprocesspsbt "$PSBT" | j "d['psbt']")" | j "d['hex']")
  $B sendrawtransaction "$HEX" > "$W/pay-txid"; echo "$DEST" > "$W/pay-dest"
  fi
  PAY=$(cat "$W/pay-txid"); echo "  invoice paid by $PAY (unconfirmed: this is when the plugin takes the funding transaction)"
  for i in $(seq 1 24); do docker logs --since 10m generated_btcpayserver_1 2>&1 | grep -q "funding of $PAY" && break; sleep 5; done
  docker logs --since 10m generated_btcpayserver_1 2>&1 | grep "funding of $PAY" | tail -1 | sed 's/^.*tee-signer: /  plugin: /' | cut -c1-260

  echo "== gate (R): a refund of 40 000 sat to A1 — the address that paid — is signed as a return of that coin"
  SEQ0=$(v2status | j "d['seq']")
  PP=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/pull-payments" -d '{"name":"e2e-v2","amount":"0.001","currency":"BTC","payoutMethods":["BTC-CHAIN"],"autoApproveClaims":true}' | j "d['id']"); echo "$PP" > "$W/pp"
  PO=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$A1\",\"amount\":\"0.0004\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
  read -r STATE RTX < <(paid "$STORE" "$PO" 36)
  [ "$STATE" = "InProgress" ] || [ "$STATE" = "Completed" ] || { docker logs --since 4m generated_btcpayserver_1 2>&1 | grep -i "tee\|payout" | tail -8 | cut -c1-300; fail "the refund was not paid: $STATE"; }
  SEQ=$(v2status | j "d['seq']"); [ "$SEQ" -gt "$SEQ0" ] || fail "seq did not advance ($SEQ0 -> $SEQ)"
  $B getrawtransaction "$RTX" 1 > "$W/return-tx.json"
  python3 - "$W/return-tx.json" "$PAY" "$A1" <<'PY'
import json,sys
t=json.load(open(sys.argv[1])); pay,a1=sys.argv[2],sys.argv[3]
assert any(i['txid']==pay for i in t['vin']), "the refund does not spend the coin the customer paid"
outs=[(o['scriptPubKey'].get('address'), round(o['value']*1e8)) for o in t['vout']]
assert (a1,40000) in outs, outs
print("  the signed transaction spends the customer's coin and pays", outs)
PY
  docker logs --since 4m generated_btcpayserver_1 2>&1 | grep -q "return of $PAY" || fail "the plugin's log does not name the return"
  pass "returned to the payer without the owner: tx $RTX (signer seq $SEQ0 -> $SEQ)"

  echo "== gate (W): 3 000 sat to an address nobody paid from — not signed, not counted, named as waiting for a voucher"
  T=$(throwaway_addr)
  PO2=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$T\",\"amount\":\"0.00003\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
  sleep 130
  ST2=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts/$PO2" | j "d['state']"); SEQW=$(v2status | j "d['seq']")
  [ "$ST2" = "AwaitingPayment" ] && [ "$SEQW" = "$SEQ" ] || fail "state $ST2, seq $SEQ -> $SEQW"
  docker logs --since 3m generated_btcpayserver_1 2>&1 | grep "payout $PO2" | grep -q "waits for the owner's voucher" || fail "no 'waits for the owner's voucher' line for $PO2"
  BLOB=$(docker exec generated_postgres_1 psql -U postgres -d btcpayserversignet -tAc "select \"Blob\"::text from \"Payouts\" where \"Id\"='$PO2'")
  echo "$BLOB" | grep -q '"ErrorCount": *[1-9]' && fail "the waiting payout was counted: $BLOB"
  pass "payout $PO2 waits (AwaitingPayment, seq $SEQW unchanged, not counted), the log names it"

  HEIGHT=$(v2status | j "d['best_height']")
  echo "$T" > "$W/voucher-addr"; echo "$PO2" > "$W/voucher-payout"; echo "$PP" > "$W/pp"
  echo "NEXT, on the owner's machine:  gates-v2.sh owner-voucher $T 3000 $((HEIGHT+100))   then here:  gates-v2.sh voucher <hex>";;

voucher)
  KEY=$(cat "$S/apikey"); H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
  STORE=$(cat "$W/store"); T=$(cat "$W/voucher-addr"); PO2=$(cat "$W/voucher-payout"); VH=${2:?the voucher hex}
  echo "== gate (V): the owner's voucher for that address, handed to the store, pays it"
  SEQW=$(v2status | j "d['seq']")
  curl -s -w " [%{http_code}]\n" "${H[@]}" -X POST "$BT/plugins/teesigner/api/$STORE/vouchers" -d '{"voucher":"00"}' | sed 's/^/  a malformed voucher: /'
  curl -s -w " [%{http_code}]\n" "${H[@]}" -X POST "$BT/plugins/teesigner/api/$STORE/vouchers" -d "{\"voucher\":\"$VH\"}" | sed 's/^/  the voucher: /'
  read -r STATE VTX < <(paid "$STORE" "$PO2" 36)
  [ "$STATE" = "InProgress" ] || [ "$STATE" = "Completed" ] || { docker logs --since 4m generated_btcpayserver_1 2>&1 | grep -i "tee\|payout" | tail -8 | cut -c1-300; fail "the voucher payout was not paid: $STATE"; }
  SEQV=$(v2status | j "d['seq']"); [ "$SEQV" -gt "$SEQW" ] || fail "seq did not advance"
  $B getrawtransaction "$VTX" 1 | j "[(o['scriptPubKey'].get('address'), round(o['value']*1e8)) for o in d['vout']]" | grep -q "'$T', 3000" || fail "the transaction does not pay 3 000 sat to $T"
  LEFT=$(curl -s "${H[@]}" "$BT/plugins/teesigner/api/$STORE/vouchers" | j "len(d['vouchers'])")
  [ "$LEFT" = "0" ] && pass "paid on the voucher: tx $VTX (seq $SEQW -> $SEQV); the used voucher left the store" || fail "the store still holds $LEFT voucher(s)"
  echo "ALL GATES PASSED (v1, R, W in the run phase; V here)";;

down)
  KEY=$(cat "$S/apikey"); H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
  if [ -f "$W/store" ]; then curl -s -o /dev/null -w "  store $(cat "$W/store") deleted: [%{http_code}]\n" "${H[@]}" -X DELETE "$BT/api/v1/stores/$(cat "$W/store")"; fi
  # the customer's remaining signet coins go back to the dev wallet, then the throwaway wallet is removed by its path
  if $B listwallets | grep -q tee-e2e-customer; then
    BACK=$(curl -s "${H[@]}" "$BT/api/v1/stores/$(cat "$S/store")/payment-methods/BTC-CHAIN/wallet/address" | j "d['address']")
    $CW sendall "[\"$BACK\"]" 2>&1 | head -3 | tr -d '\n' | cut -c1-160; echo
    $B unloadwallet tee-e2e-customer >/dev/null
  fi
  docker exec btcpayserver_bitcoind sh -c 'rm -rf /walletdata/signet/tee-e2e-customer'
  docker rm -f tee-btcpay-tee-signer-v2-1 >/dev/null 2>&1 || true
  docker volume rm tee-btcpay_tee_signer_v2test >/dev/null 2>&1 || true
  "$STACK" up --no-deps btcpayserver
  sleep 30; docker exec generated_btcpayserver_1 printenv TEE_SIGNER_ALLOWED_URLS || echo "  BTCPay back without the test's allowed URL"
  docker ps -a --format '{{.Names}}' | grep -c tee-signer-v2 || true;;
esac
