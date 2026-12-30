#!/usr/bin/env bash
# Payouts under a version 2 mandate, end to end through BTCPay (issue #108). Run ON the build box, on the dev stack.
# The dev stack's enclave holds a version 1 mandate and a build without REQ-r20, so the version 2 side is a SIMULATED
# signer (`nosgx`, no enclave) of the current source, started beside it: this script tests the PLUGIN against the
# signer's real classifier, not an enclave. Signet; every key here is a throwaway made by the script.
#   (v1) the new plugin under the OLD signer and a version 1 mandate still pays (and this funds the "customer");
#   (R)  a refund to the address that paid an invoice is signed as a return of that coin, with nothing from the owner;
#   (P)  a payment first seen already CONFIRMED (NBXplorer was down) still gets its funding transaction kept, by
#        `gettxoutproof`, while that transaction has another unspent output;
#   (W)  a payout to any other address is not signed, not counted, and named in the log as waiting for a voucher;
#   (C)  a refund to its payer ABOVE the mandate's return cap is refused as a return and then waits for a voucher
#        like (W): not counted, not switched off;
#   (N)  with eight payouts waiting, a ninth — a refund to its payer — is still signed;
#   (V)  the owner's voucher, handed to the store, pays the payout of (W) on the next run and leaves the store.
# On the box:
#   gates-v2.sh up              the simulated signer, BTCPay re-created with it allowed, the built plugin installed
#   gates-v2.sh run             store, customer, gates (v1), (R), (P), (W), (C), (N); ends by printing the voucher the owner is to sign
#                               (stops and starts the dev stack's NBXplorer once, for gate (P))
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
# grep -q closes the pipe at the first match, and under pipefail the writer's SIGPIPE then fails a check that matched
has() { grep "$@" >/dev/null; }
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
  "destinations": { "trusted": [], "return": { "maxPerTx": 25000, "maxPerWindow": 300000 }, "voucher": { "maxPerWindow": 100000 } },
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
  [ -f "$W/a2" ] || $CW getnewaddress "" bech32 > "$W/a2"
  A1=$(cat "$W/a1"); A2=$(cat "$W/a2"); echo "  customer addresses A1 $A1, A2 $A2"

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
  PSBT=$($CW walletcreatefundedpsbt "[{\"txid\":\"$FUND\",\"vout\":$FVOUT}]" "[{\"$DEST\":0.0005}]" 0 "{\"add_inputs\":false,\"fee_rate\":2,\"changeAddress\":\"$A2\"}" | j "d['psbt']")
  HEX=$($CW finalizepsbt "$($CW walletprocesspsbt "$PSBT" | j "d['psbt']")" | j "d['hex']")
  $B sendrawtransaction "$HEX" > "$W/pay-txid"; echo "$DEST" > "$W/pay-dest"
  fi
  PAY=$(cat "$W/pay-txid"); echo "  invoice paid by $PAY (unconfirmed: this is when the plugin takes the funding transaction)"
  for i in $(seq 1 24); do docker logs --since 90m generated_btcpayserver_1 2>&1 | has "funding of $PAY" && break; sleep 5; done
  docker logs --since 90m generated_btcpayserver_1 2>&1 | grep "funding of $PAY" | tail -1 | sed 's/^.*tee-signer: /  plugin: /' | cut -c1-260

  # how many change addresses of the version 2 wallet NBXplorer holds as used (reserved, or seen in a transaction)
  change_used() { docker exec generated_postgres_1 psql -U postgres -d nbxplorersignet -tAc "select count(*) filter (where ds.used) from descriptors d join descriptors_scripts ds using (code, descriptor) where d.metadata->>'feature'='Change' and d.metadata->>'derivation' like '$XPUB%'"; }

  echo "== gate (R): a refund of 20 000 sat to A1 — the address that paid — is signed as a return of that coin"
  if [ -f "$W/return-txid" ]; then PP=$(cat "$W/pp"); RTX=$(cat "$W/return-txid"); SEQ=$(v2status | j "d['seq']"); echo "  (resumed: the return $RTX was signed in an earlier call of this phase)"; else
  SEQ0=$(v2status | j "d['seq']"); CUR0=$(change_used)
  PP=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/pull-payments" -d '{"name":"e2e-v2","amount":"0.001","currency":"BTC","payoutMethods":["BTC-CHAIN"],"autoApproveClaims":true}' | j "d['id']"); echo "$PP" > "$W/pp"
  PO=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$A1\",\"amount\":\"0.0002\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
  read -r STATE RTX < <(paid "$STORE" "$PO" 36)
  [ "$STATE" = "InProgress" ] || [ "$STATE" = "Completed" ] || { docker logs --since 4m generated_btcpayserver_1 2>&1 | grep -i "tee\|payout" | tail -8 | cut -c1-300; fail "the refund was not paid: $STATE"; }
  SEQ=$(v2status | j "d['seq']"); [ "$SEQ" -gt "$SEQ0" ] || fail "seq did not advance ($SEQ0 -> $SEQ)"
  $B getrawtransaction "$RTX" 1 > "$W/return-tx.json"
  python3 - "$W/return-tx.json" "$PAY" "$A1" <<'PY'
import json,sys
t=json.load(open(sys.argv[1])); pay,a1=sys.argv[2],sys.argv[3]
assert any(i['txid']==pay for i in t['vin']), "the refund does not spend the coin the customer paid"
outs=[(o['scriptPubKey'].get('address'), round(o['value']*1e8)) for o in t['vout']]
assert (a1,20000) in outs, outs
print("  the signed transaction spends the customer's coin and pays", outs)
PY
  docker logs --since 4m generated_btcpayserver_1 2>&1 | has "return of $PAY" || fail "the plugin's log does not name the return"
  # the signed return has change: its address is marked used (by the plugin after the signature, or by NBXplorer
  # when it saw the transaction) — exactly one more, which also shows that the query sees this wallet at all
  CUR1=$(change_used); [ "$CUR1" = "$((CUR0 + 1))" ] || fail "the signed return took $CUR0 -> $CUR1 change addresses, expected exactly one more"
  echo "  the signed return took one change address ($CUR0 -> $CUR1 used)"
  pass "returned to the payer without the owner: tx $RTX (signer seq $SEQ0 -> $SEQ)"
  echo "$RTX" > "$W/return-txid"; fi

  # pay an invoice of the version 2 store from one coin of the customer's; prints the txid
  pay_from() { # txid vout btc
    local inv dest psbt hex
    inv=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/invoices" -d "{\"amount\":\"$3\",\"currency\":\"BTC\",\"checkout\":{\"expirationMinutes\":180}}" | j "d['id']")
    dest=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/invoices/$inv/payment-methods" | j "d[0]['destination']")
    psbt=$($CW walletcreatefundedpsbt "[{\"txid\":\"$1\",\"vout\":$2}]" "[{\"$dest\":$3}]" 0 '{"add_inputs":false,"fee_rate":2}' | j "d['psbt']")
    hex=$($CW finalizepsbt "$($CW walletprocesspsbt "$psbt" | j "d['psbt']")" | j "d['hex']")
    echo "$hex $dest"
  }
  vout_to() { $CW gettransaction "$1" true true | j "[o['n'] for o in d['decoded']['vout'] if o['scriptPubKey'].get('address')=='$2'][0]"; }
  blob() { docker exec generated_postgres_1 psql -U postgres -d btcpayserversignet -tAc "select \"Blob\"::text from \"Payouts\" where \"Id\"='$1'"; }
  uncounted() { # payout: waiting, never counted, the processor not switched off for it
    local st b; st=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts/$1" | j "d['state']"); b=$(blob "$1")
    [ "$st" = "AwaitingPayment" ] || fail "payout $1 is $st"
    echo "$b" | grep -q '"ErrorCount": *[1-9]' && fail "the waiting payout $1 was counted: $b"
    echo "$b" | grep -q "TeeSignerPayoutProcessor" && fail "the processor is switched off for $1: $b"
    return 0
  }


  if [ ! -f "$W/ninth-txid" ]; then   # a call after gate (N) passed goes straight to gate (M)
  echo "== 5. the customer pays a second invoice (35 000 sat) from A2 alone, the change of the first payment"
  if [ ! -f "$W/pay3-txid" ]; then
  read -r HEX DEST3 < <(pay_from "$PAY" "$(vout_to "$PAY" "$A2")" 0.00035)
  $B sendrawtransaction "$HEX" > "$W/pay3-txid"
  fi
  PAY3=$(cat "$W/pay3-txid"); echo "  paid by $PAY3"
  for i in $(seq 1 24); do docker logs --since 90m generated_btcpayserver_1 2>&1 | has "funding of $PAY3" && break; sleep 5; done
  docker logs --since 90m generated_btcpayserver_1 2>&1 | has "funding of $PAY3" || fail "the funding of $PAY3 was not kept"

  echo "== gate (P): a payment first seen already confirmed — NBXplorer is stopped while the customer pays 15 000 sat from A1 (the coin gate (R) returned) and the payment confirms"
  if [ ! -f "$W/pay2-txid" ]; then
  read -r HEX DEST2 < <(pay_from "$RTX" "$(vout_to "$RTX" "$A1")" 0.00015)
  # whatever cuts this phase short, NBXplorer is started again
  trap 'docker start generated_nbxplorer_1 >/dev/null 2>&1 || true' EXIT
  docker stop generated_nbxplorer_1 >/dev/null; echo "  generated_nbxplorer_1 stopped"
  $B sendrawtransaction "$HEX" > "$W/pay2-txid"
  fi
  PAY2=$(cat "$W/pay2-txid"); echo "  paid by $PAY2; waiting for its first confirmation (signet, about ten minutes)"
  # the customer's wallet is asked, not the node: without a transaction index the node forgets a confirmed transaction
  for i in $(seq 1 240); do C=$($CW gettransaction "$PAY2" 2>/dev/null | j "d['confirmations']" 2>/dev/null || echo 0); [ "${C:-0}" -ge 1 ] && break; sleep 15; done
  docker start generated_nbxplorer_1 >/dev/null; echo "  generated_nbxplorer_1 started"
  [ "${C:-0}" -ge 1 ] || fail "$PAY2 not confirmed after an hour"
  [ "$($B gettxout "$RTX" "$(vout_to "$RTX" "$A1")" false)" = "" ] || fail "the output $PAY2 spends is still unspent in the chain's view: this is not the case under test"
  for i in $(seq 1 60); do docker logs --since 90m generated_btcpayserver_1 2>&1 | has "$PAY2" && break; sleep 5; done
  docker logs --since 90m generated_btcpayserver_1 2>&1 | grep "$PAY2" | tail -2 | sed 's/^.*tee-signer: /  plugin: /' | cut -c1-260 || true
  docker logs --since 90m generated_btcpayserver_1 2>&1 | has "funding of $PAY2 kept" || fail "the funding of $PAY2, first seen confirmed, was not kept"
  pass "funding of $PAY2 kept although gettxout answers null for the output it spends: its block came from gettxoutproof"

  echo "== gate (W): 3 000 sat to an address nobody paid from — not signed, not counted, named as waiting for a voucher"
  T=$(throwaway_addr)
  CU0=$(change_used); [ "$CU0" -ge 1 ] || fail "no used change address of the wallet is seen though gate (R) signed a return with change: the query matches nothing"
  PO2=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$T\",\"amount\":\"0.00003\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
  sleep 130
  # #108, point 3: the PSBT built for it was refused, and a refused build takes no change address (the enclave signs
  # a change index only within ownIndexGap of the highest it has signed, and a reservation is for good)
  docker logs --since 3m generated_btcpayserver_1 2>&1 | has "enclave refused 1 payout(s) as built: DEST_UNKNOWN" || fail "no refused build in the log: the check below would show nothing"
  CU1=$(change_used); [ "$CU1" = "$CU0" ] || fail "a refused build reserved a change address: $CU0 -> $CU1 used"
  echo "  the refused build took no change address ($CU1 used before and after)"
  ST2=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts/$PO2" | j "d['state']"); SEQW=$(v2status | j "d['seq']")
  [ "$ST2" = "AwaitingPayment" ] && [ "$SEQW" = "$SEQ" ] || fail "state $ST2, seq $SEQ -> $SEQW"
  docker logs --since 3m generated_btcpayserver_1 2>&1 | grep "payout $PO2" | has "waits for the owner's voucher" || fail "no 'waits for the owner's voucher' line for $PO2"
  BLOB=$(docker exec generated_postgres_1 psql -U postgres -d btcpayserversignet -tAc "select \"Blob\"::text from \"Payouts\" where \"Id\"='$PO2'")
  echo "$BLOB" | grep -q '"ErrorCount": *[1-9]' && fail "the waiting payout was counted: $BLOB"
  pass "payout $PO2 waits (AwaitingPayment, seq $SEQW unchanged, not counted), the log names it"

  echo "== gate (C): a refund of 30 000 sat to A2, which paid 35 000 — above the mandate's return cap of 25 000: refused as a return, then it waits like (W)"
  PO3=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$A2\",\"amount\":\"0.0003\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
  sleep 130
  [ "$(v2status | j "d['seq']")" = "$SEQ" ] || fail "something was signed"
  docker logs --since 3m generated_btcpayserver_1 2>&1 | grep "return of $PAY3" | has "CAP_RETURN_TX" || fail "no refusal of the return with CAP_RETURN_TX in the log"
  docker logs --since 3m generated_btcpayserver_1 2>&1 | grep "payout $PO3" | has "waits for the owner's voucher" || fail "no 'waits for the owner's voucher' line for $PO3"
  sleep 660   # eleven more runs: before the fix the tenth refusal switched the processor off for this payout
  uncounted "$PO3"; uncounted "$PO2"
  N=$(docker logs --since 11m generated_btcpayserver_1 2>&1 | grep -c "return of $PAY3" || true)
  [ "$N" = "0" ] || fail "the refused return was sent again $N time(s)"
  pass "payout $PO3 waits after CAP_RETURN_TX: eleven runs later not counted, not switched off, and not sent again"

  echo "== gate (N): six more payouts to addresses nobody paid from — eight wait — and then a refund of 10 000 sat to A1, which paid $PAY2"
  : > "$W/waiting"
  for k in 1 2 3 4 5 6; do
    curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$(throwaway_addr)\",\"amount\":\"0.00001\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']" >> "$W/waiting"
  done
  for i in $(seq 1 40); do docker logs --since 2m generated_btcpayserver_1 2>&1 | has "8 payout(s) wait for the owner's voucher" && break; sleep 5; done
  docker logs --since 2m generated_btcpayserver_1 2>&1 | has "8 payout(s) wait for the owner's voucher" || fail "the log does not count eight waiting payouts"
  # BTCPay refuses a second payout to an address that has one in flight, and gate (R)'s refund to A1 is completed
  # only when BTCPay has seen its confirmation — which it learns late when NBXplorer was down at that block (gate (P))
  for i in $(seq 1 160); do
    curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts" | j "any(p.get('destination')=='$A1' and p.get('state') in ('AwaitingApproval','AwaitingPayment','InProgress') for p in d)" | has False && break
    [ "$i" = 1 ] && echo "  waiting for BTCPay to complete gate (R)'s refund to A1 (a second payout to an address with one in flight is refused)"
    sleep 15
  done
  curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts" | j "any(p.get('destination')=='$A1' and p.get('state') in ('AwaitingApproval','AwaitingPayment','InProgress') for p in d)" | has False || fail "gate (R)'s refund to A1 is still not completed in BTCPay after 40 minutes: the ninth payout cannot be created"
  PO9=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$A1\",\"amount\":\"0.0001\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
  read -r STATE NTX < <(paid "$STORE" "$PO9" 36)
  [ "$STATE" = "InProgress" ] || [ "$STATE" = "Completed" ] || { docker logs --since 4m generated_btcpayserver_1 2>&1 | grep -i "tee-signer" | tail -8 | cut -c1-300; fail "the ninth payout was not paid: $STATE"; }
  $B getrawtransaction "$NTX" 1 | j "any(i['txid']=='$PAY2' for i in d['vin'])" | grep -q True || fail "the ninth payout does not spend the coin $PAY2"
  SEQN=$(v2status | j "d['seq']"); [ "$SEQN" -gt "$SEQ" ] || fail "seq did not advance"
  for p in "$PO2" "$PO3" $(cat "$W/waiting"); do uncounted "$p"; done
  pass "the ninth payout was signed behind eight waiting ones: tx $NTX (seq $SEQ -> $SEQN); the eight still wait, uncounted"

  echo "$T" > "$W/voucher-addr"; echo "$PO2" > "$W/voucher-payout"; echo "$NTX" > "$W/ninth-txid"
  else echo "  (resumed after gate (N), which passed in an earlier call of this phase)"; fi
  T=$(cat "$W/voucher-addr"); PO2=$(cat "$W/voucher-payout")

  echo "== gate (M): minConfirmations 1 — a refund asked before the payment's first block waits for the coin, then is returned without a voucher"
  # the payer's address must be one no other payout names (BTCPay refuses a second payout to an address that has
  # one in flight), so the customer first moves its largest coin to a fresh address A3 and pays from there
  curl -s -o /dev/null "${H[@]}" -X PUT "$BT/plugins/teesigner/api/$STORE/settings" -d "{\"signerdUrl\":\"http://tee-signer-v2:7390\",\"token\":\"$(v2token)\",\"minConfirmations\":1,\"fallbackFeeRateSatVb\":5}"
  read -r CAMT CTX CVOUT < <($CW listunspent 0 | j "'%.8f %s %d' % max((u['amount'],u['txid'],u['vout']) for u in d)")
  A3=$($CW getnewaddress "" bech32)
  PSBT=$($CW walletcreatefundedpsbt "[{\"txid\":\"$CTX\",\"vout\":$CVOUT}]" "[{\"$A3\":$CAMT}]" 0 '{"add_inputs":false,"fee_rate":2,"subtractFeeFromOutputs":[0]}' | j "d['psbt']")
  MOVE=$($B sendrawtransaction "$($CW finalizepsbt "$($CW walletprocesspsbt "$PSBT" | j "d['psbt']")" | j "d['hex']")")
  read -r HEX DESTM < <(pay_from "$MOVE" 0 0.00003)
  PAYM=$($B sendrawtransaction "$HEX"); echo "  the customer moves a coin of $CAMT BTC to a fresh address A3 $A3 and pays 3 000 sat from it by $PAYM (unconfirmed)"
  for i in $(seq 1 24); do docker logs --since 5m generated_btcpayserver_1 2>&1 | has "funding of $PAYM" && break; sleep 5; done
  POM=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$A3\",\"amount\":\"0.00002\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
  for i in $(seq 1 30); do docker logs --since 5m generated_btcpayserver_1 2>&1 | grep "payout $POM" | has "waits for the owner's voucher" && break; sleep 5; done
  docker logs --since 5m generated_btcpayserver_1 2>&1 | grep "payout $POM" | has "waits for the owner's voucher" || fail "the refund asked before the first block was not noted as waiting (a block may have come within the minute: run again)"
  echo "  payout $POM noted as waiting while the coin is unconfirmed; waiting for the block (signet, about ten minutes)"
  for i in $(seq 1 240); do C=$($CW gettransaction "$PAYM" 2>/dev/null | j "d['confirmations']" 2>/dev/null || echo 0); [ "${C:-0}" -ge 1 ] && break; sleep 15; done
  [ "${C:-0}" -ge 1 ] || fail "$PAYM not confirmed after an hour"
  read -r STATE MTX < <(paid "$STORE" "$POM" 36)
  [ "$STATE" = "InProgress" ] || [ "$STATE" = "Completed" ] || { docker logs --since 4m generated_btcpayserver_1 2>&1 | grep -i "tee-signer" | tail -8 | cut -c1-300; fail "the refund was not paid after the block: $STATE"; }
  $B getrawtransaction "$MTX" 1 | j "any(i['txid']=='$PAYM' for i in d['vin'])" | has True || fail "the refund does not spend the coin $PAYM"
  pass "the refund waited for the coin's first confirmation and was then returned without a voucher: tx $MTX"

  HEIGHT=$(v2status | j "d['best_height']")
  echo "NEXT, on the owner's machine:  gates-v2.sh owner-voucher $T 3000 $((HEIGHT+100))   then here:  gates-v2.sh voucher <hex>";;

voucher)
  KEY=$(cat "$S/apikey"); H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
  STORE=$(cat "$W/store"); T=$(cat "$W/voucher-addr"); PO2=$(cat "$W/voucher-payout"); VH=${2:?the voucher hex}
  echo "== gate (V): the owner's voucher for that address, handed to the store, pays it"
  SEQW=$(v2status | j "d['seq']")
  curl -s -w " [%{http_code}]\n" "${H[@]}" -X POST "$BT/plugins/teesigner/api/$STORE/vouchers" -d '{"voucher":"00"}' > "$W/malformed.out"; sed 's/^/  a malformed voucher: /' "$W/malformed.out"
  grep -q '\[422\]$' "$W/malformed.out" || fail "a malformed voucher was not answered with 422"
  curl -s -w " [%{http_code}]\n" "${H[@]}" -X POST "$BT/plugins/teesigner/api/$STORE/vouchers" -d "{\"voucher\":\"$VH\"}" | sed 's/^/  the voucher: /'
  read -r STATE VTX < <(paid "$STORE" "$PO2" 36)
  [ "$STATE" = "InProgress" ] || [ "$STATE" = "Completed" ] || { docker logs --since 4m generated_btcpayserver_1 2>&1 | grep -i "tee\|payout" | tail -8 | cut -c1-300; fail "the voucher payout was not paid: $STATE"; }
  SEQV=$(v2status | j "d['seq']"); [ "$SEQV" -gt "$SEQW" ] || fail "seq did not advance"
  $B getrawtransaction "$VTX" 1 | j "[(o['scriptPubKey'].get('address'), round(o['value']*1e8)) for o in d['vout']]" | grep -q "'$T', 3000" || fail "the transaction does not pay 3 000 sat to $T"
  LEFT=$(curl -s "${H[@]}" "$BT/plugins/teesigner/api/$STORE/vouchers" | j "len(d['vouchers'])")
  [ "$LEFT" = "0" ] && pass "paid on the voucher: tx $VTX (seq $SEQW -> $SEQV); the used voucher left the store" || fail "the store still holds $LEFT voucher(s)"
  echo "ALL GATES PASSED (v1, R, P, W, C, N, M in the run phase; V here)";;

down)
  KEY=$(cat "$S/apikey"); H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
  # BTCPay's API "delete" only takes the store away from the user: its payout processor would run on every
  # minute against a signer that is gone. So first the payouts that still wait are cancelled and the processor is
  # removed; the emptied store then leaves the user's list (BTCPay has no API call that erases a store).
  if [ -f "$W/store" ]; then
    ST=$(cat "$W/store")
    for p in $(curl -s "${H[@]}" "$BT/api/v1/stores/$ST/payouts?includeCancelled=false" | j "' '.join(x['id'] for x in d if x['state'] in ('AwaitingApproval','AwaitingPayment'))"); do
      curl -s -o /dev/null "${H[@]}" -X DELETE "$BT/api/v1/stores/$ST/payouts/$p"; done
    curl -s -o /dev/null -w "  store $ST: payout processor removed [%{http_code}]" "${H[@]}" -X DELETE "$BT/api/v1/stores/$ST/payout-processors/TeeSignerPayoutProcessor/BTC-CHAIN"
    curl -s -o /dev/null -w ", store taken off the list [%{http_code}]\n" "${H[@]}" -X DELETE "$BT/api/v1/stores/$ST"
  fi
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
  # what this script made is gone, each checked by its own name
  # the run's own markers, by name: a later run must not resume from a wallet and a signer that are gone
  for f in a1 a2 waiting return-txid fund-txid pay-txid pay-dest pay2-txid pay3-txid ninth-txid voucher-addr voucher-payout malformed.out pp return-tx.json status.json store; do rm -f "$W/$f"; done
  LEFT=0
  docker ps -a --format '{{.Names}}' | grep -q tee-signer-v2 && { echo "  LEFT: a tee-signer-v2 container"; LEFT=1; }
  docker volume ls --format '{{.Name}}' | grep -q '^tee-btcpay_tee_signer_v2test$' && { echo "  LEFT: the volume tee-btcpay_tee_signer_v2test"; LEFT=1; }
  docker exec btcpayserver_bitcoind sh -c 'test -e /walletdata/signet/tee-e2e-customer' && { echo "  LEFT: the customer's wallet directory"; LEFT=1; }
  $B listwallets | grep -q tee-e2e-customer && { echo "  LEFT: the customer's wallet is loaded"; LEFT=1; }
  docker ps --format '{{.Names}}' | grep -q '^generated_nbxplorer_1$' || { echo "  NBXplorer is not running"; LEFT=1; }
  [ "$LEFT" = 0 ] && echo "  removed: the simulated signer's container and volume, the customer's wallet; NBXplorer runs" || exit 1;;
esac
