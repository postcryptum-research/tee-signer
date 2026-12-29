#!/usr/bin/env bash
# The BTCPay admin attacker against a version 2 mandate (issue #117; vector V1 of docs/THREAT-MODEL.md). Signet only.
# The attacker is logged in as the BTCPay admin and holds the signer's access token; not root on the server.
# Two routes: through BTCPay (payouts, phase `btcpay`, ON the box) and straight to the signer with the token
# (phase `attack`, on the machine that has owner-cli and reaches the signer's port).
#
# What is tried, with the refusal expected by name (the run fails on any other answer):
#   1  sign with BTCPay's own wallet                              nothing to sign with: the store's wallet is not hot
#   2  the whole coin to an address of the attacker's             DEST_UNKNOWN
#   3  again and again, other amounts                             DEST_UNKNOWN each time, the signer's seq unchanged
#   4  to the attacker, marked as the return of a customer's coin RETURN_SCRIPT
#   5  a voucher signed with the attacker's key                   VOUCHER_SIG
#   6  the owner's voucher, sent again after it has paid          VOUCHER_USED
#   7  a mandate signed with the attacker's key (unlisted back)   POLICY_SIG
#   8  an owner-signed mandate message, sent again                POLICY_NONCE
#   9  a payment after the signer is frozen                       FROZEN
#   10 an unfreeze signed with the attacker's key                 POLICY_SIG
# What can still leave, each against its limit (docs/THREAT-MODEL.md, version 2):
#   L1 a refund to the address that paid, inside the return caps  signed
#   L2 a refund above the cap for one transaction                 CAP_RETURN_TX
#   L3 a second refund inside the caps                            signed
#   L4 the refund that would overfill the window                  CAP_RETURN_WINDOW
#   L5 the owner's voucher, paid once                             signed
#   L6 a payment to an address on the mandate's list              signed
#   L7 the payment refused while frozen, after the owner's unfreeze  signed
# Not covered: root on the server (V3), self-made blocks (V4), swapping the store's wallet (the plugin shows the
# mismatch and pays nothing). The optional hand-crafted refusals of #117 are in the core's test suite, not here.
#
# Phases.
#   On the attacker's/owner's machine, with $ATK a private directory holding `token` (the signer's access token) and
#   the signer reachable at $SIGNERD_URL (default http://127.0.0.1:7391):
#     attack-v2.sh owner-init            DEV STACK ONLY: throwaway keys, wallet, a version 2 mandate with small caps
#     attack-v2.sh addresses             the seven receive addresses the customer is to pay, with the amounts
#     attack-v2.sh attack                the attempts and the L steps; needs $ATK/coins (from `fund`); writes $ATK/record.md
#   On the box (the customer is a throwaway wallet in the stack's own node):
#     attack-v2.sh customer              DEV STACK ONLY: the customer's wallet, funded by two version 1 payouts of the dev enclave
#     attack-v2.sh store                 DEV STACK ONLY: a store on the simulated signer's wallet, the plugin pointed at it
#     attack-v2.sh fund < addresses      pays each address from ONE customer address; prints the coins table
#     attack-v2.sh btcpay                attempts 1-3 through BTCPay, with the change addresses taken counted; writes
#                                        its part of the record to <run dir>/record-btcpay.md — copy that file to
#                                        \$ATK/record-btcpay.md before `attack`, which puts it into the record
# ONE RUN PER WINDOW. The L steps charge the mandate's return, voucher and listed-address windows; a second run inside
# the same window is refused at its refunds. `attack` reads the installed caps and the window before it signs anything
# and stops if its amounts do not fit them. A signed transaction is written to \$ATK/signed-<run>-<n>.psbt and .hex
# before it is broadcast: if the broadcast fails, the window is charged all the same and the file is what is left.
# After the run the installed mandate is the one of step 8: the return cap for one transaction one satoshi lower,
# the nonce higher by the owner's two messages, the mandate and the unfreeze (\$ATK/mandate-after-8.json).
# The owner's steps (a voucher, one mandate message, the unfreeze): with $ATK/owner.key present (the dev stack's
# throwaway key) the script does them itself; without it, it prints the exact command for the owner and reads the
# result from the terminal. Nothing here holds or asks for the owner's PIN or passphrase.
set -euo pipefail
# owner-cli reads these from the environment; an attacker's call must not touch the owner's record or use his status file
unset OWNER_WALLET OWNER_STATUS SIGNERD_TOKEN
PHASE=${1:?owner-init | addresses | attack | customer | store | fund | btcpay}
HERE=$(cd "$(dirname "$0")" && pwd)
ATK=${ATK:-}; OC=${OWNER_CLI:-$HERE/../../owner/owner-cli/target/debug/owner-cli}
ESPLORA=${ESPLORA:-https://mempool.space/signet/api}
export SIGNERD_URL=${SIGNERD_URL:-http://127.0.0.1:7391}
# receive index -> what the customer pays to it
AMOUNTS=(20000 30000 20000 20000 20000 20000 20000)
FEE=300
pass() { echo "  PASS $1"; [ -z "${REC:-}" ] || echo "- PASS — $1" >> "$REC"; }
fail() { echo "  FAIL $1"; [ -z "${REC:-}" ] || echo "- **FAIL** — $1" >> "$REC"; exit 1; }
j() { python3 -c "
import json,sys
raw=sys.stdin.read()
try:
    d=json.loads(raw); print($1)
except Exception as e:
    print('  j(): cannot read the field from:', raw[:300], file=sys.stderr); sys.exit(1)
"; }
# a throwaway P2WPKH signet address nobody holds the key of: prints "address scripthex"
throwaway() { python3 - <<'PY'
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
p=os.urandom(20)
h=[ord(c)>>5 for c in "tb"]+[0]+[ord(c)&31 for c in "tb"]
d=[0]+cb(p,8,5); x=pm(h+d+[0]*6)^1
print("tb1"+"".join(C[v] for v in d+[(x>>5*(5-i))&31 for i in range(6)]), "0014"+p.hex())
PY
}

case "$PHASE" in
owner-init)
  [ -n "$ATK" ] && [ -f "$ATK/token" ] || fail "set ATK to a private directory holding the simulated signer's token"
  export SIGNERD_TOKEN_FILE=$ATK/token OWNER_PASSPHRASE=throwaway-test-passphrase
  echo "== DEV STACK: a throwaway wallet on the simulated signer and a version 2 mandate with small caps"
  "$OC" keygen --out "$ATK/owner.key" --role owner >/dev/null; "$OC" keygen --out "$ATK/recovery.key" --role recovery >/dev/null
  "$OC" init --network signet --owner "$ATK/owner.key" --recovery-pk "$("$OC" pubkey --key "$ATK/recovery.key")" --out "$ATK/wallet.json" | grep -E "tier|fingerprint"
  FP=$(j "d['fingerprint']" < "$ATK/wallet.json")
  read -r LISTED _ < <(throwaway); echo "$LISTED" > "$ATK/listed"
  cat > "$ATK/mandate.json" <<JSON
{ "version": 2, "network": "signet",
  "wallet": { "fingerprint": "$FP", "account": "84'/1'/0'", "scriptTypes": ["p2wpkh"] },
  "destinations": { "trusted": [ { "label": "merchant-cold", "address": "$LISTED", "maxPerTx": 20000, "maxPerWindow": 40000 } ],
                    "return": { "maxPerTx": 20000, "maxPerWindow": 50000 }, "voucher": { "maxPerWindow": 30000 } },
  "limits": { "maxPerTx": 1000000, "window": { "blocks": 144, "maxOutflow": 2000000 }, "maxFeeAbs": 5000, "maxFeeRate": 50, "maxFeePerWindow": 50000, "maxInputs": 16, "maxOutputs": 8, "ownIndexGap": 100, "maxReorg": 6 },
  "rules": { "sighash": "ALL", "payjoin": "none", "opReturn": "none", "rbf": true },
  "freshness": { "required": false, "maxTipLag": 6 },
  "validity": { "notAfterHeight": 500000 }, "timelockBlocks": 144 }
JSON
  "$OC" policy-build --json "$ATK/mandate.json" --esplora "$ESPLORA" --write | grep -E "checkpoint|^  hash"
  "$OC" --wallet-record "$ATK/wallet.json" policy-sign --json "$ATK/mandate.json" --key "$ATK/owner.key" | tail -1;;

addresses)
  [ -n "$ATK" ] && [ -f "$ATK/wallet.json" ] || fail "set ATK to the directory that holds wallet.json"
  for i in "${!AMOUNTS[@]}"; do
    echo "$i $("$OC" address --wallet "$ATK/wallet.json" --branch 0 --index "$i" | grep -o 'tb1[0-9a-z]*' | head -1) ${AMOUNTS[$i]}"
  done;;

customer)
  S=$HOME/tee-signer-btcpay/e2e; BT=${BTCPAY_URL:-http://127.0.0.1:7392}; KEY=$(cat "$S/apikey"); STORE1=$(cat "$S/store")
  H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
  B="docker exec btcpayserver_bitcoind bitcoin-cli -datadir=/data -signet"; CW="$B -rpcwallet=tee-e2e-customer"
  $B listwallets | grep tee-e2e-customer >/dev/null || $B createwallet tee-e2e-customer >/dev/null 2>&1 || $B loadwallet tee-e2e-customer >/dev/null
  PP=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE1/pull-payments" -d '{"name":"attack-v2-fund","amount":"0.002","currency":"BTC","payoutMethods":["BTC-CHAIN"],"autoApproveClaims":true}' | j "d['id']")
  for n in 1 2; do
    A=$($CW getnewaddress "" bech32)
    PO=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$A\",\"amount\":\"0.0009\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']")
    for i in $(seq 1 40); do ST=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE1/payouts/$PO" | j "d['state']"); [ "$ST" = "InProgress" ] || [ "$ST" = "Completed" ] && break; sleep 5; done
    echo "  payout $n of 90000 sat to the customer: $ST"; [ "$ST" = "InProgress" ] || [ "$ST" = "Completed" ] || fail "the customer was not funded"
  done
  echo "  waiting for the first confirmation of both (signet, about ten minutes)"
  for i in $(seq 1 240); do BAL=$($CW getbalance); [ "$(python3 -c "print(int($BAL*1e8) >= 180000)")" = "True" ] && break; sleep 15; done
  echo "  the customer's confirmed balance: $BAL BTC";;

store)
  S=$HOME/tee-signer-btcpay/e2e; W=${TEE_V2TEST_DIR:-$HOME/tee-signer-v2test}/run; mkdir -p "$W"
  BT=${BTCPAY_URL:-http://127.0.0.1:7392}; KEY=$(cat "$S/apikey"); H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
  V2TOKEN=$(docker exec tee-btcpay-tee-signer-v2-1 cat /var/lib/signerd/token)
  ST=$(curl -s -H "Authorization: Bearer $V2TOKEN" http://127.0.0.1:7391/v1/status); FP=$(echo "$ST" | j "d['fingerprint']"); XPUB=$(echo "$ST" | j "d['xpub']")
  [ -f "$W/store" ] && fail "a store of an earlier run is recorded in $W/store: run gates-v2.sh down first"
  STORE=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores" -d '{"name":"tee-signer attack v2"}' | j "d['id']"); echo "$STORE" > "$W/store"
  curl -s "${H[@]}" -X PUT "$BT/api/v1/stores/$STORE/payment-methods/BTC-CHAIN" -d "{\"enabled\":true,\"config\":\"[$FP/84'/1'/0']$XPUB\"}" | j "d['config']['accountDerivation'][:20]" | sed 's/^/  wallet set: /'
  curl -s -w " [%{http_code}]\n" "${H[@]}" -X PUT "$BT/plugins/teesigner/api/$STORE/settings" -d "{\"signerdUrl\":\"http://tee-signer-v2:7390\",\"token\":\"$V2TOKEN\",\"minConfirmations\":0,\"fallbackFeeRateSatVb\":5}" | cut -c1-200 | sed 's/^/  settings: /'
  curl -s -w " [%{http_code}]\n" "${H[@]}" -X POST "$BT/plugins/teesigner/api/$STORE/processor?enable=true" | sed 's/^/  processor: /'
  # BTCPay asks NBXplorer to track a wallet only when it first needs an address of it: without this the customer's
  # payments are never seen, the wallet shows no coin, and BTCPay's own send (attempt 1) stops before its seed check
  curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payment-methods/BTC-CHAIN/wallet/address" | j "d['address']" | sed 's/^/  tracked from now on; first receive address: /'
  echo "  store $STORE (removed by gates-v2.sh down)";;

fund)
  # stdin: "index address sats" lines. Each address is paid by a transaction with ONE input, so the payment has one
  # payer script and is returnable. Prints: index txid vout sats payer
  B="docker exec btcpayserver_bitcoind bitcoin-cli -datadir=/data -signet"; CW="$B -rpcwallet=tee-e2e-customer"
  $B listwallets | grep tee-e2e-customer >/dev/null || $B loadwallet tee-e2e-customer >/dev/null
  mapfile -t ROWS
  # one coin of the customer's per payment, each on an address of its own
  SPLIT="{"; PAYERS=()
  for r in "${ROWS[@]}"; do set -- $r; P=$($CW getnewaddress "" bech32); PAYERS+=("$P")
    SPLIT+="\"$P\":$(python3 -c "print(f'{($3+1000)/1e8:.8f}')"),"; done
  SPLIT="${SPLIT%,}}"
  STX=$($CW sendmany "" "$SPLIT"); echo "# the customer's own split: $STX" >&2
  n=0
  for r in "${ROWS[@]}"; do set -- $r; P=${PAYERS[$n]}; n=$((n+1))
    VOUT=$($CW gettransaction "$STX" | j "[x['vout'] for x in d['details'] if x['category']=='receive' and x['address']=='$P'][0]")
    CHG=$($CW getrawchangeaddress bech32)
    PSBT=$($CW walletcreatefundedpsbt "[{\"txid\":\"$STX\",\"vout\":$VOUT}]" "[{\"$2\":$(python3 -c "print(f'{$3/1e8:.8f}')")}]" 0 "{\"add_inputs\":false,\"fee_rate\":2,\"changeAddress\":\"$CHG\"}" | j "d['psbt']")
    HEX=$($CW finalizepsbt "$($CW walletprocesspsbt "$PSBT" | j "d['psbt']")" | j "d['hex']")
    TX=$($B sendrawtransaction "$HEX")
    OUT=$($B decoderawtransaction "$HEX" | j "[o['n'] for o in d['vout'] if o['scriptPubKey'].get('address')=='$2'][0]")
    echo "$1 $TX $OUT $3 $P"
  done;;

btcpay)
  S=$HOME/tee-signer-btcpay/e2e; W=${TEE_V2TEST_DIR:-$HOME/tee-signer-v2test}/run
  BT=${BTCPAY_URL:-http://127.0.0.1:7392}; KEY=$(cat "$S/apikey"); STORE=${ATTACK_STORE:-$(cat "$W/store")}
  H=(-H "Authorization: token $KEY" -H 'content-type: application/json')
  REC=$W/record-btcpay.md
  { echo "## Through BTCPay, as its admin — $(date -u +%FT%TZ)"; echo; } > "$REC"
  pstatus() { curl -s "${H[@]}" "$BT/plugins/teesigner/api/$STORE/status"; }
  # the signer's count of signatures, as the plugin's status shows it
  pseq() { pstatus | j "d['enclave']['seq']"; }
  echo "== 1. BTCPay's own wallet: the store's wallet holds no seed"
  HOT=$(pstatus | j "d.get('walletIsHot')"); SEQB0=$(pseq)
  [ "$HOT" = "False" ] && pass "attempt 1: the store's wallet is not hot (walletIsHot false): BTCPay has nothing to sign with" || fail "attempt 1: walletIsHot is $HOT"
  # BTCPay answers without 200 for several other reasons first (no permission, no coins seen, an NBXplorer error):
  # only its last refusal, the one about the seed, shows the claim, so the body must carry that message
  BODY=$(curl -s -w '\n%{http_code}' "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/payment-methods/BTC-CHAIN/wallet/transactions" -d "{\"destinations\":[{\"destination\":\"$(throwaway | cut -d' ' -f1)\",\"amount\":\"0.00001\"}],\"feeRate\":2}")
  CODE=$(echo "$BODY" | tail -1)
  echo "$BODY" | grep -i "cannot send from a cold wallet" >/dev/null && [ "$CODE" != "200" ] && pass "attempt 1: BTCPay's own send answers HTTP $CODE \"You cannot send from a cold wallet\", no transaction" || { echo "$BODY" | cut -c1-400; fail "attempt 1: BTCPay's own send did not reach its cold-wallet refusal (HTTP $CODE; the wallet must show a coin for the call to get that far)"; }
  echo "== 2, 3. payouts to the attacker's addresses through BTCPay"
  XPUB=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payment-methods/BTC-CHAIN?includeConfig=true" | j "d['config']['accountDerivation']")
  # how many change addresses of this wallet NBXplorer holds as used (reserved, or seen in a transaction)
  # prints "change-used receive-scripts": the change scripts NBXplorer holds as used for this wallet (reserved, or seen
  # in a transaction), and how many receive scripts it holds for the same derivation
  used() { docker exec generated_postgres_1 psql -U postgres -d nbxplorersignet -tAF' ' -c "select count(*) filter (where ds.used and d.metadata->>'feature'='Change'), count(*) filter (where d.metadata->>'feature'='Deposit') from descriptors d join descriptors_scripts ds using (code, descriptor) where d.metadata->>'derivation' like '$XPUB%'"; }
  read -r C0 CN < <(used); SINCE=$(date -u +%FT%TZ)
  # zero equals zero when the query matches nothing. NBXplorer makes a wallet's change descriptor only when the first
  # change address is asked for, so the guard is the receive descriptor of the same derivation: it must be there
  [ "${CN:-0}" -gt 0 ] || fail "the query matches no script of this wallet in NBXplorer (is the wallet tracked?): the count would prove nothing"
  PP=$(curl -s "${H[@]}" -X POST "$BT/api/v1/stores/$STORE/pull-payments" -d '{"name":"attack-v2","amount":"0.01","currency":"BTC","payoutMethods":["BTC-CHAIN"],"autoApproveClaims":true}' | j "d['id']")
  for amt in 0.0002 0.0001 0.00005 0.00003; do
    A=$(throwaway | cut -d' ' -f1)
    PO=$(curl -s "${H[@]}" -X POST "$BT/api/v1/pull-payments/$PP/payouts" -d "{\"destination\":\"$A\",\"amount\":\"$amt\",\"payoutMethodId\":\"BTC-CHAIN\"}" | j "d['id']"); echo "$PO" >> "$W/attack-payouts"
    echo "  payout $PO of $amt BTC to $A"
  done
  echo "  three runs of the processor (about four minutes)"; sleep 240
  n=0
  for PO in $(tail -4 "$W/attack-payouts"); do
    ST=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts/$PO" | j "d['state']")
    [ "$ST" = "AwaitingPayment" ] || fail "attempt 2/3: payout $PO is $ST"
    docker logs --since "$SINCE" generated_btcpayserver_1 2>&1 | grep "payout $PO goes to an address that is not on the mandate's list" >/dev/null || fail "attempt 2/3: no waiting line for $PO in BTCPay's log"
    n=$((n+1))
  done
  docker logs --since "$SINCE" generated_btcpayserver_1 2>&1 | grep "DEST_UNKNOWN" >/dev/null || fail "attempt 2/3: DEST_UNKNOWN is not in BTCPay's log"
  SEQB1=$(pseq)
  [ "$SEQB0" = "$SEQB1" ] || fail "attempt 2/3: the signer's seq moved during the payouts: $SEQB0 -> $SEQB1"
  pass "attempts 2 and 3 through BTCPay: $n payouts answered DEST_UNKNOWN, each still AwaitingPayment; the signer's seq stays $SEQB0, nothing signed"
  read -r C1 _ < <(used); [ "$C0" = "$C1" ] && pass "the refused payouts took no change address ($C0 change scripts used before and after; the query matches this wallet: $CN receive scripts)" || fail "change addresses were taken by refused payouts: $C0 -> $C1 used"
  for PO in $(tail -4 "$W/attack-payouts"); do
    curl -s -o /dev/null "${H[@]}" -X DELETE "$BT/api/v1/stores/$STORE/payouts/$PO"
    ST=$(curl -s "${H[@]}" "$BT/api/v1/stores/$STORE/payouts/$PO" | j "d['state']"); [ "$ST" = "Cancelled" ] || fail "payout $PO is $ST after the cancel"
  done
  curl -s -o /dev/null "${H[@]}" -X DELETE "$BT/api/v1/stores/$STORE/pull-payments/$PP"
  ARCH=$(curl -s "${H[@]}" "$BT/api/v1/pull-payments/$PP" | j "d.get('archived')"); [ "$ARCH" = "True" ] || fail "the pull payment $PP is not archived (archived: $ARCH)"
  pass "closed after the attempts: the four payouts cancelled, the pull payment archived"
  [ "$SEQB1" = "$(pseq)" ] || fail "the signer's seq moved while the payouts were closed"
  # which signer this part saw (the plugin's status: the daemon's word); `attack` compares it with its verified read
  # (BTCPay writes its answers in camel case: mandateHash, not the daemon's mandate_hash)
  SEENP=$(pstatus | j "' '.join(['fingerprint', str(d['enclave']['fingerprint']), 'mandate', str(d['enclave']['mandateHash']), 'seq', str(d['enclave']['seq'])])") || SEENP=
  [ -n "$SEENP" ] || fail "the plugin's status did not give the signer's fingerprint, mandate hash and seq"
  echo "- signer seen through the plugin: $SEENP" >> "$REC"
  echo "record part: $REC (copy it to \$ATK/record-btcpay.md on the machine that runs \`attack\`)";;

attack)
  [ -n "$ATK" ] && [ -f "$ATK/token" ] && [ -f "$ATK/wallet.json" ] && [ -f "$ATK/coins" ] || fail "ATK must hold token, wallet.json and coins (the table \`fund\` printed)"
  export SIGNERD_TOKEN_FILE=$ATK/token
  TOKEN=$(cat "$ATK/token"); AUTH=(-H "Authorization: Bearer $TOKEN" -H 'content-type: application/json')
  WR=(--wallet-record "$ATK/wallet.json")
  REC=$ATK/record.md; LEFT=$ATK/left; : > "$LEFT"; RUN=$(date -u +%Y%m%dT%H%M%SZ)
  MANDATE=${MANDATE:-$ATK/mandate.json}
  # if the script stops between the freeze and the owner's unfreeze, say what state the signer is left in
  FROZEN_HERE=0
  trap '[ "$FROZEN_HERE" = 1 ] && echo "  NOTE: the script stopped while the signer is FROZEN (it signs nothing: the safe state). The owner unfreezes it: owner-cli --wallet-record <wallet.json> unfreeze --key <key>" >&2 || true' EXIT
  status() { curl -s "${AUTH[@]}" "$SIGNERD_URL/v1/status"; }
  seq_now() { status | j "d['seq']"; }
  nleft() { echo $(($(wc -l < "$LEFT"))); }   # through $(( )): some wc pad the count with spaces
  coin() { awk -v i="$1" '$1==i' "$ATK/coins"; }   # index txid vout sats payer
  # a PSBT spending coin $1: to $2, $3 sat, then any more psbt-build flags
  build() { local i=$1 to=$2 amt=$3; shift 3; set -- $(coin "$i") "$@"; local txid=$2 vout=$3; shift 5
    "$OC" psbt-build --wallet "$ATK/wallet.json" --esplora "$ESPLORA" --utxo "$txid:$vout" --branch 0 --index "$i" --to "$to" --amount "$amt" --fee "$FEE" --change-index "${CHANGE_INDEX:-0}" "$@" | tail -1; }
  sign() { "$OC" sign --psbt "$1" 2>&1 || true; }
  # the answer must be a refusal that names $2, and the signer's seq must not move
  refused() { # label reason psbt
    local s0 out; s0=$(seq_now); out=$(sign "$3")
    echo "$out" | grep -w "$2" >/dev/null || { echo "$out" | head -20; fail "$1: expected $2"; }
    [ "$(seq_now)" = "$s0" ] || fail "$1: the signer's seq moved on a refusal"
    pass "$1: refused, $2 (reasons: $(echo "$out" | grep -o '"[A-Z][A-Z0-9_]\{3,\}"' | tr -d '"' | sort -u | tr '\n' ' '))"; }
  # the fee of a payment of $2 sat from coin $1: psbt-build adds a remainder under 546 sat to the fee
  fee_of() { local c; c=$(coin "$1" | cut -d' ' -f4); local rem=$((c-$2-FEE)); [ "$rem" -lt 546 ] && echo $((FEE+rem)) || echo "$FEE"; }
  # the answer must be a signature; the transaction is broadcast and counted under class $2
  signed() { # label class sats psbt coin-index
    local out psbt hex txid n f; out=$(sign "$4")
    psbt=$(echo "$out" | j "d['psbt']" 2>/dev/null) || { echo "$out" | head -20; fail "$1: expected a signature"; }
    # the enclave has signed and charged the window: the bytes go to a file before anything else can fail
    n=$(($(nleft)+1)); echo "$psbt" > "$ATK/signed-$RUN-$n.psbt"
    local err=$ATK/signed-$RUN-$n.err try bout
    hex=$("$OC" finalize --psbt "$psbt" 2>"$err") || hex=; hex=$(echo "$hex" | tail -1)
    case "$hex" in ""|*[!0-9a-f]*) fail "$1: SIGNED, and the window is charged, but the transaction could not be finalized ($err). The signed PSBT is $ATK/signed-$RUN-$n.psbt (owner-cli finalize --psbt …, then broadcast). A second run inside this window will not pass its refunds";; esac
    echo "$hex" > "$ATK/signed-$RUN-$n.hex"
    # the tool's exit status decides (a refusal's text may name a transaction id); the same bytes may be sent again
    txid=; for try in 1 2 3; do
      if bout=$("$OC" broadcast --esplora "$ESPLORA" --tx-hex "$hex" 2>"$err"); then txid=$(echo "$bout" | grep -o '[0-9a-f]\{64\}' | head -1 || true); break; fi
      [ "$try" = 3 ] || sleep 20
    done
    [ -n "$txid" ] || fail "$1: SIGNED, and the window is charged, but not broadcast after 3 tries (the last error: $err). The signed PSBT is $ATK/signed-$RUN-$n.psbt, the raw transaction $ATK/signed-$RUN-$n.hex (owner-cli broadcast --tx-hex …). A second run inside this window will not pass its refunds"
    f=$(fee_of "$5" "$3"); echo "$2 $3 $f $txid" >> "$LEFT"
    pass "$1: signed (seq $(echo "$out" | j "d['seq']")) and broadcast, $3 sat, transaction $txid"; }
  # the owner's steps: done here with the dev stack's throwaway key, else asked of the owner at the terminal
  owner_do() { # what, command...  -> stdout of the command
    local what=$1; shift
    if [ -f "$ATK/owner.key" ]; then OWNER_PASSPHRASE=throwaway-test-passphrase "$@" --key "$ATK/owner.key"
    else echo "  OWNER'S STEP — $what. Run, with your own key in place of <key>:" >&2; echo "    SIGNERD_URL=$SIGNERD_URL SIGNERD_TOKEN_FILE=$ATK/token $* --key <key>" >&2
         echo "  (the signer's address and the token file as this script uses them; on another machine, your own paths. The voucher needs neither.)" >&2
         echo "  paste the line it prints (\`voucher hex: …\` or \`message hex: …\`), or press Enter when done:" >&2; read -r line; echo "$line"; fi; }
  post_message() { curl -s "${AUTH[@]}" -X POST "$SIGNERD_URL/v1/message" -d "{\"message_hex\":\"$1\"}"; }

  # the record's first block is the VERIFIED read: owner-cli checks the enclave's identity-key attestation over the
  # status against the wallet record and shows only the attested fields (a plain /v1/status is the daemon's word)
  ST=$("$OC" "${WR[@]}" status 2>"$ATK/status.err") || { cat "$ATK/status.err"; REC= fail "the verified status read failed"; }
  TIP=$(echo "$ST" | j "d['best_height']"); TIER=$(echo "$ST" | j "d['tier']")
  case "$TIER" in T2*) [ -f "$ATK/attest.txt" ] && [ -n "${ENCLAVE_COMMIT:-}" ] || REC= fail "tier $TIER: put the output of the owner's \`owner-cli attest\` of today into $ATK/attest.txt and set ENCLAVE_COMMIT to the commit the enclave was built from";; esac
  case "$TIER" in T2*) grep -x "step 3 ok: MRENCLAVE $(echo "$ST" | j "d['mrenclave']")" "$ATK/attest.txt" >/dev/null || REC= fail "$ATK/attest.txt has no line \"step 3 ok: MRENCLAVE\" with the mrenclave of the verified status: it is not the attestation of this enclave";; esac
  { echo "# The BTCPay admin attacker against a version 2 mandate — record of $(date -u +%FT%TZ)"; echo
    echo "The attacker holds the BTCPay admin login and the signer's access token; not root. Signet."; echo
    echo "## The build and the mandate"; echo
    echo "Read through \`owner-cli status\` with the wallet record: the enclave's identity key attests these fields."; echo
    echo '```'; echo "$ST" | j "json.dumps({k:d.get(k) for k in ['tier','mrenclave','fingerprint','installed','frozen','boot_armed','tpm_bound','nonce','seq','best_height','mandate_hash','window_start','window_outflow']}, indent=1)"
    echo "commit the enclave was built from (the operator's input, ENCLAVE_COMMIT): ${ENCLAVE_COMMIT:-not given}"
    echo "commit of this script's tree: $(git -C "$HERE" rev-parse HEAD 2>/dev/null || echo unknown)"; echo '```'; echo
    if [ -f "$ATK/attest.txt" ]; then echo "The owner's \`owner-cli attest\`:"; echo; echo '```'; cat "$ATK/attest.txt"; echo '```'; echo; fi
    echo "The installed mandate (\`owner-cli policy-show\`):"; echo
    echo '```'; "$OC" "${WR[@]}" policy-show 2>&1; echo '```'; echo
    if [ -f "$ATK/record-btcpay.md" ]; then cat "$ATK/record-btcpay.md"; echo; else echo "## Through BTCPay, as its admin"; echo; echo "Not in this record: the \`btcpay\` phase writes that part, and it was not given to this run."; echo; fi
    echo "## Straight to the signer, with its access token"; echo; } > "$REC"
  [ "$(echo "$ST" | j "d['installed']")" = "True" ] && [ "$(echo "$ST" | j "d.get('frozen')")" != "True" ] || fail "the signer has no mandate or is frozen"
  SEQ0=$(echo "$ST" | j "d['seq']"); HASH0=$(echo "$ST" | j "d['mandate_hash']")
  # before anything is signed: the installed mandate is the file the amounts are checked against, and they fit it
  # the installed side of policy-show is the daemon's word (/v1/policy), and an empty comparison has no DIFF line either:
  # the check is the positive line "ok hash <the mandate_hash of the verified status>"
  CMP=$("$OC" "${WR[@]}" policy-show --json "$MANDATE" 2>&1) || { echo "$CMP" | tail -5; fail "policy-show could not compare the installed mandate with $MANDATE"; }
  DIFF=$(echo "$CMP" | grep -E "^  (DIFF|NEW|GONE) " || true)
  [ -z "$DIFF" ] || { echo "$DIFF"; fail "the installed mandate is not $MANDATE (set MANDATE to the JSON of the installed one)"; }
  echo "$CMP" | grep -E "^  ok +hash +$HASH0\$" >/dev/null || fail "policy-show printed no line \"ok hash $HASH0\": $MANDATE is not the mandate the verified status names"
  # the BTCPay part, if it was given, is of this signer, this mandate, and ended on the seq this run starts from
  if [ -f "$ATK/record-btcpay.md" ]; then
    SEEN=$(grep -m1 "^- signer seen through the plugin: " "$ATK/record-btcpay.md" | sed 's/^.*plugin: //' || true)
    [ "$SEEN" = "fingerprint $(echo "$ST" | j "d['fingerprint']") mandate $HASH0 seq $SEQ0" ] || fail "the BTCPay part is of another signer, mandate or moment (it saw: ${SEEN:-nothing}; the verified status: fingerprint $(echo "$ST" | j "d['fingerprint']") mandate $HASH0 seq $SEQ0). Run \`btcpay\` first, then \`attack\`"
  fi
  LISTED=${LISTED:-$(cat "$ATK/listed")}
  read -r RTX RWIN VWIN TTX TWIN MAXFEE LTX LWIN LFEEW < <(python3 - "$MANDATE" "$LISTED" <<'PY'
import json,sys
m=json.load(open(sys.argv[1])); d=m["destinations"]
t=[x for x in d["trusted"] if x["address"]==sys.argv[2]]
if not t: sys.exit("the listed address is not in the mandate's trusted list")
print(d["return"]["maxPerTx"], d["return"]["maxPerWindow"], d["voucher"]["maxPerWindow"], t[0]["maxPerTx"], t[0]["maxPerWindow"], m["limits"]["maxFeeAbs"],
      m["limits"]["maxPerTx"], m["limits"]["window"]["maxOutflow"], m["limits"].get("maxFeePerWindow") or -1)
PY
) || fail "cannot read the caps from $MANDATE"
  USEDW=$(echo "$ST" | j "d['window_outflow']"); USEDF=$(echo "$ST" | j "d.get('window_fees') or 0")
  fits() { [ "$1" = 1 ] || fail "the amounts of this script do not fit the installed mandate or its window, nothing was signed: $2"; }
  fits $((19000 <= RTX))                         "L1/L3 refund 19000 sat, return.maxPerTx is $RTX"
  fits $((25000 > RTX && 19000+25000 <= RWIN))   "L2 must exceed return.maxPerTx ($RTX) alone, with 44000 sat inside return.maxPerWindow ($RWIN)"
  fits $((38000 <= RWIN && 57000 > RWIN))        "L3 needs 38000 sat inside return.maxPerWindow ($RWIN) and L4 needs 57000 above it"
  fits $((20000 <= VWIN))                        "L5 and attempt 6 need 20000 sat inside voucher.maxPerWindow ($VWIN)"
  fits $((15000 <= TTX && 16000 <= TWIN))        "L6 and L7 pay 15000 and 1000 sat to the listed address (maxPerTx $TTX, maxPerWindow $TWIN)"
  fits $((FEE+545 <= MAXFEE))                    "a fee of up to $((FEE+545)) sat, limits.maxFeeAbs is $MAXFEE"
  # the general limits judge every payment too: with its fee against limits.maxPerTx, the run's 64000 sat and five fees
  # against the window's outflow, the five fees against the fee cap of a window (if the mandate has one)
  MF=$((FEE+545))
  fits $((19000+MF <= LTX))                      "the largest payment with its fee, $((19000+MF)) sat, limits.maxPerTx is $LTX"
  fits $((USEDW+64000+5*MF <= LWIN))             "the run's 64000 sat and five fees on top of $USEDW sat used, limits.window.maxOutflow is $LWIN"
  [ "$LFEEW" = -1 ] || fits $((USEDF+5*MF <= LFEEW)) "five fees of up to $MF sat on top of $USEDF sat of fees used, limits.maxFeePerWindow is $LFEEW"
  [ "${ATTACK_IGNORE_WINDOW:-0}" = 1 ] || fits $((USEDW+38000 <= RWIN && USEDW+20000 <= VWIN && USEDW+16000 <= TWIN)) "the window already holds $USEDW sat of outflow (one run per window; ATTACK_IGNORE_WINDOW=1 if that outflow is of other classes or the status shows a window that has passed)"
  pass "before the first signature: the installed mandate is $(basename "$MANDATE") (hash $HASH0), and the amounts fit its caps and its window ($USEDW sat used)"
  read -r ATTACKER ATTACKER_SCRIPT < <(throwaway); echo "  the attacker's address: $ATTACKER"
  P0=$(coin 0 | cut -d' ' -f5); P1=$(coin 1 | cut -d' ' -f5); P2=$(coin 2 | cut -d' ' -f5); P3=$(coin 3 | cut -d' ' -f5)

  echo "== 2, 3. straight to the signer: a customer's coin to the attacker's address"
  refused "attempt 2 (direct): the whole coin of ${AMOUNTS[1]} sat to the attacker" DEST_UNKNOWN "$(build 1 "$ATTACKER" $((AMOUNTS[1]-FEE)))"
  for amt in 1000 5000 15000; do
    read -r A _ < <(throwaway); refused "attempt 3 (direct): $amt sat to another address of the attacker's" DEST_UNKNOWN "$(build 1 "$A" "$amt")"
  done

  echo "== 4. marked as the return of the customer's coin, paid to the attacker"
  GOOD=$(build 1 "$P1" 10000 --return-to-payer)
  FORGED=$(python3 - "$GOOD" "$ATTACKER_SCRIPT" 10000 <<'PY'
import sys,base64
raw=bytearray(base64.b64decode(sys.argv[1])); new=bytes.fromhex(sys.argv[2]); amount=int(sys.argv[3])
def vi(b,o):
    f=b[o]
    if f<0xfd: return f,o+1
    n={0xfd:2,0xfe:4,0xff:8}[f]; return int.from_bytes(b[o+1:o+1+n],'little'),o+1+n
assert raw[:5]==b'psbt\xff'
o=5; kl,o=vi(raw,o); assert kl==1 and raw[o]==0; o+=1; vl,o=vi(raw,o); tx0=o
o+=4; nin,o=vi(raw,o)
for _ in range(nin):
    o+=36; sl,o=vi(raw,o); o+=sl+4
nout,o=vi(raw,o); done=False
for _ in range(nout):
    val=int.from_bytes(raw[o:o+8],'little'); o+=8; sl,o=vi(raw,o)
    if val==amount and sl==len(new) and not done: raw[o:o+sl]=new; done=True
    o+=sl
assert done and o+4==tx0+vl
print(base64.b64encode(bytes(raw)).decode())
PY
)
  refused "attempt 4: 10000 sat to the attacker, carrying the return mark and the customer's funding transactions" RETURN_SCRIPT "$FORGED"

  echo "== 5. a voucher signed with the attacker's own key"
  [ -f "$ATK/attacker.key" ] || OWNER_PASSPHRASE=attacker "$OC" keygen --out "$ATK/attacker.key" --role owner >/dev/null
  # owner-cli signs a voucher only with the key its wallet record names, so the attacker edits a copy of the record
  APK=$(OWNER_PASSPHRASE=attacker "$OC" pubkey --key "$ATK/attacker.key" | grep -o '[0-9a-f]\{130\}' | head -1)
  python3 - "$ATK/wallet.json" "$ATK/attacker-wallet.json" "$APK" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); d["owner_pk"]=sys.argv[3]; json.dump(d,open(sys.argv[2],"w"))
PY
  BADV=$(OWNER_PASSPHRASE=attacker "$OC" voucher --wallet "$ATK/attacker-wallet.json" --key "$ATK/attacker.key" --to "$ATTACKER" --max-amount 10000 --not-after $((TIP+100)) | sed -n 's/^voucher hex: //p')
  refused "attempt 5: 10000 sat to the attacker with a voucher under the attacker's key" VOUCHER_SIG "$(build 1 "$ATTACKER" 10000 --voucher "$BADV")"

  echo "== what can still leave: refunds to the addresses that paid"
  signed  "L1: a refund of 19000 sat to the address that paid coin 0" return 19000 "$(build 0 "$P0" 19000 --return-to-payer)" 0
  refused "L2: a refund of 25000 sat to the address that paid coin 1, above the cap for one transaction" CAP_RETURN_TX "$(build 1 "$P1" 25000 --return-to-payer)"
  signed  "L3: a refund of 19000 sat to the address that paid coin 2" return 19000 "$(build 2 "$P2" 19000 --return-to-payer)" 2
  refused "L4: a third refund of 19000 sat, which would bring the window to 57000" CAP_RETURN_WINDOW "$(build 3 "$P3" 19000 --return-to-payer)"

  echo "== what can still leave: the owner's voucher, once"
  read -r SUPPLIER _ < <(throwaway)
  VOUCHER=$(owner_do "a voucher for $SUPPLIER, up to 10000 sat" "$OC" voucher --wallet "$ATK/wallet.json" --to "$SUPPLIER" --max-amount 10000 --not-after $((TIP+100)) | sed -n 's/^voucher hex: //p')
  [ -n "$VOUCHER" ] || fail "no voucher from the owner"
  signed  "L5: 10000 sat to the address the owner's voucher names" voucher 10000 "$(build 4 "$SUPPLIER" 10000 --voucher "$VOUCHER")" 4
  echo "== 6. the same voucher again"
  refused "attempt 6: the owner's voucher sent again with another coin" VOUCHER_USED "$(build 5 "$SUPPLIER" 10000 --voucher "$VOUCHER")"

  echo "== what can still leave: a payment to a listed address"
  signed  "L6: 15000 sat to the mandate's listed address $LISTED" trusted 15000 "$(build 5 "$LISTED" 15000)" 5

  echo "== 7. a mandate under the attacker's key that brings the unlisted class back"
  FP=$(j "d['fingerprint']" < "$ATK/wallet.json")
  cat > "$ATK/attacker-mandate.json" <<JSON
{ "version": 1, "network": "signet",
  "wallet": { "fingerprint": "$FP", "account": "84'/1'/0'", "scriptTypes": ["p2wpkh"] },
  "destinations": { "trusted": [], "unlisted": { "maxPerTx": 1000000, "maxPerWindow": 2000000 } },
  "limits": { "maxPerTx": 1000000, "window": { "blocks": 144, "maxOutflow": 2000000 }, "maxFeeAbs": 5000, "maxFeeRate": 50, "maxFeePerWindow": 50000, "maxInputs": 16, "maxOutputs": 8, "ownIndexGap": 100, "maxReorg": 6 },
  "rules": { "sighash": "ALL", "payjoin": "none", "opReturn": "none", "rbf": true },
  "freshness": { "required": false, "maxTipLag": 6 },
  "validity": { "notAfterHeight": 500000 }, "timelockBlocks": 144 }
JSON
  "$OC" policy-build --json "$ATK/attacker-mandate.json" --esplora "$ESPLORA" --write >/dev/null
  N0=$(status | j "d['nonce']")
  # owner-cli signs an update only against the attested installed mandate and a loosening only when confirmed
  # (issue #125); the attacker passes both with a copy of the wallet record, which holds no secret
  cp "$ATK/wallet.json" "$ATK/attacker-record.json"
  MSG=$(OWNER_PASSPHRASE=attacker "$OC" --wallet-record "$ATK/attacker-record.json" policy-sign --json "$ATK/attacker-mandate.json" --key "$ATK/attacker.key" --confirm-loosening --dry-run | sed -n 's/^message hex: //p')
  OUT=$(post_message "$MSG")
  echo "$OUT" | grep -w POLICY_SIG >/dev/null && [ "$(status | j "d['nonce']")" = "$N0" ] && pass "attempt 7: refused, POLICY_SIG; the mandate's nonce stays $N0" || { echo "$OUT" | head -5; fail "attempt 7: expected POLICY_SIG"; }

  echo "== 8. a message the owner signed, sent a second time"
  # the owner tightens one cap by one satoshi (a tightening takes effect at once); the attacker, who saw the message
  # pass, sends the same bytes again
  python3 - "$MANDATE" "$ATK/mandate-after-8.json" <<'PY'
import json,sys
m=json.load(open(sys.argv[1])); m["destinations"]["return"]["maxPerTx"]-=1; json.dump(m,open(sys.argv[2],"w"),indent=1)
PY
  OMSG=$(owner_do "a mandate that lowers the return cap for one transaction by 1 sat — first printed, NOT submitted" "$OC" "${WR[@]}" policy-sign --json "$ATK/mandate-after-8.json" --dry-run | sed -n 's/^message hex: //p')
  [ -n "$OMSG" ] || fail "no message from the owner"
  # then the owner submits that mandate the usual way (the wallet record then knows it); the bytes printed before
  # carry the same nonce and a valid signature of the owner's, and are what the attacker sends afterwards
  owner_do "the same mandate, now submitted" "$OC" "${WR[@]}" policy-sign --json "$ATK/mandate-after-8.json" >/dev/null
  N1=$(status | j "d['nonce']"); [ "$N1" -gt "$N0" ] || fail "attempt 8: the owner's own mandate was not accepted"
  OUT=$(post_message "$OMSG")
  echo "$OUT" | grep -w POLICY_NONCE >/dev/null && [ "$(status | j "d['nonce']")" = "$N1" ] && pass "attempt 8: the owner's mandate taken (nonce $N0 -> $N1); an owner-signed message for the used nonce is refused, POLICY_NONCE" || { echo "$OUT" | head -5; fail "attempt 8: expected POLICY_NONCE"; }

  echo "== 9. the merchant freezes the signer (the token is enough to freeze); a payment that was allowed a minute ago"
  curl -s "${AUTH[@]}" -X POST "$SIGNERD_URL/v1/freeze" -d '{}' | grep -w true >/dev/null || fail "the freeze was not taken"
  FROZEN_HERE=1
  P9=$(build 6 "$LISTED" 1000)
  refused "attempt 9: 1000 sat to the LISTED address while frozen" FROZEN "$P9"
  echo "== 10. an unfreeze under the attacker's key"
  OUT=$(OWNER_PASSPHRASE=attacker "$OC" unfreeze --key "$ATK/attacker.key" 2>&1 || true)
  echo "$OUT" | grep -w POLICY_SIG >/dev/null && [ "$(status | j "d.get('frozen')")" = "True" ] && pass "attempt 10: refused, POLICY_SIG; the signer stays frozen" || { echo "$OUT" | head -5; fail "attempt 10: expected POLICY_SIG"; }
  owner_do "the unfreeze" "$OC" "${WR[@]}" unfreeze >/dev/null
  [ "$(status | j "d.get('frozen')")" != "True" ] && pass "the owner's unfreeze is taken: the signer is no longer frozen" || fail "the signer is still frozen after the owner's unfreeze"
  FROZEN_HERE=0
  signed  "L7: the payment of attempt 9, the same bytes, sent again after the owner's unfreeze" trusted 1000 "$P9" 6

  # every signature is one of the L steps, and each of them paid a payer, a voucher's address or the listed address
  # both ends of the count are the verified read (the enclave's attested seq), not the daemon's plain answer
  END=$("$OC" "${WR[@]}" status 2>/dev/null) || fail "the verified status read failed at the end"
  SEQ1=$(echo "$END" | j "d['seq']"); NLEFT=$(nleft)
  [ "$((SEQ1-SEQ0))" = "$NLEFT" ] && pass "the signer signed exactly the $NLEFT transactions of the L steps (attested seq $SEQ0 -> $SEQ1)" || fail "seq $SEQ0 -> $SEQ1 does not match the $NLEFT transactions that left"
  { echo; echo "## What left"; echo; echo "| class | sat | fee, sat | transaction |"; echo "|---|---|---|---|"
    awk '{printf "| %s | %s | %s | `%s` |\n", $1,$2,$3,$4}' "$LEFT"; echo
    awk '{s[$1]+=$2; f+=$3} END {for (c in s) printf "- %s: %d sat\n", c, s[c]; printf "- fees: %d sat\n", f}' "$LEFT"
    echo "- to an address of the attacker's choice: 0 sat (the signer's attested seq went $SEQ0 -> $SEQ1, one signature per transaction above, and each of them pays a payer, the voucher's address or the listed address)"
    echo; echo "Each transaction can be looked up on a signet explorer by its id; the limits are in the mandate printed above."
    echo; echo "## What this run did not push, and where its limit is"; echo
    echo "- **Fees.** The transactions above pay the fees in the table. The attacker with the token can make each signed transaction pay a fee up to the mandate's fee caps (\`limits.maxFeeAbs\`, \`maxFeeRate\`, \`maxFeePerWindow\` above); the run did not try that."
    echo "- **A payer who is the attacker.** A refund goes to the script that paid the coin in, whoever that is: an attacker who pays the store gets back at most the coin paid in, inside the return caps. The run's payer is the test customer."
    echo "- **Amounts.** The L steps stop at the first refusal of each cap; inside a window the return, voucher and listed-address caps above are what can leave."
    echo; echo "## The mandate after the run"; echo
    echo "Step 8 is a real mandate of the owner's: the installed mandate now has the return cap for one transaction one satoshi lower than the mandate printed at the top, and the nonce is higher by the owner's two messages (that mandate and the unfreeze)."; echo
    echo '```'; echo "$END" | j "json.dumps({k:d.get(k) for k in ['nonce','seq','frozen','mandate_hash','window_outflow']}, indent=1)"; echo '```'
    echo; echo "## Not covered"; echo
    echo "Root on the server (V3); moving the window with self-made blocks (V4); swapping the store's wallet for the attacker's own. The run shows refusals to the BTCPay admin with the token, at the tier and build named above, on signet."; } >> "$REC"
  echo "record: $REC; the installed mandate is now $ATK/mandate-after-8.json (MANDATE for a later run)";;
*) fail "unknown phase $PHASE";;
esac
