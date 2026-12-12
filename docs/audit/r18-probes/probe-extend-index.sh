#!/bin/bash
# Probe for issue #63's fix class on a physical TPM: an extend-type NV index, certified by a restricted key.
# Touches ONE index at its own handle, created here and removed at exit; every other object is only listed.
set -u
export TPM2TOOLS_TCTI=${TPM2TOOLS_TCTI:-device:/dev/tpmrm0}   # another TPM: set TPM2TOOLS_TCTI
IDX=0x01800263
W=$(mktemp -d "$PWD/run.XXXX"); cd "$W"
tpm2_getcap handles-nv-index > nv.before; tpm2_getcap handles-persistent > pers.before
grep -qi "${IDX#0x0}" nv.before && { echo "REFUSED: $IDX is occupied"; exit 3; }
cleanup() { tpm2_nvundefine -C o $IDX >/dev/null 2>&1; tpm2_getcap handles-nv-index > nv.after; tpm2_getcap handles-persistent > pers.after
            diff nv.before nv.after && diff pers.before pers.after && echo "CLEAN: the TPM's objects are as before"; }
trap cleanup EXIT
ATTR="ownerread|ownerwrite|authread|authwrite|no_da|nt=extend"
define() { tpm2_nvdefine -C o -s 32 -g sha256 -a "$ATTR" $IDX >/dev/null 2>def.err || tpm2_nvdefine -C o -s 32 -g sha256 -a "${ATTR/nt=extend/nt=4}" $IDX >/dev/null 2>>def.err || { cat def.err; exit 1; }; }
name() { tpm2_nvreadpublic $IDX | awk '/name:/{print $2}'; }
value() { tpm2_nvread -C o -s 32 $IDX | xxd -p -c 64; }
H() { cat "$@" | sha256sum | cut -d' ' -f1; }   # sha256 of the concatenated files
hex2bin() { xxd -r -p; }

echo "== 1. define an extend-type index"; define; tpm2_nvreadpublic $IDX | sed -n 1,12p; N1=$(name)
head -c 16 /dev/urandom > r1; head -c 16 /dev/urandom > rA; head -c 16 /dev/urandom > rB
head -c 32 /dev/zero > zero
echo "== 2. extend with r1, then rA; compare with H(old || r) computed here"
tpm2_nvextend -C o -i r1 $IDX; V1=$(value); H zero r1 > /dev/null; E1=$(H zero r1)
echo "after r1: $V1"; echo "expected: $E1"
echo "$V1" | hex2bin > v1; tpm2_nvextend -C o -i rA $IDX; VA=$(value); EA=$(H v1 rA)
echo "after rA: $VA"; echo "expected: $EA"
[ "$V1" = "$E1" ] && [ "$VA" = "$EA" ] && echo "PASS: the index holds H(old || data), exactly" || echo "NOTE: the index does NOT hold H(old || data) of the raw bytes"

echo "== 3. certify the value with a restricted signing key and a nonce"
tpm2_createprimary -C o -g sha256 -G ecc256 -c prim.ctx >/dev/null
tpm2_create -C prim.ctx -g sha256 -G ecc256:ecdsa-sha256:null -a "restricted|sign|fixedtpm|fixedparent|sensitivedataorigin|userwithauth" -u ak.pub -r ak.priv >/dev/null
tpm2_load -C prim.ctx -u ak.pub -r ak.priv -c ak.ctx >/dev/null
head -c 32 /dev/urandom > nonce
tpm2_nvcertify -C ak.ctx -c o -g sha256 -s ecdsa -f plain -o sig.bin --attestation attest.bin --size 32 -q "$(xxd -p -c 64 nonce)" $IDX >/dev/null && echo "certify: ok, attestation $(stat -c %s attest.bin) bytes"
tpm2_print -t TPMS_ATTEST attest.bin 2>&1 | sed -n 1,40p
xxd -p -c 4096 attest.bin | grep -q "$VA" && echo "PASS: the attestation carries the extended value" || echo "FAIL: value not in the attestation"
xxd -p -c 4096 attest.bin | grep -q "$(xxd -p -c 64 nonce)" && echo "PASS: the attestation carries the nonce"
tpm2_verifysignature -c ak.ctx -g sha256 -m attest.bin -s sig.bin -f plain >/dev/null 2>&1 && echo "PASS: the signature verifies under the restricted key" || echo "signature check by tool: not verified (format)"

echo "== 4. THE QUESTION: can whoever holds the owner authorisation reach the SIBLING H(v1 || rB)?"
tpm2_nvundefine -C o $IDX >/dev/null && echo "undefined the index (owner authorisation only)"
define; N2=$(name)
echo "name before: $N1"; echo "name after:  $N2"
tpm2_nvextend -C o -i r1 $IDX; tpm2_nvextend -C o -i rB $IDX; VB=$(value); EB=$(H v1 rB)
echo "after r1, rB on the re-created index: $VB"; echo "the sibling H(v1 || rB):              $EB"
tpm2_nvreadpublic $IDX | awk '/name:/{print "name once written: "$2}'
[ "$VB" = "$EB" ] && echo "RESULT: the sibling value IS reachable by deleting and re-creating the index" || echo "RESULT: the sibling value is NOT reached"
head -c 32 /dev/urandom > nonce2
tpm2_nvcertify -C ak.ctx -c o -g sha256 -s ecdsa -f plain -o sig2.bin --attestation attest2.bin --size 32 -q "$(xxd -p -c 64 nonce2)" $IDX >/dev/null && xxd -p -c 4096 attest2.bin | grep -q "$VB" && echo "and the same key certifies it"
# the certified index Name in both attestations
for f in attest.bin attest2.bin; do tpm2_print -t TPMS_ATTEST $f 2>/dev/null | grep -i -A1 'indexName\|name' | head -4; done
