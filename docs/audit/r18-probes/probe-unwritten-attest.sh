#!/bin/bash
# Can a TPM ATTEST that an extend index is UNWRITTEN? (NV_Certify with size 0 / offset 0 -> the digest form, whose
# indexName carries the written bit.) Own index 0x01800263 and one transient key; removed at exit.
set -u
export TPM2TOOLS_TCTI=${TPM2TOOLS_TCTI:-device:/dev/tpmrm0}
IDX=0x01800263
W=$(mktemp -d "$PWD/run.XXXX"); cd "$W"
tpm2_getcap handles-nv-index > nv.before; tpm2_getcap handles-persistent > pers.before
grep -qi "${IDX#0x0}" nv.before && { echo "REFUSED: occupied"; exit 3; }
cleanup() { tpm2_nvundefine -C o $IDX >/dev/null 2>&1; tpm2_getcap handles-nv-index > nv.after; tpm2_getcap handles-persistent > pers.after
            diff nv.before nv.after && diff pers.before pers.after && echo "CLEAN: the TPM's objects are as before"; }
trap cleanup EXIT
tpm2_createprimary -C o -c prim.ctx >/dev/null && tpm2_create -C prim.ctx -G ecc256:ecdsa-sha256:null -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign" -u ak.pub -r ak.priv >/dev/null && tpm2_load -C prim.ctx -u ak.pub -r ak.priv -c ak.ctx >/dev/null || exit 1
head -c 32 /dev/zero > pol
tpm2_nvdefine -C o -s 32 -g sha256 -L pol -a "policywrite|ownerread|authread|no_da|nt=extend" $IDX >/dev/null || exit 1
echo "name (unwritten): $(tpm2_nvreadpublic $IDX | awk '/name:/{print $2}')"
echo "== certify 32 bytes of the UNWRITTEN index"
tpm2_nvcertify -C ak.ctx -c o -g sha256 -s ecdsa -o sig1 --attestation att1 --size 32 $IDX >/dev/null 2>e1 && echo "accepted" || { echo "refused:"; grep -o 'tpm:[^"]*' e1 | head -1; }
echo "== certify with size 0 (the digest form) of the UNWRITTEN index"
tpm2_nvcertify -C ak.ctx -c o -g sha256 -s ecdsa -o sig2 --attestation att2 --size 0 $IDX >/dev/null 2>e2 && { echo "accepted: $(xxd -p -c 400 att2)"; } || { echo "refused:"; grep -o 'tpm:[^"]*' e2 | head -1; cat e2 | head -3; }
