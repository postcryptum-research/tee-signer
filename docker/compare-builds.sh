#!/usr/bin/env bash
# Gate 5: two independent builds must agree on the measurement and every SIGSTRUCT field the
# measurement covers — MRENCLAVE, attributes + mask, misc select + mask, ISV ProdID/SVN — never on
# the signing date, the signer (modulus/MRSIGNER) or the signature (docs/ENCLAVE.md §7, C-R1-3).
set -euo pipefail
A=$1; B=$2
fields() {
  d="$1/sigstruct.dump"
  echo "MRENCLAVE $(grep -A2 'enclave_css.body.enclave_hash.m' "$d" | tail -2 | tr -d ' \n' | sed 's/0x//g')"
  grep -E 'enclave_css.body.(attributes|attribute_mask|misc_select|misc_mask|isv_prod_id|isv_svn)' "$d" | sed -E 's/^\s+//'
}
# fail-closed: a missing dump, a missing field or a malformed MRENCLAVE is a refusal, never an agreement of two
# empty strings (seen 2026-12-04: both builds had failed and the gate said REPRODUCIBLE with an empty MRENCLAVE)
for d in "$A" "$B"; do
  [ -s "$d/sigstruct.dump" ] || { echo "NOT REPRODUCIBLE: no sigstruct.dump in $d (did the build fail?)"; exit 1; }
  m=$(fields "$d" | sed -n 1p | cut -d' ' -f2)
  [[ "$m" =~ ^[0-9a-f]{64}$ ]] || { echo "NOT REPRODUCIBLE: no 64-hex MRENCLAVE in $d/sigstruct.dump ('$m')"; exit 1; }
  for f in misc_select misc_mask attributes.flags attributes.xfrm attribute_mask.flags attribute_mask.xfrm isv_prod_id isv_svn; do
    [ "$(grep -c "enclave_css\.body\.$f:" "$d/sigstruct.dump")" = 1 ] || { echo "NOT REPRODUCIBLE: $d/sigstruct.dump: no single $f"; exit 1; }
  done
  [ -s "$d/enclave.so" ] || { echo "NOT REPRODUCIBLE: no enclave.so in $d"; exit 1; }
done
if diff <(fields "$A") <(fields "$B") >/dev/null; then
  echo "REPRODUCIBLE: $(fields "$A" | head -1); attributes/mask, misc, ProdID/SVN identical"
else
  echo "NOT REPRODUCIBLE:"; diff <(fields "$A") <(fields "$B") | head -20; exit 1
fi
cmp -s "$A/enclave.so" "$B/enclave.so" && echo "enclave.so byte-identical" || echo "enclave.so differs (allowed only if the fields agree; investigate)"
