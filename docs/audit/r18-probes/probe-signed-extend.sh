#!/bin/bash
# Probe 2 for issue #63: an extend-type NV index that the TPM lets be extended ONLY with a signature of a key
# held elsewhere (stand-in for the enclave), bound to the session nonce and to the exact command (cpHash).
# One index at its own handle, created here and removed at exit; every other TPM object is only listed.
set -u
export TPM2TOOLS_TCTI=${TPM2TOOLS_TCTI:-device:/dev/tpmrm0}   # another TPM: set TPM2TOOLS_TCTI
IDX=0x01800263
W=$(mktemp -d "$PWD/run.XXXX"); cd "$W"
tpm2_getcap handles-nv-index > nv.before; tpm2_getcap handles-persistent > pers.before
grep -qi "${IDX#0x0}" nv.before && { echo "REFUSED: $IDX is occupied"; exit 3; }
cleanup() { for s in *.sctx; do [ -f "$s" ] && tpm2_flushcontext "$s" >/dev/null 2>&1; done
            tpm2_nvundefine -C o $IDX >/dev/null 2>&1; tpm2_getcap handles-nv-index > nv.after; tpm2_getcap handles-persistent > pers.after
            diff nv.before nv.after && diff pers.before pers.after && echo "CLEAN: the TPM's objects are as before"; }
trap cleanup EXIT
value() { tpm2_nvread -C o -s 32 $IDX 2>/dev/null | xxd -p -c 64; }
name()  { tpm2_nvreadpublic $IDX | awk '/name:/{print $2}'; }
H() { cat "$@" | sha256sum | cut -d' ' -f1; }

# --- the "enclave" key: P-256, private part never given to the TPM ---
openssl ecparam -name prime256v1 -genkey -noout -out ek.pem 2>/dev/null; openssl ec -in ek.pem -pubout -out ek.pub.pem 2>/dev/null
tpm2_loadexternal -C o -G ecc -u ek.pub.pem -c ek.ctx -n ek.name >/dev/null || exit 1
# policy = PolicySigned(by that key), computed by hand: H( H(0^32 || CC_PolicySigned || keyName) || policyRef="" )
{ head -c 32 /dev/zero; printf '\x00\x00\x01\x60'; cat ek.name; } | sha256sum | cut -d' ' -f1 | xxd -r -p > p1
sha256sum < p1 | cut -d' ' -f1 | xxd -r -p > policy.dat
ATTR="policywrite|ownerread|authread|no_da|nt=extend"
define() { tpm2_nvdefine -C o -s 32 -g sha256 -L "$1" -a "$ATTR" $IDX >/dev/null 2>def.err || tpm2_nvdefine -C o -s 32 -g sha256 -L "$1" -a "${ATTR/nt=extend/nt=4}" $IDX >/dev/null 2>>def.err || { cat def.err; exit 1; }; }

# one authorised extend: the host opens a policy session, the "enclave" signs (nonceTPM, cpHash), the TPM checks
auth_extend() { # $1 = data file, $2 = session name; leaves $2.sig and $2.tosign
  tpm2_startauthsession --policy-session -S $2.sctx >/dev/null || return 9
  tpm2_nvextend -C $IDX -i $1 --cphash $2.cp $IDX >/dev/null 2>$2.err || { cat $2.err; return 8; }
  tpm2_policysigned -S $2.sctx -c ek.ctx -g sha256 -x --cphash-input $2.cp --raw-data $2.tosign >/dev/null 2>$2.err1
  [ -s $2.tosign ] || { echo "no raw data from the tool:"; cat $2.err1; return 7; }
  openssl dgst -sha256 -sign ek.pem -out $2.sig $2.tosign
  tpm2_policysigned -S $2.sctx -c ek.ctx -g sha256 -x --cphash-input $2.cp -s $2.sig -f ecdsa >/dev/null 2>$2.err2 || { cat $2.err2; return 6; }
  tpm2_nvextend -C $IDX -P session:$2.sctx -i $1 $IDX 2>$2.err3 || { cat $2.err3; return 5; }
}
for r in r1 rA rB; do head -c 16 /dev/urandom > $r; done; head -c 32 /dev/zero > zero

echo "== 1. define: writable by policy only"; define policy.dat; tpm2_nvreadpublic $IDX | grep -A2 'attributes\|authorization'; N0=$(name)
echo "== 2. an extend WITHOUT the signature (owner authorisation, then index authorisation)"
tpm2_nvextend -C o -i r1 $IDX >/dev/null 2>&1 && echo "FAIL: owner could extend" || echo "PASS: refused under owner authorisation"
tpm2_nvextend -C $IDX -i r1 $IDX >/dev/null 2>&1 && echo "FAIL: index auth could extend" || echo "PASS: refused under the index's own (empty) authorisation"
echo "== 3. an extend WITH the signature"
auth_extend r1 s1; echo "rc=$?"; V1=$(value); echo "value: $V1"; echo "want:  $(H zero r1)"
[ "$V1" = "$(H zero r1)" ] && echo "PASS: extended to H(old || r1)"
xxd -p -c 200 s1.tosign | head -2; echo "(signed bytes: $(stat -c %s s1.tosign); cpHash file: $(stat -c %s s1.cp) bytes)"
echo "== 4. the same session used again for the same command"
tpm2_nvextend -C $IDX -P session:s1.sctx -i r1 $IDX >/dev/null 2>&1 && echo "NOTE: the used session extended AGAIN (value $(value))" || echo "PASS: a used session authorises nothing more"
echo "== 5. the old signature in a NEW session (replay)"
tpm2_startauthsession --policy-session -S s2.sctx >/dev/null
tpm2_policysigned -S s2.sctx -c ek.ctx -g sha256 -x --cphash-input s1.cp -s s1.sig -f ecdsa >/dev/null 2>&1 && echo "FAIL: replay accepted" || echo "PASS: refused (the signature names another session's nonce)"
echo "== 6. a signature for rA used to extend rB"
tpm2_startauthsession --policy-session -S s3.sctx >/dev/null
tpm2_nvextend -C $IDX -i rA --cphash s3.cp $IDX >/dev/null 2>&1
tpm2_policysigned -S s3.sctx -c ek.ctx -g sha256 -x --cphash-input s3.cp --raw-data s3.tosign >/dev/null 2>&1; openssl dgst -sha256 -sign ek.pem -out s3.sig s3.tosign
tpm2_policysigned -S s3.sctx -c ek.ctx -g sha256 -x --cphash-input s3.cp -s s3.sig -f ecdsa >/dev/null 2>&1 && echo "(signature for rA accepted into the session)"
Vb=$(value); tpm2_nvextend -C $IDX -P session:s3.sctx -i rB $IDX >/dev/null 2>&1 && echo "FAIL: extended with rB" || echo "PASS: refused (the session is bound to the command that extends rA)"
[ "$(value)" = "$Vb" ] && echo "PASS: the value did not move"
echo "== 7. delete and re-create (owner authorisation), same policy: can the old chain be walked again?"
tpm2_nvundefine -C o $IDX >/dev/null && define policy.dat; echo "name before: $N0"; echo "name after:  $(name)"
tpm2_startauthsession --policy-session -S s4.sctx >/dev/null
tpm2_policysigned -S s4.sctx -c ek.ctx -g sha256 -x --cphash-input s1.cp -s s1.sig -f ecdsa >/dev/null 2>&1 && echo "FAIL: the old authorisation for r1 works again" || echo "PASS: the old authorisation for r1 is refused"
tpm2_nvextend -C o -i r1 $IDX >/dev/null 2>&1 && echo "FAIL: owner could extend" || echo "PASS: and nothing else can extend it: the re-created index stays unwritten ($(value | head -c 16)...)"
echo "== 8. delete and re-create with a policy the attacker can satisfy: the Name gives it away"
openssl ecparam -name prime256v1 -genkey -noout -out atk.pem 2>/dev/null; openssl ec -in atk.pem -pubout -out atk.pub.pem 2>/dev/null
case "$TPM2TOOLS_TCTI" in swtpm*) tpm2_flushcontext -t >/dev/null 2>&1;; esac   # an emulator without a resource manager runs out of object slots
tpm2_loadexternal -C o -G ecc -u atk.pub.pem -c atk.ctx -n atk.name >/dev/null
{ head -c 32 /dev/zero; printf '\x00\x00\x01\x60'; cat atk.name; } | sha256sum | cut -d' ' -f1 | xxd -r -p | sha256sum | cut -d' ' -f1 | xxd -r -p > atk.policy
tpm2_nvundefine -C o $IDX >/dev/null && define atk.policy; echo "name with the attacker's policy: $(name)"
[ "$(name)" != "$N0" ] && echo "PASS: a different Name — an enclave that pinned the Name refuses its attestations"

# --- rows asked for by the co-author's review of #66 ---
# prepare an authorisation without using it: $1 = data, $2 = session name, $3 = "-x" (bind the session nonce) or ""
prepare() {
  tpm2_startauthsession --policy-session -S $2.sctx >/dev/null || return 9
  tpm2_nvextend -C $IDX -i $1 --cphash $2.cp $IDX >/dev/null 2>$2.err || { cat $2.err; return 8; }
  tpm2_policysigned -S $2.sctx -c ek.ctx -g sha256 $3 --cphash-input $2.cp --raw-data $2.tosign >/dev/null 2>$2.err1
  [ -s $2.tosign ] || { cat $2.err1; return 7; }
  openssl dgst -sha256 -sign ek.pem -out $2.sig $2.tosign
  tpm2_policysigned -S $2.sctx -c ek.ctx -g sha256 $3 --cphash-input $2.cp -s $2.sig -f ecdsa >/dev/null 2>$2.err2 || { cat $2.err2; return 6; }
}
for s in s1 s2 s3 s4; do tpm2_flushcontext $s.sctx >/dev/null 2>&1; rm -f $s.sctx; done
echo "== 9. TWO authorisations for the FIRST extend (rA, rB) in two live sessions; rA used; delete and re-create; rB"
tpm2_nvundefine -C o $IDX >/dev/null && define policy.dat
prepare rA fa -x; echo "prepare rA rc=$?"; prepare rB fb -x; echo "prepare rB rc=$?"
tpm2_nvextend -C $IDX -P session:fa.sctx -i rA $IDX >/dev/null 2>&1; [ "$(value)" = "$(H zero rA)" ] && echo "(first life: at H(0 || rA))"
tpm2_nvundefine -C o $IDX >/dev/null && define policy.dat
if tpm2_nvextend -C $IDX -P session:fb.sctx -i rB $IDX >/dev/null 2>fb.err3 && [ "$(value)" = "$(H zero rB)" ]; then
  echo "RESULT: an unspent first-extend authorisation IS accepted by the re-created index (now at H(0 || rB))"
else echo "RESULT: the unspent first-extend authorisation was refused after re-creation"; head -2 fb.err3; fi
echo "== 10. a signature made WITHOUT the session nonce: is it bound to a session?"
head -c 16 /dev/urandom > rN; Vn=$(value)
prepare rN n1 ""; echo "prepare rc=$? (signed bytes: $(stat -c %s n1.tosign))"
tpm2_nvextend -C $IDX -P session:n1.sctx -i rN $IDX >/dev/null 2>&1 && echo "(extended once in session 1)"
tpm2_startauthsession --policy-session -S n2.sctx >/dev/null
tpm2_policysigned -S n2.sctx -c ek.ctx -g sha256 --cphash-input n1.cp -s n1.sig -f ecdsa >/dev/null 2>n2.err
if tpm2_nvextend -C $IDX -P session:n2.sctx -i rN $IDX >/dev/null 2>>n2.err; then
  echo "RESULT: the SAME signature extended AGAIN in a new session — without the nonce an authorisation is replayable"
else echo "RESULT: the nonce-less signature was refused in a second session"; head -2 n2.err; fi
