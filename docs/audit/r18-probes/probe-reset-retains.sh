#!/bin/bash
# RESP-r18 c4: does the chain index (extend type, NOT orderly) keep its value across a TPM Reset — and does an
# ORDERLY one of the same kind lose it? Run against an emulator only (swtpm with its control channel): a TPM Reset
# of a real machine is a reboot. Needs TPM2TOOLS_TCTI=swtpm:... and SWTPM_CTRL="--tcp 127.0.0.1:2322".
set -u
: "${TPM2TOOLS_TCTI:?set it to the emulator}"; : "${SWTPM_CTRL:?set it to the control channel of the emulator}"
case "$TPM2TOOLS_TCTI" in swtpm*) ;; *) echo "REFUSED: an emulator only"; exit 3;; esac
A=0x01800263; B=0x01800264
head -c 32 /dev/zero > pol; head -c 32 /dev/urandom > r
ATTR="ownerwrite|ownerread|authread|no_da|nt=extend"     # owner-written here: the question is retention, not policy
tpm2_nvdefine -C o -s 32 -g sha256 -a "$ATTR" $A >/dev/null || exit 1
tpm2_nvdefine -C o -s 32 -g sha256 -a "$ATTR|orderly" $B >/dev/null || exit 1
tpm2_nvextend -C o -i r $A && tpm2_nvextend -C o -i r $B || exit 1
val() { tpm2_nvread -C o -s 32 $1 2>/dev/null | xxd -p -c 64; }
VA=$(val $A); VB=$(val $B); echo "before: not orderly $VA"; echo "before: orderly     $VB"
reset() { swtpm_ioctl -i $SWTPM_CTRL && tpm2_startup -c; }
echo "== TPM Reset WITHOUT a shutdown command (power loss)"; reset || exit 1
[ "$(val $A)" = "$VA" ] && echo "PASS: the not-orderly index kept its value" || echo "FAIL: the not-orderly index reads '$(val $A)'"
[ -z "$(val $B)" ] && echo "NOTE: the orderly index is unwritten (unreadable) after the reset" || echo "NOTE: the orderly index reads $(val $B)"
echo "== extend both again, Shutdown(CLEAR), TPM Reset"
tpm2_nvextend -C o -i r $A; tpm2_nvextend -C o -i r $B 2>/dev/null; VA=$(val $A); VB=$(val $B)
tpm2_shutdown -c && reset || exit 1
[ "$(val $A)" = "$VA" ] && echo "PASS: the not-orderly index kept its value" || echo "FAIL: the not-orderly index reads '$(val $A)'"
[ -z "$(val $B)" ] && echo "NOTE: the orderly index is unwritten after an orderly shutdown and reset (it held $VB)" || echo "NOTE: the orderly index reads $(val $B) (held $VB)"
tpm2_nvreadpublic $A | grep -A1 attributes | tail -1; tpm2_nvreadpublic $B | grep -A1 attributes | tail -1
