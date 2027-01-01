#!/usr/bin/env bash
# C-R10-7(b) — the hollow-harness guard: prove the oracles FIRE when a guard in core/ is reverted.
# Each case edits ONE guard in the working tree (sed), runs the stable replay gate (expected RED),
# prints the verdict, and restores core/ with git. Refuses to start unless core/ is clean; checks that
# core/ is clean at the end. Nothing is committed; nothing here ever reaches main.
#   fuzz/injected-defects.sh            run every case
#   ONLY='R17' fuzz/injected-defects.sh run the cases whose name matches the regex (a round's own cases)
#   DRY=1 SKIP_BASELINE=1 fuzz/injected-defects.sh   apply and restore every edit without running the gate (no build)
#   SHARD=2/8 fuzz/injected-defects.sh  run every eighth case from the third (CI: .github/workflows/injected-defects.yml)
# The auditor re-runs this in a decorrelated clone (RESP-r10 C7). Cases are phase 1 (decoders); phase 2
# adds the Σ-overflow guard (F7) and the C-R9-C freshness gate (F10); R12 adds the override bindings.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
[ -z "$(git status --porcelain core/ enclave/rcore/src/)" ] || { echo "core/ or enclave/rcore/src/ is not clean; refusing to edit them"; exit 2; }
rc=0
# The gate is the replay of the corpus through the oracles. The test that compares seeds/ with what the code writes
# is left out of it: an edit that only changes the written bytes would turn the run red with no oracle fired, and
# the script would call that a catch. And no `echo … | grep -q` under pipefail anywhere below: grep leaves at its
# first match, echo then fails on the closed pipe, and the pipe's status says "no match" (seen: FAILED printed and
# NOT CAUGHT under it).
# When cargo prints no result line (it stopped before any test ran: a build error after the edit, or the runner's own
# trouble), the filter above would leave nothing and the log would show no reason (issue #111: shard 10 of 12 on
# 27c7216 stopped within 15 seconds and said nothing). So the raw output is kept, and its last lines follow the
# filtered ones whenever there is no result line. They carry no "test result", so `ran` still says the gate did not run.
with_raw_tail() { # <raw output> <filtered output>
  [ -z "$2" ] || printf '%s\n' "$2"
  if ! grep -q 'test result' <<<"$1"; then
    echo "-- no result line from cargo; its last lines:"
    tail -n 20 <<<"$1" | sed 's/^/| /'
  fi
}
gate() {
  local raw
  raw=$(cd fuzz && cargo test -q --no-default-features --test replay -- --skip the_committed_seeds 2>&1)
  with_raw_tail "$raw" "$(grep -E 'test result|fails its oracle|C-R10|C-R9|F10|Dec::|not reflexive|STATE_INVALID|POLICY_TOO_EXPENSIVE|R11|R12|R17|R20|R22 \(|ops|ARM_|P[1-6]: ' <<<"$raw" | sed 's/^thread.*panicked at //' | sort -u)"
}
# RED means the gate FAILED: cargo's own failure line, or the replay test naming an input that fails its oracle.
# A green summary also contains the word "failed" ("8 passed; 0 failed"), so the word alone proves nothing.
red() { grep -qE 'test result: FAILED|fails its oracle' <<<"$1"; }
# The gate RAN: cargo printed a result line. An edit that does not build prints none — that is a broken case, not a
# defect the oracles caught.
ran() { grep -q 'test result' <<<"$1"; }
# The core's own tests of the two classes of a version 2 mandate: they assert each refusal BY NAME, so a guard whose
# removal leaves another refusal in its place is still caught (REQ-r20; `case_core` below).
gate_core() {
  local raw
  raw=$(cd core && cargo test -q --test return_r20 --test voucher_r20 --test payouts_r20 2>&1)
  with_raw_tail "$raw" "$(grep -E 'test result|panicked|left:|right:|R22 \(' <<<"$raw" | sed 's/^thread.*panicked at //' | sort -u)"
}
case_core() { GATE=gate_core case_ "$@"; }
# REQ-r23: the tests that name each refusal of the four findings of 2026-12-30 (issues #163 to #166). The scripted
# model follows the shell's rules, so a guard removed from both would pass the replay; these tests do not follow.
gate_r23() {
  local raw
  raw=$( (cd core && cargo test -q --test window_r15) 2>&1
         (cd fuzz && cargo test -q --no-default-features --test findings_r22 --test findings_r23 --test findings_r23_freeze --test foreign_state -- --test-threads=1) 2>&1
         (cd enclave/rcore && cargo test -q --features nosgx,test-init --lib the_session_statics_in_sequence) 2>&1
         (cd enclave/rcore && cargo test -q --features nosgx,test-init --test replay finding_issue_16) 2>&1 )
  with_raw_tail "$raw" "$(grep -E 'test result|panicked|left:|right:|R22 \(' <<<"$raw" | sed 's/^thread.*panicked at //' | sort -u)"
}
case_r23() { GATE=gate_r23 case_ "$@"; }
# SHARD=i/n runs every n-th case starting at the i-th (0-based), counted over ALL cases in file order — for the CI
# workflow, which runs the shards side by side; every case is in exactly one shard whatever its name.
idx=0; ran_cases=0
case_() { # <name> <file> <sed-expr> <text that must be present after the edit> [<text the gate's output must contain>]
  local name=$1 file=$2 expr=$3 must=$4 sign=${5:-} out
  local mine=$idx; idx=$((idx + 1))
  if [ -n "${SHARD:-}" ] && [ $((mine % ${SHARD#*/})) != "${SHARD%/*}" ]; then return; fi
  if [ -n "${ONLY:-}" ] && ! [[ $name =~ $ONLY ]]; then return; fi
  ran_cases=$((ran_cases + 1))
  echo "== $name"
  sed -i -E "$expr" "$file"
  if ! grep -qF -- "$must" "$file"; then echo "   the edit did not apply (expected: $must)"; git checkout -- core/ enclave/rcore/src/; [ "$rc" = 1 ] || rc=3; return; fi
  git --no-pager diff --stat core/ enclave/rcore/src/ | tail -1 | sed 's/^/   /'
  if [ -n "${DRY:-}" ]; then git checkout -- core/ enclave/rcore/src/; return; fi
  local by="the replay gate"; [ -z "${GATE:-}" ] || by="the named tests (${GATE#gate_})"
  out=$(${GATE:-gate})
  if ran "$out"; then head -6 <<<"$out" | sed 's/^/   /'; else sed 's/^/   /' <<<"$out"; fi
  if ! ran "$out"; then echo "   → the gate did not run after the edit (it does not build?) — a broken case"; [ "$rc" = 1 ] || rc=3
  elif red "$out" && [ -n "$sign" ] && ! grep -qF -- "$sign" <<<"$out"; then
    echo "   → NOT CAUGHT as asked — the gate is red, but its output does not contain: $sign"; rc=1
  elif red "$out"; then echo "   → CAUGHT by $by${sign:+ (the output contains: $sign)}"
  else echo "   → NOT CAUGHT — a hollow oracle"; rc=1; fi
  git checkout -- core/ enclave/rcore/src/
}

if [ -z "${SKIP_BASELINE:-}" ]; then
  echo "== baseline: the replay gate on the untouched tree"
  base=$(gate); if ran "$base"; then head -6 <<<"$base" | sed 's/^/   /'; else sed 's/^/   /' <<<"$base"; fi
  if red "$base" || ! grep -q 'test result: ok' <<<"$base"; then echo "   the gate is not green before any edit; no verdict would mean anything"; exit 4; fi
  echo "== baseline: the core's own tests of the version 2 classes on the untouched tree"
  base=$(gate_core); if ran "$base"; then head -6 <<<"$base" | sed 's/^/   /'; else sed 's/^/   /' <<<"$base"; fi
  if red "$base" || ! grep -q 'test result: ok' <<<"$base"; then echo "   the core's tests are not green before any edit; no verdict would mean anything"; exit 4; fi
  echo "== baseline: the tests of REQ-r23 on the untouched tree"
  base=$(gate_r23); if ran "$base"; then head -6 <<<"$base" | sed 's/^/   /'; else sed 's/^/   /' <<<"$base"; fi
  if red "$base" || ! grep -q 'test result: ok' <<<"$base"; then echo "   the tests of REQ-r23 are not green before any edit; no verdict would mean anything"; exit 4; fi
fi

case_ "C-R10-2: Mandate::decode without finish() (trailing bytes accepted)" \
  core/src/mandate.rs 's/^(\s+)d\.finish\(\)\?;$/\1let _ = d.remaining();/' 'let _ = d.remaining();'
case_ "C-R10-2: Message::decode without finish()" \
  core/src/update.rs 's/^(\s+)d\.finish\(\)\?;$/\1let _ = d.remaining();/' 'let _ = d.remaining();'
case_ "C-R10-2: State::decode without finish()" \
  core/src/state.rs 's/^(\s+)d\.finish\(\)\?;$/\1let _ = d.remaining();/' 'let _ = d.remaining();'
case_ "C-R10-2: Receipt::decode without finish()" \
  core/src/receipt.rs 's/^(\s+)d\.finish\(\)\?;$/\1let _ = d.remaining();/' 'let _ = d.remaining();'
case_ "C-R10-1/3: domain tag collapsed (UNFREEZE signs under the CANCEL domain)" \
  core/src/update.rs 's#pub const UNFREEZE: &str = "tee-signer/unfreeze/v1";#pub const UNFREEZE: \&str = "tee-signer/cancel/v1";#' 'pub const UNFREEZE: &str = "tee-signer/cancel/v1";'
case_ "C-R9-A: nonce mismatch reported as TPM_SIG (reason order broken)" \
  core/src/tpm_attest.rs '/if a\.extra != \*nonce \{/{n;s/Reason::TpmNonce/Reason::TpmSig/}' 'return Err(Reason::TpmSig);
    }
    if a.index_name'
case_ "C-R9-A: the safe byte no longer bounds-checked (any value parses)" \
  core/src/tpm_attest.rs 's/if safe > 1 \{/if safe > 255 {/' 'if safe > 255 {'
case_ "Dec::list bound dropped (count above max accepted)" \
  core/src/encoding.rs 's/if n > max_count \{/if n > usize::MAX {/' 'if n > usize::MAX {'
case_ "C-R10-5: compare no longer reflexive (version check inverted)" \
  core/src/mandate.rs 's/clear\(installed\.version == new\.version\);/clear(installed.version != new.version);/' 'clear(installed.version != new.version);'
# F-2026-11-20-01 fixed (RESP-r10-F01 leg 1): the pre-fix compare line brought back must be caught by the four
# F-01 reproducers that moved findings/ -> regressions/ (C-R10-5 both directions)
case_ "C-R10-5 / F-01: compare's checkpoint rule reverted to height >= (same height, other content = tightening)" \
  core/src/mandate.rs 's/clear\(new\.checkpoint == installed\.checkpoint \|\| new\.checkpoint\.height > installed\.checkpoint\.height\);/clear(new.checkpoint.height >= installed.checkpoint.height);/' 'clear(new.checkpoint.height >= installed.checkpoint.height);'

# --- phase 2, pass (i): F6 / F4 oracles (REQ-r10 phase 2 §2; C-R10-6, C-R10P2-2, C-F01-1, REQ-r10-O01) ---
case_ "C-R10-6: add_work_le made wrapping (the carry-out check dropped)" \
  core/src/headers.rs 's/^(\s+)if carry != 0 \{$/\1if false {/' 'if false {'
case_ "R11 C-EXT1-3: validate-on-open removed (an invalid sealed state is read as if sound)" \
  enclave/rcore/src/ops.rs 's/if state\.mandate\.validate\(\)\.is_err\(\) \{/if false {/' 'if false {'
case_ "R11 C-EXT1-4: the derivation cap's refusal removed (the scan never says POLICY_TOO_EXPENSIVE)" \
  core/src/wallet.rs 's/if derivations > cap \{/if false {/' 'if false {'
case_ "F6: the deep-reorg freeze dropped (a fork deeper than max_reorg is judged on work alone)" \
  core/src/headers.rs 's/if depth > max_reorg \{/if false {/' 'if false {'
case_ "F4: the timelock wait dropped (a pending mandate or owner activates at once)" \
  core/src/state.rs 's/if best >= p\.activation_height \{/if true {/' 'if true {'
case_ "REQ-r10-O01: the frozen non-re-pin refusal dropped" \
  core/src/state.rs 's/if s\.chain\.frozen \&\& new\.checkpoint == s\.mandate\.checkpoint \{/if false {/' 'if false {'
# --- phase 2, pass (ii): F7 / F8 oracles (I2, I3, the gap, a cap, C-R10-4 both directions) ---
case_ "I2: the previous-tx txid check dropped (a swapped previous tx is accepted)" \
  core/src/classify.rs 's/if prev\.compute_txid\(\) != txin\.previous_output\.txid \{/if false {/' 'if false {'
case_ "I3: the own-output script check dropped (our hint, someone else's script)" \
  core/src/classify.rs 's/if verify_own_output_script \&\& script\.as_script\(\) != spk\.as_script\(\) \{/if false {/' 'if false {'
case_ "I3: the own-index gap check dropped" \
  core/src/classify.rs 's/if p\.index >= limit \{/if false {/' 'if false {'
case_ "F8: the per-transaction outflow cap dropped" \
  core/src/judge.rs 's/if net_outflow > l\.max_per_tx \{/if false {/' 'if false {'
case_ "C-R10-4 broadened: disarm fires when last_seen_seq EQUALS seq" \
  core/src/judge.rs 's/if \*last_seen_seq > s\.seq \{/if *last_seen_seq >= s.seq {/' 'if *last_seen_seq >= s.seq {'
case_ "C-R10-4 narrowed: the rollback-suspected refusal no longer disarms" \
  core/src/judge.rs 's/Err\(\(Refusal::one\(Reason::FreshnessSeqBehind\), true\)\)/Err((Refusal::one(Reason::FreshnessSeqBehind), false))/' 'FreshnessSeqBehind), false))'
case_ "C-F01-1: the frozen at-once re-pin disabled (through compare and pending again)" \
  core/src/state.rs 's/^(\s+)if s\.chain\.frozen \{$/\1if false \&\& s.chain.frozen {/' 'if false && s.chain.frozen {'

# --- phase 2, pass (iii): F10 — the shell's gates (rcore ops.rs / session.rs, edited and restored like core/) and
# the TPM counter equality (C-R9-C) ---
case_ "F10: SIGN's two-phase check dropped (any PSBT is signed on a charged blob)" \
  enclave/rcore/src/ops.rs 's/if lj\.psbt_hash != signer_core::sha256\(&req\.data\) \|\| lj\.seq != s\.seq \{/if false {/' 'if false {'
case_ "C-R7-3: the session high-water mark no longer refuses an older blob" \
  enclave/rcore/src/session.rs 's/seq >= HWM\.load\(Ordering::Acquire\)/seq.saturating_add(1) > 0/' 'seq.saturating_add(1) > 0'
# R13: the arm is `armed_for(ops, anchor)` (rule 1); the two C-R7-4 cases drop the whole check, as before
case_ "C-R7-4: JUDGE no longer checks the boot-arm" \
  enclave/rcore/src/ops.rs '0,/if !session::armed_for\(s\.ops, &anchor_id\(&s\)\) \{/s//if !session::armed_for(s.ops, \&anchor_id(\&s)) \&\& false {/' 'if !session::armed_for(s.ops, &anchor_id(&s)) && false {'
case_ "C-R7-4: SIGN no longer checks the boot-arm" \
  enclave/rcore/src/ops.rs '/^fn sign_op/,$ s/if !session::armed_for\(s\.ops, &anchor_id\(&s\)\) \{/if !session::armed_for(s.ops, \&anchor_id(\&s)) \&\& false {/' 'if !session::armed_for(s.ops, &anchor_id(&s)) && false {'
# R13: the first TPM_REQUIRED of open_full_fresh is now rule 4 (the tpm-less blob); this case targets the missing-proof site
case_ "C-R9-C: a Fresh op without a deposited proof proceeds (TPM_REQUIRED dropped)" \
  enclave/rcore/src/ops.rs '/tpm_proof_take\(\) else \{/,/TpmRequired/ s/return Err\(refuse\(Reason::TpmRequired\.into\(\)\)\);/return Ok((env, state));/' 'return Ok((env, state));'
case_ "C-R9-C: the counter equality dropped (any certified value is fresh)" \
  core/src/tpm_attest.rs 's/if counter != anchor\.expected \{/if false {/' 'if false {'
case_ "REQ-r9a: the Anchor pins a value other than the live certified counter" \
  enclave/rcore/src/ops.rs 's/s\.apply_anchor\(&msg, &session::challenge\(\), live, chain\)/s.apply_anchor(\&msg, \&session::challenge(), live.saturating_add(1), chain)/' 'live.saturating_add(1), chain)'
case_ "C-R7-3: the mark no longer ratchets on an accepted owner message" \
  enclave/rcore/src/ops.rs 's/^(\s+)session::raise\(ns\.seq\);$/\1let _ = ns.seq;/' 'let _ = ns.seq;'
case_ "F10: INSTALL skips the wallet check (a mandate for another wallet installs)" \
  enclave/rcore/src/ops.rs 's/if mandate\.wallet != want \{/if false {/' 'if false {'

# C-R13-6 (2026-12-03): the policy, ops and seq cases below are caught BEHAVIOURALLY by the state_ops seeds 49–53
# (ARM_POLICY_MISMATCH, ARM_OPS_BEHIND, ARM_SEQ_BEHIND); before them the first two left only an unused-variable warning.
# --- R12 (F-2026-12-01-01): the override bindings — the ops count advances in the one seal helper; the policy digest and
# the counts are compared in the one shared check (C-R12-1); the dispatch model mirrors the count and predicts the
# attested status, the structured oracle predicts the refusal order ---
case_ "R12 C-R12-1: the operation count no longer advances (a tightening or a freeze leaves ops unchanged)" \
  enclave/rcore/src/ops.rs 's/if advance_ops \&\& s\.bump_ops\(\)\.is_none\(\) \{/if false \&\& s.bump_ops().is_none() {/' 'if false && s.bump_ops().is_none() {'
case_ "R12: the policy check dropped (a reverted policy passes the override)" \
  core/src/state.rs 's/if \*expected_policy != self\.policy_digest\(\) \{/if false {/' 'if false {'
case_ "R12: the ops comparison dropped (ARM_OPS_BEHIND never fires)" \
  core/src/state.rs 's/Self::behind\(ops_seen, self\.ops, Reason::ArmOpsBehind\)$/Self::behind(0, self.ops, Reason::ArmOpsBehind)/' 'Self::behind(0, self.ops, Reason::ArmOpsBehind)'
case_ "C-R13-6: the seq comparison dropped (ARM_SEQ_BEHIND never fires)" \
  core/src/state.rs 's/Self::behind\(seq_seen, self\.seq, Reason::ArmSeqBehind\)\?;/Self::behind(0, self.seq, Reason::ArmSeqBehind)?;/' 'Self::behind(0, self.seq, Reason::ArmSeqBehind)?;'
case_ "R12 C-R12-4: the status attestation signs the wrong bytes (the digest domain collapsed onto the receipt's)" \
  core/src/proto.rs 's#pub const STATUS_ATTEST_DOMAIN: &str = "tee-signer/status-attest/v3";#pub const STATUS_ATTEST_DOMAIN: \&str = "tee-signer/receipt/v1";#' 'pub const STATUS_ATTEST_DOMAIN: &str = "tee-signer/receipt/v1";'

# --- R13 (the re-audit of 2026-12-02): the shell's four rules against the keys-only re-INSTALL (F-02) and the status
# attestation over the WHOLE response (F-04). Rule 1 (the arm bound to count and anchor) is shadowed from outside by
# rules 2 and 4 and by every verified proof re-arming, so its vectors are the session.rs unit tests, not a gate case;
# the F-03 ordering (activation before classification) has its vector in the rcore replay test (a due pending mandate
# is not reachable from the dispatch seeds). The dispatch seeds S19/S20 reach every refusal below. ---
# Since REQ-r23 B3 a load takes only its own last blob after its first seal, and for the states of one wallet B3
# refuses first with the code of the operation mark and the owner-message mark; those two stay as a second line (the
# auditor's answer B3-2) and are held by the named tests: the session's own unit test, and
# `finding_issue_163_the_marks_rise_at_every_seal`, which reads them. The sequence mark has a code of its own
# (`SEQ_BEHIND_SESSION`), and the operation mark alone still refuses the `INSTALL` of a second wallet after an `INIT`
# in a running load (dispatch seed-36).
case_r23 "R13 rule 2 (F-2026-12-02-02 (d), L-01): the operation mark no longer refuses an older blob" \
  enclave/rcore/src/session.rs 's/ops >= HWM_OPS\.load\(Ordering::Acquire\)/ops.saturating_add(1) > 0/' 'ops.saturating_add(1) > 0'
case_r23 "R13 rule 2: the operation mark no longer rises at the seal (a FREEZE or a tightening leaves the mark behind)" \
  enclave/rcore/src/ops.rs 's/^(\s+)session::raise_ops\(s\.ops, s\.nonce\);$/\1let _ = s.ops;/' 'let _ = s.ops;'
case_ "R13 rule 3 (F-2026-12-02-02 (a)): INSTALL no longer refused in a load that worked on an anchored lineage" \
  enclave/rcore/src/ops.rs 's/^            if session::anchored_seen\(\) \{$/            if session::anchored_seen() \&\& false {/' 'if session::anchored_seen() && false {'
case_r23 "R13 rule 3, the second kill: INSTALL's count-zero check against the mark dropped" \
  enclave/rcore/src/ops.rs 's/if !session::check_ops\(0, 0, &req\.sealed\) \{/if !session::check_ops(0, 0, \&req.sealed) \&\& false {/' 'if !session::check_ops(0, 0, &req.sealed) && false {'
case_ "R13 rule 4 (F-2026-12-02-02 (b)): a tpm-less blob opens for free in a load that verified an anchored lineage" \
  enclave/rcore/src/ops.rs 's/^        if session::anchored_seen\(\) \{$/        if false \&\& session::anchored_seen() {/' 'if false && session::anchored_seen() {'
case_ "R13 F-2026-12-02-04: the status attestation signs a subset again (the frozen flag left out of the body)" \
  core/src/proto.rs 's/^(\s+)\.bool\(self\.frozen\)$/\1.bool(false)/' '.bool(false)'

# --- R14 (C-R13-4, the genesis anchor): INIT proves the named TPM, INSTALL of a born-bound blob proves birth + 1, the
# state is born bound, the card names the genesis, and the envelope/state identity is re-checked on every open and seal
# (C-R14-1). The dispatch seeds S23–S25 reach each ---
case_ "R14: INIT takes the genesis counter without verifying the proof" \
  enclave/rcore/src/ops.rs 's/    let born = verify_deposited\(deposited, &g\.ak_pk, &g\.nv_name, None, None\)\?;/    let _ = deposited; let born = 0;/' 'let _ = deposited; let born = 0;'
case_ "R14: INSTALL of a born-bound blob ignores the expectation (the retained INIT blob installs after the lineage wrote)" \
  enclave/rcore/src/ops.rs 's/verify_deposited\(deposited, &g\.ak_pk, &g\.nv_name, Some\(want\), chain\)/verify_deposited(deposited, \&g.ak_pk, \&g.nv_name, None, chain)/' 'verify_deposited(deposited, &g.ak_pk, &g.nv_name, None, chain)'
case_ "R14: the state is not born bound (INSTALL drops the genesis anchor)" \
  enclave/rcore/src/ops.rs 's/^        state\.tpm = Some\(signer_core::tpm_attest::TpmAnchor \{ expected: want, \.\.g\.clone\(\) \}\);/        let _ = want;/' '        let _ = want;'
case_ "R14: the card does not name the genesis anchor" \
  enclave/rcore/src/ops.rs 's/^        genesis: env\.genesis\(\)\.map\(card_genesis\),/        genesis: None,/' '        genesis: None,'
case_ "R14 C-R14-1: the envelope/state identity re-check dropped" \
  enclave/rcore/src/ops.rs 's/^        Some\(t\) if t\.identity_digest\(\) == g\.identity_digest\(\) => Ok\(\(\)\),/        Some(_) | None => Ok(()),/' 'Some(_) | None => Ok(()),'
case_ "R15: the ring holds N buckets, not N + 1 (REQ-r14 part C's mistake: 2 x cap within W blocks)" \
  core/src/state.rs 's/\.saturating_add\(1\)\.min\(MAX_BUCKETS\);/.min(MAX_BUCKETS);/' 'unwrap_or(MAX_BUCKETS.saturating_sub(1)).min(MAX_BUCKETS);'
case_ "R15: the buckets the head passes over are not zeroed (a spend never leaves the window)" \
  core/src/state.rs 's/^            self\.outflow\[slot\] = 0;$/            let _ = slot;/' '            let _ = slot;'
case_core "R20 (issue #118): the return buckets the head passes over are not zeroed (a return never leaves the window)" \
  core/src/state.rs 's/^            self\.ret\[slot\] = 0;$/            let _ = slot;/' '            let _ = slot;'
case_core "R20 (issue #118): the voucher buckets the head passes over are not zeroed (a voucher payment never leaves the window)" \
  core/src/state.rs 's/^            self\.voucher\[slot\] = 0;$/            let _ = slot;/' '            let _ = slot;'
case_core "R20 (issue #118): a longer window drops the return usage (a fresh return allowance on a message with no timelock)" \
  core/src/state.rs 's/^        w\.ret\[0\] = all\(&self\.ret\);$/        w.ret[0] = 0;/' '        w.ret[0] = 0;'
case_core "R20 (issue #118): a longer window drops the voucher usage (a fresh voucher allowance on a message with no timelock)" \
  core/src/state.rs 's/^        w\.voucher\[0\] = all\(&self\.voucher\);$/        w.voucher[0] = 0;/' '        w.voucher[0] = 0;'
case_ "R15: a window-length change does not collapse the ring (old buckets read with the new length)" \
  core/src/state.rs 's/^        if self\.window\.bucket != bucket \|\| self\.window\.ring_len\(\) != ring \{$/        if false \&\& (self.window.bucket != bucket || self.window.ring_len() != ring) {/' 'if false && (self.window.bucket'
case_ "R15: the judge sums only the head bucket, not the ring (the tumbling burst back)" \
  core/src/judge.rs 's/let w_outflow = add\(w\.outflow_sum\(\)\.ok_or_else\(overflow\)\?, net_outflow\)/let w_outflow = add(w.outflow[w.head_slot()], net_outflow)/' 'let w_outflow = add(w.outflow[w.head_slot()], net_outflow)'
case_ "R16 (issue #40): the usage list is not bounded at judge time (a 65th label sealed; the state stops decoding)" \
  core/src/judge.rs 's/^            if w_trusted\.len\(\) >= crate::state::MAX_TRUSTED_USAGE \{$/            if false \&\& w_trusted.len() >= crate::state::MAX_TRUSTED_USAGE {/' 'if false && w_trusted.len() >= crate::state::MAX_TRUSTED_USAGE {'
case_ "R16 (issue #41): a state of an older version number is decoded" \
  core/src/state.rs 's/^        if version != STATE_VERSION_WINDOW \{$/        if version != STATE_VERSION_WINDOW \&\& version != 3 {/' 'if version != STATE_VERSION_WINDOW && version != 3 {'

# --- R17 (the re-audit of 2026-12-06): H-1 the class property, F1 the gate at SIGN, F3 the freeze after the
# verification, F4 no activation on a frozen chain ---
case_ "R17 H-1: the removal check dropped (a trusted entry removed is a tightening again)" \
  core/src/mandate.rs 's/^    clear\(ot\.len\(\) == nt\.len\(\)\);$/    clear(ot.len() >= nt.len());/' 'clear(ot.len() >= nt.len());'
case_ "R17 H-1: the matcher equality relaxed (a narrower descriptor of the same kind is a tightening again)" \
  core/src/mandate.rs 's/^        clear\(o\.matcher == n\.matcher\);$/        clear(core::mem::discriminant(\&o.matcher) == core::mem::discriminant(\&n.matcher));/' 'clear(core::mem::discriminant(&o.matcher) == core::mem::discriminant(&n.matcher));'
case_ "R17 F1: SIGN no longer reads the liveness gate (a judged payout is signed after FREEZE)" \
  enclave/rcore/src/ops.rs 's/^    if let Err\(r\) = liveness_gate\(&s\) \{$/    if let (Err(r), true) = (liveness_gate(\&s), false) {/' 'if let (Err(r), true) = (liveness_gate(&s), false) {'
case_ "R17 F1: the gate's owner-freeze branch dropped (JUDGE and SIGN both)" \
  core/src/judge.rs '/^pub fn liveness_gate/,/^}/s/^    if s\.frozen \{$/    if false \&\& s.frozen {/' 'if false && s.frozen {'
case_ "R17 F3: the freeze back above the verification (one unverified header on a deep parent freezes)" \
  core/src/headers.rs 's/^    let depth = best\.height\.saturating_sub\(fork_point\.height\);$/    let depth = best.height.saturating_sub(fork_point.height); if depth > max_reorg { state.chain.frozen = true; return Err(Reason::ChainReorg.into()); }/' 'if depth > max_reorg { state.chain.frozen = true; return Err(Reason::ChainReorg.into()); }'
case_ "R17 F4: the frozen check on activation dropped (a pending mandate activates on a frozen chain)" \
  core/src/state.rs 's/self\.pending\.as_ref\(\)\.filter\(\|_\| !self\.chain\.frozen\)/self.pending.as_ref().filter(|_| true)/' 'self.pending.as_ref().filter(|_| true)'
case_ "R17 S1: SIGN no longer compares the judged mandate (a payout judged before a tightening is signed after it)" \
  enclave/rcore/src/ops.rs 's/if lj\.mandate_hash != s\.mandate\.hash\(\) \{/if false \&\& lj.mandate_hash != s.mandate.hash() {/' 'if false && lj.mandate_hash != s.mandate.hash() {'
# --- REQ-r20: the payouts target (P1–P6) — the guards of the two classes of a version 2 mandate that its scripts
# reach; the others are judged by the core's own tests (`case_core`, at the end) ---
case_ "R20 compare: the removal of the voucher key counted as a tightening (the owner key gains the power to sign vouchers at once)" \
  core/src/mandate.rs 's/clear\(n\.voucher_pk == o\.voucher_pk\);/clear(n.voucher_pk.is_none() || n.voucher_pk == o.voucher_pk);/' 'n.voucher_pk.is_none() ||'
case_ "R20 return: the funding transaction's txid check dropped (a forged funder names the payer)" \
  core/src/ret.rs 's/if g\.compute_txid\(\) != txin\.previous_output\.txid \{/if false {/' 'if false {'
case_ "R20 return: several paying scripts tolerated (the first one is taken as the payer)" \
  core/src/ret.rs 's/Some\(_\) => return Err\(NotReturnable::SeveralScripts\),/Some(_) => {}/' 'Some(_) => {}'
case_ "R20 return: the output's script no longer compared with the payer's" \
  core/src/classify.rs 's/^        if script\.as_script\(\) != tx\.output\[i\]\.script_pubkey\.as_script\(\) \{$/        if false {/' '        if false {'
case_ "R20 return: a return above the coin accepted" \
  core/src/classify.rs 's/if amount > \*coin \{/if false {/' 'if false {'
case_ "R20 voucher: the script on the voucher no longer compared with the output's" \
  core/src/classify.rs 's/if voucher\.script\.as_slice\(\) != tx\.output\[i\]\.script_pubkey\.as_bytes\(\) \{/if false {/' 'if false {'
case_ "R20 voucher: a payment above the voucher's amount accepted" \
  core/src/classify.rs 's/if amount > voucher\.max_amount \{/if false {/' 'if false {'
case_ "R20 voucher: the signature not verified" \
  core/src/judge.rs 's/if !v\.verify\(&pk\) \{/if false {/' 'if false {'
case_ "R20 voucher: a voucher for another enclave accepted" \
  core/src/judge.rs 's/if v\.enclave_id != s\.enclave_id \{/if false {/' 'if false {'
case_ "R20 voucher: an expired voucher accepted" \
  core/src/judge.rs 's/if best\.height > v\.not_after \|\| v\.not_after < floor \{/if v.not_after < floor {/' 'if v.not_after < floor {'
case_ "R20 voucher: the floor dropped (a voucher below it pays)" \
  core/src/judge.rs 's/if best\.height > v\.not_after \|\| v\.not_after < floor \{/if best.height > v.not_after {/' 'if best.height > v.not_after {'
case_ "R20 voucher: the reach dropped (a voucher far ahead of the tip pays)" \
  core/src/judge.rs 's/if v\.not_after > best\.height\.saturating_add\(crate::voucher::MAX_AHEAD\) \{/if false {/' 'if false {'
case_ "R20 voucher: a used voucher pays again" \
  core/src/judge.rs 's/if used\.iter\(\)\.any\(\|u\| u\.nonce == v\.nonce\) \{/if false {/' 'if false {'
case_ "R20 voucher: the list's bound dropped" \
  core/src/judge.rs 's/\} else if used\.len\(\) >= crate::voucher::MAX_USED \{/} else if false {/' '} else if false {'
case_ "R20 voucher: the window cap dropped (a class switched off pays)" \
  core/src/judge.rs 's/if !vouchers\.is_empty\(\) \&\& !within \{/if false {/' 'if false {'
case_ "R20 voucher: the floor does not rise when an entry leaves the list" \
  core/src/judge.rs 's/floor = floor\.max\(u\.not_after\.saturating_add\(1\)\);/let _ = floor.max(u.not_after.saturating_add(1));/' 'let _ = floor.max('
case_ "R20 voucher: the raised floor is not saved" \
  core/src/judge.rs 's/^        s\.voucher_floor = floor;$/        let _ = floor;/' 'let _ = floor;'
case_ "R20 return: a return is not charged to its window" \
  core/src/judge.rs 's/s\.window\.ret\[h\] = add\(/let _ = add(/' 'let _ = add(s.window.ret[h], ret)'
case_ "R20 voucher: a payment is not charged to its window" \
  core/src/judge.rs 's/s\.window\.voucher\[h\] = add\(/let _ = add(/' 'let _ = add(s.window.voucher[h], voucher)'
case_ "R20 voucher: Voucher::decode without finish()" \
  core/src/voucher.rs 's/^(\s+)d\.finish\(\)\?;$/\1let _ = d.remaining();/' 'let _ = d.remaining();'
# --- REQ-r20, by the core's own tests: the refusals the scripted fuzz model does not reach, and the one with a second guard behind it ---
case_core "R20 return: the count of attached funding transactions unbounded" \
  core/src/classify.rs 's/if fields\.len\(\) > crate::ret::RETURN_MAX_FUNDING_INPUTS \|\| prev/if prev/' 'if prev.input.len() > crate::ret::RETURN_MAX_FUNDING_INPUTS'
case_core "R20 return: two returns on one coin accepted" \
  core/src/classify.rs 's/^        if \*used \{$/        if false {/' '        if false {'
case_core "R20 return: a coin on the change branch reaches the next check (another refusal, or none)" \
  core/src/classify.rs 's/if change_coin\.get\(input\)\.copied\(\)\.unwrap_or\(false\) \{/if false {/' 'if false {'
case_core "R20 return: the count of coins offered as returnable unbounded" \
  core/src/classify.rs 's/\.count\(\) > crate::ret::RETURN_MAX_COINS \{/.count() > crate::ret::RETURN_MAX_COINS.saturating_mul(1000) {/' 'RETURN_MAX_COINS.saturating_mul(1000) {'
case_core "R20 voucher: the count of voucher outputs unbounded" \
  core/src/classify.rs 's/if returns_on \&\& vouchers > crate::voucher::MAX_PER_TX \{/if false {/' 'if false {'
case_core "R20 voucher: a voucher looked up in the sealed list only (one voucher pays two outputs of one transaction)" \
  core/src/judge.rs 's/if used\.iter\(\)\.any\(\|u\| u\.nonce == v\.nonce\) \{/if s.vouchers_used.iter().any(|u| u.nonce == v.nonce) {/' 'if s.vouchers_used.iter().any(|u| u.nonce == v.nonce) {'
case_core "R20: an unknown destination no longer refused under version 2" \
  core/src/judge.rs 's/^        if unknown_dest \{$/        if false {/' '        if false {'
case_core "R20 return: the per-transaction cap dropped" \
  core/src/judge.rs 's/_ => reasons\.push\(Reason::CapReturnTx\),/_ => {}/' '_ => {}'
case_core "R20 return: the window cap dropped" \
  core/src/judge.rs 's/if ret_present \&\& !matches!\(ret_caps, Some\(c\) if c\.max_per_window > 0 \&\& w_ret <= c\.max_per_window\) \{/if false {/' 'if false {'

echo "== core/ and enclave/rcore/src/ restored: $([ -z "$(git status --porcelain core/ enclave/rcore/src/)" ] && echo clean || echo 'DIRTY — check git status')"
# --- REQ-r23 (the four findings of 2026-12-30, issues #163 to #166; RESP-r23 condition (b) for B and B2) ---
case_r23 "R23 A (#166): the restart approval no longer names the wallet (the identity is the TPM's alone)" \
  enclave/rcore/src/ops.rs 's/^    id\.copy_from_slice\(enclave_id\);$/    let _ = (id, enclave_id);/' '    let _ = (id, enclave_id);'
case_ "R23 B (#163): FREEZE no longer checks the sequence mark" \
  enclave/rcore/src/ops.rs '/^fn freeze/,/^fn headers/ s/if !session::check_seq\(s\.seq\) \{/if false \&\& !session::check_seq(s.seq) {/' 'if false && !session::check_seq(s.seq) {'
case_r23 "R23 B (#163): FREEZE no longer checks the operation mark (an older state is frozen in the same load)" \
  enclave/rcore/src/ops.rs '/^fn freeze/,/^fn headers/ s/if !session::check_ops\(s\.ops, s\.nonce, input\) \{/if false \&\& !session::check_ops(s.ops, s.nonce, input) {/' 'if false && !session::check_ops(s.ops, s.nonce, input) {'
case_r23 "R23 B2 (#163): the owner-message half of the mark no longer refuses (a state frozen in another load comes back)" \
  enclave/rcore/src/session.rs 's/ \&\& nonce >= HWM_NONCE\.load\(Ordering::Acquire\)/ \&\& nonce.saturating_add(1) > 0/' 'nonce.saturating_add(1) > 0'
case_r23 "R23 B2 (#163): the owner-message mark no longer rises at the seal" \
  enclave/rcore/src/ops.rs 's/^(\s+)session::raise_ops\(s\.ops, s\.nonce\);$/\1session::raise_ops(s.ops, 0);/' 'session::raise_ops(s.ops, 0);'
# B3 (issue #171; RESP-r23, fourth message). The first case is the auditor's condition on B3-4: with B3 alone taken
# out, the two #166 tests answer NOT_ARMED where they expect STATE_ROLLBACK — part A is still there underneath. A red
# gate does not show that by itself (`foreign_state` is red without B3 whatever part A does: the co-author's review of
# #169), so the case names the line the output must contain.
case_r23 "R23 B3 (#171): a load works on a blob another load sealed again (part A must show underneath: NOT_ARMED)" \
  enclave/rcore/src/session.rs 's/ \&\& own\(blob\)$/ \&\& (own(blob) || true)/' '&& (own(blob) || true)' 'left: ["NOT_ARMED"]'
case_r23 "R23 B3 (#171): the seal no longer notes the blob it sealed" \
  enclave/rcore/src/ops.rs 's/^(\s+)session::note_sealed\(&sealed, None\);$/\1let _ = \&sealed;/' 'let _ = &sealed;'
case_r23 "R23 B3 (#171): the blob a header update was made on is no longer taken (a host that could not write the update stops)" \
  enclave/rcore/src/ops.rs 's/^(\s+)session::note_sealed\(&sealed, Some\(&req\.sealed\)\);$/\1let _ = \&req.sealed;/' 'let _ = &req.sealed;'
case_r23 "R23 B3 (#171): the blob a header update was made on stays good after a later seal" \
  enclave/rcore/src/session.rs 's/for \(at, b\) in OWN\.iter\(\)\.zip\(\[blob, fed\.unwrap_or\(blob\)\]\) \{/for (at, b) in OWN.iter().zip([blob, fed.unwrap_or(blob)]).take(if OWN_SET.load(Ordering::Acquire) \&\& fed.is_none() { 1 } else { 2 }) {/' 'fed.is_none() { 1 } else { 2 }'
case_r23 "R23 C (#164): a tightening no longer moves the window to its new length (it collapses at every request again)" \
  core/src/state.rs 's/^(\s+)s\.rebucket\(best\); \/\/ REQ-r23 C.*$/\1let _ = best;/' 'let _ = best;'
case_r23 "R23 D2 (#165): an own input lifts the index bound to its own index again" \
  core/src/judge.rs 's/path\.index\.saturating_add\(1\)\.min\(held\.saturating_add\(m\.limits\.own_index_gap\)\);/path.index.saturating_add(1).min(held.saturating_add(u32::MAX));/' 'min(held.saturating_add(u32::MAX));'
# --- REQ-r22 (issue #159): the order of the trusted entries. Looking entries up by label again makes a swap a
# tightening: the named tests say so, and so does the replay gate through the class property on the deciding entry
# (the seeds `overlap-tight-*` of `mandate_compare`). ---
case_r23 "R22 (#159): compare looks trusted entries up by label again (a swap is a tightening) — the named tests, and the harness's property on the deciding entry must say it" \
  core/src/mandate.rs 's/^    for \(o, n\) in ot\.iter\(\)\.zip\(nt\.iter\(\)\) \{$/    for (o, n) in ot.iter().filter_map(|o| nt.iter().find(|n| n.label == o.label).map(|n| (o, n))) {/' 'nt.iter().find(|n| n.label == o.label).map(|n| (o, n))) {' 'R22 (a→b): a Tightening moves the script'
case_ "R22 (#159): compare looks trusted entries up by label again — the replay gate (the class property on the deciding entry)" \
  core/src/mandate.rs 's/^    for \(o, n\) in ot\.iter\(\)\.zip\(nt\.iter\(\)\) \{$/    for (o, n) in ot.iter().filter_map(|o| nt.iter().find(|n| n.label == o.label).map(|n| (o, n))) {/' 'nt.iter().find(|n| n.label == o.label).map(|n| (o, n))) {' 'R22 (a→b): a Tightening moves the script'
case_r23 "R22 (#159): a tightening no longer needs the two lists to be equally long" \
  core/src/mandate.rs 's/^    clear\(ot\.len\(\) == nt\.len\(\)\);$/    let _ = (ot.len(), nt.len());/' 'let _ = (ot.len(), nt.len());'
# --- issue #176, item 2 (the co-author's review of #178): a wider descriptor of the same kind is a tightening again.
# The R17 loop of the harness accepts it by design (`go <= gn`) and index 0 lies inside both gaps, so only a probe
# past the narrower gap sees it: the pair `loosened-narrow-gap` → `base` of the seeds, through the property on the
# deciding entry. The sign holds the case to that property. ---
case_ "R22 (#176): compare calls a wider descriptor of the same xpub and branches a tightening — the replay gate, by the probes past index 0" \
  core/src/mandate.rs 's/^        clear\(o\.matcher == n\.matcher\);$/        clear(match (\&o.matcher, \&n.matcher) { (Matcher::Descriptor { xpub: a, branches: b, gap: g }, Matcher::Descriptor { xpub: c, branches: d, gap: h }) => a == c \&\& b == d \&\& g <= h, (p, q) => p == q });/' 'gap: h }) => a == c && b == d && g <= h, (p, q) => p == q });' 'R22 ('
echo "== $ran_cases of $idx cases run${SHARD:+ (shard $SHARD)}${ONLY:+ (ONLY=$ONLY)}"
[ "$ran_cases" -gt 0 ] || { echo "== no case ran: nothing was proven"; exit 5; }
if [ -n "${DRY:-}" ]; then [ "$rc" = 0 ] && echo "== dry run: every edit applies; no gate was run, so no defect was judged" || echo "== dry run: rc=$rc (an edit did not apply)"; exit $rc; fi
[ "$rc" = 0 ] && echo "== every injected defect was caught" || echo "== rc=$rc (1 = a defect was NOT caught; 3 = an edit did not apply, or the gate did not run after it)"
exit "$rc"
