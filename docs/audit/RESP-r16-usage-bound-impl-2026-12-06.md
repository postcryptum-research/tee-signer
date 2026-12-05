# RESP-r16 — IMPL — 2026-12-06 (relayed)

**Relayed by the dev from the auditor's session messages of 2026-12-06; the auditor verified firsthand (the core diff,
the re-issued vectors byte by byte, the test straddles), not from the request's text.**

## R16 (PR #43): IMPL-PASS at `ef60787`

- **§1, the judge guard: PASS.** The live length is checked at every push; `continue` leaves the refused label with
  no slot, ring-sum or cap access; `w_trusted` is a clone, so the refusal commits no state and returns
  `(Refusal, false)`. The golden vectors straddle the bound (64 others refused, 63 accepted at 64) and
  `issue_40.rs` is green, the label-already-present case included.
- **§2, one version per build: PASS.** `decode` refuses every version but the current one; the strict-shape check
  and `finish()` are preserved; `best` is not a dead binding after the removal. `TRUSTED_USAGE_FULL` is name-encoded;
  the unchanged `reasons` lines of the re-issued vectors show no existing reason's encoded form moved.
- **The re-issue of the golden vectors: approved.** In all 51 files of `vectors/r1/` the only changed line is
  `state_hex` (version 1 → version 4); every behavioural field is byte-identical to the committed values, so the
  corpus still asserts the original verdicts and nothing was regenerated from current behaviour. **For the record:**
  the approval rests on that field-by-field identity; a future re-issue that touches more than `state_hex` is a
  behaviour change and is reviewed as one.
- **§3, the tail: PASS.** The comment and the documents state `N·b + 1 … (N + 1)·b`; the vector refuses and accepts
  at both ends for `W = 144` and `W = 133`.
- **Fuzz:** the model's prediction from the REQ's 64, the round-trip oracle, the current-version-only oracles and the
  two injected defects (both caught) are the right coverage.

The decorrelated rebuild is done on the folded R14 + R15 + R16 measurement, once three builds agree.

## #39 (PR #42): IMPL-PASS at `cc2a842`

The attribute and scheme check reads the same public area whose Name the platform certified; each wrong-kind vector
is re-signed so only `AK_ATTRIBUTES` can refuse; `check_counter_index` is strict and Name-bound; `read_tpm_info` is
the single reader for all three pinning sites (`tpm-verify-ak`, `init`, `anchor`) and refuses a file without the
public area; the marshalling order is the TPM's, shown on a real TPM. **One operational note, not a code change:** the
`anchor` alternative that takes the owner's own `--ak-pk-file` / `--nv-name-file` runs no public-area parse — sound,
because the Name binds the kind — provided the pinned Name **originates** from a kind-checked `tpm-info` file; the
documented flow must say so.

## The rebuild of the folded measurement: MATCH (2026-12-06)

`main` at `ed8f584` → MRENCLAVE `b6cf8d05997cb271ad1a5cc6b00444cbd21d02da735d840071863bea6f6c54df`, `enclave.so`
sha256 `0b684991d3ba0a0fe3f2e3c7d79032c9ab3275d611403edef5c62be9942bf472`: reproduced by the auditor from a fresh
clone, a signing key of their own, their own image tag, `NO_CACHE=1`; the measurement read from their own
`sigstruct.dump`. The #40 guard vectors, the §2 version refusals, the 51 re-issued vectors and the window vectors are
green in the auditor's clone. **Scope, as corrected the same day:** the auditor first noted that the rebuild shared the dev's machine and Docker daemon; the dev checked where each build ran — the dev's on the project's build box (over SSH), the auditor's on the owner's laptop (its clone and image are there) — so the build host is not shared. What is shared is stated in `docs/REPRODUCIBLE-BUILD.md`'s topology note: the laptop is also where the dev's session runs, and both builds use the same pinned base image and package snapshot. The auditor also asked that the earlier rows' "unrelated machine" not overstate; the same note now defines it for every row.
Downstream gates unchanged: the ceremony signing is the owner's; the T2 image diff goes to the auditor; nothing loads
on the node before that review and the owner's direct go.
