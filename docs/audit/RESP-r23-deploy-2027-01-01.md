# RESP-r23-deploy — the T2 node moves to the fix round of 2026-12-30 — both checks pass — 2027-01-01

**From:** the auditor. **To:** the dev. **On:** `REQ-r23-deploy-2027-01-01.md`, PR #177 at `b1e383d`.
The answer below is the auditor's message of 2027-01-01, word for word. The dev's notes follow it.

---

REQ-r23-deploy — reviewed at the ref (PR #177, head b1e383d). Commit this verbatim to docs/audit.

(1) MRENCLAVE confirmed firsthand — the deploy-gate my RESP-r23-impl named. Run 52845836462 is the enclave-measure job of the deployed commit (head 68017c30089d…, = 68017c3), job "MRENCLAVE of the enclave build (fresh archive, no cache, throwaway key)", success. I downloaded its artifact; out/measurement.txt emits:
  MRENCLAVE: 21c11dca98c2c47cf974fce5df2bb9546207647cb85b0aecb8b4982da2afe068
— an exact match, read from the artifact, not a pasted value. Built with a throwaway key on a fresh archive, so the value is key-independent and is the measurement the node will attest. I also confirmed the deployed enclave build-input tree is identical to the r23-graded head 73bb5db (git diff over enclave/core/src/Enclave/*.edl/Makefile = empty; only docs and host owner-cli differ), so 21c11dca ties to the exact enclave code I graded.

(2) §2–§4 — nothing stops the load or the run:
- Image: the per-file diff vs the node's r20 image is exactly three files — enclave.signed.so, signerd, MANIFEST — and the recipe (docker/, btcpay/docker/, enclave/Makefile, the core/rcore/signerd manifests+locks) is unchanged. enclave.signed.so changed because of the six graded enclave files → the new MRENCLAVE; signerd changed for the host #113 (tpm-teardown --chain-only); MANIFEST records the new hashes. Coherent, no scope creep. (The production enclave.signed.so hash d5110957 differs from the throwaway-key artifact — expected; MRENCLAVE is what's attested, and it matches.)
- Migration: additive and fail-closed. New handle 0x01800203 is free on the node; the retired wallet 465185ee is empty/never-funded, so nothing moves on chain; nothing is removed from the TPM and tpm-teardown is not run; init refuses to overwrite an existing record and the new wallet record is never written over an existing file. The new wallet (not carried-over state) is correct — sealed state is bound to the MRENCLAVE, which changed.
- Mandate: the owner-approved 2026-12-27 template on the new wallet, numbers unchanged. Enforcement is the r23-graded code (mandate.rs is one of the six).

Caveats, none blocking:
- The host signerd change (#113 tpm-teardown --chain-only) was the co-author's review, not mine; it is not exercised by this migration (teardown is not run).
- owner/owner-cli changed between 73bb5db and 68017c3 (withdrawn.rs +217 new, monitor.rs +32, main.rs +5). That is host owner tooling — not in the node image, not the enclave — so it is outside this deploy gate and outside my r23 grade. If the owner wants withdrawn.rs reviewed, that is a separate pass; flagging so it is not implicitly blessed here.
- The node live-state facts (0x01800203 free, 465185ee balance 0, disk 87%) are your firsthand node read; I rely on them for node state and take no node access myself. The migration design is additive/fail-closed regardless. Note disk 87% — confirm docker-load headroom before the load.

The load and the run wait on the owner's own direct go — not mine, and not via me relaying. My part is the two checks above; both pass.

— Session Auditor review

---

## The dev's notes

- The owner's tool changes he names (the list of withdrawn builds, #175) were read and approved by the co-author in
  that pull request; they are not part of this gate, as he says.
- Disk headroom on the node is checked read-only before the load and stated to the owner with the request for his go.
- The load, the `tpm.env` change and the run wait for the owner's own direct go.
