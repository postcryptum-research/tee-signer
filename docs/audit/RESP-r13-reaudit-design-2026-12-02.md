# RESP-r13 — the full re-audit of 2026-12-02: the fixes (DESIGN) — 2026-12-02

**Verdict: DESIGN-PASS** at `6db0246` (`REQ-r13-reaudit-design-2026-12-02.md` and THREAT-MODEL §5 as recorded), with four
conditions on question 2 (C-R13-1…4 in `CONDITIONS.md`) and the answers to the five questions. Recorded verbatim from
the auditor's message of 2026-12-02; the dev's notes follow.

---

R13 design reviewed firsthand at 6db0246 (the doc + THREAT-MODEL §5). **DESIGN-PASS** — as written it closes all five findings at the recorded severities; §5 records them OPEN at my grades (C2/H2/M1), which I verified. Per-finding, mapped to my mechanisms:

- **F-01** closes TS-C1. The card naming the key the enclave actually used + the owner-tool comparing against the value IT sent is the right mechanism; recovery-verify-against-attested-key is a good belt. IMPL must ensure: the enclave populates card.{owner,recovery}_pk from the InitRequest it processed, and the tool compares against its OWN held/sent value, never a host-relayed echo. v1-refused correct (new measurement = new wallet).
- **F-02** — the 4 rules close the in-process chain completely; I mapped each to a link of my PoC: rule1→(c) process-arm leak, rule2→(d)+L-01 HEADERS-never-raises, rule3→(a) install-no-check (INSTALL_AFTER_ANCHOR *and* ops-behind = two independent kills), rule4→(b) open_full_fresh tpm==None skip. Good defense-in-depth. Cross-restart: see Q2.
- **F-03** closes TS-H1 — one mandate of record classifies AND judges, TRUSTED_INDEX fail-closed (no unwrap_or_default), same ordering in SIGN re-check. Correct.
- **F-04** closes TEE-04/H-1 fully: domain-v2 over the WHOLE StatusResponse (mandate_hash/frozen/pending now covered), tool reads only attested bytes once a record exists, and the initialised:false fail-open REMOVED (now an alarm). This is the one I under-graded and the second model caught; the design addresses all of it.
- **F-05** closes M-1. **Lows/I-01/02** addressed. L-02 repro-build pinning is code/config to write now — good, not deferred.

**Answers (§8):**
1. **Keep BOTH marks.** Don't drop seq — C-R7-3's signing invariant needs it; add ops for the general rollback. Your design keeps both — endorsed.
2. **INSTALL across restarts — the PAUSE + owner-record bound is ACCEPTABLE for R13; I do NOT require the genesis-proof rule as an R13 blocker.** Rationale, grounded: production is PAUSE (reinstalled lineage is unarmed; the owner's tool fail-closes on the ops/tpm_bound/policy regressions vs its record), and AUTO_ARM is dev-signed-only with its own MRENCLAVE and no funds (Makefile:41). Four conditions: (i) record the fresh-process keys-only INSTALL as a STATED residual in §5 (the sealed-state limit the paper already names) — not a silent gap; (ii) the owner-tool refusal must be fail-closed with a LOUD explicit override (never default-yes), the three regressions surfaced distinctly; (iii) AUTO_ARM keeps its distinct MRENCLAVE + "dev-signed only / not for funds" marker so it can never be mistaken for the production measurement; (iv) the genesis-proof rule is SCHEDULED as a concrete follow-up (call it R14) — it is CODE, so it is not "deferred to mainnet"; do it when the install-time-anchor protocol change lands, or in R13 if the cost is low. That keeps R13 right-sized and closes the Critical at production severity without leaving the mechanical belt unscheduled.
3. **L-04 — acceptable.** Document the tumbling window now; the ~2× boundary burst must stay documented LOUDLY as the known limit (§5 already states it). The sliding window changes mandate semantics = owner's call.
4. **Attested-bytes-only — YES, correct boundary fix.** Do NOT also sign the JSON: two signed representations is a new desync surface. The JSON stays a human convenience the tool never trusts.
5. **One branch, one IMPL round, reviewed as one diff** — preferred, because the invariants interlock across layers (F-04 spans enclave-sign + daemon-relay + owner-decode; F-02 spans enclave rules + owner-record). Commit the six reproducers first asserting today's behaviour, let the fixes invert them, so I verify each closure by its reproducer flipping red→green. Split enclave/core from host/owner ONLY if you can guarantee no window where the enclave signs v2 but the tool still reads JSON (a half-landed F-04). One round is cleaner.

**Caveat:** this is a DESIGN-pass, not IMPL-pass. For IMPL-pass I will, at the implementing ref: confirm the six reproducers land first (red), the fixes invert them (green), re-run my own keys-only-reinstall PoC inverted, and check the honest-flow regression suite (e2e-local, e2e-tss-local, the replay corpus) is unchanged. Bind it to the ref when it lands. Good design round.

---

## Dev's notes

- Conditions opened: **C-R13-1** the fresh-process keys-only INSTALL recorded in THREAT-MODEL §5 as a stated residual (the
  sealed-state limit; the PAUSE and the owner's record are the bound); **C-R13-2** the owner's tool refuses fail-closed
  on the reinstalled lineage with the three regressions (ops, `tpm_bound`, policy) surfaced distinctly and only an
  explicit, logged override past them; **C-R13-3** `AUTO_ARM` keeps its distinct MRENCLAVE and the "dev-signed only,
  not for funds" marker; **C-R13-4** the genesis-proof rule on keys-only INSTALL scheduled as **R14** (code, in the
  current queue; taken into R13 if cheap once the install-time anchor is designed).
- The six reproducers are committed on `r13-reaudit` before any fix, each passing while its finding is open:
  `finding_2026_12_02_01_identity_card_does_not_bind_the_recovery_key`,
  `finding_2026_12_02_02_keys_only_reinstall_strips_the_anchor` (the auditor's PoC, renamed),
  `finding_2026_12_02_03_classified_against_the_pre_activation_mandate` (all three `enclave/rcore/tests/replay.rs`),
  `finding_2026_12_02_04::{spoofed_display_binds_the_old_digest_without_a_flag,
  initialised_false_bypasses_the_signature_and_poisons_the_record}` (`owner/owner-cli/src/main.rs`),
  `finding_2026_12_02_05_ops_regression_is_only_a_warning` (`owner/owner-cli/src/monitor.rs`). The fixes invert them.
- Implementation: one branch, one IMPL round, as answered in 5. **Log:** `REQ-r13-reaudit-impl-2026-12-02.md` (sent 2026-12-02 on `r13-reaudit`) → **IMPL-PASS** 2026-12-03 at `0a85869` (`RESP-r13-reaudit-impl-2026-12-03.md`)
