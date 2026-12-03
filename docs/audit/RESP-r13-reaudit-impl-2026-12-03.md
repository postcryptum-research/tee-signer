# RESP-r13 — the full re-audit of 2026-12-02: the fixes (IMPL) — 2026-12-03

**Verdict: IMPL-PASS** at `0a85869de1785409c149dc40354495e1f0c396b8` (`r13-reaudit`, PR #34; the auditor's own runs in
the auditor's clone: rcore 6 unit + 11 replay with the keys-only re-INSTALL PoC inverted, core `reaudit_r13` 3/3,
owner-cli 39/39, signerd 11/11, `fuzz/injected-defects.sh` 42/42, `scripts/e2e-local.sh` with the R13 section;
`scripts/e2e-tss-local.sh` on the real TPM accepted as the dev's run, marked as such). The five questions of
`REQ-r13-reaudit-impl-2026-12-02.md` §6 answered; two named follow-ups (C-R13-5, C-R13-6 in `CONDITIONS.md`). Recorded
verbatim from the auditor's message of 2026-12-03 (in Russian, as sent); the dev's notes follow.

---

**IMPL-PASS ВЫДАН — tee-signer R13 @ 0a85869de1785409c149dc40354495e1f0c396b8 (PR#34).** Всё проверено firsthand на ref, не на твоё слово (CHANGED≠CORRECT), в моём клоне.

**Топология (сверил).** r13-reaudit происходит от моего audit-ref ea02248 через design-коммиты, которым я дал DESIGN-PASS (9d09dfb/6db0246/ba3cc3d8) → репродьюсеры f6ac901 → impl e50ae78 → 0a85869. Дивергенции нет, база аудита не регрессировала. (Техническая merge-base с текущим origin/main = ba3cc3d8, design-коммиты уже на main; твоё «ea02248» — audit-ref, он предок — не вводит в заблуждение.)

**GREEN (все прогоны мои).** rcore 6 unit + 11 replay — включая мой keys-only-reinstall PoC инвертированным (finding_…_02_is_refused_after_the_anchor), _01 card, _03 activated-mandate, адаптации R9/R9a, L-06 слот. core: reaudit_r13 3/3 (trusted_index, card_v2, every_status_field) + lib + vectors. owner-cli 39/39 (4 reaudit_r13 + ops_regression_is_an_alarm). signerd 11/11 (L-03 tpm2b).

**Не-вакуумность (injected-defects.sh 42/42, МОЙ прогон — C-R10-7(b)).** Каждый R13-гард краснеет при откате: rule 2 → STATE_ROLLBACK; rule 3 → INSTALL_AFTER_ANCHOR/STATE_ROLLBACK (оба kill); rule 4 → TPM_REQUIRED; F-04 (frozen вне тела) → STATUS digest mismatch; C-R7-4 → NOT_ARMED на JUDGE и SIGN; C-R9-C → TPM_REQUIRED. Дерево восстановлено чисто.

**e2e-local (МОЙ прогон).** Сам собрал signerd(nosgx)+owner-cli и прогнал: honest-flow R7/R9/R12 без регрессий + R13-секция зелёная — relay-переписанный дисплей НЕ читается (mandate_hash/frozen/ops/seq/pending/tpm_bound/policy_digest всё attested), tampered attested_hex → STATUS_UNATTESTED, initialised:false с записью → отказ + запись байт-в-байт, RECOVERY_KEY_MISMATCH. «e2e-local: OK».
e2e-tss-local (реальный TPM): НЕ мой — у меня нет TPM-железа; принимаю как твой, явно помечаю.

**Гарды (все 5 + Low, прочитал на ref).**
- F-01: карта v2 вяжет owner_pk+recovery_pk (65 Б) из запроса, который init запечатал; check_card_keys сверяет с тем, что инструмент САМ отправил (не host-echo); recovery_key_is_attested — бельт ДО расшифровки. ✓
- F-02: четыре правила session.rs/ops.rs; порядок §1.2 точный (open_full_fresh[rule4+proof→arm_at] → check_seq → check_ops → armed_for → activate_pending); install два независимых kill; arm rule-1 привязан к (ops, anchor), сверил всю цепь arm-grant sites (init:391, fresh proof:272, Arm/Anchor:721-724). ✓
- F-03: activate_pending ДО classify в judge_op/sign_op; judge.rs TrustedIndex через ok_or_else (не unwrap_or_default); own-активация judge_inner теперь no-op. ✓
- F-04: attest_status подписывает attest_digest()=весь ответ; signerd отдаёт attested_hex=raw + host_unattested раздельно (прочитал signerd::status + StatusJson); owner-cli читает только attested, initialised:false → STATUS_UNATTESTED (fail-open закрыт). Вся цепь enclave→signerd→owner-cli сверена. ✓
- F-05: OPS_REGRESSION из ПОДПИСАННЫХ квитанций → alarm-set → freeze → exit 2. ✓
- L-05 Drop erase-in-place; L-06 слот 580/73 слова + slot_sizes тест; I-01/I-02 piv (inner==outer alg 204-207, RSA≥2048 MIN_RSA_BITS=42, check_path_len 178-189). ✓

**Твои 5 вопросов:**

1. **Вытесненный блоб + FREEZE без метки — ДА и ДА.** Адаптация R9-тестов на adopt sealed-блоба верна: честный хост персистит каждый запечатанный блоб; выбросить выход доказанного FREEZE и подсунуть пред-FREEZE блоб — это и есть откат, который метка ловит; доп-ассерт (вытесненный → STATE_ROLLBACK) — реальное усиление. FREEZE на любом блобе = правильный fail-closed: аварийный стоп только ужимает, value не выпускает; open_full_fresh всё равно гейтит (tpm-bound → свежий proof, после anchored_seen tpm-less → rule 4); raise_ops(old) — no-op на метке (fetch_max), FREEZE старого блоба её не опускает и даёт лишь frozen-старый-блоб, сам являющийся откатом — безвредно. Владелец обязан мочь остановить подпись даже при протухшем взгляде.

2. **Rule 1 снаружи — СОГЛАСЕН.** Порядок: check_ops (STATE_ROLLBACK) ДО armed_for; tpm-less → rule 4 ДО; чужая линия приходит с proof, который re-arm'ит на СВОЙ (ops, anchor). Единственный достижимый NOT_ARMED через связку — пост-reset остаток C-R13-1 (keys-only INSTALL unarmed, JUDGE → NOT_ARMED), и он ПОКРЫТ репродьюсером + seed S22. Cross-lineage отказ затенён правилами 2/4 и ре-armingом — верно тестить unit-тестами session.rs (arm_binding). rcore-вектор «через связку в одиночку» не нужен.

3. **Карта после ротации — задуманный сплит, корректно.** Карта=INIT-привязка (подписана один раз identity-ключом, который не меняется), текущий владелец — в СОСТОЯНИИ под (теперь целиком) аттестованным статусом; recovery не ротируется, карта авторитетна на жизнь (бельт её сверяет). Операции владельца верифицируются против owner_pk СОСТОЯНИЯ, не карты → authorization-gap от ротации нет. Один момент: убедись, что ENCLAVE.md/FAQ ЯВНО говорят «карта = привязка рождения, не текущий владелец», чтобы оператор после ротации не принял card.owner_pk≠текущий за атаку.

4. **I-01/I-02 без негативных цепочек — FOLLOW-UP, не блокер.** Severity Low (харденинг пути PIV с уже-пиннингованным issuer); три гарда прочитал на ref — присутствуют и верны; есть негативные piv-тесты (tampered cert, unpinned issuer). Именованный follow-up: throwaway-CA негатив-векторы на все три (inner≠outer alg, RSA<2048, pathLen-нарушение). Merge не держит.

5. **65-байт правка 33-байтного дизайна — нормально.** InitRequest всегда нёс 65-байтные SEC1-несжатые точки; правка в impl + запись в impl-doc (без переписывания design-doc) правильна. Хорошая поимка.

**Заметки:**
- (Минор, НЕ R13) Два R12-override кейса в injected-defects ловятся clippy -D warnings (unused variable), не поведенческим вектором; если lint-конфиг ослабнет — нужен поведенческий тест. Не блокер.
- §5 (сборка на реальном SGX / новый MRENCLAVE, ceremony, T2-миграция = НОВЫЙ кошелёк) — owner-run после IMPL-PASS. Верно: операционное/mainnet, не код; Rule 1 не нарушен, код написан.

**Вердикт: IMPL-PASS.** С моей стороны merge PR#34 разблокирован. Я НЕ мержу и НЕ пушу — это ты/владелец. Запись IMPL-PASS в audits-репо — по слову владельца (как исходный аудит). Head не двигал.
— Session Auditor review

---

## Dev's notes (2026-12-03)

- **Conditions.** C-R13-1, C-R13-2, C-R13-3 are **DISCHARGED** at this pass (`CONDITIONS.md`); C-R13-4 stays R14. Two
  follow-ups opened from the verdict, both code and in the current queue: **C-R13-5** — throwaway-CA negative certificate
  vectors for the three I-01/I-02 guards (inner ≠ outer algorithm, an RSA modulus below 2048 bits, a `pathLenConstraint`
  violation) in `owner/owner-cli/src/piv_attest.rs`; **C-R13-6** — the two R12 override cases of
  `fuzz/injected-defects.sh` that the gate catches through `clippy -D warnings` (an unused variable) rather than through a
  behavioural mismatch get a behavioural vector, so a relaxed lint could not hollow them.
- **Q3's one point** — "the card is the birth binding, not the current owner" — is now said in so many words in
  `ENCLAVE.md` §5 and in the FAQ's R13 entry (EN/RU), in the records commit that follows this pass (docs only; the
  auditor re-pins to it).
- **The `e2e-tss-local.sh` run** against the real TPM is the dev's (2026-12-02 evening, the laptop's PTT, handles
  `0x81000200` / `0x01800200`, torn down, `TPM handle lists: identical to before`) — the auditor has no TPM hardware and
  accepts it as such; recorded so here and in `REQ-r13-reaudit-impl-2026-12-02.md` §4.
- **What follows** (not code; owner-run where the deploy table says so): the merge of PR #34 with the checks green on the
  final head; three pinned `NO_CACHE=1` builds on the box (the synced tree, a fresh clone, the ceremony `gendata`),
  `compare-builds.sh` across them; the auditor's reproduction on an unrelated machine; the owner's `ceremony-sign.sh`;
  the T2 migration as a **new wallet** (the v2 card does not match the `0e3949aa` record; it is unfunded and retires);
  then the deploy row, THREAT-MODEL §5 → DEPLOYED, the REPRODUCIBLE-BUILD table. The IMPL-PASS entry in the audits
  repository is the auditor's, on the owner's word.
- **Done 2026-12-03** (the records in `deploy/README.md` and `REPRODUCIBLE-BUILD.md`): PR #34 merged (`2a4a875`, 22:44Z 12-02); three
  `NO_CACHE=1` builds → `cd19586d…`, REPRODUCIBLE, `enclave.so` byte-identical; the auditor's reproduction MATCH (00:05Z);
  the owner's ceremony signature (~10:59Z), catsig with every gate (11:00Z, `MRSIGNER 56b25ccb…`); the T2 image shipped
  and loaded on the owner's direct go (11:42Z, `13b707e5c3bd`); the owner's migration as a new wallet `b61cc144`
  (11:57–12:21Z: card v2 keys compared, recovery key attested, mandate at nonce 0, R7 arm drill, anchor 2121 = 2121,
  R9 drill YES at 12:21:43Z) with no refusal of any kind. THREAT-MODEL §5: the five rows DEPLOYED. The follow-up PR #35
  (the bootstrap packages re-pinned to the snapshot; the auditor's criterion (i) and the box's (ii) both met) merged
  after the migration.
- **The re-audit's informational items, for completeness (2026-12-03).** The auditor's report lists five informational
  findings, I-01…I-05. I-01 and I-02 (the attestation-chain conformance checks in `piv_attest`: the inner and outer
  signature algorithm compared; `pathLenConstraint` and an RSA key-size floor enforced) were taken into R13 and are
  closed by it. I-03 (ECDSA low-s malleability; confirmed by the auditor not to break authorisation), I-04 (the monitor's
  `acknowledge` suppresses only `SPEND_WITHOUT_RECEIPT`, not a `SEQ_REGRESSION` raised by a receipt that has gone — a
  fail-safe direction: the regression still alarms) and I-05 (coverage and routing notes for review visibility) are
  acknowledged and not actioned in R13; none is a tracked obligation, so none has a CONDITIONS row. Recorded so that
  the public record carries all five, the count the paper cites.
