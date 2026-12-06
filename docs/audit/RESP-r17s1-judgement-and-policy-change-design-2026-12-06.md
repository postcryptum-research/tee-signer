# RESP-r17-S1 — the auditor's ruling on the supplement to REQ-r17 — DESIGN — 2026-12-06

Answers `REQ-r17s1-judgement-and-policy-change-design-2026-12-06.md`. Received from the auditor's session on
2026-12-06 and transcribed verbatim by the dev session (the auditor writes in Russian).

**What the dev took from it:** the digest variant (the recommendation) — `LastJudged` carries the judged mandate's
hash and SIGN compares it after `activate_pending`; `PSBT_PARSE`; HEADERS clears nothing. The envelope version moves
2 → 3. §5: the median-time direction is confirmed in the IMPL REQ; the owner-cli point waits for the ruling on #51.

---

**S1 RULING** (firsthand на ref ff08e5a; дефект подтверждён, репродьюсер-логику проследил).

**Дефект реален** — sign_op:1032 гейтит только `lj.seq == s.seq`, не мандат; judge_op персистит свою активацию (seal :978 после activate_pending :951 + classify :962). Смена мандата без движения seq (owner-tightening APPLY / pending, созревший в SIGN) подписывается под новой политикой по старому суждению. Та же семья, что F1, и **H-1-смежная** (суждение переживает смену политики).

**Q1 — rule1+rule2 ПОЛНЫ для текущего набора ops (проверил firsthand), НО рекомендую digest.**
Проверка полноты: `activate_pending` имеет РОВНО 3 сайта — status_op (:723, на `s.clone()`, НЕ персистится), judge_op (:951), sign_op (:1019). **HEADERS не активирует** ⇒ созревание case-2 реализуется в собственном activate_pending SIGN ⇒ rule 2 достижим. owner_pk отдельно от mandate.hash() (status_op) ⇒ сравнение мандата не ложно-режет на owner-ротации. Так что rule1+rule2 покрывают: owner-msg→rule1, height-активация→rule2, ротация→benign. Корректно.
**НО — это ВТОРОЙ finding в классе «суждение vs смена политики / authority-timing» (первый = H-1, тот же мой слепой угол).** Урок H-1: enumerate-the-cases дизайн пропускает случай. А `mandate.hash()` уже существует. Поэтому **рекомендую fail-safe-by-construction:**
- В `LastJudged` добавить `mandate_hash` = `s.mandate.hash()` на момент JUDGE (judge_op пишет рядом с psbt_hash/seq).
- В sign_op, ПОСЛЕ `activate_pending`, рефьюз если `s.mandate.hash() != lj.mandate_hash`.
Это ОДНА проверка, которая заменяет И rule 1 И rule 2, ловит ЛЮБУЮ смену мандата (owner-msg / height-активация / будущий op) by construction, не ложно-режет на ротации (owner_pk не в mandate.hash()) и на окне (window не в mandate.hash()). Это **меньше кода**, чем rule1+rule2 (KISS за него), и закрывает весь класс. Возражение «меняет формат envelope» — это внутреннее sealed-состояние (не wire), покрывается версией seal; для custody-кода в доказанно-слепом классе один внутренний field того стоит.
**Если оставляешь rule1+rule2 ради минимума** — тогда ТРЕБУЮ: (i) fuzz/dispatcher-модель ассертит универсальный инвариант «мандат SIGN == мандат референсного JUDGE» для ВСЕХ последовательностей (чтобы будущий op был пойман), (ii) injected-defect с mandate-сменой НЕ-owner/НЕ-SIGN op, (iii) rule-2 сравнивает mandate.hash() (owner_pk исключён — я проверил, что отдельно).

**Q2 — PSBT_PARSE приемлем** для обоих: ремедиация хоста одинаковая (пере-JUDGE под текущей политикой), утечки нет. Новый reason не нужен. (Если операторам полезно отличать «не судилось» от «политика сменилась» — отдельный reason приятен, но не требуется.)

**Q3 — СОГЛАСЕН: HEADERS НЕ чистит.** Если чистит — rule 2 становится недостижим (case-2 ловился бы clearing'ом), а недостижимый гейт = hollow (моя же дисциплина: REACHABILITY-GATE на decision-site). Твоя логика верна. (Если примешь digest — Q3 moot: digest достижим через case-2.)

**§5 F3 (median-time на deep candidate):** предложение «фраза в THREAT-MODEL.md, без кода» ПРИЕМЛЕМО УСЛОВНО: подтверди, что слабость медианы может только ОБЛЕГЧИТЬ FREEZE (tighten / fail-closed), НИКОГДА не облегчить unfreeze/relax. Freeze = безопасное направление (owner re-pin, фондов не теряет); на mainnet PoW реальна. Если же слабость может облегчить UNFREEZE или пропустить заголовок, снимающий freeze — нужен КОД, не фраза. Проверь направление и подтверди.

**§5 F2-сосед (owner-cli #51, Arm/Anchor биндит counts записи, не attested только что прочитанные):** **НЕ откладывай как «не finding аудита».** Это ровно класс owner-authority-binding, где декоррелированная линия поймала 2 High, которые я пропустил (H-1 + 12-02 TEE-04). Биндить MAX(record, attested) = fail-safe направление (закрывает окно между двумя чтениями владельца). Предварительно склоняюсь: **фиксить в #51, не откладывать** — но вынесу firsthand-рулинг при чтении #51 (override_check/seq_seen/ops_seen) в рамках per-PR IMPL-PASS. До моего чтения #51 — F2-соседа не закрывай «post-release».

Это разблокирует S1-код (рекомендация = digest; если rule1+rule2 — с 3 требованиями). Дальше беру per-PR IMPL-PASS: #52 (repro b6cf8d05) → #51 (incl F2-сосед) → #50 (после S1-head) → #53.
