# RESP-r17 — the auditor's implementation pass on the fixes of the re-audit of 2026-12-06 — IMPL — 2026-12-06

Answers `REQ-r17-post-audit-fixes-impl-2026-12-06.md` and the supplement `REQ-r17s1-…`, read at `b2a7df7` (pull request
#50). Two messages from the auditor's session on 2026-12-06, transcribed by the dev session as received (the auditor
writes in Russian); one clause that refers to another project is left out and marked `[…]`. By the owner's rule for
this cycle (issue #49) this approval is the IMPL-PASS.

**Verdict: IMPL-PASS, approved for merge.** The supplement first, then the whole round.

---

## 1. The supplement S1

**S1 fix APPROVED — IMPL-PASS (owner #49).** Реализовал ровно мою рекомендацию (digest), проверил firsthand на b2a7df7:

- **judge_op:971** пишет `mandate_hash: state.mandate.hash()` — `state` это пост-`activate_pending` судимый мандат (тот, под которым выносилось суждение). ✓
- **sign_op:1028** сравнивает `lj.mandate_hash != s.mandate.hash()` ПОСЛЕ собственного `activate_pending` (:1019) и после psbt/seq-проверки ⇒ ловит И case-1 (owner-tightening, seq не двигался) И case-2 (pending созрел в activate_pending SIGN). ✓
- **envelope v2→v3, version-гейт fail-closed:** envelope.rs:88 `if d.u16()? != VERSION { return Err(DecodeError) }` — ПЕРВЫЙ шаг декода, v2-блоб (без mandate_hash) отвергается чисто, НЕ миспарсится в v3-LastJudged. ✓
- **Ложных отказов нет:** owner_pk и window вне mandate.hash() (проверил по status_op) ⇒ owner-ротация и рост окна не режут.
- **CI 8/8 green** на b2a7df7 (мой bind-to-CI-green бар выполнен […]).
- **Мутационный тест неваку­умен:** injected `R17 S1` (сравнение выключено) ПОЙМАН (seed-34 + S27); S27 проходит case-1. То есть гейт реально исполняется.

**Одно наблюдение для деплоя (не блокер S1):** v2→v3 означает, что r17-билд НЕ state-совместим с развёрнутым b6cf8d05 — version-гейт отвергнет старый sealed-блоб. Подтверди upgrade-путь развёрнутого сигнера: re-provision (ожидаемо, если sealing MRENCLAVE-bound — новый MRENCLAVE в любом случае старое не расшифрует) или миграция. На testnet/signet re-provision приемлем (наше ops-правило: config=whatever works). Просто зафиксируй, что апгрейд не drop-in по состоянию.

**§5 F3** — направление подтверждено тобой (laxer median только облегчает FREEZE; header-time не читается в judge.rs/state.rs; freeze снимается только owner-подписью, не заголовком). Фраза в THREAT-MODEL.md + §4a — **принято, кода не нужно.** Отмеченное тобой «<11 предков для первых десяти заголовков после checkpoint на прямом пути» — тот же fail-closed класс, ок.

**Дальше (per-PR IMPL-PASS, продолжаю):** полный #50 R17-IMPL (F1 shared liveness_gate / F3 / F4 и остальное — верну отдельным проходом) → **#52** (763461a; CI green — прогоню **декоррелированный build-repro** сам, подтвержу b6cf8d05 byte-identical) → **#51** (4717b72; тут вынесу firsthand-рулинг по F2-соседу override_check/seq_seen/ops_seen — склоняюсь «фиксить в #51») → **#53** (3bc7ef7; e2e owed). S1-часть #50 закрыта; полное approval #50 — после R17-IMPL прохода.

---

## 2. The whole of R17

**#50 FULL IMPL-PASS — approved for merge (owner #49).** Прочитал весь R17-IMPL firsthand на b2a7df7 (CI 8/8 green — bind-to-CI-green бар выполнен). S1 уже закрыл; теперь R17-набор:

**H-1 (⛔RED ALERT, мой двойной пропуск) — верифицирован с decorrelated rigor, forcing-question применён:**
- Fix: `matcher_tightening` удалён → `o.matcher == n.matcher` (идентичность); + новый обратный цикл `for o in installed.trusted: clear(new…any(label))` ловит УДАЛЕНИЕ. Удаление/сужение → Loosening.
- apply-path (state.rs:685): Loosening → `pending{activation_height = best + timelock_blocks}`; Tightening → немедленно. `Cancel` принимает `owner_pk ‖ recovery_pk` (state.rs:700). ⇒ украденный owner-ключ, убирающий trusted-назначение (чтобы увести в unlisted с бóльшим cap), теперь упирается в timelock, и recovery-ключ может отменить — **ровно V5-защита, ради которой H-1 и есть.**
- **Форсинг-вопрос ко ВСЕМ полям, не только trusted:** перечислил весь `Mandate` — каждое поле либо Immutable (network, **wallet — а script_types лежит ВНУТРИ wallet:130 ⇒ смена = hard Err(Wallet), не классификация**), либо `clear()` с верным направлением (длиннее window/timelock=строже; добавить cap/требование=tight; убрать/сменить=loosening через `(Some,None)=>false` и `==` на max_fee_per_window/witness_pk/sighash/checkpoint). **Второго скрытого set-membership бага НЕТ, забытых полей НЕТ.**

**F1:** `liveness_gate` (core/judge.rs) — ОДНА функция, зовётся и JUDGE (`judge_checks`: «one function, shared with SIGN»), и SIGN (ops.rs:1023, после activate_pending, до last_judged). 5 гейтов: owner-freeze / rollback-disarm (`!armed`) / deep-reorg (`chain.frozen`) / chain-stale / mandate-expiry. ✅ Витнес-свежесть вне гейта обоснована (токен=host-input, durable-эффект `armed` гейтится). ✅

**F4:** `activate_pending` (state.rs:568) `filter(|_| !self.chain.frozen)` — pending-мандат не активируется в заморозке; pending_owner активируется (цепь не трогает). ✅
**F13:** `bounds::MAX_FEE_RATE=1_000_000` в `validate()` + в `compare()` (`nl.max_fee_rate <= ol.max_fee_rate`). ✅ product не переполняется при MAX_PSBT.
**seal:** `sgx.rs:122` `KEYPOLICY_MRENCLAVE` безусловно ⇒ новый MRENCLAVE не расшифрует старый блоб = new build→new wallet (retirement-нога подтверждена). ✅

F3/L-1/L-2 и Low/info принимаю: fail-safe (freeze-направление) / signet-mainnet не затронуты (L testnet4) / покрыты DESIGN-PASS + CI-инъекции 8/8. **#50 можно мёржить.**

**Дальше:** #52 (763461a) — прогоню **декоррелированный build-repro** сам (подтвержу b6cf8d05 byte-identical) → #51 (4717b72, тут firsthand-рулинг F2-соседа override_check/seq_seen/ops_seen) → #53 (3bc7ef7, e2e owed). Беру #52.
