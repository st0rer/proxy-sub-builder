# Качество источников и автоматическая отбраковка мусора

Цель: новые и старые фиды не должны заливать `all_links` мусором, а живые ноды —
теряться из-за эвристик. Источник правды по качеству — свежие результаты
проверки в `collector.db`, а не накопленный JSON-кэш.

## Как источник попадает в сбор

1. Статические списки — `SOURCES` в `scripts/scan_any.py`.
2. `scripts/discover_sources.py` ищет новые публичные GitHub/GitLab-фиды и пишет
   `$CACHE/discovered_sources.json` (не более 80 источников; `fail_count >= 2`
   и записи старше 30 дней удаляются).
3. `scan_any.dynamic_community_sources()` добавляет проверенные discovered-фиды и
   динамические списки сообщества в `scan_any.py collect`.
4. `collect` сохраняет `all_links.json`, `tier1_links.json` и
   `link_sources.json` (какая ссылка из какого источника).

## Как учитываются ошибки источников

В `collector.db` есть две таблицы ROI:

- `source_roi` — накопительная история (`tested`, `alive`, `verified`);
- `source_roi_recent` — свежее окно с полураспадом
  `SOURCE_RECENT_HALF_LIFE_H` (по умолчанию 24 ч).

Записи делает `record_source_outcomes()`:

- домашний `scan_any.py verify` — scope `home` (N100);
- мобильный `mobile_push.py` — scope `yota` (проверка идёт на Pi, но результат
  пишется в ту же БД на N100).

`get_ucb_source_weights()` считает UCB-приоритет и флаг `bloater`:
`tested_total >= 500` и доля `(verified*2 + alive*0.5) / tested_total < 1%`;
дополнительно источник с 150+ тестами и без verified/alive тоже bloater.

Мёртвые источники после 404/таймаутов попадают в карантин через
`mark_source_status()` / `is_dead_source()`; `collect()` их пропускает.

## Ограничения и доверие

- **Новый источник не доверенный.** Пока у него нет свежей статистики, он
  получает обычный cap `SCAN_BLOATER_CAP` (350 ссылок) или свой лимит из
  `BIG_SOURCE_CAPS`, а не безлимитное доверие.
- **`source_learned_good()`** разрешает источнику обойти общий cap только если
  в **свежем окне** `collector.db`:
  - `tested >= 30`,
  - `verified >= 3`,
  - `verified / tested >= 2%`,
  - источник не `bloater`.
- Устаревший `source_stats.json` используется только как fallback, если БД
  недоступна. Если БД знает источник с нулевым свежим `tested`, старый JSON
  доверия не даёт.
- Для каждого источника сохраняются редкие протоколы
  (`anytls`, `tuic`, `hy2`, `hysteria2`, `hysteria`) даже при обрезке cap.
- `pattn_all` (60 МБ фид) — показательный случай: старый `source_stats.json`
  показывал 137 verified / 598 tested, а свежее окно — 8.2 / 2555 (0.3%).
  Раньше из-за этого источник получал Tier1 и заливал ~153k из 181k ссылок;
  теперь он ограничен `BIG_SOURCE_CAPS["pattn_all"] = 12000`.

## Ложные отбраковки живых нод

- Чистые фильтры `parse → sanitize → is_useless_candidate → sing-box build`
  проверены на известных живых: 0 отбраковок.
- Дедуп склеивает только одинаковое подключение (протокол + сервер + порт +
  ключ + SNI/транспорт), а не разные живые ноды.
- Для Yota протокольный N100-предфильтр выключен по умолчанию
  (`N100_SB_PREFILTER=0`): домашняя сеть ложно резала 4/17 живых Yota-нод.
  Решение по кандидатам принимает Pi.
- Google-гейт принимает `gstatic`, `gemini=ok` или подтверждённый
  `yt_media_ok=True`; YouTube-гейт не считает отсутствующее поле
  `yt_media_ok` провалом; `strong_probe_ok` принимает `gstatic + yt_media_ok`.
- Проверка ложных отбраковок:

```bash
python3 scripts/audit_false_reject.py --network
```

## Сборка мусора и память

- `scripts/gc_engine.py` чистит scratch/clean/logs, удаляет старые
  `all_links.before-*.json` (> 2 дней), чистит SQLite с `VACUUM` после реальных
  удалений (`cache_db.compact()`), не трогает geo-базы.
- Масштабные тесты: `python3 scripts/scale_bench.py --n 200000 --gc-n 200000`.
- Лимиты systemd: `subs-refresh` MemoryHigh 1.5G / MemoryMax 2G;
  `subs-yota` MemoryHigh 800M / MemoryMax 1G; `discover-sources` MemoryMax 512M.
  Фактические пики: collect ~1.1 ГБ, mobile_push pick ~400 МБ, gc_engine ~200 МБ.

## Проверка

```bash
python3 tests/run_all.py
python3 scripts/audit_false_reject.py --network
```
