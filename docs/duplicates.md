# Дедупликация: что было объединено и почему

Исходные репозитории сохранены в `archive/upstream/` как есть (54 YAML-файла):

- `projectdiscovery` — 9 Bitrix-шаблонов из официального `nuclei-templates`;
- `cleverg0d` — 34 шаблона;
- `emadshanab` — 11 шаблонов.

Активный набор — `templates/` (52 шаблона: 31 безопасная проверка и 21
intrusive-шаблон в `templates/intrusive/`). Один смысловой чек = один
канонический шаблон.

## Совпадающие ID

| ID | Где встречался | Решение |
|---|---|---|
| `CVE-2023-1719` | projectdiscovery, emadshanab | оставлен официальный PD-шаблон |
| `bitrix-login` | projectdiscovery, emadshanab (`bitrix-panel`) | оставлен PD-шаблон |
| `bitrix24-installer` | projectdiscovery, emadshanab | оставлен PD-шаблон |
| `bitrix-open-redirect` | cleverg0d, emadshanab (`bitrix-open-redirect6`), PD (`CVE-2008-2052`) | оставлен один общий `bitrix-open-redirect`; CVE-2008-2052 — в архиве |
| `bitrix-log-file-disclosure` | projectdiscovery, cleverg0d (`bitrix-logs-precise`, `bitrix-updater-log-disclosure`) | заменён на `bitrix-updater-log-exposure` |
| `bitrix-info-disclosure*` | cleverg0d: 4 варианта | заменены на `bitrix-settings-exposure` и `bitrix-dbconn-exposure` |
| `bitrix-composite-data` | cleverg0d: 2 варианта + версия 2025 | заменены на `bitrix-composite-data-exposure` |
| `bitrix-show-include-exec-time` | cleverg0d: 2 варианта | заменён на `bitrix-show-include-exec-time-exposure` |
| `.env` / `.settings.php.bak` | emadshanab `env.yaml`, `bak.yaml`; cleverg0d `extras-checks` | заменены на `bitrix-env-exposure` и `bitrix-settings-exposure` |
| `bitrix-panel` / `bitrix-login` | emadshanab, PD | один `bitrix-login` |

## Смысловые дубли без совпадения ID

| Что дублировалось | Канонический шаблон |
|---|---|
| 4 варианта `INFO-bitrix-info-disclosure-*`, `INFO-bitrix-misc-paths` | `bitrix-settings-exposure`, `bitrix-dbconn-exposure`, `bitrix-updater-log-exposure` |
| `INFO-bitrix-logs-precise`, `INFO-bitrix-updater-log-disclosure` | `bitrix-updater-log-exposure` |
| `INFO-bitrix-common-checks`, `INFO-bitrix-extras-checks` (status-only) | заменены на проверки с content-матчерами |
| `INFO-bitrix-composite-data`, `INFO-2025-06612-bitrix-composite-data` | `bitrix-composite-data-exposure` |
| `INFO-2025-06614-bitrix-show-include-exec-time` | `bitrix-show-include-exec-time-exposure` |
| `bak.yaml`, `env.yaml` (только status 200) | `bitrix-settings-exposure`, `bitrix-env-exposure` |
| `bitrix-open-redirect-6`, `REDIRECT-bitrix-open-redirect` | `bitrix-open-redirect` |
| `bitrix-landing-rce` (emadshanab) | `bitrix-landing-rce` (переписан: severity, BDU, только уязвимые версии) |
| `bitrix-panel` (emadshanab) | `bitrix-login` (PD) |

## Что вынесено в `templates/intrusive/`

Шаблоны, которые отправляют exploit-подобные POST-запросы, загружают файлы,
читают `/etc/passwd`, делают time-based SQLi или SSRF, не должны попадать в
обычный скан. Они сохранены, помечены тегом `intrusive` и исключены из
`make scan`:

- `CVE-2022-27228`, `CVE-2020-13483`;
- `MULTI-bitrix-ultimate-checks` (в оригинале писал `shell.php` в `/upload/`);
- `UPLOAD-*`, `RCE-*`, `SQLI-*`, `DESER-*`, `XXE-*`, `CSRF-*`, `SSRF-*`,
  `LFI-bitrix-path-traversal`, `XSS-bitrix-map-google-xss`,
  `bitrix_content_spoofing_*`, `bitrix_recalc_xss_galleries`.

Перед запуском intrusive-шаблонов нужно отдельное письменное разрешение на
тестирование. По умолчанию используйте `make scan` — он их не запускает.

## Автоматическая проверка

```bash
python3 scripts/dedupe.py
```

Скрипт ищет:

- одинаковые `id`;
- одинаковые наборы путей у разных ID;
- отсутствие `info.name` / `info.severity`;
- POST/PUT/DELETE в безопасной части (ошибка, если файл не в `templates/intrusive`).

Текущий отчёт: `reports/duplicates.md`.
