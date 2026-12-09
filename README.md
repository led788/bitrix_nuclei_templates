# Bitrix Nuclei Templates

Единый набор Nuclei-шаблонов для проверки безопасности сайтов на **1С-Битрикс**
и **Битрикс24**, включая популярные сторонние решения: **Aspro**, **eSolutions /
KDA / Mayak**, **Sotbit**, **Acrit**, **INTEC**, **iSpring**, **JCode**,
**KOMTET**.

Репозиторий собран из трёх источников, очищен от дублей и дополнен
актуальными проверками 2025–2026 годов:

- [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
- [cleverg0d/bitrix-nuclei-templates](https://github.com/cleverg0d/bitrix-nuclei-templates)
- [emadshanab/nuclei-bitrix-templates](https://github.com/emadshanab/nuclei-bitrix-templates)

## Что внутри

- **52 шаблона**: 31 безопасная внешняя проверка и 21 intrusive-шаблон в
  `templates/intrusive/`.
- **Детект**: Bitrix, Bitrix24, Aspro, сторонние модули, панель входа, FPD.
- **Экспозиции**: `bitrixsetup.php`, `restore.php`, `.settings.php`/`dbconn.php`
  бэкапы, `updater.log`, бэкап-архивы, листинги `upload/tmp`, `.env`, `.git`,
  `php_command_line.php`, `phpinfo`.
- **Актуальные уязвимости**:
  - BDU:2026-04276 — IDOR настроек почты (`bitrix-mail-settings-idor`);
  - BDU:2023-05857 — известные уязвимые сборки landing (`bitrix-landing-rce`);
  - BDU:2025-02725 — Aspro unserialize (`bitrix-aspro-unserialize-endpoints`);
  - BDU:2025-03006 — eSolutions/KDA/Mayak RCE через cron-скрипты;
  - CVE-2023-1719 — Bitrix24 XSS;
  - CVE-2022-27228 — vote RCE (intrusive, по умолчанию не запускается).
- **Сторонние модули**: открытые cron-эндпоинты импорта/экспорта, забытые
  патчеры `fixit.php` / `patch.php` / `tmp_patcher911.php`, IOC после
  эксплуатации Aspro.
- **Обновление**: `scripts/update.sh` тянет upstream-репозитории, считает diff,
  обновляет реестр уязвимостей и пересобирает coverage-отчёт.

## Быстрый старт

```bash
git clone <repo-url> bitrix-nuclei-templates
cd bitrix-nuclei-templates

# Проверить все шаблоны
nuclei -validate -t templates

# Безопасный внешний скан (без intrusive)
nuclei -u https://site.tld -t templates -etags intrusive \
  -severity critical,high,medium -stats

# Или через make
make scan TARGET=https://site.tld
```

### Если нужен только приоритет

```bash
# 10 самых опасных проверок: только critical, без intrusive
make scan-urgent TARGET=https://site.tld

# critical + high: 21 проверка, без intrusive
make scan-critical TARGET=https://site.tld
```

В `scan-urgent` входят: установщик, restore, PHP command line, `.settings.php`/
`dbconn.php`, бэкап-архивы, eSolutions/KDA cron, Aspro IOC/landing RCE,
CVE-2023-1719. В `scan-critical` дополнительно: IDOR почтовых настроек,
Aspro endpoint'ы и патчер, env/git/phpinfo/updater.log/листинги, патчер Sotbit,
`bitrix24-installer`.

Для сканирования нужен только [Nuclei](https://github.com/projectdiscovery/nuclei)
v3.x. Python-зависимости нужны только для обновления и тестов:

```bash
python3 -m pip install -r requirements.txt
```

## Структура

```
templates/
  bitrix/
    detect/          # детект CMS, панели, Aspro, сторонних модулей
    exposure/        # утечки конфигов, бэкапы, логи, установщики
    vuln/            # CVE/BDU и поведенческие проверки
    modules/
      aspro/         # Aspro: endpoint'ы, патчер, IOC
      importers/     # eSolutions / KDA / Mayak
      sotbit/        # Sotbit
  intrusive/         # exploit-подобные шаблоны, только с разрешения
archive/upstream/    # исходные шаблоны трёх репозиториев (54 YAML)
scripts/             # обновление, дедупликация, advisory pipeline
data/advisories.json # 36 записей по ядру + 44 по сторонним модулям
docs/
  modules.md         # карта популярных уязвимых модулей и версий
  coverage.md        # соответствие бюллетеней и шаблонов
  duplicates.md      # что и почему было объединено
  updating.md        # как обновлять репозиторий
  authenticated.md   # проверки, требующие авторизации
  templates.md       # полный список шаблонов (генерируется)
profiles/            # bitrix-critical.yml, bitrix-critical-only.yml
tests/               # mock-сервер и smoke-тесты матчеров
```

## Безопасные и intrusive-шаблоны

По умолчанию используйте:

```bash
nuclei -u https://site.tld -t templates -etags intrusive
```

`templates/intrusive/` содержит шаблоны, которые:

- отправляют POST с exploit-подобными payload'ами;
- загружают файлы (в том числе тестовые/webshell-подобные);
- читают `/etc/passwd` или делают SSRF;
- используют time-based SQLi.

Они сохранены для полноты, но **не должны запускаться без письменного
разрешения** на тестирование. `make scan` их исключает.

## Дедупликация

Один смысловой чек = один канонический шаблон. Исходные файлы не удалены —
они лежат в `archive/upstream/`. Например:

- 4 варианта `INFO-bitrix-info-disclosure-*` заменены на
  `bitrix-settings-exposure` и `bitrix-dbconn-exposure`;
- `bitrix-logs-precise` и `bitrix-updater-log-disclosure` — на
  `bitrix-updater-log-exposure`;
- `bak.yaml` и `env.yaml` — на `bitrix-settings-exposure` и
  `bitrix-env-exposure`;
- два `CVE-2023-1719`, два `bitrix-panel`, два `bitrix24-installer` — оставлено
  по одному.

Полная таблица: [docs/duplicates.md](docs/duplicates.md).
Автопроверка:

```bash
python3 scripts/dedupe.py
# отчёт: reports/duplicates.md
```

## Обновление

```bash
./scripts/update.sh          # только отчёт, templates/ не меняется
./scripts/update.sh --apply  # импортировать новые не-дубли
make advisories              # обновить data/advisories.json и coverage
```

`update.sh`:

1. клонирует/обновляет upstream-репозитории в `.cache/upstream`;
2. сравнивает ID и SHA-256 с `sources.lock.json`;
3. пишет `reports/upstream-diff.md`;
4. обновляет реестр 1С-Битрикс и `docs/coverage.md`;
5. запускает `scripts/dedupe.py` и `nuclei -validate`.

Пропуски и канонические замены настраиваются в `update-policy.yaml`.
Подробнее: [docs/updating.md](docs/updating.md).

## Проверка качества

```bash
nuclei -validate -t templates   # все 52 шаблона валидны
python3 scripts/dedupe.py       # 0 duplicate IDs, 0 policy errors
python3 tests/test_templates.py # 28 smoke-тестов positive/negative
```

Smoke-тесты поднимают локальный mock-сервер и проверяют, что каждый ключевой
шаблон срабатывает на положительном ответе и не срабатывает на отрицательном.

## Актуальные приоритеты для Bitrix-сайта

1. **Ядро Bitrix**: `main`, `landing`, `iblock`, `fileman`, `vote`, `translate`.
2. **Aspro**: старые Max/Next/Market/Optimus и перенесённые шаблоны.
3. **Импорт/экспорт**: eSolutions, KDA, Mayak — открытые cron-скрипты.
4. **Sotbit**: parse/regions/reviews/origami и забытый `patch.php`.
5. **Acrit, INTEC, iSpring, JCode, KOMTET**: проверить версии в Marketplace.
6. **Экспозиции**: установщик, restore, бэкапы, `.settings.php`, `updater.log`.

Полный список шаблонов: [docs/templates.md](docs/templates.md).
Подробный разбор с версиями: [docs/modules.md](docs/modules.md).
Соответствие бюллетеней и шаблонов: [docs/coverage.md](docs/coverage.md).

## Ограничения

- Версия ядра и сторонних модулей снаружи обычно не определяется. Шаблоны
  находят поверхность атаки, а не подтверждают версию.
- Уязвимости, требующие авторизации (LFI в `iblock`/`landing`, Translate RCE),
  не проверяются внешними шаблонами. См. [docs/authenticated.md](docs/authenticated.md).
- Наличие модуля не равно уязвимости. Детект модуля — это инвентаризация.
- Шаблоны не заменяют ручной аудит и обновление CMS.

## Правовое предупреждение

Используйте только на системах, которыми владеете или на тестирование которых
у вас есть **письменное разрешение**. Intrusive-шаблоны могут изменять файлы и
нарушать работу сайта. Авторы не несут ответственности за неправомерное
использование.

## Лицензии и атрибуция

Курируемые шаблоны и скрипты — MIT. Исходные шаблоны принадлежат их авторам и
распространяются под лицензиями исходных репозиториев; см. `NOTICE.md` и
`archive/upstream/`.
