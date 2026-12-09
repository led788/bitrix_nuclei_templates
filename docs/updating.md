# Как обновлять репозиторий

Обновление разделено на две независимые части:

1. **Шаблоны** — `scripts/sync_upstreams.py` тянет исходные репозитории,
   сравнивает ID и SHA-256 файлов с `sources.lock.json` и формирует отчёт
   `reports/upstream-diff.md`.
2. **Данные об уязвимостях** — `scripts/update_advisories.py` обновляет
   `data/advisories.json` из реестров 1С-Битрикс и пересобирает
   `docs/coverage.md`.

## Еженедельный сценарий

```bash
# 1. Обновить кэш источников и посмотреть, что изменилось
./scripts/update.sh

# 2. Посмотреть отчёт
less reports/upstream-diff.md

# 3. Если появился новый полезный шаблон — импортировать его
./scripts/update.sh --apply

# 4. Проверить, что ничего не сломалось
make test
make validate
```

`update.sh` без `--apply` **ничего не меняет** в `templates/`: он только
обновляет `.cache/upstream`, `sources.lock.json` и отчёты. Это сделано
специально, потому что upstream-шаблоны часто содержат статус-онли проверки,
дубли и потенциально опасные POST-запросы.

## Что делает `--apply`

- импортирует **новые** шаблоны, которых ещё нет в `templates/`;
- пропускает ID из `update-policy.yaml` (`ignore_ids`);
- пропускает ID, которые уже есть в активном наборе;
- складывает импорт в `templates/upstream/<source>/`;
- **не перезаписывает** курируемые шаблоны в `templates/bitrix/`;
- с `--update-existing` обновляет уже импортированные файлы в
  `templates/upstream/<source>/`;
- запускает `nuclei -validate -t templates`.

После импорта шаблон нужно вручную проверить:

- нет ли POST/PUT/DELETE и загрузки файлов;
- есть ли content-матчеры, а не только `status == 200`;
- нет ли дубля с существующим шаблоном (`scripts/dedupe.py`);
- корректны ли `info.reference`, `classification`, `tags`.

## Политика пропусков

`update-policy.yaml` содержит:

- `ignore_ids` — ID, которые не нужно импортировать автоматически;
- `canonical` — соответствие «старый ID → курируемый шаблон».

Если новый upstream-шаблон является дублем, добавьте его ID в `ignore_ids` и
запустите `scripts/dedupe.py`.

## Данные об уязвимостях

`scripts/update_advisories.py` забирает:

- `https://www.1c-bitrix.ru/vul/` — 36 записей по ядру и встроенным модулям;
- `https://www.1c-bitrix.ru/vul_dev/` — 44 записи по сторонним модулям.

Он сохраняет `data/advisories.json` и пересобирает `docs/coverage.md`.
Новые записи печатаются в консоль и попадают в diff. Если у новой записи
появился внешний шаблон — добавьте соответствие в `CORE_COVERAGE` или
`THIRDPARTY_COVERAGE` внутри скрипта.

## GitHub Actions

- `.github/workflows/validate.yml` — на каждый push/PR: установка nuclei,
  `nuclei -validate`, `scripts/dedupe.py`, smoke-тесты.
- `.github/workflows/update.yml` — раз в неделю: `./scripts/update.sh`,
  обновление данных, создание PR с изменениями.

## Ручное обновление одного источника

```bash
git clone --depth 1 https://github.com/cleverg0d/bitrix-nuclei-templates .cache/upstream/cleverg0d
python3 scripts/sync_upstreams.py --apply
```

Или просто положите новый YAML в `templates/upstream/<source>/`, проверьте
матчеры и запустите `make validate && make test`.
