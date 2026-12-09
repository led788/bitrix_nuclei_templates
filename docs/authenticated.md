# Проверки, требующие авторизации

Часть уязвимостей Bitrix нельзя подтвердить снаружи без сессии. Это не
означает, что их нужно игнорировать: для них есть локальная или
авторизованная проверка.

## 1. LFI в landing / iblock (2025–2026)

Затронуты:

- `landing` до 25.1100.100 — LFI при редактировании лендинга (BDU:2026-05965,
  CVSS 9.8);
- `iblock` до 24.300.100 — LFI/чтение файлов при изменении свойств и импорте
  XML (BDU:2025-08664/08665/08666).

Проверка версии на сервере:

```bash
grep -R "VERSION" bitrix/modules/landing/install/version.php
grep -R "VERSION" bitrix/modules/iblock/install/version.php
```

Если версия ниже исправленной — обновите модуль через Marketplace. Внешний
шаблон `bitrix-landing-rce` проверяет только старые сборки landing по хэшу
публичного CSS и не покрывает версии 23.850.0–25.1100.100.

## 2. IDOR настроек почты (BDU:2026-04276)

Проверяется внешне шаблоном `bitrix-mail-settings-idor`:

```bash
nuclei -u https://site.tld -t templates/bitrix/vuln/bitrix-mail-settings-idor.yaml
```

Если endpoint возвращает `401 invalid_authentication` — внешняя проверка
чистая, но авторизованный вариант всё равно нужно проверять с сессией
пользователя, у которого есть доступ к настройкам почты. Обновление:
`main` 26.150.100+.

## 3. Translate RCE (CVE-2025-67886 / CVE-2025-67887)

Требуются права `SOURCE` и `WRITE` на модуль Translate. Внешне можно проверить
только наличие модуля и доступность endpoint:

```bash
curl -i 'https://site.tld/bitrix/services/main/ajax.php?action=translate.asset.grabber.extract'
```

Признаки компрометации:

- PHP-файлы в `/upload/tmp/BXTEMP-*/translate/`;
- обращения к `translate.asset.grabber.upload`, `.extract`, `.apply`.

Локальная проверка версии:

```bash
grep -R "VERSION" bitrix/modules/translate/install/version.php
```

## 4. Aspro: авторизованный и локальный аудит

Внешний шаблон `bitrix-aspro-unserialize-endpoints` подтверждает, что
AJAX-скрипты корзины живы, но не доказывает, что в них остался небезопасный
`unserialize()`. Для точной проверки:

```bash
grep -R "unserialize" ajax include form bitrix/components/aspro bitrix/modules/aspro.*
```

Ищите вызовы без второго аргумента:

```php
unserialize($_REQUEST['PARAMS']); // плохо
unserialize($_REQUEST['PARAMS'], ['allowed_classes' => false]); // хорошо
```

Штатные обёртки `Solution::unserialize()` и `CMax::unserialize()` уже содержат
исправление.

## 5. eSolutions / KDA / Mayak: проверка патча

Если обновление невозможно, в начало уязвимых файлов добавляют guard:

```php
<? if (isset($_REQUEST['path']) && strlen($_REQUEST['path']) > 0) {
    header(($_SERVER['SERVER_PROTOCOL'] ?? 'HTTP/1.1') . ' 403 Forbidden');
    die();
} ?>
```

Проверьте, что guard есть во всех файлах из
`bitrix-esol-kda-cron-endpoint-exposure`. Также проверьте, что файлы не
доступны напрямую через `/bitrix/modules/*/admin/`.

## 6. Сканирование с сессией

Nuclei позволяет передать cookie:

```bash
nuclei -u https://site.tld \
  -t templates/bitrix \
  -H "Cookie: BITRIX_SM_UIDL=<login>; BITRIX_SM_UIDH=<hash>; PHPSESSID=<sid>"
```

Но текущие шаблоны репозитория спроектированы как безопасные внешние проверки.
Для авторизованных сценариев лучше использовать отдельный профиль шаблонов
(например, из официального `nuclei-templates`) и не смешивать его с этим
набором.

## 7. Локальный чек-лист после обновления

1. `Marketplace → Установленные решения` — версии Aspro, Sotbit, esol, kda,
   Acrit, INTEC, iSpring, JCode, KOMTET.
2. `Настройки → Инструменты → Командная PHP-строка` — проверить, что доступ
   только у администраторов.
3. `Настройки → Проактивная защита` — включить WAF и контроль целостности.
4. Поиск троянов (`bitrix.xscan`) и проверка `/upload/tmp/`.
5. Проверить, что `bitrixsetup.php`, `restore.php`, `fixit.php`, `patch.php`,
   `tmp_patcher911.php` удалены из корня.
