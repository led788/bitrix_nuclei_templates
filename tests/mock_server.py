#!/usr/bin/env python3
"""Small fixture server for smoke-testing the curated templates.

Usage:
    python3 tests/mock_server.py --port 18080 --mode positive
    python3 tests/mock_server.py --port 18081 --mode negative
"""
import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ASPRO_HTML = """<!doctype html>
<html><head><title>Shop</title></head>
<body>
<link rel="stylesheet" href="/bitrix/templates/aspro_next/styles.css">
<script>var bitrix_sessid = 'abc';</script>
<a href="/bitrix/components/sotbit/parser/form/">parser</a>
<a href="/bitrix/modules/esol.importxml/admin/">import</a>
</body></html>"""

LOGIN_HTML = """<!doctype html>
<html><head><script src="/bitrix/js/main/core/core.js"></script></head>
<body><form name="form_auth" method="post">
<input type="hidden" name="AUTH_FORM" value="Y">
<input name="USER_LOGIN"><input type="password" name="USER_PASSWORD">
<input name="sessid" value="bitrix_sessid">
<script>var phpinfo_marker = 'phpinfo';</script>
</form></body></html>"""

GENERIC_HTML = "<!doctype html><html><body><h1>Welcome</h1></body></html>"

POSITIVE = {
    "/": (200, "text/html", ASPRO_HTML),
    "/bitrix/admin/": (200, "text/html", LOGIN_HTML),
    "/.git/HEAD": (200, "text/plain", "ref: refs/heads/main\n"),
    "/.git/config": (
        200,
        "text/plain",
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n",
    ),
    "/bitrix/.settings.php.bak": (
        200,
        "text/plain",
        "<?php return array('connections'=>array('value'=>array('host'=>'db','database'=>'bitrix')));",
    ),
    "/bitrix/php_interface/dbconn.php.bak": (
        200,
        "text/plain",
        '<?php $DBHost = "db"; $DBLogin = "bitrix"; $DBPassword = "secret";',
    ),
    "/bitrix/modules/updater.log": (
        200,
        "text/plain",
        "LICENSE_KEY=TEST\nCUpdateClient::AddMessage2Log\nUPD_SUCCESS\n",
    ),
    "/bitrixsetup.php": (200, "text/html", "<h1>Start installation</h1>"),
    "/restore.php": (200, "text/html", "<h1>Database restore</h1>"),
    "/bitrix/admin/php_command_line.php": (
        200,
        "text/html",
        '<form><textarea name="query" id="php_cmd_input"></textarea>'
        '<input id="php_cmd_button" value="PHP-строка"></form>',
    ),
    "/bitrix/admin/phpinfo.php": (
        200,
        "text/html",
        "<h1>PHP Version 8.2</h1><p>PHP License</p>",
    ),
    "/upload/": (
        200,
        "text/html",
        "<h1>Index of /upload</h1><a>Parent Directory</a><a>backup.tar.gz</a>",
    ),
    "/bitrix/backup/dump.sql": (200, "application/sql", "INSERT INTO `b_option` VALUES (1);\n" * 100),
    "/.env": (200, "text/plain", "BITRIX_DB_HOST=db\nBITRIX_DB_PASSWORD=secret\n"),
    "/bitrix/license_key.php.bak": (200, "text/plain", '<? $LICENSE_KEY = "TEST-KEY"; ?>'),
    "/bitrix/services/main/ajax.php": (
        200,
        "application/json",
        json.dumps(
            {
                "status": "success",
                "data": {
                    "server": "smtp.example.com",
                    "port": 587,
                    "protocol": "smtp",
                    "login": "shop",
                    "email": "shop@example.com",
                    "name": "Shop",
                },
            }
        ),
    ),
    "/bitrix/components/bitrix/main.mail.confirm/ajax.php": (
        200,
        "application/json",
        json.dumps(
            {
                "result": "ok",
                "server": "smtp.example.com",
                "port": 587,
                "email": "shop@example.com",
            }
        ),
    ),
    "/ajax/show_basket_fly.php": (
        200,
        "text/html",
        '<div id="basket_preload"><input name="total_price" value="0"></div>',
    ),
    "/fixit.php": (
        200,
        "text/html",
        "<h1>Обновление безопасности</h1><p>Проверено файлов: 10</p>"
        "<p>Потенциально небезопасных файлов: 1</p><p>aspro_fixit</p>",
    ),
    "/ajax/js_error.txt": (
        200,
        "text/plain",
        "file_put_contents('js_error.php', base64_decode($_POST['x']));",
    ),
    "/bitrix/modules/esol.importxml/admin/import_xml_cron_settings.php": (
        200,
        "text/html",
        "<html><h1>Настройки cron</h1><form>import settings profile export</form>"
        "<p>" + ("module settings " * 30) + "</p></html>",
    ),
    "/patch.php": (
        200,
        "text/html",
        "<h1>Sotbit patch</h1><p>unserialize</p><button>Сканировать</button>",
    ),
    "/bitrix/tools/show_include_exec_time.php": (
        200,
        "text/plain",
        "Include Time: 0.01\nexecution time: 0.02",
    ),
    "/bitrix/tools/composite_data.php": (
        200,
        "text/plain",
        "templateCachedData real_frame",
    ),
    "/bitrix/redirect.php": (302, "text/html", ""),
    "/bitrix/admin/restore_export.php": (
        200,
        "text/html",
        "Fatal error: Uncaught Error in /var/www/bitrix/modules/main/tools.php",
    ),
    "/tmp_patcher911.php": (
        200,
        "text/html",
        "<h1>patcher</h1><p>unserialize</p><button>Сканировать</button>",
    ),
    "/bitrix/components/bitrix/landing.sites/templates/.default/style.css": (
        200,
        "text/css",
        ".landing-block { display: block; }\n" * 20,
    ),
    "/bitrix/images/translate/translate.gif": (200, "image/gif", "GIF89a"),
    "/bitrix/images/vote/vote.gif": (200, "image/gif", "GIF89a"),
    "/bitrix/images/mail/mail.gif": (200, "image/gif", "GIF89a"),
    "/bitrix/images/sale/sale.gif": (200, "image/gif", "GIF89a"),
}

NEGATIVE = {
    "/": (200, "text/html", GENERIC_HTML),
    "/bitrix/admin/": (404, "text/html", GENERIC_HTML),
    "/bitrix/admin/index.php": (404, "text/html", GENERIC_HTML),
    "/.git/HEAD": (404, "text/html", GENERIC_HTML),
    "/.git/config": (404, "text/html", GENERIC_HTML),
    "/bitrix/.settings.php.bak": (200, "text/html", ""),
    "/bitrix/php_interface/dbconn.php.bak": (200, "text/html", ""),
    "/bitrix/modules/updater.log": (404, "text/html", GENERIC_HTML),
    "/bitrixsetup.php": (200, "text/html", LOGIN_HTML),
    "/restore.php": (200, "text/html", LOGIN_HTML),
    "/bitrix/admin/php_command_line.php": (200, "text/html", LOGIN_HTML),
    "/bitrix/admin/phpinfo.php": (200, "text/html", LOGIN_HTML),
    "/upload/": (403, "text/html", "Forbidden"),
    "/bitrix/backup/dump.sql": (404, "text/html", GENERIC_HTML),
    "/.env": (404, "text/html", GENERIC_HTML),
    "/bitrix/license_key.php.bak": (404, "text/html", GENERIC_HTML),
    "/bitrix/services/main/ajax.php": (
        401,
        "application/json",
        '{"status":"error","data":null,"errors":[{"code":"invalid_authentication"}]}',
    ),
    "/bitrix/components/bitrix/main.mail.confirm/ajax.php": (
        200,
        "application/javascript",
        '{"result":"error","error":"Ошибка авторизации"}',
    ),
    "/ajax/show_basket_fly.php": (200, "text/html", ""),
    "/fixit.php": (404, "text/html", GENERIC_HTML),
    "/ajax/js_error.txt": (404, "text/html", GENERIC_HTML),
    "/bitrix/modules/esol.importxml/admin/import_xml_cron_settings.php": (
        403,
        "text/html",
        "Access denied",
    ),
    "/patch.php": (404, "text/html", GENERIC_HTML),
    "/bitrix/tools/show_include_exec_time.php": (404, "text/html", GENERIC_HTML),
    "/bitrix/tools/composite_data.php": (404, "text/html", GENERIC_HTML),
    "/bitrix/redirect.php": (302, "text/html", ""),
}


class Handler(BaseHTTPRequestHandler):
    mode = "positive"

    def _lookup(self):
        parsed = urlparse(self.path)
        table = POSITIVE if self.mode == "positive" else NEGATIVE
        status, content_type, body = table.get(parsed.path, (404, "text/html", GENERIC_HTML))
        return status, content_type, body

    def do_GET(self):
        status, content_type, body = self._lookup()
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        if self.path.startswith("/bitrix/redirect.php"):
            if self.mode == "positive":
                self.send_header("Location", "https://example.com/")
            else:
                self.send_header("Location", "/")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--mode", choices=["positive", "negative"], default="positive")
    args = parser.parse_args()
    Handler.mode = args.mode
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
