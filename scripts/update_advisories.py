#!/usr/bin/env python3
"""Refresh Bitrix advisory data and generate the coverage report.

Sources:
  * https://www.1c-bitrix.ru/vul/       (core advisories)
  * https://www.1c-bitrix.ru/vul_dev/   (third-party module advisories)

The output is data/advisories.json plus docs/coverage.md. The script is
idempotent: existing rows are updated, new rows are reported.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DOCS = ROOT / "docs"
UA = "Mozilla/5.0 (compatible; bitrix-nuclei-templates/1.0)"


def fetch(url: str, retries: int = 3) -> str:
    last_error: Exception | None = None
    for attempt in range(retries):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read().decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            time.sleep(1 + attempt)
    raise RuntimeError(f"failed to fetch {url}: {last_error}")


def clean(value: str) -> str:
    value = re.sub(r"<script.*?</script>", " ", value, flags=re.S | re.I)
    value = re.sub(r"<style.*?</style>", " ", value, flags=re.S | re.I)
    value = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html.unescape(value)).strip()


def text_lines(page: str) -> str:
    page = re.sub(r"<script.*?</script>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<style.*?</style>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<[^>]+>", "\n", page)
    page = html.unescape(page)
    return "\n".join(line.strip() for line in page.splitlines() if line.strip())


def cells(row: str) -> list[str]:
    values = []
    for cell in re.findall(r"<td[^>]*>(.*?)</td>", row, flags=re.S):
        values.append(clean(cell))
    return values


def parse_core_list(page: str) -> list[dict]:
    rows = []
    for row in re.findall(r'<tr class="main-grid-row main-grid-row-body".*?</tr>', page, flags=re.S):
        link = re.search(r"<a href=['\"]/vul/(\d+)/['\"]>(.*?)</a>", row, flags=re.S)
        if not link:
            continue
        values = cells(row)
        if len(values) < 7:
            continue
        rows.append(
            {
                "id": link.group(1),
                "title": clean(link.group(2)),
                "published": values[1],
                "detected": values[2],
                "fixed": values[3],
                "bdu": values[4].replace("https://bdu.fstec.ru/vul/", "").strip(),
                "cve": values[5].strip(),
                "cvss": values[6].strip(),
                "url": f"https://www.1c-bitrix.ru/vul/{link.group(1)}/",
            }
        )
    return rows


def field(text: str, name: str) -> str:
    match = re.search(re.escape(name) + r"\s*\n+([^\n]+)", text)
    return match.group(1).strip() if match else ""


def parse_core_detail(page: str) -> dict:
    text = text_lines(page)
    return {
        "module": field(text, "Модуль"),
        "fixed_version": field(text, "Версия исправления"),
        "severity_note": field(text, "Уровень опасности"),
        "affected": field(text, "Актуально для"),
        "discovered_by": field(text, "Кем выявлен"),
    }


def parse_thirdparty(page: str) -> list[dict]:
    rows = []
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", page, flags=re.S):
        values = cells(row)
        if len(values) < 5:
            continue
        if not values[0] or values[0].startswith("Модуль") or values[0].startswith("Всего"):
            continue
        link = re.search(r'href=["\'](https?://[^"\']+)["\']', row)
        rows.append(
            {
                "module": values[0],
                "published": values[1],
                "vulnerable_versions": values[2],
                "vendor": values[3],
                "reference": link.group(1) if link else values[4],
            }
        )
    return rows


def core_pages(base: str, pages: int) -> list[str]:
    result = []
    for page in range(1, pages + 1):
        url = base if page == 1 else f"{base}?vul_grid=page-{page}"
        result.append(fetch(url))
    return result


def thirdparty_pages(base: str, pages: int) -> list[str]:
    result = []
    for page in range(1, pages + 1):
        url = base if page == 1 else f"{base}?vul_dev_grid=page-{page}"
        result.append(fetch(url))
    return result


CORE_COVERAGE = {
    "28287820": ("bitrix-mail-settings-idor", "external"),
    "27618322": ("", "auth-only"),
    "27219936": ("", "auth-only"),
    "25346824": ("", "auth-only"),
    "25346820": ("", "auth-only"),
    "25346814": ("", "auth-only"),
    "25346794": ("", "auth-only"),
    "25346784": ("", "auth-only"),
    "24852874": ("", "local-only"),
    "24822702": ("", "local-only"),
    "23979184": ("", "auth-only"),
    "22127338": ("", "local-only"),
    "21429564": ("", "auth-only"),
    "21429514": ("", "auth-only"),
    "21429424": ("", "auth-only"),
    "21429352": ("", "auth-only"),
    "21429268": ("", "auth-only"),
    "20326726": ("bitrix-installer-exposure", "partial"),
    "19437838": ("", "auth-only"),
    "18880556": ("", "auth-only"),
    "18880446": ("CVE-2023-1719", "external"),
    "18880322": ("", "auth-only"),
    "18880208": ("", "auth-only"),
    "18880038": ("", "auth-only"),
    "18879944": ("", "auth-only"),
    "18879796": ("", "auth-only"),
    "18879718": ("", "auth-only"),
    "18645386": ("bitrix-landing-rce", "partial"),
    "18645366": ("", "auth-only"),
    "18645320": ("", "auth-only"),
    "18645296": ("", "auth-only"),
    "18645256": ("", "auth-only"),
    "18645212": ("CVE-2022-27228", "intrusive"),
    "18645108": ("", "legacy"),
    "18645026": ("", "legacy"),
    "18645002": ("", "legacy"),
}

THIRDPARTY_COVERAGE = [
    (lambda m, v: "аспро" in m, "aspro-detect, bitrix-aspro-unserialize-endpoints, bitrix-aspro-fixit-exposure, bitrix-aspro-compromise-ioc", "partial"),
    (lambda m, v: "сотбит" in m, "bitrix-thirdparty-detect, bitrix-sotbit-patcher-exposure", "partial"),
    (lambda m, v: "акрит" in v, "bitrix-thirdparty-detect", "detect-only"),
    (lambda m, v: "esolution" in v or "mayak" in v or m.startswith("esol") or m.startswith("kda"), "bitrix-esol-kda-cron-endpoint-exposure, bitrix-esolutions-patcher-exposure", "partial"),
    (lambda m, v: "intec" in m or "intec" in v, "bitrix-thirdparty-detect", "detect-only"),
    (lambda m, v: "ispring" in m or "ispring" in v, "bitrix-thirdparty-detect", "detect-only"),
    (lambda m, v: "фото до" in m, "bitrix-thirdparty-detect", "detect-only"),
    (lambda m, v: "комтет" in m or "комтет" in v, "bitrix-thirdparty-detect", "detect-only"),
]


def thirdparty_coverage(module: str, vendor: str) -> tuple[str, str]:
    module_l = module.lower()
    vendor_l = vendor.lower()
    for predicate, templates, level in THIRDPARTY_COVERAGE:
        if predicate(module_l, vendor_l):
            return templates, level
    return "", "not-covered"


def write_coverage(core: list[dict], thirdparty: list[dict]) -> None:
    lines = [
        "# Coverage: Bitrix advisories vs templates",
        "",
        "Generated by `scripts/update_advisories.py`.",
        "",
        "Legend: **external** - safe unauthenticated check; **partial** - detects a",
        "related exposure or only known vulnerable builds; **auth-only** - the vendor",
        "issue requires an authenticated session and is not checked externally;",
        "**local-only** - server-side issue (for example VMBitrix); **detect-only** -",
        "the module can be fingerprinted, but the vulnerable version is not visible",
        "externally; **intrusive** - an exploit-style template kept under",
        "`templates/intrusive` and excluded from normal scans.",
        "",
        "## Core 1C-Bitrix advisories",
        "",
        "| BDU | Title | Module | Fixed | CVSS | Coverage | Templates |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in core:
        templates, level = CORE_COVERAGE.get(item["id"], ("", "not-covered"))
        lines.append(
            "| {bdu} | [{title}]({url}) | {module} | {fixed_version} | {cvss} | {level} | {templates} |".format(
                bdu=item.get("bdu") or "-",
                title=item.get("title", "").replace("|", "/"),
                url=item.get("url", ""),
                module=item.get("module") or "-",
                fixed_version=item.get("fixed_version") or "-",
                cvss=item.get("cvss") or "-",
                level=level,
                templates=templates or "-",
            )
        )
    lines += [
        "",
        "## Third-party module advisories",
        "",
        "| Module | Vendor | Vulnerable versions | Published | Coverage | Templates |",
        "|---|---|---|---|---|---|",
    ]
    for item in thirdparty:
        templates, level = thirdparty_coverage(item["module"], item["vendor"])
        lines.append(
            "| {module} | {vendor} | {versions} | {published} | {level} | {templates} |".format(
                module=item["module"].replace("|", "/"),
                vendor=item["vendor"].replace("|", "/"),
                versions=item["vulnerable_versions"],
                published=item["published"],
                level=level,
                templates=templates or "-",
            )
        )
    lines.append("")
    (DOCS / "coverage.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true", help="regenerate reports from data/advisories.json")
    args = parser.parse_args()

    DATA.mkdir(exist_ok=True)
    DOCS.mkdir(exist_ok=True)
    out_path = DATA / "advisories.json"
    old = {"core": [], "thirdparty": []}
    if out_path.exists():
        old = json.loads(out_path.read_text(encoding="utf-8"))

    if args.offline:
        core = old.get("core", [])
        thirdparty = old.get("thirdparty", [])
    else:
        core = []
        for page in core_pages("https://www.1c-bitrix.ru/vul/", 6):
            for item in parse_core_list(page):
                if item["id"] not in {row["id"] for row in core}:
                    core.append(item)
        old_details = {row["id"]: row for row in old.get("core", [])}
        for item in core:
            if item["id"] in old_details and old_details[item["id"]].get("module"):
                item.update(
                    {
                        "module": old_details[item["id"]].get("module", ""),
                        "fixed_version": old_details[item["id"]].get("fixed_version", ""),
                        "severity_note": old_details[item["id"]].get("severity_note", ""),
                        "affected": old_details[item["id"]].get("affected", ""),
                        "discovered_by": old_details[item["id"]].get("discovered_by", ""),
                    }
                )
            else:
                detail = fetch(item["url"])
                item.update(parse_core_detail(detail))
                time.sleep(0.2)

        thirdparty = []
        for page in thirdparty_pages("https://www.1c-bitrix.ru/vul_dev/", 3):
            thirdparty.extend(parse_thirdparty(page))
        # remove duplicate rows produced by pagination
        seen = set()
        thirdparty = [
            row
            for row in thirdparty
            if not ((key := (row["module"], row["published"], row["vulnerable_versions"])) in seen or seen.add(key))
        ]

    old_core_ids = {row["id"] for row in old.get("core", [])}
    old_third = {(row["module"], row["published"]) for row in old.get("thirdparty", [])}
    new_core = [row for row in core if row["id"] not in old_core_ids]
    new_third = [row for row in thirdparty if (row["module"], row["published"]) not in old_third]

    updated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if old.get("core") == core and old.get("thirdparty") == thirdparty and old.get("updated"):
        updated = old["updated"]

    payload = {
        "updated": updated,
        "core": core,
        "thirdparty": thirdparty,
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_coverage(core, thirdparty)

    print(f"[advisories] core={len(core)} thirdparty={len(thirdparty)}")
    print(f"[advisories] new core={len(new_core)} new thirdparty={len(new_third)}")
    for row in new_core:
        print(f"  NEW core {row.get('bdu') or row['id']}: {row['title']}")
    for row in new_third:
        print(f"  NEW thirdparty {row['module']} {row['published']}: {row['vulnerable_versions']}")
    print(f"[report] {DOCS / 'coverage.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
