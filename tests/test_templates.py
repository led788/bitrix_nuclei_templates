#!/usr/bin/env python3
"""Smoke-test the curated templates against local positive/negative fixtures."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable

CASES = [
    "templates/bitrix/detect/bitrix-detect.yaml",
    "templates/bitrix/detect/bitrix-login.yaml",
    "templates/bitrix/detect/bitrix-fpd.yaml",
    "templates/bitrix/detect/aspro-detect.yaml",
    "templates/bitrix/detect/bitrix-thirdparty-detect.yaml",
    "templates/bitrix/detect/bitrix-modules-detect.yaml",
    "templates/bitrix/exposure/bitrix-settings-exposure.yaml",
    "templates/bitrix/exposure/bitrix-dbconn-exposure.yaml",
    "templates/bitrix/exposure/bitrix-updater-log-exposure.yaml",
    "templates/bitrix/exposure/bitrix-writable-directory-listing.yaml",
    "templates/bitrix/exposure/bitrix-backup-archive-exposure.yaml",
    "templates/bitrix/exposure/bitrix-installer-exposure.yaml",
    "templates/bitrix/exposure/bitrix-restore-exposure.yaml",
    "templates/bitrix/exposure/bitrix-php-command-line-exposure.yaml",
    "templates/bitrix/exposure/bitrix-phpinfo-exposure.yaml",
    "templates/bitrix/exposure/bitrix-env-exposure.yaml",
    "templates/bitrix/exposure/bitrix-git-exposure.yaml",
    "templates/bitrix/exposure/bitrix-license-key-exposure.yaml",
    "templates/bitrix/exposure/bitrix-show-include-exec-time-exposure.yaml",
    "templates/bitrix/exposure/bitrix-composite-data-exposure.yaml",
    "templates/bitrix/vuln/bitrix-mail-settings-idor.yaml",
    "templates/bitrix/vuln/bitrix-open-redirect.yaml",
    "templates/bitrix/modules/aspro/bitrix-aspro-unserialize-endpoints.yaml",
    "templates/bitrix/modules/aspro/bitrix-aspro-fixit-exposure.yaml",
    "templates/bitrix/modules/aspro/bitrix-aspro-compromise-ioc.yaml",
    "templates/bitrix/modules/importers/bitrix-esol-kda-cron-endpoint-exposure.yaml",
    "templates/bitrix/modules/importers/bitrix-esolutions-patcher-exposure.yaml",
    "templates/bitrix/modules/sotbit/bitrix-sotbit-patcher-exposure.yaml",
]


def start(mode, port):
    proc = subprocess.Popen(
        [PY, str(ROOT / "tests/mock_server.py"), "--mode", mode, "--port", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.4)
    return proc


def run_nuclei(target, template):
    cmd = [
        "nuclei",
        "-u",
        target,
        "-t",
        str(ROOT / template),
        "-jsonl",
        "-silent",
        "-nc",
        "-timeout",
        "5",
        "-retries",
        "0",
    ]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    lines = [line for line in out.stdout.splitlines() if line.strip()]
    return len(lines), out.stderr.strip()


def main():
    pos = start("positive", 18080)
    neg = start("negative", 18081)
    failures = []
    try:
        for template in CASES:
            if not (ROOT / template).exists():
                failures.append((template, "missing"))
                print(f"SKIP {template}: missing")
                continue
            p_count, p_err = run_nuclei("http://127.0.0.1:18080", template)
            n_count, n_err = run_nuclei("http://127.0.0.1:18081", template)
            ok = p_count > 0 and n_count == 0
            print(f"{'OK  ' if ok else 'FAIL'} {template}: positive={p_count} negative={n_count}")
            if not ok:
                failures.append((template, f"positive={p_count} negative={n_count}", p_err, n_err))
    finally:
        pos.terminate()
        neg.terminate()
    if failures:
        print("\nFailures:")
        for item in failures:
            print(item)
        sys.exit(1)
    print(f"\nAll {len(CASES)} template smoke tests passed.")


if __name__ == "__main__":
    main()
