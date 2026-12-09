#!/usr/bin/env python3
"""Find duplicate IDs, overlapping paths and policy violations in templates/."""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "templates"
REPORTS = ROOT / "reports"


def load(path: Path) -> dict:
    with path.open(encoding="utf-8", errors="replace") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def paths_of(data: dict) -> list[str]:
    result: list[str] = []
    for key in ("http", "requests"):
        for request in data.get(key) or []:
            if not isinstance(request, dict):
                continue
            for value in request.get("path") or []:
                text = str(value)
                text = text.replace("{{BaseURL}}", "").replace("{{Hostname}}", "")
                text = text.split("?", 1)[0].rstrip("/")
                result.append(text or "/")
    return sorted(set(result))


def methods_of(data: dict) -> set[str]:
    result: set[str] = set()
    for key in ("http", "requests"):
        for request in data.get(key) or []:
            if isinstance(request, dict):
                result.add(str(request.get("method", "GET")).upper())
            elif isinstance(request, str) and request.startswith("raw:"):
                result.add("RAW")
    return result


def main() -> int:
    files = sorted(TEMPLATES.rglob("*.yaml"))
    ids: dict[str, list[Path]] = defaultdict(list)
    path_map: dict[tuple[str, ...], list[tuple[Path, str]]] = defaultdict(list)
    errors: list[str] = []
    warnings: list[str] = []

    for path in files:
        try:
            data = load(path)
        except Exception as exc:
            errors.append(f"{path.relative_to(ROOT)}: YAML error: {exc}")
            continue
        tid = str(data.get("id") or "").strip()
        info = data.get("info") or {}
        if not tid:
            errors.append(f"{path.relative_to(ROOT)}: missing id")
            continue
        ids[tid].append(path)
        if not info.get("name"):
            errors.append(f"{path.relative_to(ROOT)} ({tid}): missing info.name")
        if not info.get("severity"):
            errors.append(f"{path.relative_to(ROOT)} ({tid}): missing info.severity")
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",")]
        if not any(t in {"bitrix", "aspro"} for t in tags):
            warnings.append(f"{path.relative_to(ROOT)} ({tid}): tags do not include bitrix/aspro")
        if "intrusive" not in path.parts:
            bad = methods_of(data) - {"GET", "HEAD"}
            if bad:
                errors.append(
                    f"{path.relative_to(ROOT)} ({tid}): non-safe methods {sorted(bad)} outside templates/intrusive"
                )
        signature = tuple(paths_of(data))
        if signature:
            path_map[signature].append((path, tid))

    duplicates = {tid: paths for tid, paths in ids.items() if len(paths) > 1}
    for tid, paths in sorted(duplicates.items()):
        errors.append(
            "duplicate id `{}`: {}".format(tid, ", ".join(str(p.relative_to(ROOT)) for p in paths))
        )

    overlaps = {
        sig: entries
        for sig, entries in path_map.items()
        if len({tid for _, tid in entries}) > 1 and sig != ("/",)
    }

    REPORTS.mkdir(exist_ok=True)
    lines = [
        "# Duplicate and policy report",
        "",
        f"Templates scanned: {len(files)}",
        f"Duplicate IDs: {len(duplicates)}",
        f"Identical path sets shared by different IDs: {len(overlaps)}",
        "",
        "## Errors",
        "",
    ]
    lines += [f"- {item}" for item in errors] or ["- none"]
    lines += ["", "## Warnings", ""]
    lines += [f"- {item}" for item in warnings] or ["- none"]
    lines += ["", "## Shared path sets", ""]
    if overlaps:
        for sig, entries in sorted(overlaps.items(), key=lambda item: (-len(item[1]), item[0])):
            names = ", ".join(f"`{tid}`" for _, tid in entries)
            paths = ", ".join(f"`{p}`" for p in sig)
            lines.append(f"- {paths}: {names}")
    else:
        lines.append("- none")
    lines.append("")
    (REPORTS / "duplicates.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"[report] {REPORTS / 'duplicates.md'}")
    print(f"templates={len(files)} duplicate_ids={len(duplicates)} errors={len(errors)} warnings={len(warnings)}")
    for item in errors:
        print(f"ERROR {item}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
