#!/usr/bin/env python3
"""Fetch upstream Bitrix nuclei repositories and report template changes.

The script is intentionally review-first:
  * without --apply it only updates .cache/upstream and reports the diff;
  * with --apply it imports new, non-ignored templates into templates/upstream;
  * with --update-existing it also refreshes already imported upstream files.

Nothing in templates/bitrix (the curated set) is ever overwritten.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache" / "upstream"
LOCK = ROOT / "sources.lock.json"
REPORTS = ROOT / "reports"


def run(cmd: list[str], cwd: Path | None = None) -> str:
    result = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed:\n{result.stderr.strip()}")
    return result.stdout.strip()


def load_yaml(path: Path) -> dict:
    with path.open(encoding="utf-8", errors="replace") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def template_id(path: Path) -> str:
    try:
        return str(load_yaml(path).get("id") or "").strip()
    except Exception:
        return ""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def is_safe_template(path: Path) -> tuple[bool, str]:
    """Return whether a template only uses safe HTTP methods and is not intrusive."""
    try:
        data = load_yaml(path)
    except Exception as exc:  # noqa: BLE001
        return False, f"yaml error: {exc}"
    info = data.get("info") or {}
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [tag.strip() for tag in tags.split(",")]
    if "intrusive" in tags:
        return False, "tagged intrusive"
    for key in ("http", "requests"):
        for request in data.get(key) or []:
            if not isinstance(request, dict):
                continue
            if request.get("raw"):
                return False, "raw request"
            method = str(request.get("method", "GET")).upper()
            if method not in {"GET", "HEAD"}:
                return False, f"method {method}"
    return True, ""


def selected_files(repo: Path, patterns: list[str]) -> list[Path]:
    files: list[Path] = []
    for path in repo.rglob("*.yaml"):
        rel = path.relative_to(repo).as_posix()
        if any(fnmatch.fnmatch(rel, pattern) for pattern in patterns):
            files.append(path)
    return sorted(set(files))


def update_repo(name: str, source: dict) -> tuple[Path, str]:
    dest = CACHE / name
    repo = source["repo"]
    ref = source.get("ref", "main")
    if dest.exists():
        run(["git", "fetch", "--depth", "1", "origin", ref], cwd=dest)
        run(["git", "reset", "--hard", "FETCH_HEAD"], cwd=dest)
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        run(["git", "clone", "--depth", "1", "--branch", ref, repo, str(dest)])
    commit = run(["git", "rev-parse", "HEAD"], cwd=dest)
    return dest, commit


def active_ids() -> dict[str, Path]:
    result: dict[str, Path] = {}
    for path in (ROOT / "templates").rglob("*.yaml"):
        tid = template_id(path)
        if tid:
            result.setdefault(tid, path)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="import new templates")
    parser.add_argument(
        "--update-existing",
        action="store_true",
        help="overwrite already imported templates/upstream files",
    )
    parser.add_argument("--no-validate", action="store_true", help="skip nuclei validation")
    args = parser.parse_args()

    sources = load_yaml(ROOT / "sources.yaml").get("sources", [])
    policy = load_yaml(ROOT / "update-policy.yaml")
    ignore = set(policy.get("ignore_ids", []) or [])
    canonical = policy.get("canonical", {}) or {}

    old_lock = {}
    if LOCK.exists():
        old_lock = json.loads(LOCK.read_text(encoding="utf-8"))
    old_sources = old_lock.get("sources", {})

    new_sources: dict[str, dict] = {}
    new_files: list[dict] = []
    changed_files: list[dict] = []
    removed_files: list[dict] = []
    imported: list[dict] = []
    skipped: list[dict] = []

    for source in sources:
        name = source["name"]
        print(f"[sync] {name}: {source['repo']} ({source.get('ref', 'main')})")
        repo_dir, commit = update_repo(name, source)
        patterns = source.get("include", ["*.yaml"])
        files = selected_files(repo_dir, patterns)
        entry = {
            "repo": source["repo"],
            "ref": source.get("ref", "main"),
            "commit": commit,
            "license": source.get("license", "unknown"),
            "files": {},
        }
        old_files = old_sources.get(name, {}).get("files", {})
        for path in files:
            rel = path.relative_to(repo_dir).as_posix()
            tid = template_id(path)
            if not tid:
                continue
            digest = sha256(path)
            entry["files"][rel] = {"id": tid, "sha256": digest}
            if rel not in old_files:
                new_files.append({"source": name, "path": rel, "id": tid, "file": path})
            elif old_files[rel].get("sha256") != digest:
                changed_files.append(
                    {
                        "source": name,
                        "path": rel,
                        "id": tid,
                        "file": path,
                        "old_id": old_files[rel].get("id"),
                    }
                )
        for rel in sorted(set(old_files) - set(entry["files"])):
            removed_files.append(
                {"source": name, "path": rel, "id": old_files[rel].get("id", "")}
            )
        new_sources[name] = entry

    existing = active_ids()

    if args.apply:
        for item in new_files:
            tid = item["id"]
            if tid in ignore or tid in existing:
                skipped.append({**{k: item[k] for k in ("source", "path", "id")}, "reason": "ignored or already curated"})
                continue
            safe, reason = is_safe_template(item["file"])
            if not safe:
                skipped.append(
                    {**{k: item[k] for k in ("source", "path", "id")}, "reason": f"manual review required: {reason}"}
                )
                continue
            source_dir = ROOT / "templates" / "upstream" / item["source"]
            source_dir.mkdir(parents=True, exist_ok=True)
            dest = source_dir / Path(item["path"]).name
            if dest.exists():
                skipped.append({**{k: item[k] for k in ("source", "path", "id")}, "reason": "destination exists"})
                continue
            shutil.copy2(item["file"], dest)
            imported.append({**{k: item[k] for k in ("source", "path", "id")}, "dest": str(dest.relative_to(ROOT))})
            existing[tid] = dest

        if args.update_existing:
            for item in changed_files:
                source_dir = ROOT / "templates" / "upstream" / item["source"]
                dest = source_dir / Path(item["path"]).name
                if dest.exists():
                    shutil.copy2(item["file"], dest)
                    imported.append(
                        {
                            "source": item["source"],
                            "path": item["path"],
                            "id": item["id"],
                            "dest": str(dest.relative_to(ROOT)),
                            "updated": True,
                        }
                    )

    updated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if old_lock.get("sources") == new_sources and old_lock.get("updated"):
        updated = old_lock["updated"]

    LOCK.write_text(
        json.dumps(
            {
                "updated": updated,
                "sources": new_sources,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    REPORTS.mkdir(exist_ok=True)
    lines = [
        "# Upstream template diff",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "",
    ]
    if new_files:
        lines += ["## New templates", "", "| Source | File | ID |", "|---|---|---|"]
        for item in new_files:
            lines.append(f"| {item['source']} | `{item['path']}` | `{item['id']}` |")
        lines.append("")
    if changed_files:
        lines += ["## Changed templates", "", "| Source | File | ID |", "|---|---|---|"]
        for item in changed_files:
            lines.append(f"| {item['source']} | `{item['path']}` | `{item['id']}` |")
        lines.append("")
    if removed_files:
        lines += ["## Removed upstream templates", "", "| Source | File | ID |", "|---|---|---|"]
        for item in removed_files:
            lines.append(f"| {item['source']} | `{item['path']}` | `{item['id']}` |")
        lines.append("")
    if not (new_files or changed_files or removed_files):
        lines += ["No upstream template changes detected.", ""]
    if imported:
        lines += ["## Imported in this run", "", "| Source | ID | Destination |", "|---|---|---|"]
        for item in imported:
            lines.append(f"| {item['source']} | `{item['id']}` | `{item['dest']}` |")
        lines.append("")
    if skipped:
        lines += ["## Skipped", "", "| Source | ID | Reason |", "|---|---|---|"]
        for item in skipped:
            lines.append(f"| {item['source']} | `{item['id']}` | {item['reason']} |")
        lines.append("")
    (REPORTS / "upstream-diff.md").write_text("\n".join(lines), encoding="utf-8")

    print(
        f"[diff] new={len(new_files)} changed={len(changed_files)} "
        f"removed={len(removed_files)} imported={len(imported)} skipped={len(skipped)}"
    )
    print(f"[report] {REPORTS / 'upstream-diff.md'}")

    if args.apply and imported and not args.no_validate:
        nuclei = shutil.which("nuclei")
        if not nuclei:
            print("[warn] nuclei is not installed, validation skipped", file=sys.stderr)
            return 0
        print("[validate] nuclei -validate -t templates")
        result = subprocess.run([nuclei, "-validate", "-t", str(ROOT / "templates")])
        return result.returncode

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
