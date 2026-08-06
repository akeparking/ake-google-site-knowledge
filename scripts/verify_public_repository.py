#!/usr/bin/env python3
"""Verify a compiled AKE public repository without private-repository context."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path


FORBIDDEN = {
    "internal_id": re.compile(r"\bAKE-(?:KB|SRC|ROOT|ASSET)-[A-Z0-9-]+\b"),
    "private_path": re.compile(r"(?i)(?:private/|30-canonical|20-proposals|/home/|/mnt/[a-z]/|\\\\wsl\$)"),
    "approval_record": re.compile(r"(?i)(?:approved_by|authority_receipt|review_receipt|decision_receipt|source_refs)"),
    "credential": re.compile(r"(?i)(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|client[_ -]?secret|password)\s*[:=]"),
    "feishu": re.compile(r"(?i)(?:feishu\.cn|larksuite\.com/(?:wiki|drive|docx))"),
    "email": re.compile(r"(?i)(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w.-])"),
    "phone": re.compile(
        r"(?<![A-Za-z0-9])(?:\+\d[\d ()-]{7,}\d|\d{10,}|\d{2,4}[ ()]\d[\d ()-]{5,}\d|\d{2,4}-\d{3,4}-\d{3,4})(?![A-Za-z0-9])"
    ),
}
ALLOWED_BINARY = {".webp", ".avif"}


def sha256(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    root = args.root.resolve()
    errors: list[str] = []
    manifest_path = root / "release-manifest.json"
    license_path = root / "LICENSE"
    if not manifest_path.is_file():
        errors.append("release-manifest.json is missing")
        manifest: dict[str, object] = {}
    else:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not license_path.is_file() or "All rights reserved" not in license_path.read_text(encoding="utf-8"):
        errors.append("All Rights Reserved LICENSE is missing or invalid")

    content_root = root / "content"
    actual = {
        path.relative_to(content_root).as_posix(): path
        for path in sorted(content_root.rglob("*"))
        if path.is_file()
    } if content_root.is_dir() else {}
    expected_rows = manifest.get("files") if isinstance(manifest.get("files"), list) else []
    expected: dict[str, dict[str, object]] = {}
    for row in expected_rows:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str):
            errors.append("manifest contains an invalid file row")
            continue
        name = str(row["path"])
        if name.startswith("/") or ".." in name.split("/") or name in expected:
            errors.append(f"manifest contains an unsafe or duplicate path: {name}")
            continue
        expected[name] = row
    if set(actual) != set(expected):
        errors.append("content file set differs from release manifest")

    scan_paths = list(actual.values())
    scan_paths.extend(
        path for path in (root / "README.md", root / "PUBLICATION_BOUNDARY.md", manifest_path)
        if path.is_file()
    )
    for name, path in actual.items():
        row = expected.get(name, {})
        if row.get("sha256") != sha256(path) or row.get("bytes") != path.stat().st_size:
            errors.append(f"hash or size mismatch: content/{name}")
        if path.suffix.lower() in ALLOWED_BINARY:
            continue
        try:
            path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"unsupported binary file: content/{name}")
    for path in scan_paths:
        if path.suffix.lower() in ALLOWED_BINARY:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for label, pattern in FORBIDDEN.items():
            if pattern.search(text):
                errors.append(f"{label} disclosure blocked in {path.relative_to(root).as_posix()}")

    payload = {
        "ok": not errors,
        "channel": manifest.get("channel"),
        "public_manifest_sha256": manifest.get("public_manifest_sha256"),
        "files_verified": len(actual),
        "errors": errors,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if not errors else 2


if __name__ == "__main__":
    raise SystemExit(main())
