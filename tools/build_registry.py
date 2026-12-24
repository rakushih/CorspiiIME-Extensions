#!/usr/bin/env python3
"""Scan extensions/*/manifest.json, compute SHA-256 & sizes, and emit registry.json."""
import datetime
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXT_DIR = ROOT / "extensions"
VALID_CATEGORIES = {"theme", "dict", "phrases", "aux"}

items = []
for mf in sorted(EXT_DIR.glob("*/manifest.json")):
    data = json.loads(mf.read_text(encoding="utf-8"))
    ext_id = data["id"]
    if ext_id != mf.parent.name:
        sys.exit(f"id mismatch: {ext_id} != {mf.parent.name}")
    cat = data["category"]
    if cat not in VALID_CATEGORIES:
        sys.exit(f"invalid category {cat} in {mf}")
    pkg = mf.parent / data["file"]
    if not pkg.is_file():
        sys.exit(f"missing package file {pkg}")
    raw = pkg.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    items.append({
        "id": ext_id,
        "name": data["name"],
        "version": data["version"],
        "category": cat,
        "author": data.get("author", "CorspiiIME"),
        "description": data.get("description", ""),
        "min_ime_version": data.get("min_ime_version", "0.9.76"),
        "path": f"extensions/{ext_id}/{data['file']}",
        "size": len(raw),
        "sha256": sha,
    })

registry = {
    "format": 1,
    "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "extensions": items,
}
out = ROOT / "registry.json"
out.write_text(json.dumps(registry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"Wrote {out} with {len(items)} extensions")
