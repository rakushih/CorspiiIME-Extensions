#!/usr/bin/env python3
"""Validate all extensions and rebuild registry.json with exact SHA-256 checksums."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXT_DIR = ROOT / "extensions"
REGISTRY = ROOT / "registry.json"
REPO = "rakushih/CorspiiIME-Extensions"


def main() -> int:
    # Always run the 10-point security & compliance gate before publishing registry.json
    gate = subprocess.run([sys.executable, str(ROOT / "tools" / "validate_extensions.py")], cwd=ROOT)
    if gate.returncode != 0:
        return gate.returncode

    items = []
    for folder in sorted(EXT_DIR.iterdir()):
        if not folder.is_dir():
            continue
        manifest_path = folder / "manifest.json"
        m = json.loads(manifest_path.read_text(encoding="utf-8"))
        entry = folder / m["entry"]
        data = entry.read_bytes()
        rel = entry.relative_to(ROOT).as_posix()
        items.append({
            "id": m["id"],
            "name": m["name"],
            "version": m["version"],
            "category": m["category"],
            "author": m["author"],
            "license": m.get("license", "MIT"),
            "description": m["description"],
            "min_ime_version": m["min_ime_version"],
            "official": bool(m.get("official", m["author"] == "CorspiiIME")),
            "popularity": int(m.get("popularity", 50)),
            "updated_at": str(m.get("updated_at", dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"))),
            "permissions": list(m.get("permissions", ["sandbox"] if m["category"] == "script" else [])),
            "triggers": list(m.get("triggers", [])),
            "path": rel,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })

    registry = {
        "schema": 2,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo": REPO,
        "extensions": items,
    }
    REGISTRY.write_text(json.dumps(registry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {REGISTRY} with {len(items)} extension(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
