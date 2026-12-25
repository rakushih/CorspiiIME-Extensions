#!/usr/bin/env python3
"""
CorspiiIME Extensions · 10-Point Automated Security, Compliance & Integrity Gate.

Runs on every PR and before registry generation to ensure:
  1. Zero executable/binary/script payloads (declarative UTF-8 text only)
  2. Strict manifest schema, ID hygiene, SemVer & monotonic version bumps
  3. Bounded file sizes and line counts (prevents client DoS / OOM)
  4. Clean UTF-8 without NUL, ANSI escapes, or Trojan-Source BiDi overrides
  5. Category-specific semantic payload validation (theme / dict / phrases / aux / translate)
  6. Secrets / API key / private key leak prevention
  7. Malicious command, shell injection & phishing URL blocking
  8. Content compliance & license declaration enforcement
  9. Closed-source / proprietary core asset non-leakage guard
 10. PR scope isolation (community PRs may only touch extensions/<id>/*)
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXT_DIR = ROOT / "extensions"

CATEGORY_ENTRY = {
    "script": "main.lua",
    "panel": "panel.json",
    "provider": "provider.json",
    "sound": "sound.wav",
    "theme": "theme.ini",
    "dict": "dict.txt",
    "phrases": "phrases.txt",
    "aux": "aux.txt",
    "translate": "translate.json",
}

MAX_SIZE = {
    "script": 64 * 1024,
    "panel": 256 * 1024,
    "provider": 16 * 1024,
    "sound": 256 * 1024,
    "theme": 16 * 1024,
    "translate": 16 * 1024,
    "phrases": 512 * 1024,
    "aux": 2 * 1024 * 1024,
    "dict": 5 * 1024 * 1024,
}

MAX_LINES = {
    "script": 2000,
    "panel": 4000,
    "provider": 200,
    "sound": 0,
    "theme": 200,
    "translate": 100,
    "phrases": 5000,
    "aux": 80000,
    "dict": 100000,
}

ALLOWED_LICENSES = {
    "MIT", "Apache-2.0", "BSD-3-Clause", "CC0-1.0",
    "CC-BY-4.0", "CC-BY-SA-4.0", "GPL-3.0", "LGPL-3.0",
}

ALLOWED_THEME_KEYS = {
    "theme", "color_mode", "panel_color", "panel_color_dark", "highlight_color",
    "candidate_text_color", "selected_text_color", "reading_color",
    "corner_radius", "glass_clarity", "glass_opacity", "glass_blur",
    "glass_shadow", "glass_refraction", "glass_border", "font_size",
}

ALLOWED_LANGS = {"auto", "en", "ja", "ko", "zh-CN", "zh-TW", "fr", "de", "es", "ru"}
ALLOWED_PROVIDERS = {"auto", "public", "ai"}

FORBIDDEN_EXTS = {
    ".exe", ".dll", ".sys", ".com", ".scr", ".bat", ".cmd", ".ps1", ".psm1",
    ".vbs", ".vbe", ".js", ".jse", ".mjs", ".cjs", ".wsf", ".hta", ".msi",
    ".py", ".pyc", ".sh", ".bash", ".zsh", ".rb", ".pl", ".jar", ".class",
    ".zip", ".7z", ".rar", ".tar", ".gz", ".lnk", ".reg", ".inf", ".so", ".dylib",
}

# Trojan-Source BiDi overrides & hidden control chars
BIDI_CONTROL = re.compile(r"[\u202a-\u202e\u2066-\u2069\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]")

SECRET_PATTERNS = [
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub fine-grained PAT"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "API secret key (sk-...)"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "Private cryptographic key"),
]

MALICIOUS_PATTERNS = [
    (re.compile(r"(?i)\bpowershell\s+-(?:e|enc|encodedcommand|w\s+hidden)\b"), "Obfuscated PowerShell command"),
    (re.compile(r"(?i)\bcmd(?:\.exe)?\s+/c\b"), "Shell execution payload (cmd /c)"),
    (re.compile(r"(?i)\b(?:certutil|bitsadmin|mshta|regsvr32|rundll32)\b"), "Living-off-the-land binary invocation"),
    (re.compile(r"(?i)javascript:|vbscript:|data:text/html|file:///"), "Dangerous URI scheme"),
    (re.compile(r"(?i)\b(?:hexcore\.dll|hexcore_client\.dll|hexnook_session_|datapack_key\.h|DATAPACK_SIGN_KEY)\b"),
     "Proprietary / closed-source internal symbol reference"),
]

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,47}$")
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
HEX_RE = re.compile(r"^#?[0-9a-fA-F]{6}$")


def parse_semver(v: str) -> tuple[int, int, int] | None:
    m = SEMVER_RE.match(v)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def check_text_safety(path: Path, raw: bytes, errors: list[str]) -> str | None:
    if b"\x00" in raw:
        errors.append(f"{path}: contains NUL byte (binary content forbidden)")
        return None
    if raw[:2] == b"MZ" or raw[:4] in (b"\x7fELF", b"PK\x03\x04", b"Rar!", b"\xca\xfe\xba\xbe"):
        errors.append(f"{path}: binary/archive magic header detected")
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"{path}: invalid UTF-8 ({exc})")
        return None
    if BIDI_CONTROL.search(text):
        errors.append(f"{path}: contains forbidden control or BiDi override characters")
    for pat, label in SECRET_PATTERNS:
        if pat.search(text):
            errors.append(f"{path}: potential leaked secret detected ({label})")
    for pat, label in MALICIOUS_PATTERNS:
        if pat.search(text):
            errors.append(f"{path}: forbidden dangerous or proprietary pattern ({label})")
    return text


def validate_theme(path: Path, text: str, errors: list[str]) -> None:
    valid_keys = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";") or s.startswith("["):
            continue
        if "=" not in s:
            errors.append(f"{path}:{lineno}: invalid INI line (expected key=value)")
            continue
        k, v = (p.strip() for p in s.split("=", 1))
        kl = k.lower()
        if kl not in ALLOWED_THEME_KEYS:
            errors.append(f"{path}:{lineno}: unknown theme key '{k}'")
            continue
        if kl.endswith("_color") and v.lower() not in ("auto", "-1") and not HEX_RE.match(v):
            errors.append(f"{path}:{lineno}: invalid hex color '{v}' for '{k}'")
            continue
        valid_keys += 1
    if valid_keys == 0:
        errors.append(f"{path}: theme.ini contains no valid theme keys")


def validate_translate(path: Path, text: str, errors: list[str]) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        errors.append(f"{path}: invalid JSON ({exc})")
        return
    if not isinstance(data, dict):
        errors.append(f"{path}: translate.json root must be an object")
        return
    allowed_fields = {
        "schema", "enabled_by_default", "hotkey", "source_lang",
        "target_lang", "provider", "debounce_ms", "max_chars",
    }
    extra = set(data.keys()) - allowed_fields
    if extra:
        errors.append(f"{path}: unsupported fields in translate.json: {sorted(extra)}")
    if data.get("schema") != 1:
        errors.append(f"{path}: schema must be 1")
    if data.get("source_lang", "auto") not in ALLOWED_LANGS:
        errors.append(f"{path}: invalid source_lang '{data.get('source_lang')}'")
    tl = data.get("target_lang")
    if tl not in ALLOWED_LANGS or tl == "auto":
        errors.append(f"{path}: invalid target_lang '{tl}'")
    if data.get("provider") not in ALLOWED_PROVIDERS:
        errors.append(f"{path}: invalid provider '{data.get('provider')}' (custom unapproved endpoints forbidden)")
    db = data.get("debounce_ms", 280)
    if not isinstance(db, int) or not (120 <= db <= 2000):
        errors.append(f"{path}: debounce_ms must be integer in [120, 2000]")
    mc = data.get("max_chars", 200)
    if not isinstance(mc, int) or not (20 <= mc <= 500):
        errors.append(f"{path}: max_chars must be integer in [20, 500]")


LUA_FORBIDDEN = re.compile(r"\b(?:io|os|package|debug|ffi)\s*[\.\[]|\b(?:dofile|loadfile|loadstring|collectgarbage)\s*\(")
ALLOWED_PROVIDER_EXTRACTS = {"dictionaryapi", "json_array", "json_field", "lines"}


def validate_script(path: Path, text: str, errors: list[str]) -> None:
    if LUA_FORBIDDEN.search(text):
        errors.append(f"{path}: Lua script references forbidden sandbox-blocked API (io/os/package/debug/dofile/loadfile)")
    if not any(f"function {h}" in text for h in ("on_command", "on_candidates", "on_commit")):
        errors.append(f"{path}: Lua script must define at least one hook: on_command, on_candidates, or on_commit")


def validate_panel(path: Path, text: str, errors: list[str]) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        errors.append(f"{path}: invalid JSON ({exc})")
        return
    if not isinstance(data, dict) or data.get("type") != "panel":
        errors.append(f"{path}: panel.json must have type='panel'")
        return
    trig = str(data.get("trigger", ""))
    if not trig.startswith("/") or len(trig) < 2 or " " in trig:
        errors.append(f"{path}: panel trigger '{trig}' must start with '/' without spaces")
    items = data.get("items")
    if not isinstance(items, list) or not (1 <= len(items) <= 500):
        errors.append(f"{path}: panel items must be a list of 1..500 entries")
        return
    for idx, it in enumerate(items):
        if not isinstance(it, dict) or not isinstance(it.get("text"), str) or not it["text"].strip():
            errors.append(f"{path}: items[{idx}] missing non-empty text")


def validate_provider(path: Path, text: str, errors: list[str]) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        errors.append(f"{path}: invalid JSON ({exc})")
        return
    if not isinstance(data, dict) or data.get("type") != "provider":
        errors.append(f"{path}: provider.json must have type='provider'")
        return
    trig = str(data.get("trigger", ""))
    if not trig.startswith("/") or len(trig) < 2 or " " in trig:
        errors.append(f"{path}: provider trigger '{trig}' must start with '/' without spaces")
    hosts = data.get("allowed_hosts")
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and h.strip() for h in hosts):
        errors.append(f"{path}: provider must declare non-empty allowed_hosts")
        return
    tpl = str(data.get("url_template", ""))
    if not tpl.startswith("https://") and not tpl.startswith("http://127.0.0.1") and not tpl.startswith("http://localhost"):
        errors.append(f"{path}: provider url_template must use https:// (or loopback http)")
    m_host = re.match(r"^https?://([^/:@\\]+)", tpl)
    if not m_host or m_host.group(1).lower() not in {h.strip().lower() for h in hosts}:
        errors.append(f"{path}: provider url_template host must match allowed_hosts")
    if data.get("extract", "json_array") not in ALLOWED_PROVIDER_EXTRACTS:
        errors.append(f"{path}: unsupported provider extract mode '{data.get('extract')}'")


def validate_sound(path: Path, raw: bytes, errors: list[str]) -> None:
    if len(raw) < 44 or raw[:4] != b"RIFF" or raw[8:12] != b"WAVE":
        errors.append(f"{path}: sound.wav must be a valid RIFF WAVE file")


def validate_tabular(path: Path, text: str, category: str, errors: list[str]) -> None:
    count = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if len(line) > 2048:
            errors.append(f"{path}:{lineno}: line exceeds 2048 chars")
            continue
        if category == "phrases":
            if "\t" not in line and "=" not in line:
                errors.append(f"{path}:{lineno}: phrase row must use TAB or '=' separator")
                continue
        elif category in ("dict", "aux"):
            if "\t" not in line and " " not in s:
                errors.append(f"{path}:{lineno}: {category} row must have at least 2 columns")
                continue
        count += 1
    if count == 0:
        errors.append(f"{path}: contains no valid {category} entries")


def validate_extension(ext_dir: Path, errors: list[str]) -> dict | None:
    if ext_dir.is_symlink():
        errors.append(f"{ext_dir}: symlinks are forbidden")
        return None
    ext_id = ext_dir.name
    if not ID_RE.match(ext_id):
        errors.append(f"{ext_dir}: invalid directory id '{ext_id}' (must match ^[a-z0-9][a-z0-9-]{{2,47}}$)")
        return None

    manifest_path = ext_dir / "manifest.json"
    if not manifest_path.is_file():
        errors.append(f"{ext_dir}: missing manifest.json")
        return None

    m_raw = manifest_path.read_bytes()
    if len(m_raw) > 16 * 1024:
        errors.append(f"{manifest_path}: exceeds 16 KB limit")
        return None
    m_text = check_text_safety(manifest_path, m_raw, errors)
    if m_text is None:
        return None
    try:
        m = json.loads(m_text)
    except json.JSONDecodeError as exc:
        errors.append(f"{manifest_path}: invalid JSON ({exc})")
        return None

    required = ["id", "name", "version", "category", "author", "description", "min_ime_version", "entry"]
    for key in required:
        if not isinstance(m.get(key), str) or not m[key].strip():
            errors.append(f"{manifest_path}: missing or empty string field '{key}'")
    if m.get("id") != ext_id:
        errors.append(f"{manifest_path}: id '{m.get('id')}' must match folder name '{ext_id}'")
    if parse_semver(str(m.get("version", ""))) is None:
        errors.append(f"{manifest_path}: version '{m.get('version')}' must be SemVer X.Y.Z")
    if parse_semver(str(m.get("min_ime_version", ""))) is None:
        errors.append(f"{manifest_path}: min_ime_version must be SemVer X.Y.Z")

    lic = m.get("license", "MIT")
    if lic not in ALLOWED_LICENSES:
        errors.append(f"{manifest_path}: license '{lic}' must be one of {sorted(ALLOWED_LICENSES)}")

    cat = m.get("category")
    if cat not in CATEGORY_ENTRY:
        errors.append(f"{manifest_path}: unsupported category '{cat}'")
        return None
    expected_entry = CATEGORY_ENTRY[cat]
    if m.get("entry") != expected_entry:
        errors.append(f"{manifest_path}: entry for category '{cat}' must be '{expected_entry}'")

    if "homepage" in m and (not isinstance(m["homepage"], str) or not m["homepage"].startswith("https://")):
        errors.append(f"{manifest_path}: homepage must be an https:// URL")

    # Strict file allowlist inside extensions/<id>/
    allowed_files = {"manifest.json", expected_entry, "README.md"}
    for child in ext_dir.rglob("*"):
        if child.is_symlink():
            errors.append(f"{child}: symlinks are forbidden")
            continue
        if child.is_dir():
            errors.append(f"{child}: nested subdirectories inside an extension are forbidden")
            continue
        if child.suffix.lower() in FORBIDDEN_EXTS:
            errors.append(f"{child}: forbidden executable/script/archive extension")
            continue
        if child.name not in allowed_files:
            errors.append(f"{child}: unexpected file (only {sorted(allowed_files)} allowed)")

    entry_path = ext_dir / expected_entry
    if not entry_path.is_file():
        errors.append(f"{ext_dir}: missing entry file '{expected_entry}'")
        return None

    p_raw = entry_path.read_bytes()
    if len(p_raw) > MAX_SIZE[cat]:
        errors.append(f"{entry_path}: size {len(p_raw)} exceeds limit {MAX_SIZE[cat]} bytes")
    if cat == "sound":
        validate_sound(entry_path, p_raw, errors)
    else:
        p_text = check_text_safety(entry_path, p_raw, errors)
        if p_text is not None:
            lines = p_text.splitlines()
            if len(lines) > MAX_LINES[cat]:
                errors.append(f"{entry_path}: {len(lines)} lines exceeds limit {MAX_LINES[cat]}")
            if cat == "theme":
                validate_theme(entry_path, p_text, errors)
            elif cat == "translate":
                validate_translate(entry_path, p_text, errors)
            elif cat == "script":
                validate_script(entry_path, p_text, errors)
            elif cat == "panel":
                validate_panel(entry_path, p_text, errors)
            elif cat == "provider":
                validate_provider(entry_path, p_text, errors)
            else:
                validate_tabular(entry_path, p_text, cat, errors)

    readme = ext_dir / "README.md"
    if readme.is_file():
        r_raw = readme.read_bytes()
        if len(r_raw) > 64 * 1024:
            errors.append(f"{readme}: exceeds 64 KB")
        check_text_safety(readme, r_raw, errors)

    return m


def check_pr_scope(base_ref: str, errors: list[str]) -> None:
    out = subprocess.check_output(
        ["git", "diff", "--name-only", f"{base_ref}...HEAD"],
        cwd=ROOT,
        text=True,
    )
    changed = [line.strip() for line in out.splitlines() if line.strip()]
    touched_exts: set[str] = set()
    for rel in changed:
        parts = Path(rel).parts
        if len(parts) < 3 or parts[0] != "extensions":
            errors.append(
                f"PR scope violation: '{rel}' is outside extensions/<id>/. "
                "Community PRs may only add/update files inside extensions/<id>/ "
                "(registry.json is rebuilt automatically after merge)."
            )
            continue
        touched_exts.add(parts[1])

    # Ensure monotonic version bump if an existing extension was modified
    for ext_id in sorted(touched_exts):
        try:
            old_raw = subprocess.check_output(
                ["git", "show", f"{base_ref}:extensions/{ext_id}/manifest.json"],
                cwd=ROOT,
                text=True,
                stderr=subprocess.DEVNULL,
            )
            old_m = json.loads(old_raw)
        except Exception:
            continue  # Brand-new extension
        new_path = EXT_DIR / ext_id / "manifest.json"
        if not new_path.is_file():
            continue
        new_m = json.loads(new_path.read_text(encoding="utf-8"))
        old_v = parse_semver(old_m.get("version", ""))
        new_v = parse_semver(new_m.get("version", ""))
        if old_v and new_v and new_v <= old_v:
            errors.append(
                f"extensions/{ext_id}: version must increase when modifying an existing extension "
                f"(old={old_m.get('version')}, new={new_m.get('version')})"
            )


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate CorspiiIME Extensions for security & compliance")
    ap.add_argument("--pr-base", default="", help="Git base ref for PR scope & version bump checks")
    args = ap.parse_args()

    errors: list[str] = []
    if not EXT_DIR.is_dir():
        print("ERROR: extensions/ directory not found", file=sys.stderr)
        return 1

    seen_ids: set[str] = set()
    count = 0
    for child in sorted(EXT_DIR.iterdir()):
        if not child.is_dir():
            errors.append(f"{child}: stray file in extensions/ root")
            continue
        m = validate_extension(child, errors)
        if m:
            if m["id"] in seen_ids:
                errors.append(f"duplicate extension id '{m['id']}'")
            seen_ids.add(m["id"])
            count += 1

    if args.pr_base:
        check_pr_scope(args.pr_base, errors)

    if errors:
        print(f"SECURITY & COMPLIANCE GATE FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"SECURITY & COMPLIANCE GATE PASSED ({count} extension(s) verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
