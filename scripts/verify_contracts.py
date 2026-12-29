#!/usr/bin/env python3
"""Verify SHA-256 integrity, JSON structure, and zero-leak hygiene for published OpenAPI artifacts."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("internal_issue_id", re.compile(r"\b(?:ENG|FCLI|PRO|MAR|MAN|REV)-\d+\b")),
    ("rfc1918_ip", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b")),
    ("private_secret", re.compile(r"\b(?:fwsa|fwk|axk)_[A-Za-z0-9_-]{16,}\b")),
)


def main() -> int:
    manifest_path = ROOT / "public/v1/manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = manifest.get("files") or {}
    if not files:
        print("ERROR: manifest.json has no files", file=sys.stderr)
        return 1

    errors: list[str] = []
    for rel_path, meta in files.items():
        target = ROOT / rel_path
        if not target.is_file():
            errors.append(f"Missing artifact: {rel_path}")
            continue
        raw = target.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != meta.get("sha256"):
            errors.append(f"SHA-256 mismatch for {rel_path}: expected {meta.get('sha256')}, got {digest}")
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict) or "paths" not in doc or "openapi" not in doc:
            errors.append(f"Invalid OpenAPI structure in {rel_path}")
        if rel_path.endswith("-3.0.json") and not str(doc.get("openapi", "")).startswith("3.0."):
            errors.append(f"Expected OpenAPI 3.0.x in {rel_path}, got {doc.get('openapi')!r}")

    # Scan all public & partner OpenAPI and README files for leaks (conformance suite intentionally contains synthetic redaction test inputs).
    candidates = [
        *sorted((ROOT / "public").rglob("*.json")),
        *(sorted((ROOT / "partner").rglob("*.json")) if (ROOT / "partner").is_dir() else []),
        ROOT / "README.md",
    ]
    for candidate in candidates:
        text = candidate.read_text(encoding="utf-8")
        for rule, pat in FORBIDDEN_PATTERNS:
            hits = sorted(set(pat.findall(text)))
            if hits:
                errors.append(f"Leak ({rule}) in {candidate.relative_to(ROOT)}: {hits[:5]}")

    suite = json.loads((ROOT / "conformance/v1/suite.json").read_text(encoding="utf-8"))
    if not isinstance(suite.get("vectors"), list) or len(suite["vectors"]) < 20:
        errors.append("conformance/v1/suite.json must define at least 20 vectors")

    if errors:
        print("Contract verification FAILED:\n  " + "\n  ".join(errors), file=sys.stderr)
        return 1
    print(f"Verified {len(files)} OpenAPI specs and {len(suite['vectors'])} conformance vectors with 0 issues.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
