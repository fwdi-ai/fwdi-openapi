#!/usr/bin/env python3
"""Verify SHA-256 integrity, JSON structure, backward compatibility, and zero-leak hygiene for published OpenAPI artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HTTP_METHODS: frozenset[str] = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("internal_issue_id", re.compile(r"\b(?:ENG|FCLI|PRO|MAR|MAN|REV)-\d+\b")),
    (
        "rfc1918_ip",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    ("private_secret", re.compile(r"\b(?:fwsa|fwk|axk)_[A-Za-z0-9_-]{16,}\b")),
    ("internal_plane_token", re.compile(r"\bplane2[ab][_\w]*\b", re.IGNORECASE)),
    ("leaked_forlex_module_path", re.compile(r"\bforlex__[A-Za-z0-9_]+\b", re.IGNORECASE)),
)

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]{3,40}")

# SHA-256 digests of forbidden internal/customer identifiers (stored hashed so no literals appear in OSS source).
FORBIDDEN_TOKEN_SHA256: frozenset[str] = frozenset(
    {
        "03ff8f7b5949e1ac76343683c501e410d125caf886664aef81d5c2a2a96026d5",
        "19c114de7d291d14f86dbf783289e87463ebf1fe212c4cde206f18e3380c1a63",
        "a45af2f9b6e937287adad3954ff5f05ea6b064627b669a2ace5b2059cbe7ed04",
        "b8f4c28c257fd02fc23fcf9e6b91f8d314fe0520e4f163b10371d542c7abfe07",
        "ed5bc7c6760a5b93ac0897e5ccf05d94fe1db52668525ee3a4dedd0d898a543d",
        "f7f00962bf64839e0ab7d257e404de3fb53d7a073dd082807b6da3592852db51",
    }
)


def _extract_stable_operations(doc: dict[str, object]) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return out
    for path, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        for method, op in methods.items():
            if method.lower() in HTTP_METHODS and isinstance(op, dict) and op.get("x-fwdi-stability") == "stable":
                out.add((method.lower(), str(path)))
    return out


def _check_backward_compatibility(base_ref: str, spec_rel_paths: list[str]) -> list[str]:
    """Ensure no operation tagged `x-fwdi-stability: stable` was removed relative to `base_ref`."""
    rev_check = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", base_ref],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if rev_check.returncode != 0:
        return [f"Backward-compatibility base ref not found: {base_ref}"]

    errors: list[str] = []
    for rel_path in spec_rel_paths:
        if rel_path.endswith("-3.0.json"):
            continue
        prev = subprocess.run(
            ["git", "show", f"{base_ref}:{rel_path}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if prev.returncode != 0:
            # Newly added spec file relative to base_ref is always additive.
            continue
        prev_doc = json.loads(prev.stdout)
        curr_doc = json.loads((ROOT / rel_path).read_text(encoding="utf-8"))
        prev_stable = _extract_stable_operations(prev_doc)
        curr_stable = _extract_stable_operations(curr_doc)
        removed = sorted(prev_stable - curr_stable)
        if removed:
            preview = ", ".join(f"{m.upper()} {p}" for m, p in removed[:10])
            errors.append(
                f"Breaking change in {rel_path} vs {base_ref}: {len(removed)} stable operation(s) removed: {preview}"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Forward Intelligence OpenAPI contracts.")
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Optional git ref (e.g. v1.0.0 or origin/main) to enforce additive-only evolution on stable operations.",
    )
    args = parser.parse_args(argv)

    manifest_path = ROOT / "public/v1/manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    contract_version = str(manifest.get("contractVersion") or "")
    files = manifest.get("files") or {}
    if not files:
        print("ERROR: manifest.json has no files", file=sys.stderr)
        return 1

    errors: list[str] = []
    if not SEMVER_RE.match(contract_version):
        errors.append(f"Invalid contractVersion in manifest.json: {contract_version!r}")

    # Every published public/v1 and partner/v1 OpenAPI spec on disk must be tracked in manifest.json.
    on_disk_specs = sorted(
        p.relative_to(ROOT).as_posix()
        for p in [
            *ROOT.glob("public/v1/*.openapi*.json"),
            *ROOT.glob("partner/v1/*.openapi*.json"),
        ]
    )
    for rel_spec in on_disk_specs:
        if rel_spec not in files:
            errors.append(f"Unregistered OpenAPI spec missing from manifest.json: {rel_spec}")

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
        for match in _TOKEN_RE.finditer(text.lower()):
            digest = hashlib.sha256(match.group(0).encode("utf-8")).hexdigest()
            if digest in FORBIDDEN_TOKEN_SHA256:
                errors.append(
                    f"Leak (forbidden_identifier_digest) in {candidate.relative_to(ROOT)}: {digest[:12]}"
                )

    suite = json.loads((ROOT / "conformance/v1/suite.json").read_text(encoding="utf-8"))
    if not isinstance(suite.get("vectors"), list) or len(suite["vectors"]) < 20:
        errors.append("conformance/v1/suite.json must define at least 20 vectors")

    if args.base_ref:
        errors.extend(_check_backward_compatibility(args.base_ref, sorted(files.keys())))

    if errors:
        print("Contract verification FAILED:\n  " + "\n  ".join(errors), file=sys.stderr)
        return 1
    compat_note = f" (backward-compatible with {args.base_ref})" if args.base_ref else ""
    print(
        f"Verified contractVersion={contract_version}: {len(files)} OpenAPI specs and "
        f"{len(suite['vectors'])} conformance vectors with 0 issues{compat_note}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
