#!/usr/bin/env python3
"""Fail-closed cross-SDK equivalence verifier.

Inspects the actual generated and public source code of the Python, TypeScript,
and Rust SDKs, compares every exposed canonical operation against the signed
OpenAPI v1 contract, and fails CI if any SDK is missing or drifts on any
operation or contract digest.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from generate_sdks import load_contract

ROOT = Path(__file__).resolve().parent.parent


def _extract_rust_ops(rust_gen_dir: Path) -> tuple[str, set[str]]:
    cat = (rust_gen_dir / "catalog.rs").read_text(encoding="utf-8")
    m_sha = re.search(r'CONTRACT_SHA256:\s*&str\s*=\s*"([0-9a-f]{64})"', cat)
    sha = m_sha.group(1) if m_sha else ""
    ops: set[str] = set()
    for rs_file in sorted(rust_gen_dir.glob("*.rs")):
        if rs_file.name in {"mod.rs", "catalog.rs", "types.rs"}:
            continue
        text = rs_file.read_text(encoding="utf-8")
        for m in re.finditer(r"pub\s+async\s+fn\s+op_([a-z0-9_]+)\s*\(", text):
            ops.add(m.group(1))
    return sha, ops


def _extract_ts_ops(ts_gen_dir: Path) -> tuple[str, set[str]]:
    cat = (ts_gen_dir / "catalog.ts").read_text(encoding="utf-8")
    m_sha = re.search(r'CONTRACT_SHA256\s*=\s*"([0-9a-f]{64})"', cat)
    sha = m_sha.group(1) if m_sha else ""
    ops: set[str] = set()
    for ts_file in sorted((ts_gen_dir / "areas").glob("*.ts")):
        text = ts_file.read_text(encoding="utf-8")
        for m in re.finditer(r"async\s+([A-Za-z0-9_]+)\s*\(", text):
            ops.add(m.group(1))
    return sha, ops


def _extract_py_ops(py_gen_dir: Path) -> tuple[str, set[str], set[str]]:
    cat = (py_gen_dir / "catalog.py").read_text(encoding="utf-8")
    m_sha = re.search(r'CONTRACT_SHA256:\s*str\s*=\s*"([0-9a-f]{64})"', cat)
    sha = m_sha.group(1) if m_sha else ""
    sync_text = (py_gen_dir / "sync_ops.py").read_text(encoding="utf-8")
    async_text = (py_gen_dir / "async_ops.py").read_text(encoding="utf-8")
    sync_ops = set(re.findall(r"def\s+op_([a-z0-9_]+)\s*\(", sync_text))
    async_ops = set(re.findall(r"async\s+def\s+op_([a-z0-9_]+)\s*\(", async_text))
    return sha, sync_ops, async_ops


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify 100% operation equivalence across Python, TypeScript, and Rust SDKs.")
    parser.add_argument("--contracts-dir", type=Path, default=ROOT)
    parser.add_argument("--rust-gen", type=Path, required=True)
    parser.add_argument("--ts-gen", type=Path, required=True)
    parser.add_argument("--python-gen", type=Path, required=True)
    args = parser.parse_args()

    version, expected_sha, ops, _ = load_contract(args.contracts_dir)
    expected_op_ids = {op.operation_id for op in ops}
    expected_snake_ids = {op.snake_id for op in ops}

    errors: list[str] = []

    rs_sha, rs_ops = _extract_rust_ops(args.rust_gen)
    ts_sha, ts_ops = _extract_ts_ops(args.ts_gen)
    py_sha, py_sync, py_async = _extract_py_ops(args.python_gen)

    for label, got_sha in (("Rust", rs_sha), ("TypeScript", ts_sha), ("Python", py_sha)):
        if got_sha != expected_sha:
            errors.append(f"{label} SDK contract digest mismatch: expected {expected_sha[:16]}, got {got_sha[:16]}")

    if rs_ops != expected_snake_ids:
        miss = sorted(expected_snake_ids - rs_ops)[:10]
        extra = sorted(rs_ops - expected_snake_ids)[:10]
        errors.append(f"Rust SDK drift: missing={miss}, extra={extra}")

    if ts_ops != expected_op_ids:
        miss = sorted(expected_op_ids - ts_ops)[:10]
        extra = sorted(ts_ops - expected_op_ids)[:10]
        errors.append(f"TypeScript SDK drift: missing={miss}, extra={extra}")

    if py_sync != expected_snake_ids:
        miss = sorted(expected_snake_ids - py_sync)[:10]
        extra = sorted(py_sync - expected_snake_ids)[:10]
        errors.append(f"Python sync SDK drift: missing={miss}, extra={extra}")

    if py_async != expected_snake_ids:
        miss = sorted(expected_snake_ids - py_async)[:10]
        extra = sorted(py_async - expected_snake_ids)[:10]
        errors.append(f"Python async SDK drift: missing={miss}, extra={extra}")

    if py_sync != py_async:
        errors.append(f"Python sync/async drift: diff={sorted(py_sync ^ py_async)[:10]}")

    if errors:
        print("SDK equivalence check FAILED:\n  - " + "\n  - ".join(errors), file=sys.stderr)
        return 1

    print(
        f"OK: 100% SDK equivalence verified across Python (sync+async), TypeScript, and Rust "
        f"({len(ops)}/{len(ops)} canonical operations, contract v{version}, sha256={expected_sha[:16]})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
