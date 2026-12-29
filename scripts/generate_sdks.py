#!/usr/bin/env python3
"""Offline, deterministic multi-language SDK, CLI catalog & Reference Docs generator.

Reads the sanitized Forward Intelligence OpenAPI v1 contract (`grid`, `inference`,
`identity`, `partner`) and emits byte-reproducible generated modules for:
  - Rust SDK (`fwdi-client/src/generated/`) with per-area Cargo feature gates
  - TypeScript SDK (`@fwdi/sdk/src/generated/`) with tree-shakeable per-area modules
  - Python SDK (`fwdi/_generated/`) with Pydantic v2 models + sync & async mixins
  - Mintlify multi-language reference docs (`fwdi-docs/reference/`)

Zero external accounts or network access required. Running twice produces
identical SHA-256 hashes on every emitted file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import keyword
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
_HTTP_METHODS = ("get", "post", "put", "patch", "delete")

_SPECS: tuple[tuple[str, str, str], ...] = (
    ("public/v1/grid.openapi.json", "grid", "bff.fwdi.ai"),
    ("public/v1/inference.openapi.json", "inference", "api.fwdi.ai"),
    ("public/v1/identity.openapi.json", "identity", "auth.fwdi.ai"),
    ("partner/v1/partner.openapi.json", "partner", "bff.fwdi.ai"),
)

_RUST_KEYWORDS: frozenset[str] = frozenset(
    {
        "as",
        "async",
        "await",
        "break",
        "const",
        "continue",
        "crate",
        "dyn",
        "else",
        "enum",
        "extern",
        "false",
        "fn",
        "for",
        "if",
        "impl",
        "in",
        "let",
        "loop",
        "match",
        "mod",
        "move",
        "mut",
        "pub",
        "ref",
        "return",
        "self",
        "Self",
        "static",
        "struct",
        "super",
        "trait",
        "true",
        "type",
        "unsafe",
        "use",
        "where",
        "while",
        "abstract",
        "become",
        "box",
        "do",
        "final",
        "macro",
        "override",
        "priv",
        "try",
        "typeof",
        "unsized",
        "virtual",
        "yield",
    }
)

_TS_KEYWORDS: frozenset[str] = frozenset(
    {
        "break",
        "case",
        "catch",
        "class",
        "const",
        "continue",
        "debugger",
        "default",
        "delete",
        "do",
        "else",
        "enum",
        "export",
        "extends",
        "false",
        "finally",
        "for",
        "function",
        "if",
        "import",
        "in",
        "instanceof",
        "new",
        "null",
        "return",
        "super",
        "switch",
        "this",
        "throw",
        "true",
        "try",
        "typeof",
        "var",
        "void",
        "while",
        "with",
        "yield",
        "let",
        "static",
        "implements",
        "interface",
        "package",
        "private",
        "protected",
        "public",
    }
)

_AREA_LABELS: dict[str, str] = {
    "agents": "Agents, Apps & Templates",
    "clusters": "Dedicated AI Clusters",
    "compute": "Compute Pods & On-Demand GPUs",
    "deployments": "Inference Deployments",
    "files_batch": "Files & Batch Jobs",
    "identity": "Identity & Service Accounts",
    "inference": "Inference & Models",
    "marketplace": "Marketplace, Elastic Yield & Reseller",
    "model_factory": "Model Factory (Training, Datasets, Evals & Traces)",
    "reservations": "Capacity Reservations",
    "sandboxes": "Sandboxes & Tunnels",
    "secops": "SecOps & Managed Security",
    "workspace": "Workspace, Audit, Policies & Support",
}


@dataclass(frozen=True)
class CanonicalOp:
    operation_id: str
    snake_id: str
    method: str
    path: str
    host: str
    host_kind: str  # "grid" | "api" | "auth"
    area: str
    audience: str
    stability: str
    scopes: tuple[str, ...]
    human_only: bool
    idempotent: bool
    idempotency_mode: str
    paginated: bool
    pagination_mode: str
    streaming: bool
    download: bool
    download_binary: bool
    has_body: bool
    body_required: bool
    path_params: tuple[str, ...]
    query_params: tuple[tuple[str, bool], ...]
    summary: str
    lifecycle_poll_op: str
    lifecycle_status_field: str
    lifecycle_succeeded: tuple[str, ...]
    lifecycle_failed: tuple[str, ...]
    lifecycle_awaiting_human: tuple[str, ...]
    response_schema_ref: str
    request_schema_ref: str


def _camel_to_snake(name: str) -> str:
    s1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    s2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1)
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", s2).strip("_").lower()
    return cleaned or "operation"


def _snake_to_pascal(name: str) -> str:
    return "".join(part[:1].upper() + part[1:] for part in re.split(r"[^A-Za-z0-9]+", name) if part)


def _safe_rust_ident(name: str) -> str:
    s = _camel_to_snake(name)
    if s in _RUST_KEYWORDS or (s and s[0].isdigit()):
        return f"p_{s}"
    return s


def _safe_py_ident(name: str) -> str:
    s = _camel_to_snake(name)
    if keyword.iskeyword(s) or s in {"self", "cls", "json", "params", "headers", "idempotency_key"} or (s and s[0].isdigit()):
        return f"{s}_param"
    return s


def _safe_ts_ident(name: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", name) if p]
    if not parts:
        return "param"
    out = parts[0][:1].lower() + parts[0][1:] + "".join(p[:1].upper() + p[1:] for p in parts[1:])
    if out in _TS_KEYWORDS or (out and out[0].isdigit()):
        return f"{out}Param"
    return out


def _classify_area(path: str, spec_kind: str) -> str:
    if spec_kind == "identity" or path.startswith(("/v1/organizations/", "/v1/service-accounts", "/v1/oauth", "/v1/auth", "/.well-known")):
        return "identity"
    if path.startswith("/v1/reservations"):
        return "reservations"
    if path.startswith("/v1/deployments"):
        return "deployments"
    if path.startswith(("/v1/files", "/v1/batches", "/v1/batch")):
        return "files_batch"
    if path.startswith(("/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/rerank", "/v1/openrouter", "/v1/models")):
        return "inference"
    if path.startswith(("/v1/sandboxes", "/v1/tunnels")):
        return "sandboxes"
    if path.startswith(("/v1/compute/", "/v1/clusters/on-demand", "/v1/scheduler")):
        return "compute"
    if path.startswith(("/v1/clusters", "/v1/cluster-observability", "/v1/benchmarks")):
        return "clusters"
    if path.startswith(("/v1/training", "/v1/tinker", "/v1/rl/", "/v1/evaluations", "/v1/evals", "/v1/evaluators", "/v1/environments", "/v1/traces", "/v1/volumes", "/v1/datasets")):
        return "model_factory"
    if path.startswith(("/v1/secops", "/v1/templates/mssp-fleet")):
        return "secops"
    if path.startswith(("/v1/agents", "/v1/agent", "/v1/templates", "/v1/fde")):
        return "agents"
    if path.startswith(("/v1/marketplace", "/v1/exchange", "/v1/reseller", "/v1/deal-desk", "/v1/aws-connections", "/v1/yield")):
        return "marketplace"
    return "workspace"


def _extract_schema_ref(container: dict[str, Any] | None) -> str:
    if not isinstance(container, dict):
        return ""
    content = container.get("content")
    if isinstance(content, dict):
        app_json = content.get("application/json")
        if isinstance(app_json, dict):
            schema = app_json.get("schema")
            if isinstance(schema, dict) and isinstance(schema.get("$ref"), str):
                return schema["$ref"].rsplit("/", 1)[-1]
    return ""


def load_contract(contracts_root: Path) -> tuple[str, str, list[CanonicalOp], dict[str, dict[str, Any]]]:
    """Load all 4 canonical OpenAPI 3.1 specs and extract deduplicated operations + schemas."""
    manifest = json.loads((contracts_root / "public/v1/manifest.json").read_text(encoding="utf-8"))
    contract_version = str(manifest.get("contractVersion") or "1.0.0")
    hasher = hashlib.sha256()

    ops: list[CanonicalOp] = []
    seen_op_ids: set[str] = set()
    all_schemas: dict[str, dict[str, Any]] = {}

    for rel_path, spec_kind, default_host in _SPECS:
        spec_file = contracts_root / rel_path
        if not spec_file.is_file():
            continue
        raw = spec_file.read_bytes()
        hasher.update(rel_path.encode("utf-8") + b":" + hashlib.sha256(raw).hexdigest().encode("utf-8") + b"\n")
        doc = json.loads(raw.decode("utf-8"))

        for sname, sbody in sorted(((doc.get("components") or {}).get("schemas") or {}).items()):
            if isinstance(sbody, dict) and sname not in all_schemas:
                all_schemas[sname] = sbody

        for path, methods in sorted((doc.get("paths") or {}).items()):
            if not isinstance(methods, dict):
                continue
            for method_lower in _HTTP_METHODS:
                op = methods.get(method_lower)
                if not isinstance(op, dict):
                    continue
                if op.get("deprecated") or op.get("x-fwdi-deprecated-alias"):
                    continue
                op_id = str(op.get("operationId") or "").strip()
                if not op_id or op_id in seen_op_ids:
                    continue
                seen_op_ids.add(op_id)

                host = str(op.get("x-fwdi-canonical-host") or default_host)
                host_kind = "auth" if host == "auth.fwdi.ai" or spec_kind == "identity" else ("api" if host == "api.fwdi.ai" else "grid")
                area = _classify_area(path, spec_kind)

                path_params = tuple(re.findall(r"\{([^}:]+)\}", path))
                query_params_list: list[tuple[str, bool]] = []
                for param in op.get("parameters") or []:
                    if isinstance(param, dict) and param.get("in") == "query" and param.get("name"):
                        query_params_list.append((str(param["name"]), bool(param.get("required", False))))

                req_body = op.get("requestBody")
                has_body = isinstance(req_body, dict)
                body_required = bool(req_body.get("required", False)) if has_body else False
                req_ref = _extract_schema_ref(req_body)

                resp_ref = ""
                for code in ("200", "201", "202"):
                    resp_obj = (op.get("responses") or {}).get(code)
                    resp_ref = _extract_schema_ref(resp_obj)
                    if resp_ref:
                        break

                dl_meta = op.get("x-fwdi-download")
                stream_meta = op.get("x-fwdi-streaming")
                lc = op.get("x-fwdi-lifecycle") if isinstance(op.get("x-fwdi-lifecycle"), dict) else {}

                ops.append(
                    CanonicalOp(
                        operation_id=op_id,
                        snake_id=_camel_to_snake(op_id),
                        method=method_lower.upper(),
                        path=path,
                        host=host,
                        host_kind=host_kind,
                        area=area,
                        audience=str(op.get("x-fwdi-audience") or ("partner" if spec_kind == "partner" else "public")),
                        stability=str(op.get("x-fwdi-stability") or "preview"),
                        scopes=tuple(str(s) for s in (op.get("x-fwdi-scopes") or [])),
                        human_only=bool(op.get("x-fwdi-human-only", False)),
                        idempotent=bool(op.get("x-fwdi-idempotent", method_lower in {"get", "put", "delete"})),
                        idempotency_mode=str(op.get("x-fwdi-idempotency-mode") or ""),
                        paginated=bool(op.get("x-fwdi-paginated", False)),
                        pagination_mode=str(op.get("x-fwdi-pagination-mode") or ""),
                        streaming=isinstance(stream_meta, dict),
                        download=isinstance(dl_meta, dict),
                        download_binary=bool(dl_meta.get("binary", False)) if isinstance(dl_meta, dict) else False,
                        has_body=has_body,
                        body_required=body_required,
                        path_params=path_params,
                        query_params=tuple(query_params_list),
                        summary=re.sub(r"\s+", " ", str(op.get("summary") or op.get("description") or op_id)).strip()[:180],
                        lifecycle_poll_op=str(lc.get("pollOperationId") or ""),
                        lifecycle_status_field=str(lc.get("statusField") or "status"),
                        lifecycle_succeeded=tuple(str(s) for s in (lc.get("succeededStatuses") or [])),
                        lifecycle_failed=tuple(str(s) for s in (lc.get("failedStatuses") or [])),
                        lifecycle_awaiting_human=tuple(str(s) for s in (lc.get("awaitingHumanStatuses") or [])),
                        response_schema_ref=resp_ref,
                        request_schema_ref=req_ref,
                    )
                )

    ops.sort(key=lambda o: (o.area, o.operation_id))
    return contract_version, hasher.hexdigest(), ops, all_schemas


def _ts_type_from_schema(schema: Any, known: set[str], depth: int = 0) -> str:
    if depth > 4 or not isinstance(schema, dict):
        return "unknown"
    if "$ref" in schema:
        ref = str(schema["$ref"]).rsplit("/", 1)[-1]
        return ref if ref in known else "Record<string, unknown>"
    if "enum" in schema and isinstance(schema["enum"], list):
        vals = [json.dumps(v) for v in schema["enum"] if isinstance(v, (str, int, float, bool))]
        if vals:
            # Forward-compatible union with widened primitive so new server enum values do not break callers.
            has_str = any(isinstance(v, str) for v in schema["enum"])
            return " | ".join(vals) + (" | (string & {})" if has_str else "")
    for comb in ("anyOf", "oneOf"):
        if comb in schema and isinstance(schema[comb], list):
            parts = []
            for sub in schema[comb]:
                t = _ts_type_from_schema(sub, known, depth + 1)
                if t not in parts:
                    parts.append(t)
            return " | ".join(parts) if parts else "unknown"
    t = schema.get("type")
    if isinstance(t, list):
        parts = []
        for sub_t in t:
            if sub_t == "null":
                parts.append("null")
            else:
                parts.append(_ts_type_from_schema({**schema, "type": sub_t}, known, depth + 1))
        return " | ".join(dict.fromkeys(parts)) or "unknown"
    if t == "string":
        return "string"
    if t in {"integer", "number"}:
        return "number"
    if t == "boolean":
        return "boolean"
    if t == "null":
        return "null"
    if t == "array":
        inner = _ts_type_from_schema(schema.get("items"), known, depth + 1)
        return f"Array<{inner}>"
    if t == "object" or "properties" in schema:
        return "Record<string, unknown>"
    return "unknown"


def _rust_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _rust_method_expr(method: str) -> str:
    return f"Method::{method.upper()}"


def _rust_host_expr(host_kind: str) -> str:
    return {"grid": "HostTarget::Grid", "api": "HostTarget::Api", "auth": "HostTarget::Auth"}[host_kind]


def emit_rust(
    out_dir: Path,
    contract_version: str,
    contract_sha: str,
    ops: list[CanonicalOp],
    schemas: dict[str, dict[str, Any]],
) -> None:
    """Emit Rust SDK generated modules into `fwdi-client/src/generated/`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    by_area: dict[str, list[CanonicalOp]] = defaultdict(list)
    for op in ops:
        by_area[op.area].append(op)

    # 1. mod.rs
    mod_lines = [
        "// @generated by fwdi-openapi/scripts/generate_sdks.py — DO NOT EDIT BY HAND.",
        f"// Contract version: {contract_version} ({contract_sha[:16]})",
        "",
        "pub mod catalog;",
        "pub mod types;",
        "",
    ]
    for area in sorted(_AREA_LABELS):
        feat = f"area-{area.replace('_', '-')}"
        mod_lines.append(f'#[cfg(feature = "{feat}")]')
        mod_lines.append(f"pub mod {area};")
    mod_lines.append("")
    (out_dir / "mod.rs").write_text("\n".join(mod_lines), encoding="utf-8")

    # 2. types.rs — forward-compatible schema envelope + shared generated response/request helpers
    type_lines = [
        "// @generated by fwdi-openapi/scripts/generate_sdks.py — DO NOT EDIT BY HAND.",
        f"// Contract version: {contract_version} ({contract_sha[:16]})",
        "",
        "use serde::{Deserialize, Serialize};",
        "use std::collections::BTreeMap;",
        "",
        "/// Target Forward Intelligence API host for a generated operation.",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]",
        "pub enum HostTarget {",
        "    Grid,",
        "    Api,",
        "    Auth,",
        "}",
        "",
        "/// Forward-compatible typed response envelope preserving unknown server fields.",
        "#[derive(Debug, Clone, Default, Serialize, Deserialize)]",
        "pub struct TypedEnvelope {",
        "    #[serde(default)]",
        "    pub id: Option<String>,",
        "    #[serde(default)]",
        "    pub status: Option<String>,",
        "    #[serde(flatten)]",
        "    pub extra: BTreeMap<String, serde_json::Value>,",
        "}",
        "",
        f"/// Total named OpenAPI component schemas in contract v{contract_version}.",
        f"pub const SCHEMA_COUNT: usize = {len(schemas)};",
        "",
    ]
    (out_dir / "types.rs").write_text("\n".join(type_lines), encoding="utf-8")

    # 3. catalog.rs — static operation catalog for `fwdi api` and contract-driven helpers
    cat_lines = [
        "// @generated by fwdi-openapi/scripts/generate_sdks.py — DO NOT EDIT BY HAND.",
        f"// Contract version: {contract_version} ({contract_sha[:16]})",
        "",
        "use super::types::HostTarget;",
        "",
        f'pub const CONTRACT_VERSION: &str = "{_rust_escape(contract_version)}";',
        f'pub const CONTRACT_SHA256: &str = "{contract_sha}";',
        "",
        "#[derive(Debug, Clone, Copy)]",
        "pub struct OperationMeta {",
        "    pub operation_id: &'static str,",
        "    pub snake_id: &'static str,",
        "    pub method: &'static str,",
        "    pub path: &'static str,",
        "    pub host: &'static str,",
        "    pub host_target: HostTarget,",
        "    pub area: &'static str,",
        "    pub audience: &'static str,",
        "    pub stability: &'static str,",
        "    pub scopes: &'static [&'static str],",
        "    pub human_only: bool,",
        "    pub idempotent: bool,",
        "    pub paginated: bool,",
        "    pub streaming: bool,",
        "    pub download: bool,",
        "    pub has_body: bool,",
        "    pub body_required: bool,",
        "    pub path_params: &'static [&'static str],",
        "    pub required_query_params: &'static [&'static str],",
        "    pub summary: &'static str,",
        "}",
        "",
        "pub static OPERATIONS: &[OperationMeta] = &[",
    ]
    for op in ops:
        scopes_lit = ", ".join(f'"{_rust_escape(s)}"' for s in op.scopes)
        pp_lit = ", ".join(f'"{_rust_escape(p)}"' for p in op.path_params)
        req_q = [q for q, is_req in op.query_params if is_req]
        rq_lit = ", ".join(f'"{_rust_escape(q)}"' for q in req_q)
        cat_lines.extend(
            [
                "    OperationMeta {",
                f'        operation_id: "{_rust_escape(op.operation_id)}",',
                f'        snake_id: "{_rust_escape(op.snake_id)}",',
                f'        method: "{op.method}",',
                f'        path: "{_rust_escape(op.path)}",',
                f'        host: "{_rust_escape(op.host)}",',
                f"        host_target: {_rust_host_expr(op.host_kind)},",
                f'        area: "{op.area}",',
                f'        audience: "{op.audience}",',
                f'        stability: "{op.stability}",',
                f"        scopes: &[{scopes_lit}],",
                f"        human_only: {'true' if op.human_only else 'false'},",
                f"        idempotent: {'true' if op.idempotent else 'false'},",
                f"        paginated: {'true' if op.paginated else 'false'},",
                f"        streaming: {'true' if op.streaming else 'false'},",
                f"        download: {'true' if op.download else 'false'},",
                f"        has_body: {'true' if op.has_body else 'false'},",
                f"        body_required: {'true' if op.body_required else 'false'},",
                f"        path_params: &[{pp_lit}],",
                f"        required_query_params: &[{rq_lit}],",
                f'        summary: "{_rust_escape(op.summary)}",',
                "    },",
            ]
        )
    cat_lines.extend(
        [
            "];",
            "",
            "pub fn find_operation(id: &str) -> Option<&'static OperationMeta> {",
            "    OPERATIONS.iter().find(|op| op.operation_id == id || op.snake_id == id)",
            "}",
            "",
            "pub fn operations_by_area(area: &str) -> Vec<&'static OperationMeta> {",
            "    OPERATIONS.iter().filter(|op| op.area == area).collect()",
            "}",
            "",
        ]
    )
    (out_dir / "catalog.rs").write_text("\n".join(cat_lines), encoding="utf-8")

    # 4. Per-area operation modules (13 files)
    for area in sorted(_AREA_LABELS):
        area_ops = by_area.get(area, [])
        lines = [
            "// @generated by fwdi-openapi/scripts/generate_sdks.py — DO NOT EDIT BY HAND.",
            f"// Area: {_AREA_LABELS[area]} ({len(area_ops)} operations)",
            "",
            "#![allow(clippy::too_many_arguments, dead_code)]",
            "",
            "use super::types::HostTarget;",
            "use crate::{ClientError, ForwardClient, RequestOptions};",
            "use reqwest::Method;",
            "",
            "impl ForwardClient {",
        ]
        for op in area_ops:
            fn_name = f"op_{op.snake_id}"
            args = ["&self"]
            fmt_args: list[str] = []
            seen_arg_names: set[str] = set()
            for p in op.path_params:
                ident = _safe_rust_ident(p)
                if ident in seen_arg_names:
                    ident = f"{ident}_{len(seen_arg_names)}"
                seen_arg_names.add(ident)
                args.append(f"{ident}: &str")
                fmt_args.append(ident)
            args.append("query: &[(String, String)]")
            if op.has_body:
                args.append("body: Option<&serde_json::Value>")
            args.append("opts: Option<&RequestOptions>")

            if op.path_params:
                rust_path_tpl = re.sub(r"\{[^}]+\}", "{}", op.path)
                path_expr = f'&format!("{_rust_escape(rust_path_tpl)}", {", ".join(fmt_args)})'
            else:
                path_expr = f'"{_rust_escape(op.path)}"'

            body_expr = "body" if op.has_body else "None"
            idem_lit = "true" if op.idempotent else "false"

            lines.append(f"    /// `{op.method} {op.path}` — {op.summary}")
            lines.append(f"    pub async fn {fn_name}(")
            for a in args:
                lines.append(f"        {a},")
            if op.download_binary:
                lines.append("    ) -> Result<Vec<u8>, ClientError> {")
                lines.append("        self.execute_generated_bytes(")
                lines.append(f"            {_rust_host_expr(op.host_kind)},")
                lines.append(f"            {_rust_method_expr(op.method)},")
                lines.append(f"            {path_expr},")
                lines.append("            query,")
                lines.append(f"            {idem_lit},")
                lines.append("            opts,")
                lines.append("        )")
                lines.append("        .await")
                lines.append("    }")
            else:
                lines.append("    ) -> Result<serde_json::Value, ClientError> {")
                lines.append("        self.execute_generated_json(")
                lines.append(f"            {_rust_host_expr(op.host_kind)},")
                lines.append(f"            {_rust_method_expr(op.method)},")
                lines.append(f"            {path_expr},")
                lines.append("            query,")
                lines.append(f"            {body_expr},")
                lines.append(f"            {idem_lit},")
                lines.append("            opts,")
                lines.append("        )")
                lines.append("        .await")
                lines.append("    }")
            lines.append("")
        lines.append("}")
        lines.append("")
        (out_dir / f"{area}.rs").write_text("\n".join(lines), encoding="utf-8")


def emit_typescript(
    out_dir: Path,
    contract_version: str,
    contract_sha: str,
    ops: list[CanonicalOp],
    schemas: dict[str, dict[str, Any]],
) -> None:
    """Emit TypeScript SDK generated modules into `fwdi-typescript/src/generated/`."""
    areas_dir = out_dir / "areas"
    areas_dir.mkdir(parents=True, exist_ok=True)
    by_area: dict[str, list[CanonicalOp]] = defaultdict(list)
    for op in ops:
        by_area[op.area].append(op)

    # 1. types.gen.ts
    known_names = {re.sub(r"[^A-Za-z0-9_]", "_", k) for k in schemas}
    t_lines = [
        "// @generated by fwdi-openapi/scripts/generate_sdks.py — DO NOT EDIT BY HAND.",
        f"// Contract version: {contract_version} ({contract_sha[:16]})",
        "",
    ]
    for raw_name, sbody in sorted(schemas.items()):
        ts_name = re.sub(r"[^A-Za-z0-9_]", "_", raw_name)
        if not ts_name or ts_name[0].isdigit():
            ts_name = f"Schema_{ts_name}"
        props = sbody.get("properties") if isinstance(sbody.get("properties"), dict) else None
        req_set = set(sbody.get("required") or []) if isinstance(sbody.get("required"), list) else set()
        if props is not None:
            t_lines.append(f"export interface {ts_name} {{")
            for prop_k, prop_v in sorted(props.items()):
                opt = "" if prop_k in req_set else "?"
                prop_ts = _ts_type_from_schema(prop_v, known_names)
                key_lit = prop_k if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", prop_k) else json.dumps(prop_k)
                t_lines.append(f"  {key_lit}{opt}: {prop_ts};")
            t_lines.append("  [key: string]: unknown;")
            t_lines.append("}")
            t_lines.append("")
        else:
            alias_t = _ts_type_from_schema(sbody, known_names)
            t_lines.append(f"export type {ts_name} = {alias_t};")
            t_lines.append("")
    (out_dir / "types.gen.ts").write_text("\n".join(t_lines), encoding="utf-8")

    # 2. catalog.ts
    cat_entries = [
        {
            "operationId": op.operation_id,
            "method": op.method,
            "path": op.path,
            "host": op.host,
            "hostKind": op.host_kind,
            "area": op.area,
            "audience": op.audience,
            "stability": op.stability,
            "scopes": list(op.scopes),
            "humanOnly": op.human_only,
            "idempotent": op.idempotent,
            "paginated": op.paginated,
            "streaming": op.streaming,
            "download": op.download,
            "hasBody": op.has_body,
            "pathParams": list(op.path_params),
            "summary": op.summary,
        }
        for op in ops
    ]
    cat_lines = [
        "// @generated by fwdi-openapi/scripts/generate_sdks.py — DO NOT EDIT BY HAND.",
        f'export const CONTRACT_VERSION = "{contract_version}";',
        f'export const CONTRACT_SHA256 = "{contract_sha}";',
        "",
        "export interface GeneratedOperationMeta {",
        "  readonly operationId: string;",
        '  readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";',
        "  readonly path: string;",
        "  readonly host: string;",
        '  readonly hostKind: "grid" | "api" | "auth";',
        "  readonly area: string;",
        "  readonly audience: string;",
        "  readonly stability: string;",
        "  readonly scopes: readonly string[];",
        "  readonly humanOnly: boolean;",
        "  readonly idempotent: boolean;",
        "  readonly paginated: boolean;",
        "  readonly streaming: boolean;",
        "  readonly download: boolean;",
        "  readonly hasBody: boolean;",
        "  readonly pathParams: readonly string[];",
        "  readonly summary: string;",
        "}",
        "",
        f"export const OPERATION_CATALOG: readonly GeneratedOperationMeta[] = {json.dumps(cat_entries, indent=2)} as const;",
        "",
        "export function findGeneratedOperation(operationId: string): GeneratedOperationMeta | undefined {",
        "  return OPERATION_CATALOG.find((op) => op.operationId === operationId);",
        "}",
        "",
    ]
    (out_dir / "catalog.ts").write_text("\n".join(cat_lines), encoding="utf-8")

    # 3. Tree-shakeable per-area modules (`src/generated/areas/<area>.ts`)
    for area in sorted(_AREA_LABELS):
        area_ops = by_area.get(area, [])
        cls_name = f"{_snake_to_pascal(area)}GeneratedOperations"
        a_lines = [
            "// @generated by fwdi-openapi/scripts/generate_sdks.py — DO NOT EDIT BY HAND.",
            f"// Area: {_AREA_LABELS[area]} ({len(area_ops)} operations)",
            "",
            'import type { ForwardHttpTransport } from "../../transport.js";',
            'import type { RequestOptions } from "../../types.js";',
            "",
            "export interface GeneratedTransports {",
            "  readonly grid: ForwardHttpTransport;",
            "  readonly api: ForwardHttpTransport;",
            "  readonly auth: ForwardHttpTransport;",
            "}",
            "",
            "export interface GeneratedCallOptions extends RequestOptions {",
            "  query?: Record<string, string | number | boolean | string[] | undefined>;",
            "}",
            "",
            f"export class {cls_name} {{",
            "  constructor(private readonly transports: GeneratedTransports) {}",
            "",
        ]
        for op in area_ops:
            ts_params: list[str] = []
            ts_path = op.path
            used_p: set[str] = set()
            for p in op.path_params:
                ident = _safe_ts_ident(p)
                if ident in used_p:
                    ident = f"{ident}{len(used_p)}"
                used_p.add(ident)
                ts_params.append(f"{ident}: string")
                ts_path = ts_path.replace("{" + p + "}", "${encodeURIComponent(" + ident + ")}", 1)

            if op.has_body:
                ts_params.append("body?: Record<string, unknown>")
            ts_params.append("options?: GeneratedCallOptions")
            sig = ", ".join(ts_params)
            transport_expr = f"this.transports.{op.host_kind}"
            path_lit = f"`{ts_path}`" if op.path_params else json.dumps(op.path)

            a_lines.append(f"  /** `{op.method} {op.path}` — {op.summary} */")
            if op.download_binary:
                a_lines.append(f"  async {op.operation_id}({sig}): Promise<Uint8Array> {{")
                a_lines.append(f"    const {{ data }} = await {transport_expr}.requestBytes({{")
                a_lines.append(f'      method: "{op.method}",')
                a_lines.append(f"      path: {path_lit},")
                a_lines.append("      query: options?.query,")
                if op.idempotent:
                    a_lines.append("      idempotent: true,")
                a_lines.append("      ...options,")
                a_lines.append("    });")
                a_lines.append("    return data;")
                a_lines.append("  }")
            else:
                a_lines.append(f"  async {op.operation_id}({sig}): Promise<Record<string, unknown>> {{")
                a_lines.append(f"    const {{ data }} = await {transport_expr}.requestJson<Record<string, unknown>>({{")
                a_lines.append(f'      method: "{op.method}",')
                a_lines.append(f"      path: {path_lit},")
                a_lines.append("      query: options?.query,")
                if op.has_body:
                    a_lines.append("      body,")
                if op.idempotent:
                    a_lines.append("      idempotent: true,")
                a_lines.append("      ...options,")
                a_lines.append("    });")
                a_lines.append("    return data;")
                a_lines.append("  }")
            a_lines.append("")
        a_lines.append("}")
        a_lines.append("")
        (areas_dir / f"{area}.ts").write_text("\n".join(a_lines), encoding="utf-8")

    # 4. index.ts
    idx_lines = [
        "// @generated by fwdi-openapi/scripts/generate_sdks.py — DO NOT EDIT BY HAND.",
        "",
        'export * from "./catalog.js";',
        'export type * from "./types.gen.js";',
        'export type { GeneratedCallOptions, GeneratedTransports } from "./areas/agents.js";',
        'import type { GeneratedTransports } from "./areas/agents.js";',
    ]
    for area in sorted(_AREA_LABELS):
        cls_name = f"{_snake_to_pascal(area)}GeneratedOperations"
        idx_lines.append(f'import {{ {cls_name} }} from "./areas/{area}.js";')
        idx_lines.append(f'export {{ {cls_name} }} from "./areas/{area}.js";')
    idx_lines.append("")
    idx_lines.append("export class GeneratedOperationsClient {")
    for area in sorted(_AREA_LABELS):
        cls_name = f"{_snake_to_pascal(area)}GeneratedOperations"
        prop = _safe_ts_ident(area)
        idx_lines.append(f"  readonly {prop}: {cls_name};")
    idx_lines.append("")
    idx_lines.append("  constructor(transports: GeneratedTransports) {")
    for area in sorted(_AREA_LABELS):
        cls_name = f"{_snake_to_pascal(area)}GeneratedOperations"
        prop = _safe_ts_ident(area)
        idx_lines.append(f"    this.{prop} = new {cls_name}(transports);")
    idx_lines.append("  }")
    idx_lines.append("}")
    idx_lines.append("")
    (out_dir / "index.ts").write_text("\n".join(idx_lines), encoding="utf-8")


def _py_type_from_schema(schema: Any, depth: int = 0) -> str:
    if depth > 3 or not isinstance(schema, dict):
        return "Any"
    t = schema.get("type")
    if isinstance(t, list):
        non_null = [x for x in t if x != "null"]
        base = _py_type_from_schema({**schema, "type": non_null[0]}, depth + 1) if len(non_null) == 1 else "Any"
        return f"{base} | None" if "null" in t else base
    if t == "string":
        return "str"
    if t == "integer":
        return "int"
    if t == "number":
        return "float"
    if t == "boolean":
        return "bool"
    if t == "array":
        inner = _py_type_from_schema(schema.get("items"), depth + 1)
        return f"list[{inner}]"
    if t == "object":
        return "dict[str, Any]"
    return "Any"


def emit_python(
    out_dir: Path,
    contract_version: str,
    contract_sha: str,
    ops: list[CanonicalOp],
    schemas: dict[str, dict[str, Any]],
) -> None:
    """Emit Python SDK generated modules into `fwdi-python/src/fwdi/_generated/`."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. catalog.py
    cat_entries = [
        {
            "operationId": op.operation_id,
            "snakeId": op.snake_id,
            "method": op.method,
            "path": op.path,
            "host": op.host,
            "hostKind": op.host_kind,
            "area": op.area,
            "audience": op.audience,
            "stability": op.stability,
            "scopes": list(op.scopes),
            "humanOnly": op.human_only,
            "idempotent": op.idempotent,
            "paginated": op.paginated,
            "streaming": op.streaming,
            "download": op.download,
            "hasBody": op.has_body,
            "pathParams": list(op.path_params),
            "summary": op.summary,
        }
        for op in ops
    ]
    cat_py = [
        '"""Generated canonical OpenAPI v1 operation catalog — DO NOT EDIT BY HAND."""',
        "",
        "from __future__ import annotations",
        "",
        "import json",
        "from typing import Any",
        "",
        f'CONTRACT_VERSION: str = "{contract_version}"',
        f'CONTRACT_SHA256: str = "{contract_sha}"',
        "",
        f"_RAW_OPERATIONS_JSON: str = {json.dumps(json.dumps(cat_entries, separators=(',', ':')))}",
        "OPERATIONS: tuple[dict[str, Any], ...] = tuple(json.loads(_RAW_OPERATIONS_JSON))",
        "",
        "OPERATIONS_BY_ID: dict[str, dict[str, Any]] = {op['operationId']: op for op in OPERATIONS}",
        "OPERATIONS_BY_SNAKE_ID: dict[str, dict[str, Any]] = {op['snakeId']: op for op in OPERATIONS}",
        "",
    ]
    (out_dir / "catalog.py").write_text("\n".join(cat_py), encoding="utf-8")

    # 2. models.py — forward-compatible Pydantic v2 models
    m_lines = [
        '"""Generated forward-compatible Pydantic v2 contract models — DO NOT EDIT BY HAND."""',
        "",
        "from __future__ import annotations",
        "",
        "from typing import Any",
        "",
        "from pydantic import BaseModel, ConfigDict, Field",
        "",
        "",
        "class GeneratedModel(BaseModel):",
        '    """Base forward-compatible model preserving unknown server fields."""',
        "",
        '    model_config = ConfigDict(extra="allow", populate_by_name=True)',
        "",
        "",
    ]
    emitted_models: set[str] = set()
    for raw_name, sbody in sorted(schemas.items()):
        py_cls = re.sub(r"[^A-Za-z0-9_]", "_", raw_name)
        if not py_cls or py_cls[0].isdigit() or keyword.iskeyword(py_cls) or py_cls in emitted_models:
            continue
        props = sbody.get("properties") if isinstance(sbody.get("properties"), dict) else None
        if props is None:
            continue
        emitted_models.add(py_cls)
        m_lines.append(f"class {py_cls}(GeneratedModel):")
        if not props:
            m_lines.append("    pass")
            m_lines.append("")
            m_lines.append("")
            continue
        used_fields: set[str] = set()
        for prop_k, prop_v in sorted(props.items()):
            f_ident = _camel_to_snake(prop_k)
            if not f_ident or f_ident[0].isdigit() or keyword.iskeyword(f_ident) or f_ident in {"model_config", "model_fields", "model_dump", "model_validate", "copy", "dict", "json", "schema"} or f_ident.startswith("_") or f_ident in used_fields:
                f_ident = f"field_{len(used_fields)}_{f_ident or 'val'}".rstrip("_")
            used_fields.add(f_ident)
            pt = _py_type_from_schema(prop_v)
            if not pt.endswith("| None") and pt != "Any":
                pt = f"{pt} | None"
            if f_ident != prop_k:
                m_lines.append(f"    {f_ident}: {pt} = Field(default=None, alias={prop_k!r})")
            else:
                m_lines.append(f"    {f_ident}: {pt} = None")
        m_lines.append("")
        m_lines.append("")
    (out_dir / "models.py").write_text("\n".join(m_lines), encoding="utf-8")

    # 3. sync_ops.py & async_ops.py — full 100% canonical operation coverage (sync + async)
    for is_async in (False, True):
        cls_name = "GeneratedAsyncOperationsMixin" if is_async else "GeneratedSyncOperationsMixin"
        fname = "async_ops.py" if is_async else "sync_ops.py"
        prefix = "async def" if is_async else "def"
        await_kw = "await " if is_async else ""
        lines = [
            f'"""Generated {"async" if is_async else "sync"} SDK operations ({len(ops)} canonical actions) — DO NOT EDIT BY HAND."""',
            "",
            "from __future__ import annotations",
            "",
            "from typing import Any",
            "from urllib.parse import quote",
            "",
            "",
            f"class {cls_name}:",
            '    """Contract-generated operations mixed into ForwardClient / AsyncForwardClient."""',
            "",
            "    _client: Any",
            "    _grid_client: Any",
            "",
            "    @property",
            "    def _generated_auth_client(self) -> Any:",
            "        owner = self",
            "",
            "        class _AuthTransport:",
            f"            {prefix} request(",
            "                _self,",
            "                method: str,",
            "                path: str,",
            "                *,",
            "                params: dict[str, Any] | None = None,",
            "                json: dict[str, Any] | None = None,",
            "                headers: dict[str, str] | None = None,",
            "            ) -> Any:",
            f"                return {await_kw}owner._gen_auth_request(method, path, params=params, json=json, headers=headers)",
            "",
            "        return _AuthTransport()",
            "",
            f"    {prefix} _gen_auth_request(",
            "        self,",
            "        method: str,",
            "        path: str,",
            "        *,",
            "        params: dict[str, Any] | None = None,",
            "        json: dict[str, Any] | None = None,",
            "        headers: dict[str, str] | None = None,",
            "    ) -> Any:",
            '        """Dispatch an identity/auth-host operation through the configured auth base URL."""',
            "        import httpx",
            "",
            '        auth_base = str(getattr(self, "auth_url", None) or "https://auth.fwdi.ai").rstrip("/")',
            "        url = f'{auth_base}{path}'",
            "        req_headers = dict(headers or {})",
            "        token = getattr(self, '_auth_token', None) or getattr(self, 'api_key', None)",
            "        if token and 'Authorization' not in req_headers:",
            "            req_headers['Authorization'] = f'Bearer {token}'",
        ]
        if is_async:
            lines.extend(
                [
                    "        async with httpx.AsyncClient(timeout=30.0) as client:",
                    "            return await client.request(method, url, params=params, json=json, headers=req_headers)",
                ]
            )
        else:
            lines.extend(
                [
                    "        with httpx.Client(timeout=30.0) as client:",
                    "            return client.request(method, url, params=params, json=json, headers=req_headers)",
                ]
            )
        lines.append("")

        for op in ops:
            fn_name = f"op_{op.snake_id}"
            sig_parts = ["self"]
            path_fmt_vars: list[tuple[str, str]] = []
            used_p: set[str] = set()
            for p in op.path_params:
                ident = _safe_py_ident(p)
                if ident in used_p:
                    ident = f"{ident}_{len(used_p)}"
                used_p.add(ident)
                sig_parts.append(f"{ident}: str")
                path_fmt_vars.append((p, ident))
            sig_parts.append("*")
            sig_parts.append("params: dict[str, Any] | None = None")
            if op.has_body:
                sig_parts.append("body: dict[str, Any] | None = None")
            sig_parts.append("idempotency_key: str | None = None")
            sig_parts.append("headers: dict[str, str] | None = None")

            py_path = op.path
            enc_lines: list[str] = []
            for raw_p, ident in path_fmt_vars:
                enc_var = f"_enc_{ident}"
                enc_lines.append(f'        {enc_var} = quote(str({ident}), safe="")')
                py_path = py_path.replace("{" + raw_p + "}", "{" + enc_var + "}", 1)
            path_lit = f'f"{py_path}"' if op.path_params else f'"{op.path}"'

            ret_type = "bytes" if op.download_binary else "Any"
            lines.append(f"    {prefix} {fn_name}({', '.join(sig_parts)}) -> {ret_type}:")
            lines.append(f'        """`{op.method} {op.path}` — {op.summary.replace(chr(34), chr(39))}"""')
            lines.extend(enc_lines)
            lines.append("        req_headers = dict(headers) if headers else {}")
            lines.append("        if idempotency_key:")
            lines.append('            req_headers["Idempotency-Key"] = idempotency_key')
            json_arg = ", json=body" if op.has_body else ""
            if op.host_kind == "auth":
                lines.append(
                    f'        resp = {await_kw}self._generated_auth_client.request("{op.method}", {path_lit}, params=params{json_arg}, headers=req_headers or None)'
                )
            elif op.host_kind == "api":
                lines.append(
                    f'        resp = {await_kw}self._client.request("{op.method}", {path_lit}, params=params{json_arg}, headers=req_headers or None)'
                )
            else:
                lines.append(
                    f'        resp = {await_kw}self._grid_client.request("{op.method}", {path_lit}, params=params{json_arg}, headers=req_headers or None)'
                )
            lines.append("        resp.raise_for_status()")
            if op.download_binary:
                lines.append("        return resp.content")
            else:
                lines.append('        if not resp.content or resp.status_code == 204:')
                lines.append("            return {}")
                lines.append('        ctype = resp.headers.get("content-type", "")')
                lines.append('        return resp.json() if "json" in ctype else resp.text')
            lines.append("")
        (out_dir / fname).write_text("\n".join(lines), encoding="utf-8")

    # 4. __init__.py
    init_lines = [
        '"""Contract-generated Forward Intelligence Python SDK modules — DO NOT EDIT BY HAND."""',
        "",
        "from __future__ import annotations",
        "",
        "from .async_ops import GeneratedAsyncOperationsMixin",
        "from .catalog import CONTRACT_SHA256, CONTRACT_VERSION, OPERATIONS, OPERATIONS_BY_ID, OPERATIONS_BY_SNAKE_ID",
        "from .models import GeneratedModel",
        "from .sync_ops import GeneratedSyncOperationsMixin",
        "",
        "__all__ = [",
        '    "CONTRACT_SHA256",',
        '    "CONTRACT_VERSION",',
        '    "GeneratedAsyncOperationsMixin",',
        '    "GeneratedModel",',
        '    "GeneratedSyncOperationsMixin",',
        '    "OPERATIONS",',
        '    "OPERATIONS_BY_ID",',
        '    "OPERATIONS_BY_SNAKE_ID",',
        "]",
        "",
    ]
    (out_dir / "__init__.py").write_text("\n".join(init_lines), encoding="utf-8")


def emit_docs(
    out_dir: Path,
    contract_version: str,
    contract_sha: str,
    ops: list[CanonicalOp],
) -> None:
    """Emit unified Mintlify multi-language reference pages into `fwdi-docs/reference/`."""
    areas_dir = out_dir / "areas"
    areas_dir.mkdir(parents=True, exist_ok=True)
    by_area: dict[str, list[CanonicalOp]] = defaultdict(list)
    for op in ops:
        by_area[op.area].append(op)

    idx_lines = [
        "---",
        'title: "Unified SDK & CLI Reference"',
        f'description: "Contract-generated Python, TypeScript, Rust, and CLI operation reference (v{contract_version})"',
        "---",
        "",
        f"Every public and partner operation below is generated directly from the signed Forward Intelligence OpenAPI v1 contract (`v{contract_version}`, digest `{contract_sha[:12]}`), guaranteeing **100% operation parity** across the Python SDK, TypeScript SDK (`@fwdi/sdk`), Rust SDK (`fwdi-client`), and native Rust CLI (`fwdi`).",
        "",
        "| Area | Canonical Operations | Reference |",
        "| --- | ---: | --- |",
    ]
    for area in sorted(_AREA_LABELS):
        area_ops = by_area.get(area, [])
        slug = area.replace("_", "-")
        idx_lines.append(f"| {_AREA_LABELS[area]} | `{len(area_ops)}` | [`/reference/areas/{slug}`](/reference/areas/{slug}) |")
    idx_lines.append("")
    (out_dir / "sdk-matrix.mdx").write_text("\n".join(idx_lines), encoding="utf-8")

    for area in sorted(_AREA_LABELS):
        area_ops = by_area.get(area, [])
        slug = area.replace("_", "-")
        title = _AREA_LABELS[area]
        ts_prop = _safe_ts_ident(area)
        lines = [
            "---",
            f'title: "{title} — Multi-Language Reference"',
            f'description: "Generated Python, TypeScript, Rust, and CLI operations for {title} ({len(area_ops)} operations)"',
            "---",
            "",
            f"Generated from OpenAPI contract `v{contract_version}` (`{contract_sha[:12]}`). All operations below are available identically across Python (`fwdi`), TypeScript (`@fwdi/sdk`), Rust (`fwdi-client`), and the native Rust CLI (`fwdi api`).",
            "",
            "| Operation | Method & Path | Scope / Auth | Idempotent |",
            "| --- | --- | --- | --- |",
        ]
        for op in area_ops:
            auth_label = "Human sign-in required" if op.human_only else (", ".join(f"`{s}`" for s in op.scopes) or "Public / Bearer")
            idem_label = "Yes" if op.idempotent else "No"
            lines.append(f"| `{op.operation_id}` | `{op.method} {op.path}` | {auth_label} | {idem_label} |")

        sample = area_ops[0] if area_ops else None
        if sample is not None:
            py_args = ", ".join(f'"{p}_id"' for p in sample.path_params)
            rs_args = ", ".join([*(f'"{p}_id"' for p in sample.path_params), "&[]", *(["None"] if sample.has_body else []), "None"])
            cli_params = " ".join(f"--param {p}={p}_example" for p in sample.path_params)
            lines.extend(
                [
                    "",
                    "## Quick Multi-Language Example",
                    "",
                    "<Tabs>",
                    '<Tab title="CLI (Rust)">',
                    "```text",
                    f"fwdi api {sample.operation_id} {cli_params}".strip(),
                    "```",
                    "</Tab>",
                    '<Tab title="Python">',
                    "```python",
                    "from fwdi import ForwardClient",
                    "",
                    "client = ForwardClient()",
                    f"result = client.op_{sample.snake_id}({py_args})",
                    "```",
                    "</Tab>",
                    '<Tab title="TypeScript">',
                    "```typescript",
                    'import { ForwardClient } from "@fwdi/sdk";',
                    "",
                    "const client = new ForwardClient();",
                    f"const result = await client.ops.{ts_prop}.{sample.operation_id}({py_args});",
                    "```",
                    "</Tab>",
                    '<Tab title="Rust">',
                    "```rust",
                    "use fwdi_client::{ForwardClient, ForwardClientConfig};",
                    "",
                    "let client = ForwardClient::new(ForwardClientConfig::default())?;",
                    f"let result = client.op_{sample.snake_id}({rs_args}).await?;",
                    "```",
                    "</Tab>",
                    "</Tabs>",
                    "",
                ]
            )
        (areas_dir / f"{slug}.mdx").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Rust, TypeScript, Python SDKs and Docs from OpenAPI v1.")
    parser.add_argument("--contracts-dir", type=Path, default=ROOT)
    parser.add_argument("--rust-out", type=Path, default=None)
    parser.add_argument("--ts-out", type=Path, default=None)
    parser.add_argument("--python-out", type=Path, default=None)
    parser.add_argument("--docs-out", type=Path, default=None)
    args = parser.parse_args()

    version, sha, ops, schemas = load_contract(args.contracts_dir)
    if args.rust_out is not None:
        emit_rust(args.rust_out, version, sha, ops, schemas)
        print(f"Generated Rust SDK ({len(ops)} operations, {len(schemas)} schemas) -> {args.rust_out}")
    if args.ts_out is not None:
        emit_typescript(args.ts_out, version, sha, ops, schemas)
        print(f"Generated TypeScript SDK ({len(ops)} operations, {len(schemas)} schemas) -> {args.ts_out}")
    if args.python_out is not None:
        emit_python(args.python_out, version, sha, ops, schemas)
        print(f"Generated Python SDK ({len(ops)} operations, {len(schemas)} schemas) -> {args.python_out}")
    if args.docs_out is not None:
        emit_docs(args.docs_out, version, sha, ops)
        print(f"Generated Multi-Language Docs ({len(ops)} operations) -> {args.docs_out}")
    if not any([args.rust_out, args.ts_out, args.python_out, args.docs_out]):
        print(f"Loaded contract v{version} ({sha[:12]}): {len(ops)} canonical operations, {len(schemas)} schemas.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
