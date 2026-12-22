# Forward Intelligence Public OpenAPI Contracts (`fwdi-openapi`)

Official, sanitized Public API v1 OpenAPI specifications and language-agnostic client conformance vectors for **Forward Intelligence**:

| Artifact | Format | Host | Description |
| --- | --- | --- | --- |
| `public/v1/grid.openapi.json` | OpenAPI 3.1.0 | `https://bff.fwdi.ai` | Control-plane API (deployments, compute, model factory, workspace, governance) |
| `public/v1/grid.openapi-3.0.json` | OpenAPI 3.0.3 | `https://bff.fwdi.ai` | Compatibility projection for OpenAPI 3.0 code generators (e.g. Rust `progenitor`) |
| `public/v1/inference.openapi.json` | OpenAPI 3.1.0 | `https://api.fwdi.ai` | OpenAI-compatible inference, files, and batches API |
| `public/v1/agent.openapi.json` | OpenAPI 3.1.0 | `https://api.fwdi.ai` | Managed agent estimation, delegation, streaming, and receipts API |
| `public/v1/manifest.json` | JSON | — | SHA-256 digests and operation counts for published artifacts |
| `conformance/v1/suite.json` | JSON | — | Language-agnostic conformance vectors enforced by Python, TypeScript, Rust, and Kubernetes Operator clients |

## Versioning & Compatibility

- Operations tagged `x-fwdi-stability: "stable"` follow additive-only evolution within `/v1` with at least 90 days deprecation notice.
- Every client SDK and CLI validates against `conformance/v1/suite.json` in CI.

## Verification

```bash
python3 scripts/verify_contracts.py
```
