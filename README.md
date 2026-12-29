# Forward Intelligence Public OpenAPI Contracts (`fwdi-openapi`)

Official, sanitized Public API **v1.0.0** OpenAPI specifications, language-agnostic client conformance vectors, and deterministic multi-language SDK code generator for **Forward Intelligence**:

| Artifact | Format | Host | Description |
| --- | --- | --- | --- |
| `public/v1/grid.openapi.json` | OpenAPI 3.1.0 | `https://bff.fwdi.ai` | Control-plane API (deployments, compute, model factory, agent factory, workspace, governance) |
| `public/v1/grid.openapi-3.0.json` | OpenAPI 3.0.3 | `https://bff.fwdi.ai` | OpenAPI 3.0.3 compatibility projection for code generators |
| `public/v1/inference.openapi.json` | OpenAPI 3.1.0 | `https://api.fwdi.ai` | OpenAI-compatible & Anthropic-compatible inference, files, and batches API |
| `public/v1/inference.openapi-3.0.json` | OpenAPI 3.0.3 | `https://api.fwdi.ai` | OpenAPI 3.0.3 compatibility projection for inference |
| `public/v1/identity.openapi.json` | OpenAPI 3.1.0 | `https://auth.fwdi.ai` | Identity, OAuth 2.0 / OIDC, service accounts, and API keys API |
| `public/v1/identity.openapi-3.0.json` | OpenAPI 3.0.3 | `https://auth.fwdi.ai` | OpenAPI 3.0.3 compatibility projection for identity |
| `partner/v1/partner.openapi.json` | OpenAPI 3.1.0 | `https://bff.fwdi.ai` | Reseller and partner yield enrollment API |
| `partner/v1/partner.openapi-3.0.json` | OpenAPI 3.0.3 | `https://bff.fwdi.ai` | OpenAPI 3.0.3 compatibility projection for partner APIs |
| `public/v1/agent.openapi.json` | OpenAPI 3.1.0 | `https://api.fwdi.ai` | Retired stub (managed agent operations live under `grid.openapi.json`) |
| `public/v1/manifest.json` | JSON | — | `contractVersion: "1.0.0"`, SHA-256 digests, and operation counts for all 9 published specs |
| `conformance/v1/suite.json` | JSON | — | Language-agnostic conformance vectors enforced by Python, TypeScript, Rust, and Kubernetes Operator clients |

## Versioning & Compatibility (`v1.0.0`)

- Operations tagged `x-fwdi-stability: "stable"` follow additive-only evolution within `/v1` with at least 90 days deprecation notice.
- CI enforces backward compatibility against `v1.0.0` (failing if any `stable` operation is removed) as well as SHA-256 integrity, zero-leak scanning across `public/` and `partner/`, deterministic SDK codegen, and cross-SDK equivalence across Rust, TypeScript, and Python.

## Verification

```bash
python3 scripts/verify_contracts.py --base-ref origin/main
```
