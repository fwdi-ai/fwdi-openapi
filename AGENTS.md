# Working in `fwdi-ai/fwdi-openapi`

Standalone Apache-2.0 repository publishing the sanitized **Forward Intelligence Public API v1 OpenAPI 3.1 / 3.0.3 specifications** and language-agnostic client conformance vectors (`conformance/v1/suite.json`).

## Repository Topology & Source of Truth

- **Umbrella superproject:** Mounted at `contracts/openapi` (`branch = .`) in `fwdi-ai/workspace`.
- **Authoritative upstream source:** `fwdi-ai/axiom` (`contracts/public/v1/`, `contracts/partner/v1/`, `contracts/conformance/v1/suite.json`). Never hand-edit generated OpenAPI JSON files; regenerate from `fwdi-ai/axiom` and verify SHA-256 digests in `public/v1/manifest.json`.
- **Downstream consumers:** `fwdi-ai/fwdi-rs`, `fwdi-ai/fwdi-python`, `fwdi-ai/fwdi-typescript`, `fwdi-ai/fwdi-operator`, and `fwdi-ai/fwdi-docs`.
- **Strict public OSS hygiene:** `scripts/verify_contracts.py` fails closed on internal issue identifiers, private RFC1918 IP addresses, secret prefixes, internal deployment-plane tokens, and hashed forbidden identifiers. Never introduce internal issue IDs or customer/infrastructure literals into any spec or documentation file.

## Branch & Promotion Policy

- Sync and schema PRs target `test` (`--base test`).
- Release PRs promote accepted `test` commits to `main` (`--base main`).

## Planning & Estimation

- Anchor all plans and sequencing to **milestones** and their hierarchy (Initiative → Project → Milestone → Parent issue → Sub-issue) — never calendar days or weeks.

## Local Quality Gate

```bash
python3 scripts/verify_contracts.py
```
