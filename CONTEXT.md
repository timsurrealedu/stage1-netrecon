# Stage 1 — Adaptive Network Reconnaissance Pipeline

The flow in one line: lock scope, discover live services, probe by protocol, export Stage 2/4 dossier.

| Stage | Job |
|---|---|
| `01_scope-lock` | Confirm allowed CIDRs and exclusions |
| `02_discovery` | Run async Nmap TCP/UDP discovery |
| `03_service-probes` | Branch read-only probes by service |
| `04_dossier-export` | Export dossier JSON and XML |

Each stage's own `CONTEXT.md` holds its inputs, outputs, and check.

Factory (stable, every run): `_shared/scope-rules.md`, `_shared/dossier-schema.md`, `config/scope.yaml`, `skills/network-recon-orchestrator/SKILL.md`
Product (new each run): `stages/*/output/` and runtime `artifacts/`

Status is whatever exists: a stage is complete when its `output/` holds an artifact and any `check.md` there says `pass`.

> Note on layout: `src/`, `tests/`, `config/`, and `skills/` stay at package root so `uv`, `pytest`, and `Dockerfile` build paths remain unchanged.
