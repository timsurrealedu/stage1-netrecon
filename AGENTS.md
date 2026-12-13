# Stage 1 — Adaptive Network Reconnaissance

Scope-locked read-only network recon MCP server and orchestrator emitting `stage1_dossier.json`.

## Where things live

| Folder | What it holds |
|---|---|
| `stages/` | Recon pipeline stages in execution order |
| `_shared/` | Factory: scope guardrails and dossier handoff schema |
| `_tools/` | Workspace scripts (`links.py` checks all links and inputs) |
| `config/` | Engagement allowlist (`scope.yaml`) |
| `src/` | FastMCP server package (`netrecon_mcp`) |
| `skills/` | SkillGate orchestrator (`network-recon-orchestrator`) |

## Route by what just happened

| If | Go to | Then stop at |
|---|---|---|
| starting a new engagement | [01_scope-lock](stages/01_scope-lock/CONTEXT.md) | human scope check |
| scope confirmed | [02_discovery](stages/02_discovery/CONTEXT.md) | `output/check.md` |
| discovery completed | [03_service-probes](stages/03_service-probes/CONTEXT.md) | `output/check.md` |
| probes completed | [04_dossier-export](stages/04_dossier-export/CONTEXT.md) | `output/check.md` |
| asked for pipeline overview | [CONTEXT.md](CONTEXT.md) | — |

## The one rule

Nothing moves to the next stage until the last one's check passes.
