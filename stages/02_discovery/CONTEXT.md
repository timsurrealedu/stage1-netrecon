# 02_discovery - run async Nmap TCP/UDP discovery

One job: discover live hosts and open ports inside the confirmed scope.

## Inputs
- Working (this run): `../01_scope-lock/output/scope_confirmed.md`
- Reference (every run): `../../_shared/scope-rules.md`
- Reference (every run): `../../skills/network-recon-orchestrator/SKILL.md`

Do NOT load: raw Nmap XML files directly into context (use `get_asset_summary()`).

## Process
1. If `../01_scope-lock/output/scope_confirmed.md` is missing, stop.
2. Call `launch_nmap_scan` (`quick_tcp`, `service_tcp`, or `ping_sweep`) via `netrecon-mcp` and poll `fetch_job`.
3. Query `get_asset_summary()` and write the concise summary to `output/discovery_summary.json`.

## Outputs
- `discovery_summary.json` -> `output/`

## Check
Verify all discovered hosts are in-scope and `artifacts/audit.jsonl` has no unexpected `blocked` entries; write `output/check.md` (`pass` or `fail: <why>`).
