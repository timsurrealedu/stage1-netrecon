# 03_service-probes - branch read-only probes by service

One job: run protocol-specific read-only probes on discovered open ports.

## Inputs
- Working (this run): `../02_discovery/output/discovery_summary.json`
- Reference (every run): `../../_shared/scope-rules.md`
- Reference (every run): `../../skills/network-recon-orchestrator/SKILL.md`

Do NOT load: Stage 01 raw configs or unrelated test fixtures.

## Process
1. If `../02_discovery/output/discovery_summary.json` is missing or empty, stop.
2. Branch by discovered port: `21` -> `probe_ftp`, `25` -> `dns_enum` + `probe_smtp`, `80/443/8080` -> `fingerprint_web` (+ `web2-recon` handoff), `1433/1434/3306` -> `probe_sql_banner`, PDFs -> `extract_pdf_metadata` (+ `ctf-osint` handoff).
3. Summarize probe results and handoffs in `output/probe_notes.md`.

## Outputs
- `probe_notes.md` -> `output/`

## Check
Confirm every open service from Stage 02 has a probe result or explicit skip reason in `output/probe_notes.md`; write `output/check.md` (`pass` or `fail: <why>`).
