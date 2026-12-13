# 04_dossier-export - export dossier JSON and XML

One job: export the normalized Stage 1 dossier and combined Nmap XML for downstream stages.

## Inputs
- Working (this run): `../03_service-probes/output/probe_notes.md`
- Reference (every run): `../../_shared/dossier-schema.md`

Do NOT load: earlier raw scan logs or unrelated test fixtures.

## Process
1. If `../03_service-probes/output/probe_notes.md` is missing, stop.
2. Call `export_stage2_dossier()` via `netrecon-mcp` and place `stage1_dossier.json` and `nmap_combined.xml` in `output/`.
3. Run `uv run pytest tests/test_nmap_and_state.py` from the `stage1-netrecon` root.

## Outputs
- `stage1_dossier.json` -> `output/`
- `nmap_combined.xml` -> `output/`

## Check
Verify `output/stage1_dossier.json` matches `_shared/dossier-schema.md` required keys (`engagement_id`, `scope`, `raw_artifacts`, `hosts`) and write `output/check.md` (`pass` or `fail: <why>`).
