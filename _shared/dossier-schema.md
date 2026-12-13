# Stage 1 Dossier Schema (`stage1_dossier.json`)

Single home for the Stage 1 handoff JSON contract consumed downstream:

- `engagement_id`: string matching `config/scope.yaml`
- `generated_at`: ISO-8601 UTC timestamp
- `scope`: list of approved CIDRs/IPs
- `raw_artifacts.nmap_xml`: path to `nmap_combined.xml`
- `hosts[]`: `{ip, hostname, zone, services[], osint_artifacts[]}`
  - `services[]`: `{port, protocol, service, product, version, banner, probes, attack_surface}` (`remote` or `web`)
- `attack_surfaces`: grouped `remote`, `web`, and `client_side` lists
