# Scope & Read-Only Recon Rules

All active actions in `stage1-netrecon` are strictly read-only and locked to [scope.yaml](../config/scope.yaml).

- **No bypasses:** `ScopeGuard` rejects octal (`0177.0.0.1`), hex (`0x7f000001`), integer/shorthand IPs, IPv4-mapped IPv6 (`::ffff:...`), public IPs (unless `allow_public_ips: true`), excluded IPs, and shell metacharacters.
- **No raw CLI flags:** Nmap runs via fixed `argv` profiles with `--` before the target and `-sT` by default (never `shell=True`).
- **Audit trail:** Every allowed and blocked tool call is appended to `artifacts/audit.jsonl`.
