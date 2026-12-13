---
name: network-recon-orchestrator
description: Adaptive Stage 1 network reconnaissance orchestrator using netrecon-mcp with scope lock, dynamic service branching, and handoffs to web2-recon and ctf-osint.
---

# Network Recon Orchestrator (Stage 1)

Use this skill to run strictly read-only, scope-locked network reconnaissance via `netrecon-mcp` and prepare `stage1_dossier.json` for Stage 2 and Stage 4.

## Guardrails

- **Read-only only:** Never run exploit payloads, brute-forcing, or destructive probes.
- **Scope-locked:** All targets must be inside `config/scope.yaml`. Never bypass `ScopeGuard`.
- **Context hygiene:** Query `get_asset_summary()` instead of loading raw Nmap XML into context.

## Adaptive Branching Workflow

1. **Confirm scope once at engagement start**
   - Review `config/scope.yaml` (allowed CIDRs, excluded IPs, domains, rate limits).

2. **Run initial discovery via `netrecon-mcp`**
   - Call `launch_nmap_scan(target, profile="quick_tcp")` (or `"ping_sweep"` for large CIDRs, then `"service_tcp"` on live hosts).
   - Poll `fetch_job(job_id)` until `status == "completed"`.

3. **Branch dynamically by discovered service**
   - **Port 21 (FTP):** Call `probe_ftp(host, port=21)` to check banner, `AUTH TLS`, and `anonymous` login posture.
   - **Port 25 (SMTP):** Call `dns_enum(domain)` for MX/SPF/DMARC records AND `probe_smtp(host, port=25)` for `STARTTLS` / `AUTH` / spoofing posture.
   - **Ports 80 / 443 / 8080 / 8443 (HTTP/HTTPS):**
     - Call `fingerprint_web(url)` to separate **Web Server** from **Web Application** and catalog forms, cookies, and PDF links.
     - **Handoff to `web2-recon`:** Load `web2-recon` and pass `{url, web_server, web_application, forms, cookies}` for deeper HTTP path/parameter enumeration within the same scope.
   - **Ports 1433 / 1434 / 3306 (SQL):** Call `probe_sql_banner(host, port, engine="mysql"|"mssql")` for read-only version/instance exposure.
   - **Public PDFs discovered:**
     - Call `extract_pdf_metadata(file_path_or_url)` to extract `author`, `creator`, `producer`, and `candidate_usernames`.
     - **Handoff to `ctf-osint`:** Load `ctf-osint` and pass extracted identities/usernames and metadata for correlation.

4. **Export Stage 2 / Stage 4 Handoff**
   - Call `export_stage2_dossier()` to generate `artifacts/stage1_dossier.json` and `artifacts/nmap_combined.xml` grouped into **Remote**, **Web**, and **Client-Side** attack surfaces.
