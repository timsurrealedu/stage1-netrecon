# Stage 1 — Adaptive Network Reconnaissance (`stage1-netrecon`)

**Scope-locked FastMCP server (`netrecon-mcp`), SQLite Asset Graph, isolated Docker test lab, and orchestrator skill (`network-recon-orchestrator`) for read-only active and passive network reconnaissance.**

---

## 1. Motivation & Problem Statement

Standard AI-assisted reconnaissance workflows suffer from four structural gaps when applied to internal network or lab pentesting:

| Gap | Limitation in Baseline Workflows | How `stage1-netrecon` Solves It |
|---|---|---|
| **No L3/L4 Execution Layer** | Web-focused setups lack MCP tools for Nmap (TCP/UDP/ICMP), DNS lookups, or protocol probes (FTP, SMTP, SQL). | Exposes 10 typed, async/read-only MCP tools in `netrecon-mcp`. |
| **Web2/HTTP Bias** | Existing recon skills (`web2-recon`, `bug-bounty`) assume a domain/URL is already known rather than a raw subnet. | `network-recon-orchestrator` starts from CIDR/IP discovery and branches dynamically by discovered port/service. |
| **Prompt Gates vs. Real Guardrails** | Prompt-level approval gates interrupt automation and can be bypassed by prompt injection in hostile service banners. | Deterministic `ScopeGuard` in Python validates every target against `config/scope.yaml` before any socket or subprocess opens. |
| **Context Bloat** | Dumping raw Nmap XML directly into an LLM exhausts the context window. | Results are normalized into a SQLite `AssetGraph` (`artifacts/asset_graph.db`), with `get_asset_summary()` returning compact state. |

---

## 2. Architecture Overview

```mermaid
flowchart LR
    U["Orchestrator Skill<br/>(network-recon-orchestrator)"] -->|Typed MCP calls| S["FastMCP Server<br/>(netrecon-mcp)"]
    S --> G["ScopeGuard + AuditLogger<br/>(config/scope.yaml -> audit.jsonl)"]
    G -->|Approved targets| E["Execution Layer<br/>(JobManager Nmap + probes.py)"]
    E -->|Normalized hosts/services| DB["SQLite AssetGraph<br/>(asset_graph.db)"]
    DB -->|Concise summary| U
    DB -->|export_stage2_dossier| D["Handoff Artifacts<br/>(stage1_dossier.json + nmap_combined.xml)"]
    U -.->|HTTP/HTTPS discovered| W["Web Enumeration<br/>(web2-recon)"]
    U -.->|Passive OSINT / PDF metadata| O["Metadata Correlation<br/>(ctf-osint)"]
```

### Core Package (`src/netrecon_mcp/`)
- `server.py`: FastMCP entrypoint (`netrecon-mcp`) wiring all 10 tools, `ScopeGuard`, `AuditLogger`, `AssetGraph`, and `JobManager`.
- `scope.py`: `ScopeConfig`, `ScopeGuard`, and `AuditLogger` enforcing allowlists, rate limits, and JSONL audit logging.
- `jobs.py`: Async `JobManager` running Nmap profiles (`quick_tcp`, `service_tcp`, `udp_top`, `ping_sweep`) and `combine_nmap_xml` for merging XML outputs.
- `probes.py`: Read-only protocol probes for DNS, FTP, SMTP, MySQL/MSSQL, HTTP fingerprinting, and PDF metadata extraction.
- `state.py`: SQLite-backed `AssetGraph` and `export_stage2_dossier()` exporter.

---

## 3. Security & Scope Guardrails

All active actions are strictly **read-only** and locked to `config/scope.yaml` (overrideable via `NETRECON_SCOPE_PATH`; base/artifact paths overrideable via `NETRECON_BASE_DIR` and `NETRECON_ARTIFACTS_DIR`):

- **Anti-obfuscation IP validation:** `ScopeGuard` rejects octal (`0177.0.0.1`), hex (`0x7f000001`), integer/shorthand IPs, IPv4-mapped IPv6 (`::ffff:...`), public IPs (unless `allow_public_ips: true`), excluded IPs (e.g., gateways `192.168.75.1`, `172.28.0.1`), and shell metacharacters.
- **No raw CLI flags or shell interpolation:** Nmap executes via fixed `argv` lists with `--` before the target and `-sT` by default (`-sS` only when `NETRECON_ENABLE_NET_RAW=true`), never `shell=True`.
- **Rate limiting & concurrency:** Enforces `rate_limit_rpm` and `max_concurrent_jobs` from `config/scope.yaml`.
- **Immutable audit trail:** Every allowed, started, completed, and blocked invocation is appended to `artifacts/audit.jsonl`.

---

## 4. MCP Tool Reference (`netrecon-mcp`)

| Tool | Parameters | Purpose |
|---|---|---|
| `launch_nmap_scan` | `target: str, profile: NmapProfile = "quick_tcp"` | Launches an async Nmap job (`quick_tcp`, `service_tcp`, `udp_top`, `ping_sweep`). |
| `fetch_job` | `job_id: str` | Polls job status and returns parsed host/service results. |
| `dns_enum` | `domain: str` | Queries `A`, `AAAA`, `MX`, `TXT` (SPF), `_dmarc` (DMARC), and `PTR` records. |
| `probe_ftp` | `host: str, port: int = 21` | Grabs banner and checks `AUTH TLS` and `anonymous` login posture. |
| `probe_smtp` | `host: str, port: int = 25` | Grabs banner and checks `EHLO` capabilities (`STARTTLS`/`AUTH`; never sends mail). |
| `probe_sql_banner` | `host: str, port: int, engine` | Read-only MySQL greeting or MSSQL TDS Pre-Login / UDP 1434 SQL Browser probe. |
| `fingerprint_web` | `url: str` | Separates Web Server vs. Web Application and catalogs forms, uploads, cookies, and PDF links. |
| `extract_pdf_metadata` | `file_path_or_url: str` | Extracts `author`, `creator`, `producer`, and `candidate_usernames` from in-scope PDFs. |
| `get_asset_summary` | *(none)* | Returns a concise SQLite `AssetGraph` summary without raw XML bloat. |
| `export_stage2_dossier` | *(none)* | Exports `artifacts/stage1_dossier.json` and `artifacts/nmap_combined.xml`. |

---

## 5. Adaptive Orchestration & 4-Stage Pipeline

### Gated Execution Pipeline (`stages/`)
Nothing moves to the next stage until the current stage's check passes:

| Stage | Job | Gate / Output |
|---|---|---|
| `01_scope-lock` | Verify `config/scope.yaml` CIDRs, exclusions, domains, and rate limits; run `tests/test_scope.py`. | Human confirmation in `stages/01_scope-lock/output/scope_confirmed.md` |
| `02_discovery` | Run async Nmap discovery (`ping_sweep` / `quick_tcp` / `service_tcp` / `udp_top`). | `stages/02_discovery/output/check.md` |
| `03_service-probes` | Branch read-only probes by discovered service and query `get_asset_summary()`. | `stages/03_service-probes/output/check.md` |
| `04_dossier-export` | Run `export_stage2_dossier()` to produce JSON + combined XML handoff. | `stages/04_dossier-export/output/check.md` |

### Dynamic Skill Handoffs & Passive Recon (`skills/network-recon-orchestrator/SKILL.md`)
In network penetration testing, Stage 1 Reconnaissance combines **active service discovery** with **passive OSINT** (DNS posture and public document metadata that reveal usernames/software without touching auth endpoints). `network-recon-orchestrator` acts as the Stage 1 router:
- **Port 21 (FTP)** -> `probe_ftp`
- **Port 25 (SMTP)** -> `dns_enum` (MX/SPF/DMARC) + `probe_smtp`
- **Ports 1433 / 1434 / 3306 (SQL)** -> `probe_sql_banner`
- **Ports 80 / 443 / 8080 / 8443 (HTTP/HTTPS)** -> `fingerprint_web` -> hands off `{url, web_server, web_application, forms, cookies}` to **`web2-recon`** for deeper HTTP enumeration
- **Public PDFs discovered** -> `extract_pdf_metadata` -> hands off extracted identities (`author`, `creator`, `producer`, `candidate_usernames`) to **`ctf-osint`** for passive OSINT correlation

---

## 6. Normalized State & Dossier Schema

`AssetGraph` (`src/netrecon_mcp/state.py`) persists three SQLite tables:
- `hosts` (`ip`, `hostname`, `zone`, `osint_json`, `first_seen`, `last_seen`)
- `services` (`ip`, `port`, `protocol`, `service`, `product`, `version`, `banner`, `probes_json`, `attack_surface`, `raw_artifact`, `updated_at`) keyed by `(ip, port, protocol)`
- `artifacts` (`id`, `kind`, `path`, `created_at`)

`export_stage2_dossier()` writes `artifacts/stage1_dossier.json` matching `_shared/dossier-schema.md`:
- `engagement_id`, `generated_at` (ISO-8601 UTC), `scope`, `raw_artifacts.nmap_xml` (`artifacts/nmap_combined.xml`)
- `hosts[]`: `{ip, hostname, zone, services[], osint_artifacts[]}`
- `attack_surfaces`: grouped into `remote`, `web`, and `client_side` lists for Stage 2 and Stage 4 consumption.

---

## 7. Setup, Verification & Isolated Docker Lab

### Local Environment & Tests
```bash
uv sync --python 3.12
uv run pytest -v
python _tools/links.py
```
- **Test suite:** 24 tests across `tests/test_scope.py`, `tests/test_probes.py`, and `tests/test_nmap_and_state.py`.
- **Link & input integrity:** `_tools/links.py` validates all stage `CONTEXT.md` links and shared references.

### MCP & SkillGate Integration
This project is wired for [SkillGate](https://github.com/timsurrealedu/skillgate), a lazy-loading MCP and skill router that discovers project-scoped MCP servers and orchestrator skills on demand (keeping unused tool schemas out of the LLM's context window until needed):
- Copy `.mcp.json.example` to `.mcp.json` (setting `--directory` to your local clone path) to register `netrecon-mcp` as a project-scoped stdio MCP server, compatible with SkillGate and standard MCP clients.
- `skills/network-recon-orchestrator/SKILL.md` can be installed into SkillGate via `skillgate install` so agents discover both the orchestrator skill and `netrecon-mcp` tools automatically.

### Isolated Docker Lab (`docker-compose.lab.yml`)
```bash
docker compose -f docker-compose.lab.yml up --build
```
Spins up an internal-only Docker bridge (`lab_net`, `172.28.0.0/24`, `internal: true`, gateway `172.28.0.1`):
- `lab-target` (`172.28.0.10`): Runs `lab/mock_services.py` exposing mock FTP (21), SMTP (25), and HTTP+PDF (8080).
- `netrecon-mcp` (`172.28.0.20`): Mounts `./config/scope.yaml` read-only and `./artifacts` for scan outputs.

---

## 8. Repository Layout

| Path | Purpose |
|---|---|
| `src/netrecon_mcp/` | FastMCP server, `ScopeGuard`, async Nmap `JobManager`, protocol probes, SQLite `AssetGraph` |
| `skills/network-recon-orchestrator/` | Stage 1 orchestrator skill and service-branching / passive-OSINT handoffs |
| `stages/` | 4-stage gated recon workflow (`01_scope-lock` through `04_dossier-export`) |
| `_shared/` | Stable guardrail rules (`scope-rules.md`) and dossier contract (`dossier-schema.md`) |
| `config/scope.yaml` | Engagement allowlist, exclusions, rate limits, and host zone mappings |
| `lab/` & `docker-compose.lab.yml` | Isolated internal Docker lab with mock FTP/SMTP/HTTP+PDF target |
| `tests/` | Unit and integration tests for scope validation, probes, Nmap parsing, and state export |
| `_tools/links.py` | Workspace link and stage-input integrity checker |
| `.mcp.json.example` | Template for project-scoped MCP server registration (copy to `.mcp.json`) |
