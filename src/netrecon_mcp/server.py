"""Scope-locked FastMCP server exposing read-only network recon tools."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from fastmcp import FastMCP

from netrecon_mcp import probes
from netrecon_mcp.jobs import JobManager, NmapProfile, combine_nmap_xml
from netrecon_mcp.scope import AuditLogger, ScopeGuard, load_scope_config
from netrecon_mcp.state import AssetGraph

BASE_DIR = Path(os.environ.get("NETRECON_BASE_DIR", Path.cwd()))
ARTIFACTS_DIR = Path(os.environ.get("NETRECON_ARTIFACTS_DIR", BASE_DIR / "artifacts"))

_scope_cfg = load_scope_config(BASE_DIR / "config" / "scope.yaml")
_scope_guard = ScopeGuard(_scope_cfg)
_audit_logger = AuditLogger(ARTIFACTS_DIR / "audit.jsonl", _scope_cfg.engagement_id)
_asset_graph = AssetGraph(ARTIFACTS_DIR / "asset_graph.db")
_job_manager = JobManager(_scope_guard, _asset_graph, _audit_logger, ARTIFACTS_DIR)

mcp = FastMCP("netrecon-mcp")


def _guard_and_limit(tool: str, args: dict[str, Any]) -> None:
    try:
        _scope_guard.check_rate_limit()
    except Exception as exc:
        _audit_logger.log(tool, args, "blocked", str(exc))
        raise


@mcp.tool()
async def launch_nmap_scan(target: str, profile: NmapProfile = "quick_tcp") -> dict[str, Any]:
    """Launch an async read-only Nmap scan against an in-scope IP, CIDR, or domain."""
    args = {"target": target, "profile": profile}
    _guard_and_limit("launch_nmap_scan", args)
    try:
        validated = _scope_guard.validate_target(target)
    except Exception as exc:
        _audit_logger.log("launch_nmap_scan", args, "blocked", str(exc))
        raise
    _audit_logger.log("launch_nmap_scan", {"target": validated, "profile": profile}, "started")
    return _job_manager.launch_nmap_scan(validated, profile)


@mcp.tool()
async def fetch_job(job_id: str) -> dict[str, Any]:
    """Fetch status and parsed host/service results for an async Nmap job."""
    return _job_manager.fetch_job(job_id)


@mcp.tool()
async def dns_enum(domain: str) -> dict[str, Any]:
    """Query A, AAAA, MX, TXT (SPF), DMARC, and PTR records for an in-scope domain."""
    args = {"domain": domain}
    _guard_and_limit("dns_enum", args)
    try:
        validated = _scope_guard.validate_domain(domain)
    except Exception as exc:
        _audit_logger.log("dns_enum", args, "blocked", str(exc))
        raise
    res = await probes.dns_enum(validated)
    for ip in res["records"].get("A", []):
        try:
            _scope_guard.validate_ip(ip)
            _asset_graph.add_osint_artifact(
                ip,
                {"kind": "dns_enum", "domain": validated, "spf": res["spf_present"], "dmarc": res["dmarc_present"]},
                zone=_scope_guard.resolve_zone(ip),
            )
        except Exception:
            pass
    _audit_logger.log("dns_enum", {"domain": validated}, "completed")
    return res


@mcp.tool()
async def probe_ftp(host: str, port: int = 21) -> dict[str, Any]:
    """Read-only FTP banner grab, TLS check, and anonymous login check."""
    args = {"host": host, "port": port}
    _guard_and_limit("probe_ftp", args)
    try:
        validated_host = _scope_guard.validate_ip(host)
        validated_port = _scope_guard.validate_port(port)
    except Exception as exc:
        _audit_logger.log("probe_ftp", args, "blocked", str(exc))
        raise
    res = await probes.probe_ftp(validated_host, validated_port)
    _asset_graph.merge_probe_result(
        ip=validated_host,
        port=validated_port,
        protocol="tcp",
        service="ftp",
        banner=res["banner"],
        probes={
            "anonymous_login": res["anonymous_login"],
            "tls_supported": res["tls_supported"],
            "tls_required": res["tls_required"],
        },
        zone=_scope_guard.resolve_zone(validated_host),
    )
    _audit_logger.log("probe_ftp", args, "completed")
    return res


@mcp.tool()
async def probe_smtp(host: str, port: int = 25) -> dict[str, Any]:
    """Read-only SMTP banner grab and EHLO capability check (never sends emails)."""
    args = {"host": host, "port": port}
    _guard_and_limit("probe_smtp", args)
    try:
        validated_host = _scope_guard.validate_ip(host)
        validated_port = _scope_guard.validate_port(port)
    except Exception as exc:
        _audit_logger.log("probe_smtp", args, "blocked", str(exc))
        raise
    res = await probes.probe_smtp(validated_host, validated_port)
    _asset_graph.merge_probe_result(
        ip=validated_host,
        port=validated_port,
        protocol="tcp",
        service="smtp",
        banner=res["banner"],
        probes={
            "starttls_supported": res["starttls_supported"],
            "auth_methods": res["auth_methods"],
            "spoofing_relay_posture": res["spoofing_relay_posture"],
        },
        zone=_scope_guard.resolve_zone(validated_host),
    )
    _audit_logger.log("probe_smtp", args, "completed")
    return res


@mcp.tool()
async def probe_sql_banner(
    host: str,
    port: int = 3306,
    engine: Literal["mysql", "mssql"] = "mysql",
) -> dict[str, Any]:
    """Read-only MySQL greeting or MSSQL TDS Pre-Login / SQL Browser probe."""
    args = {"host": host, "port": port, "engine": engine}
    _guard_and_limit("probe_sql_banner", args)
    try:
        validated_host = _scope_guard.validate_ip(host)
        validated_port = _scope_guard.validate_port(port)
    except Exception as exc:
        _audit_logger.log("probe_sql_banner", args, "blocked", str(exc))
        raise
    res = await probes.probe_sql_banner(validated_host, validated_port, engine)
    proto = "udp" if (engine == "mssql" and validated_port == 1434) else "tcp"
    _asset_graph.merge_probe_result(
        ip=validated_host,
        port=validated_port,
        protocol=proto,
        service=engine,
        banner=res.get("banner", ""),
        probes=res,
        zone=_scope_guard.resolve_zone(validated_host),
    )
    _audit_logger.log("probe_sql_banner", args, "completed")
    return res


@mcp.tool()
async def fingerprint_web(url: str) -> dict[str, Any]:
    """Fingerprint HTTP headers, separating Web Server from Web Application, forms, and cookies."""
    args = {"url": url}
    _guard_and_limit("fingerprint_web", args)
    try:
        validated_url, host, port = _scope_guard.validate_url(url, resolve_dns=True)
    except Exception as exc:
        _audit_logger.log("fingerprint_web", args, "blocked", str(exc))
        raise
    res = await probes.fingerprint_web(validated_url)
    _asset_graph.merge_probe_result(
        ip=host,
        port=port,
        protocol="tcp",
        service="http",
        banner=res.get("web_server", ""),
        probes={
            "web_server": res["web_server"],
            "web_application": res["web_application"],
            "forms_count": len(res["forms"]),
            "has_upload_form": any(f.get("has_file_upload") for f in res["forms"]),
            "pdf_links": res["pdf_links"],
        },
        zone=_scope_guard.resolve_zone(host),
    )
    _audit_logger.log("fingerprint_web", args, "completed")
    return res


@mcp.tool()
async def extract_pdf_metadata(file_path_or_url: str) -> dict[str, Any]:
    """Extract author, creator, producer, and candidate usernames from an in-scope PDF."""
    args = {"file_path_or_url": file_path_or_url}
    _guard_and_limit("extract_pdf_metadata", args)
    try:
        res = await probes.extract_pdf_metadata(
            file_path_or_url,
            _scope_guard,
            allowed_base_dirs=[ARTIFACTS_DIR, BASE_DIR / "lab"],
        )
    except Exception as exc:
        _audit_logger.log("extract_pdf_metadata", args, "blocked", str(exc))
        raise

    if res["source_kind"] == "url":
        host = urlparse(file_path_or_url).hostname or "unknown"
        _asset_graph.add_osint_artifact(
            host,
            {
                "kind": "pdf_metadata",
                "source": file_path_or_url,
                "author": res["author"],
                "candidate_usernames": res["candidate_usernames"],
            },
            zone=_scope_guard.resolve_zone(host),
        )
    _audit_logger.log("extract_pdf_metadata", args, "completed")
    return res


@mcp.tool()
async def get_asset_summary() -> dict[str, Any]:
    """Return a concise summary of discovered hosts, services, and attack surfaces."""
    return _asset_graph.get_asset_summary()


@mcp.tool()
async def export_stage2_dossier() -> dict[str, Any]:
    """Export artifacts/stage1_dossier.json and artifacts/nmap_combined.xml for Stage 2/4."""
    xml_paths = [Path(p) for p in _asset_graph.list_artifacts("nmap_xml")]
    combined = combine_nmap_xml(xml_paths, ARTIFACTS_DIR / "nmap_combined.xml")
    res = _asset_graph.export_stage2_dossier(_scope_cfg, ARTIFACTS_DIR, combined_xml_path=combined)
    _audit_logger.log("export_stage2_dossier", {}, "completed", res["dossier_path"])
    return res


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
