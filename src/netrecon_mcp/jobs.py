"""Async Nmap job runner with fixed argv profiles and XML parsing."""

from __future__ import annotations

import asyncio
import os
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from netrecon_mcp.scope import AuditLogger, ScopeGuard
from netrecon_mcp.state import AssetGraph

NmapProfile = Literal["quick_tcp", "service_tcp", "udp_top", "ping_sweep"]


def build_nmap_argv(
    target: str,
    profile: NmapProfile,
    xml_path: Path,
    enable_net_raw: bool = False,
) -> list[str]:
    """Build a fixed argv list with '--' before the target. Never uses shell=True."""
    tcp_flag = "-sS" if enable_net_raw else "-sT"
    if profile == "quick_tcp":
        return ["nmap", tcp_flag, "-T4", "--top-ports", "100", "-Pn", "-oX", str(xml_path), "--", target]
    if profile == "service_tcp":
        return [
            "nmap",
            tcp_flag,
            "-sV",
            "--version-intensity",
            "5",
            "-T4",
            "--top-ports",
            "1000",
            "-oX",
            str(xml_path),
            "--",
            target,
        ]
    if profile == "udp_top":
        return ["nmap", "-sU", "--top-ports", "20", "-T4", "-oX", str(xml_path), "--", target]
    if profile == "ping_sweep":
        return ["nmap", "-sn", "-T4", "-oX", str(xml_path), "--", target]
    raise ValueError(f"Unsupported Nmap profile: {profile!r}")


def parse_nmap_xml(xml_source: Path | str) -> list[dict[str, Any]]:
    """Parse Nmap XML output into structured host and service dictionaries."""
    if isinstance(xml_source, Path):
        tree = ET.parse(xml_source)
        root = tree.getroot()
    else:
        root = ET.fromstring(xml_source)

    hosts: list[dict[str, Any]] = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        status = status_el.get("state", "unknown") if status_el is not None else "unknown"
        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host_el.find("address[@addrtype='ipv6']")
        if addr_el is None:
            continue
        ip = addr_el.get("addr", "")
        hostname = ""
        hn_el = host_el.find("hostnames/hostname")
        if hn_el is not None:
            hostname = hn_el.get("name", "")

        services: list[dict[str, Any]] = []
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            state = state_el.get("state", "unknown") if state_el is not None else "unknown"
            svc_el = port_el.find("service")
            svc_name = svc_el.get("name", "") if svc_el is not None else ""
            product = svc_el.get("product", "") if svc_el is not None else ""
            version = svc_el.get("version", "") if svc_el is not None else ""
            extrainfo = svc_el.get("extrainfo", "") if svc_el is not None else ""
            banner_parts = [p for p in (product, version, extrainfo) if p]
            scripts = [
                {"id": sc.get("id", ""), "output": sc.get("output", "")}
                for sc in port_el.findall("script")
            ]
            services.append(
                {
                    "port": int(port_el.get("portid", "0")),
                    "protocol": port_el.get("protocol", "tcp"),
                    "state": state,
                    "service": svc_name,
                    "product": product,
                    "version": version,
                    "extrainfo": extrainfo,
                    "banner": " ".join(banner_parts),
                    "scripts": scripts,
                }
            )
        hosts.append({"ip": ip, "hostname": hostname, "status": status, "services": services})
    return hosts


def combine_nmap_xml(xml_paths: list[Path], out_path: Path) -> Path | None:
    """Merge <host> elements from multiple Nmap XML scans into one valid XML file."""
    existing = [p for p in xml_paths if p.exists()]
    if not existing:
        return None
    combined = ET.Element("nmaprun", scanner="nmap", args="combined-stage1")
    for p in existing:
        try:
            root = ET.parse(p).getroot()
        except ET.ParseError:
            continue
        for host_el in root.findall("host"):
            combined.append(host_el)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(combined).write(out_path, encoding="utf-8", xml_declaration=True)
    return out_path


@dataclass
class ScanJob:
    job_id: str
    target: str
    profile: NmapProfile
    xml_path: Path
    status: str = "queued"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: str | None = None
    error: str | None = None
    hosts: list[dict[str, Any]] = field(default_factory=list)


class JobManager:
    """Non-blocking background job runner bounded by an asyncio.Semaphore."""

    def __init__(
        self,
        scope_guard: ScopeGuard,
        asset_graph: AssetGraph,
        audit_logger: AuditLogger,
        artifacts_dir: Path,
    ) -> None:
        self.scope_guard = scope_guard
        self.asset_graph = asset_graph
        self.audit_logger = audit_logger
        self.artifacts_dir = artifacts_dir
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self._semaphore = asyncio.Semaphore(scope_guard.config.max_concurrent_jobs)
        self._jobs: dict[str, ScanJob] = {}
        self._tasks: dict[str, asyncio.Task[None]] = {}

    def launch_nmap_scan(self, target: str, profile: NmapProfile = "quick_tcp") -> dict[str, Any]:
        job_id = uuid.uuid4().hex[:12]
        xml_path = self.artifacts_dir / f"nmap_{job_id}.xml"
        job = ScanJob(job_id=job_id, target=target, profile=profile, xml_path=xml_path)
        self._jobs[job_id] = job
        self._tasks[job_id] = asyncio.create_task(self._run_nmap(job))
        return {
            "job_id": job_id,
            "status": job.status,
            "target": target,
            "profile": profile,
            "xml_path": str(xml_path),
        }

    async def _run_nmap(self, job: ScanJob) -> None:
        enable_net_raw = os.environ.get("NETRECON_ENABLE_NET_RAW", "").lower() == "true"
        argv = build_nmap_argv(job.target, job.profile, job.xml_path, enable_net_raw=enable_net_raw)
        async with self._semaphore:
            job.status = "running"
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, stderr = await proc.communicate()
                if proc.returncode != 0:
                    job.status = "failed"
                    job.error = stderr.decode("utf-8", errors="replace").strip() or f"nmap exited {proc.returncode}"
                    self.audit_logger.log("launch_nmap_scan", {"job_id": job.job_id}, "failed", job.error)
                    return

                hosts = parse_nmap_xml(job.xml_path)
                job.hosts = hosts
                self.asset_graph.ingest_nmap_hosts(
                    hosts, str(job.xml_path), zone_resolver=self.scope_guard.resolve_zone
                )
                self.asset_graph.record_artifact("nmap_xml", str(job.xml_path))
                job.status = "completed"
                job.completed_at = datetime.now(timezone.utc).isoformat()
                self.audit_logger.log(
                    "launch_nmap_scan",
                    {"job_id": job.job_id, "target": job.target},
                    "completed",
                    f"discovered {len(hosts)} hosts",
                )
            except Exception as exc:
                job.status = "failed"
                job.error = str(exc)
                self.audit_logger.log("launch_nmap_scan", {"job_id": job.job_id}, "error", str(exc))

    def fetch_job(self, job_id: str) -> dict[str, Any]:
        job = self._jobs.get(job_id)
        if job is None:
            return {"job_id": job_id, "status": "not_found", "error": "Unknown job_id"}
        return {
            "job_id": job.job_id,
            "status": job.status,
            "target": job.target,
            "profile": job.profile,
            "created_at": job.created_at,
            "completed_at": job.completed_at,
            "xml_path": str(job.xml_path),
            "error": job.error,
            "hosts": job.hosts if job.status == "completed" else [],
        }
