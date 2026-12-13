"""SQLite-backed Normalized Asset Graph and Stage 2 dossier exporter."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from netrecon_mcp.scope import ScopeConfig

WEB_PORTS = {80, 443, 8000, 8080, 8443}


def classify_attack_surface(port: int, service: str) -> str:
    svc = (service or "").lower()
    if port in WEB_PORTS or "http" in svc:
        return "web"
    return "remote"


class AssetGraph:
    """Normalized SQLite state keyed by (ip, port, protocol)."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS hosts (
                    ip TEXT PRIMARY KEY,
                    hostname TEXT DEFAULT '',
                    zone TEXT DEFAULT 'Unknown',
                    osint_json TEXT DEFAULT '[]',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS services (
                    ip TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    service TEXT DEFAULT '',
                    product TEXT DEFAULT '',
                    version TEXT DEFAULT '',
                    banner TEXT DEFAULT '',
                    probes_json TEXT DEFAULT '{}',
                    attack_surface TEXT DEFAULT 'remote',
                    raw_artifact TEXT DEFAULT '',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (ip, port, protocol)
                );
                CREATE TABLE IF NOT EXISTS artifacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    path TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def upsert_host(self, ip: str, hostname: str = "", zone: str = "Unknown") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            row = conn.execute("SELECT hostname, zone FROM hosts WHERE ip = ?", (ip,)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO hosts (ip, hostname, zone, osint_json, first_seen, last_seen) "
                    "VALUES (?, ?, ?, '[]', ?, ?)",
                    (ip, hostname, zone, now, now),
                )
            else:
                new_hostname = hostname or row["hostname"]
                new_zone = zone if zone != "Unknown" else row["zone"]
                conn.execute(
                    "UPDATE hosts SET hostname = ?, zone = ?, last_seen = ? WHERE ip = ?",
                    (new_hostname, new_zone, now, ip),
                )

    def upsert_service(
        self,
        ip: str,
        port: int,
        protocol: str,
        service: str = "",
        product: str = "",
        version: str = "",
        banner: str = "",
        probes: dict[str, Any] | None = None,
        raw_artifact: str = "",
        zone: str = "Unknown",
    ) -> None:
        self.upsert_host(ip=ip, zone=zone)
        now = datetime.now(timezone.utc).isoformat()
        surface = classify_attack_surface(port, service)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT service, product, version, banner, probes_json, raw_artifact "
                "FROM services WHERE ip = ? AND port = ? AND protocol = ?",
                (ip, port, protocol),
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO services "
                    "(ip, port, protocol, service, product, version, banner, probes_json, "
                    "attack_surface, raw_artifact, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        ip,
                        port,
                        protocol,
                        service,
                        product,
                        version,
                        banner,
                        json.dumps(probes or {}),
                        surface,
                        raw_artifact,
                        now,
                    ),
                )
            else:
                merged_probes = json.loads(row["probes_json"] or "{}")
                if probes:
                    merged_probes.update(probes)
                conn.execute(
                    "UPDATE services SET service = ?, product = ?, version = ?, banner = ?, "
                    "probes_json = ?, attack_surface = ?, raw_artifact = ?, updated_at = ? "
                    "WHERE ip = ? AND port = ? AND protocol = ?",
                    (
                        service or row["service"],
                        product or row["product"],
                        version or row["version"],
                        banner or row["banner"],
                        json.dumps(merged_probes),
                        classify_attack_surface(port, service or row["service"]),
                        raw_artifact or row["raw_artifact"],
                        now,
                        ip,
                        port,
                        protocol,
                    ),
                )

    def merge_probe_result(
        self,
        ip: str,
        port: int,
        protocol: str,
        service: str,
        probes: dict[str, Any],
        banner: str = "",
        zone: str = "Unknown",
    ) -> None:
        self.upsert_service(
            ip=ip,
            port=port,
            protocol=protocol,
            service=service,
            banner=banner,
            probes=probes,
            zone=zone,
        )

    def add_osint_artifact(self, ip: str, artifact: dict[str, Any], zone: str = "Unknown") -> None:
        self.upsert_host(ip=ip, zone=zone)
        with self._connect() as conn:
            row = conn.execute("SELECT osint_json FROM hosts WHERE ip = ?", (ip,)).fetchone()
            items = json.loads(row["osint_json"] if row else "[]")
            items.append(artifact)
            conn.execute(
                "UPDATE hosts SET osint_json = ?, last_seen = ? WHERE ip = ?",
                (json.dumps(items), datetime.now(timezone.utc).isoformat(), ip),
            )

    def record_artifact(self, kind: str, path: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO artifacts (kind, path, created_at) VALUES (?, ?, ?)",
                (kind, path, datetime.now(timezone.utc).isoformat()),
            )

    def list_artifacts(self, kind: str | None = None) -> list[str]:
        with self._connect() as conn:
            if kind:
                rows = conn.execute(
                    "SELECT path FROM artifacts WHERE kind = ? ORDER BY id", (kind,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT path FROM artifacts ORDER BY id").fetchall()
            return [r["path"] for r in rows]

    def ingest_nmap_hosts(
        self, hosts: list[dict[str, Any]], raw_artifact: str, zone_resolver: Any
    ) -> None:
        for h in hosts:
            ip = h["ip"]
            zone = zone_resolver(ip) if zone_resolver else "Unknown"
            self.upsert_host(ip=ip, hostname=h.get("hostname", ""), zone=zone)
            for svc in h.get("services", []):
                if svc.get("state") not in {"open", "open|filtered"}:
                    continue
                self.upsert_service(
                    ip=ip,
                    port=svc["port"],
                    protocol=svc["protocol"],
                    service=svc.get("service", ""),
                    product=svc.get("product", ""),
                    version=svc.get("version", ""),
                    banner=svc.get("banner", ""),
                    probes={"nmap_scripts": svc["scripts"]} if svc.get("scripts") else None,
                    raw_artifact=raw_artifact,
                    zone=zone,
                )

    def get_asset_summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            hosts = conn.execute("SELECT ip, hostname, zone, osint_json FROM hosts ORDER BY ip").fetchall()
            services = conn.execute(
                "SELECT ip, port, protocol, service, product, version, attack_surface, probes_json "
                "FROM services ORDER BY ip, port"
            ).fetchall()

        host_summaries = []
        services_by_ip: dict[str, list[dict[str, Any]]] = {}
        surface_counts = {"remote": 0, "web": 0, "client_side": 0}
        for s in services:
            surface_counts[s["attack_surface"]] = surface_counts.get(s["attack_surface"], 0) + 1
            services_by_ip.setdefault(s["ip"], []).append(
                {
                    "port": s["port"],
                    "protocol": s["protocol"],
                    "service": s["service"],
                    "product": s["product"],
                    "version": s["version"],
                    "attack_surface": s["attack_surface"],
                    "probed": bool(json.loads(s["probes_json"] or "{}")),
                }
            )
        for h in hosts:
            osint = json.loads(h["osint_json"] or "[]")
            surface_counts["client_side"] += len(osint)
            host_summaries.append(
                {
                    "ip": h["ip"],
                    "hostname": h["hostname"],
                    "zone": h["zone"],
                    "services": services_by_ip.get(h["ip"], []),
                    "osint_count": len(osint),
                }
            )
        return {
            "host_count": len(hosts),
            "service_count": len(services),
            "surface_counts": surface_counts,
            "hosts": host_summaries,
        }

    def export_stage2_dossier(
        self,
        scope_config: ScopeConfig,
        artifacts_dir: Path,
        combined_xml_path: Path | None = None,
    ) -> dict[str, Any]:
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            host_rows = conn.execute(
                "SELECT ip, hostname, zone, osint_json FROM hosts ORDER BY ip"
            ).fetchall()
            svc_rows = conn.execute(
                "SELECT ip, port, protocol, service, product, version, banner, probes_json, attack_surface "
                "FROM services ORDER BY ip, port"
            ).fetchall()

        services_by_ip: dict[str, list[dict[str, Any]]] = {}
        attack_surfaces: dict[str, list[dict[str, Any]]] = {
            "remote": [],
            "web": [],
            "client_side": [],
        }
        for s in svc_rows:
            entry = {
                "port": s["port"],
                "protocol": s["protocol"],
                "service": s["service"],
                "product": s["product"],
                "version": s["version"],
                "banner": s["banner"],
                "probes": json.loads(s["probes_json"] or "{}"),
                "attack_surface": s["attack_surface"],
            }
            services_by_ip.setdefault(s["ip"], []).append(entry)
            bucket = s["attack_surface"] if s["attack_surface"] in attack_surfaces else "remote"
            attack_surfaces[bucket].append(
                {"ip": s["ip"], "port": s["port"], "protocol": s["protocol"], "service": s["service"]}
            )

        hosts_out = []
        for h in host_rows:
            osint = json.loads(h["osint_json"] or "[]")
            for item in osint:
                attack_surfaces["client_side"].append({"ip": h["ip"], **item})
            hosts_out.append(
                {
                    "ip": h["ip"],
                    "hostname": h["hostname"],
                    "zone": h["zone"],
                    "services": services_by_ip.get(h["ip"], []),
                    "osint_artifacts": osint,
                }
            )

        scope_list = list(scope_config.allowed_cidrs) + list(scope_config.allowed_ips)
        dossier = {
            "engagement_id": scope_config.engagement_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scope": scope_list,
            "raw_artifacts": {
                "nmap_xml": str(combined_xml_path) if combined_xml_path else "",
            },
            "hosts": hosts_out,
            "attack_surfaces": attack_surfaces,
        }
        dossier_path = artifacts_dir / "stage1_dossier.json"
        dossier_path.write_text(json.dumps(dossier, indent=2), encoding="utf-8")
        return {"dossier_path": str(dossier_path), "dossier": dossier}
