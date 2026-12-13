import json
from pathlib import Path

from netrecon_mcp.jobs import combine_nmap_xml, parse_nmap_xml
from netrecon_mcp.scope import ScopeConfig
from netrecon_mcp.state import AssetGraph

SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -sV 192.168.75.10">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.168.75.10" addrtype="ipv4"/>
    <hostnames><hostname name="web01.lab.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="21">
        <state state="open" reason="syn-ack"/>
        <service name="ftp" product="vsftpd" version="2.3.4" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.49" method="probed" conf="10"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_nmap_xml_populates_asset_graph_and_exports_dossier(tmp_path: Path):
    xml_file = tmp_path / "nmap_001.xml"
    xml_file.write_text(SAMPLE_NMAP_XML, encoding="utf-8")

    hosts = parse_nmap_xml(xml_file)
    assert len(hosts) == 1
    assert hosts[0]["ip"] == "192.168.75.10"
    assert len(hosts[0]["services"]) == 2

    graph = AssetGraph(tmp_path / "asset_graph.db")
    graph.ingest_nmap_hosts(hosts, str(xml_file), zone_resolver=lambda ip: "DMZ")
    graph.merge_probe_result(
        ip="192.168.75.10",
        port=21,
        protocol="tcp",
        service="ftp",
        banner="220 (vsFTPd 2.3.4)",
        probes={"anonymous_login": True, "tls_required": False},
        zone="DMZ",
    )
    graph.add_osint_artifact(
        "192.168.75.10",
        {"kind": "pdf_metadata", "author": "jsmith", "candidate_usernames": ["jsmith"]},
        zone="DMZ",
    )

    summary = graph.get_asset_summary()
    assert summary["host_count"] == 1
    assert summary["service_count"] == 2
    assert summary["surface_counts"] == {"remote": 1, "web": 1, "client_side": 1}

    combined = combine_nmap_xml([xml_file], tmp_path / "nmap_combined.xml")
    assert combined is not None and combined.exists()

    cfg = ScopeConfig(engagement_id="lab-001", allowed_cidrs=["192.168.75.0/24"])
    exported = graph.export_stage2_dossier(cfg, tmp_path, combined_xml_path=combined)
    dossier = json.loads(Path(exported["dossier_path"]).read_text(encoding="utf-8"))

    assert dossier["engagement_id"] == "lab-001"
    assert dossier["scope"] == ["192.168.75.0/24"]
    assert dossier["raw_artifacts"]["nmap_xml"] == str(combined)
    assert len(dossier["hosts"]) == 1
    host = dossier["hosts"][0]
    assert host["ip"] == "192.168.75.10"
    assert host["hostname"] == "web01.lab.local"
    assert host["zone"] == "DMZ"
    assert len(host["services"]) == 2
    ftp_svc = next(s for s in host["services"] if s["port"] == 21)
    assert ftp_svc["probes"]["anonymous_login"] is True
    assert ftp_svc["attack_surface"] == "remote"
    assert len(dossier["attack_surfaces"]["web"]) == 1
    assert len(dossier["attack_surfaces"]["remote"]) == 1
    assert len(dossier["attack_surfaces"]["client_side"]) == 1
