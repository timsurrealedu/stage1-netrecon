import asyncio
from pathlib import Path

import pytest
from pypdf import PdfWriter

from netrecon_mcp.jobs import build_nmap_argv
from netrecon_mcp.probes import (
    extract_pdf_metadata,
    parse_html_fingerprint,
    probe_ftp,
    probe_smtp,
)
from netrecon_mcp.scope import ScopeConfig, ScopeGuard


def test_build_nmap_argv_fixed_profiles(tmp_path: Path):
    xml = tmp_path / "out.xml"
    argv_default = build_nmap_argv("192.168.75.10", "quick_tcp", xml, enable_net_raw=False)
    assert "-sT" in argv_default
    assert argv_default[-2:] == ["--", "192.168.75.10"]

    argv_raw = build_nmap_argv("192.168.75.10", "service_tcp", xml, enable_net_raw=True)
    assert "-sS" in argv_raw
    assert "-sV" in argv_raw


def test_parse_html_fingerprint_separates_server_and_app():
    html = (
        "<html><head><title>Portal</title></head><body>"
        "<form action='/upload' method='POST'><input type='file' name='doc'/></form>"
        "<a href='/files/guide.pdf'>Guide</a>"
        "</body></html>"
    )
    res = parse_html_fingerprint(
        html=html,
        headers={"Server": "Apache/2.4.49", "X-Powered-By": "PHP/8.1.2"},
        set_cookies=["PHPSESSID=abc; HttpOnly"],
        base_url="http://192.168.75.10:8080/",
    )
    assert res["web_server"] == "Apache/2.4.49"
    assert "PHP/8.1.2" in res["web_application"]
    assert res["forms"][0]["has_file_upload"] is True
    assert res["cookies"][0]["name"] == "PHPSESSID"
    assert res["cookies"][0]["httponly"] is True
    assert res["pdf_links"] == ["http://192.168.75.10:8080/files/guide.pdf"]


@pytest.mark.asyncio
async def test_extract_pdf_metadata_local(tmp_path: Path):
    pdf_path = tmp_path / "sample.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    writer.add_metadata({"/Author": "alice.admin", "/Creator": "Writer", "/Producer": "PDFKit"})
    with pdf_path.open("wb") as fh:
        writer.write(fh)

    guard = ScopeGuard(ScopeConfig(allowed_ips=["127.0.0.1"]))
    meta = await extract_pdf_metadata(str(pdf_path), guard, allowed_base_dirs=[tmp_path])
    assert meta["author"] == "alice.admin"
    assert "alice.admin" in meta["candidate_usernames"]


@pytest.mark.asyncio
async def test_probe_ftp_and_smtp_loopback():
    async def ftp_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"220 (vsFTPd 2.3.4)\r\n")
        await writer.drain()
        while line := await reader.readline():
            cmd = line.decode().strip().upper()
            if cmd.startswith("AUTH"):
                writer.write(b"530 Login first\r\n")
            elif cmd.startswith("USER"):
                writer.write(b"331 Password required\r\n")
            elif cmd.startswith("PASS"):
                writer.write(b"230 Login successful\r\n")
            elif cmd.startswith("QUIT"):
                writer.write(b"221 Bye\r\n")
                await writer.drain()
                break
            await writer.drain()
        writer.close()

    async def smtp_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"220 mail.lab.local ESMTP\r\n")
        await writer.drain()
        while line := await reader.readline():
            cmd = line.decode().strip().upper()
            if cmd.startswith("EHLO"):
                writer.write(b"250-mail.lab.local\r\n250 STARTTLS\r\n")
            elif cmd.startswith("QUIT"):
                writer.write(b"221 Bye\r\n")
                await writer.drain()
                break
            await writer.drain()
        writer.close()

    ftp_srv = await asyncio.start_server(ftp_handler, "127.0.0.1", 0)
    smtp_srv = await asyncio.start_server(smtp_handler, "127.0.0.1", 0)
    ftp_port = ftp_srv.sockets[0].getsockname()[1]
    smtp_port = smtp_srv.sockets[0].getsockname()[1]

    async with ftp_srv, smtp_srv:
        ftp_res = await probe_ftp("127.0.0.1", ftp_port)
        assert ftp_res["anonymous_login"] is True
        assert ftp_res["tls_supported"] is False

        smtp_res = await probe_smtp("127.0.0.1", smtp_port)
        assert smtp_res["starttls_supported"] is True
        assert "mail.lab.local" in smtp_res["banner"]
