"""Read-only network service probes (DNS, FTP, SMTP, SQL, Web, PDF metadata)."""

from __future__ import annotations

import asyncio
import io
import re
import socket
import struct
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urljoin

import dns.resolver
import dns.reversename
import httpx
from pypdf import PdfReader

from netrecon_mcp.scope import ScopeGuard, ScopeViolationError

MAX_PDF_BYTES = 10 * 1024 * 1024


async def dns_enum(domain: str) -> dict[str, Any]:
    """Query A, AAAA, MX, TXT, DMARC, and PTR records for an approved domain."""

    def _query() -> dict[str, Any]:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 4.0
        records: dict[str, list[str]] = {"A": [], "AAAA": [], "MX": [], "TXT": [], "DMARC": [], "PTR": []}
        for rtype in ("A", "AAAA", "MX", "TXT"):
            try:
                ans = resolver.resolve(domain, rtype)
                records[rtype] = [r.to_text().strip('"') for r in ans]
            except Exception:
                pass
        try:
            dmarc_ans = resolver.resolve(f"_dmarc.{domain}", "TXT")
            records["DMARC"] = [r.to_text().strip('"') for r in dmarc_ans]
        except Exception:
            pass
        for ip in records["A"]:
            try:
                rev = dns.reversename.from_address(ip)
                ptr_ans = resolver.resolve(rev, "PTR")
                records["PTR"].extend(r.to_text() for r in ptr_ans)
            except Exception:
                pass
        spf = [t for t in records["TXT"] if t.lower().startswith("v=spf1")]
        return {
            "domain": domain,
            "records": records,
            "spf_present": bool(spf),
            "spf_records": spf,
            "dmarc_present": bool(records["DMARC"]),
        }

    return await asyncio.to_thread(_query)


async def _read_line(reader: asyncio.StreamReader, timeout: float) -> str:
    data = await asyncio.wait_for(reader.readline(), timeout=timeout)
    return data.decode("utf-8", errors="replace").strip()


async def probe_ftp(host: str, port: int = 21, timeout: float = 5.0) -> dict[str, Any]:
    """Read-only FTP banner grab, AUTH TLS check, and anonymous login probe."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    try:
        banner = await _read_line(reader, timeout)
        writer.write(b"AUTH TLS\r\n")
        await writer.drain()
        auth_tls_resp = await _read_line(reader, timeout)
        tls_supported = auth_tls_resp.startswith("234")

        writer.write(b"USER anonymous\r\n")
        await writer.drain()
        user_resp = await _read_line(reader, timeout)
        anon_ok = False
        pass_resp = ""
        if user_resp.startswith("331"):
            writer.write(b"PASS audit@lab.local\r\n")
            await writer.drain()
            pass_resp = await _read_line(reader, timeout)
            anon_ok = pass_resp.startswith("230")
        elif user_resp.startswith("230"):
            anon_ok = True

        writer.write(b"QUIT\r\n")
        await writer.drain()
        tls_required = "530" in user_resp and "tls" in user_resp.lower()
        return {
            "host": host,
            "port": port,
            "banner": banner,
            "tls_supported": tls_supported,
            "tls_required": tls_required,
            "anonymous_login": anon_ok,
            "auth_response": pass_resp or user_resp,
        }
    finally:
        writer.close()
        await writer.wait_closed()


async def probe_smtp(host: str, port: int = 25, timeout: float = 5.0) -> dict[str, Any]:
    """Read-only SMTP banner grab + EHLO capability check (never sends email)."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    try:
        banner = await _read_line(reader, timeout)
        writer.write(b"EHLO recon.lab.local\r\n")
        await writer.drain()
        ehlo_lines: list[str] = []
        while True:
            line = await _read_line(reader, timeout)
            if not line:
                break
            ehlo_lines.append(line)
            if len(line) >= 4 and line[3] == " ":
                break

        caps = [ln[4:].strip() for ln in ehlo_lines if len(ln) > 4]
        caps_upper = [c.upper() for c in caps]
        starttls = any(c.startswith("STARTTLS") for c in caps_upper)
        auth_methods = [c for c in caps_upper if c.startswith("AUTH")]
        vrfy = any(c.startswith("VRFY") for c in caps_upper)
        writer.write(b"QUIT\r\n")
        await writer.drain()
        return {
            "host": host,
            "port": port,
            "banner": banner,
            "capabilities": caps,
            "starttls_supported": starttls,
            "auth_methods": auth_methods,
            "vrfy_advertised": vrfy,
            "spoofing_relay_posture": (
                "unauthenticated_cleartext_risk"
                if (not starttls and not auth_methods)
                else "starttls_or_auth_present"
            ),
        }
    finally:
        writer.close()
        await writer.wait_closed()


def _parse_mysql_greeting(data: bytes) -> dict[str, Any]:
    if len(data) < 6:
        return {"raw_len": len(data), "error": "truncated greeting"}
    payload = data[4:]
    proto_ver = payload[0]
    nul_idx = payload.find(b"\x00", 1)
    server_version = payload[1:nul_idx].decode("utf-8", errors="replace") if nul_idx > 1 else ""
    return {
        "protocol_version": proto_ver,
        "server_version": server_version,
        "banner": f"MySQL {server_version}".strip(),
    }


def _build_tds_prelogin() -> bytes:
    # Minimal read-only TDS7 Pre-Login packet (version + encryption query).
    options = bytes([0x00, 0x00, 0x0B, 0x00, 0x06, 0x01, 0x00, 0x11, 0x00, 0x01, 0xFF])
    payload = options + bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    header = struct.pack(">BBHHBB", 0x12, 0x01, 8 + len(payload), 0, 0, 0)
    return header + payload


async def probe_sql_banner(
    host: str,
    port: int,
    engine: Literal["mysql", "mssql"],
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Read-only MySQL greeting or MSSQL TDS Pre-Login / UDP 1434 SQL Browser probe."""
    if engine == "mysql":
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            data = await asyncio.wait_for(reader.read(512), timeout=timeout)
            parsed = _parse_mysql_greeting(data)
            return {"host": host, "port": port, "engine": "mysql", **parsed}
        finally:
            writer.close()
            await writer.wait_closed()

    if port == 1434:
        def _udp_browser() -> str:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(b"\x02", (host, 1434))
                resp, _ = sock.recvfrom(4096)
                return resp[3:].decode("utf-8", errors="replace")

        instances = await asyncio.to_thread(_udp_browser)
        return {"host": host, "port": 1434, "engine": "mssql", "browser_instances": instances}

    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    try:
        writer.write(_build_tds_prelogin())
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(512), timeout=timeout)
        return {
            "host": host,
            "port": port,
            "engine": "mssql",
            "tds_prelogin_bytes": len(resp),
            "responded": len(resp) >= 8 and resp[0] == 0x04,
        }
    finally:
        writer.close()
        await writer.wait_closed()


class _WebHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict[str, Any]] = []
        self.pdf_links: list[str] = []
        self._current_form: dict[str, Any] | None = None
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "form":
            self._current_form = {
                "action": attr_map.get("action", ""),
                "method": attr_map.get("method", "GET").upper(),
                "inputs": [],
                "has_file_upload": False,
            }
        elif tag == "input" and self._current_form is not None:
            itype = attr_map.get("type", "text").lower()
            if itype == "file":
                self._current_form["has_file_upload"] = True
            self._current_form["inputs"].append(
                {"name": attr_map.get("name", ""), "type": itype}
            )
        elif tag == "a":
            href = attr_map.get("href", "")
            if href.lower().split("?")[0].endswith(".pdf"):
                self.pdf_links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data.strip()


def parse_html_fingerprint(
    html: str,
    headers: dict[str, str],
    set_cookies: list[str],
    base_url: str = "",
) -> dict[str, Any]:
    """Separate Web Server from Web Application and catalog forms, cookies, and PDFs."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    server_header = lower_headers.get("server", "")
    powered_by = lower_headers.get("x-powered-by", "")

    web_server = server_header or "unknown"
    web_app_hints: list[str] = []
    if powered_by:
        web_app_hints.append(powered_by)
    lower_html = html.lower()
    for marker, label in (
        ("wp-content", "WordPress"),
        ("csrfmiddlewaretoken", "Django"),
        ("phpsessid", "PHP"),
        ("jsessionid", "Java/Servlet"),
        ("__next", "Next.js"),
    ):
        if marker in lower_html or marker in " ".join(set_cookies).lower():
            web_app_hints.append(label)

    parser = _WebHTMLParser()
    parser.feed(html)

    cookies_parsed = []
    for raw_cookie in set_cookies:
        parts = [p.strip() for p in raw_cookie.split(";")]
        name = parts[0].split("=", 1)[0] if parts else ""
        flags = {p.lower() for p in parts[1:]}
        cookies_parsed.append(
            {
                "name": name,
                "secure": "secure" in flags,
                "httponly": "httponly" in flags,
                "samesite": next((p.split("=", 1)[1] for p in parts[1:] if p.lower().startswith("samesite=")), ""),
            }
        )

    pdf_links = [urljoin(base_url, link) if base_url else link for link in parser.pdf_links]
    sec_headers = {
        h: lower_headers.get(h, "")
        for h in (
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
        )
    }
    return {
        "title": parser.title,
        "web_server": web_server,
        "web_application": ", ".join(dict.fromkeys(web_app_hints)) or "unknown",
        "forms": parser.forms,
        "cookies": cookies_parsed,
        "security_headers": sec_headers,
        "pdf_links": pdf_links,
    }


async def fingerprint_web(url: str, timeout: float = 10.0) -> dict[str, Any]:
    """Fetch HTTP root/target page and separate server vs application stack."""
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, verify=False) as client:
        resp = await client.get(url)
    set_cookies = resp.headers.get_list("set-cookie")
    parsed = parse_html_fingerprint(resp.text, dict(resp.headers), set_cookies, base_url=url)
    return {"url": url, "status_code": resp.status_code, **parsed}


async def extract_pdf_metadata(
    file_path_or_url: str,
    scope_guard: ScopeGuard,
    allowed_base_dirs: list[Path],
) -> dict[str, Any]:
    """Extract PDF metadata from a scope-checked URL or local file within allowed_base_dirs."""
    raw_bytes: bytes
    source_kind: str
    if file_path_or_url.startswith(("http://", "https://")):
        scope_guard.validate_url(file_path_or_url, resolve_dns=True)
        source_kind = "url"
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, verify=False) as client:
            resp = await client.get(file_path_or_url)
            resp.raise_for_status()
            if len(resp.content) > MAX_PDF_BYTES:
                raise ScopeViolationError("PDF exceeds 10 MB size limit")
            raw_bytes = resp.content
    else:
        source_kind = "file"
        candidate = Path(file_path_or_url).resolve()
        if not any(candidate.is_relative_to(base.resolve()) for base in allowed_base_dirs):
            raise ScopeViolationError(f"Local PDF path outside allowed directories: {file_path_or_url}")
        if candidate.suffix.lower() != ".pdf" or not candidate.is_file():
            raise ScopeViolationError(f"Invalid PDF file: {file_path_or_url}")
        raw_bytes = candidate.read_bytes()

    reader = PdfReader(io.BytesIO(raw_bytes))
    meta = reader.metadata or {}
    author = str(meta.get("/Author", "") or "")
    creator = str(meta.get("/Creator", "") or "")
    producer = str(meta.get("/Producer", "") or "")
    title = str(meta.get("/Title", "") or "")
    creation_date = str(meta.get("/CreationDate", "") or "")
    mod_date = str(meta.get("/ModDate", "") or "")

    usernames: list[str] = []
    if author:
        for token in re.split(r"[,;\s]+", author.strip()):
            cleaned = re.sub(r"[^a-zA-Z0-9._-]", "", token)
            if cleaned and cleaned not in usernames:
                usernames.append(cleaned)

    return {
        "source": file_path_or_url,
        "source_kind": source_kind,
        "author": author,
        "creator": creator,
        "producer": producer,
        "title": title,
        "creation_date": creation_date,
        "mod_date": mod_date,
        "candidate_usernames": usernames,
    }
