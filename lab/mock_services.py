"""Safe local-only mock services (FTP, SMTP, HTTP + PDF) for the isolated Docker lab."""

from __future__ import annotations

import asyncio
import io
from pypdf import PdfWriter


def _build_sample_pdf() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_metadata(
        {
            "/Author": "jsmith",
            "/Creator": "LibreOffice 7.4",
            "/Producer": "LibreOffice PDF Export",
            "/Title": "Internal Lab Architecture Notes",
        }
    )
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


SAMPLE_PDF = _build_sample_pdf()
SAMPLE_HTML = (
    "<html><head><title>Lab Portal</title></head><body>"
    "<h1>Lab Portal</h1>"
    "<form action='/login' method='POST'>"
    "<input type='text' name='username'/>"
    "<input type='password' name='password'/>"
    "<input type='file' name='avatar'/>"
    "</form>"
    "<a href='/docs/internal_report.pdf'>Internal Report</a>"
    "</body></html>"
).encode("utf-8")


async def handle_ftp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        writer.write(b"220 (vsFTPd 2.3.4)\r\n")
        await writer.drain()
        while True:
            line = await reader.readline()
            if not line:
                break
            cmd = line.decode("utf-8", errors="replace").strip().upper()
            if cmd.startswith("AUTH"):
                writer.write(b"530 Please login with USER and PASS.\r\n")
            elif cmd.startswith("USER"):
                writer.write(b"331 Please specify the password.\r\n")
            elif cmd.startswith("PASS"):
                writer.write(b"230 Login successful.\r\n")
            elif cmd.startswith("QUIT"):
                writer.write(b"221 Goodbye.\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"500 Unknown command.\r\n")
            await writer.drain()
    finally:
        writer.close()


async def handle_smtp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        writer.write(b"220 mail.lab.local ESMTP Postfix\r\n")
        await writer.drain()
        while True:
            line = await reader.readline()
            if not line:
                break
            cmd = line.decode("utf-8", errors="replace").strip().upper()
            if cmd.startswith("EHLO"):
                writer.write(b"250-mail.lab.local\r\n250-SIZE 10240000\r\n250 VRFY\r\n")
            elif cmd.startswith("QUIT"):
                writer.write(b"221 Bye\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"250 Ok\r\n")
            await writer.drain()
    finally:
        writer.close()


async def handle_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        req = await reader.read(2048)
        first_line = req.decode("utf-8", errors="replace").splitlines()[0] if req else ""
        if "/docs/internal_report.pdf" in first_line:
            hdr = (
                "HTTP/1.1 200 OK\r\n"
                "Server: Apache/2.4.49\r\n"
                "Content-Type: application/pdf\r\n"
                f"Content-Length: {len(SAMPLE_PDF)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("utf-8")
            writer.write(hdr + SAMPLE_PDF)
        else:
            hdr = (
                "HTTP/1.1 200 OK\r\n"
                "Server: Apache/2.4.49\r\n"
                "X-Powered-By: PHP/8.1.2\r\n"
                "Set-Cookie: PHPSESSID=lab12345; Path=/\r\n"
                "Content-Type: text/html\r\n"
                f"Content-Length: {len(SAMPLE_HTML)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("utf-8")
            writer.write(hdr + SAMPLE_HTML)
        await writer.drain()
    finally:
        writer.close()


async def main() -> None:
    ftp_srv = await asyncio.start_server(handle_ftp, "0.0.0.0", 21)
    smtp_srv = await asyncio.start_server(handle_smtp, "0.0.0.0", 25)
    http_srv = await asyncio.start_server(handle_http, "0.0.0.0", 8080)
    async with ftp_srv, smtp_srv, http_srv:
        await asyncio.gather(
            ftp_srv.serve_forever(),
            smtp_srv.serve_forever(),
            http_srv.serve_forever(),
        )


if __name__ == "__main__":
    asyncio.run(main())
