"""Hardcoded scope guardrail engine and append-only JSONL audit logger."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field

SHELL_META_RE = re.compile(r"[;&|$`()<>\n\r\t'\"\\ ]")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
IPV4_OCTET_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")


class ScopeViolationError(ValueError):
    """Raised when a target or argument violates the engagement scope."""


class RateLimitError(RuntimeError):
    """Raised when tool invocations exceed the configured requests-per-minute."""


class ScopeConfig(BaseModel):
    engagement_id: str = "lab-netrecon-001"
    allowed_cidrs: list[str] = Field(default_factory=list)
    allowed_ips: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    excluded_ips: list[str] = Field(default_factory=list)
    allow_public_ips: bool = False
    rate_limit_rpm: int = 60
    max_concurrent_jobs: int = 3
    host_zones: dict[str, str] = Field(default_factory=dict)

    @classmethod
    def from_yaml(cls, path: Path) -> "ScopeConfig":
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls.model_validate(raw)


def load_scope_config(default_path: Path | None = None) -> ScopeConfig:
    env_path = os.environ.get("NETRECON_SCOPE_PATH")
    path = Path(env_path) if env_path else (default_path or Path("config/scope.yaml"))
    return ScopeConfig.from_yaml(path)


def _reject_shell_chars(value: str, label: str = "input") -> str:
    if not value or not isinstance(value, str):
        raise ScopeViolationError(f"Empty or invalid {label}")
    if SHELL_META_RE.search(value) or any(ord(c) < 32 for c in value):
        raise ScopeViolationError(f"Disallowed characters in {label}: {value!r}")
    return value


def _check_ipv4_strict_syntax(raw: str) -> None:
    """Reject octal, hex, integer-form, and shorthand IPv4 representations."""
    if raw.lower().startswith("0x"):
        raise ScopeViolationError(f"Hex IP notation rejected: {raw!r}")
    if raw.isdigit():
        raise ScopeViolationError(f"Integer IP notation rejected: {raw!r}")
    if "." in raw and ":" not in raw:
        parts = raw.split(".")
        if len(parts) != 4 or not all(IPV4_OCTET_RE.match(p) for p in parts):
            raise ScopeViolationError(f"Non-canonical or octal IPv4 rejected: {raw!r}")


class ScopeGuard:
    """Strict allowlist validator for IPs, CIDRs, domains, URLs, and rate limits."""

    def __init__(self, config: ScopeConfig) -> None:
        self.config = config
        self._allowed_nets = [ipaddress.ip_network(c, strict=True) for c in config.allowed_cidrs]
        self._allowed_ips = {ipaddress.ip_address(ip) for ip in config.allowed_ips}
        self._excluded_ips = {ipaddress.ip_address(ip) for ip in config.excluded_ips}
        self._allowed_domains = [d.lower().lstrip(".") for d in config.allowed_domains]
        self._timestamps: deque[float] = deque()

    def _validate_ip_obj(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            raise ScopeViolationError(f"IPv4-mapped IPv6 address rejected: {addr}")
        if addr in self._excluded_ips:
            raise ScopeViolationError(f"IP is explicitly excluded: {addr}")
        if not self.config.allow_public_ips and addr.is_global:
            raise ScopeViolationError(f"Public/global IP rejected by scope policy: {addr}")
        if addr not in self._allowed_ips and not any(addr in net for net in self._allowed_nets):
            raise ScopeViolationError(f"IP outside approved scope: {addr}")
        return str(addr)

    def validate_ip(self, raw: str) -> str:
        _reject_shell_chars(raw, "ip")
        _check_ipv4_strict_syntax(raw)
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise ScopeViolationError(f"Invalid IP address: {raw!r}") from exc
        return self._validate_ip_obj(addr)

    def validate_cidr(self, raw: str) -> str:
        _reject_shell_chars(raw, "cidr")
        ip_part, sep, prefix = raw.partition("/")
        if not sep or not prefix.isdigit():
            raise ScopeViolationError(f"Invalid CIDR: {raw!r}")
        _check_ipv4_strict_syntax(ip_part)
        try:
            net = ipaddress.ip_network(raw, strict=True)
        except ValueError as exc:
            raise ScopeViolationError(f"Invalid CIDR network: {raw!r}") from exc
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None:
            raise ScopeViolationError(f"IPv4-mapped IPv6 CIDR rejected: {raw!r}")
        if not self.config.allow_public_ips and net.is_global:
            raise ScopeViolationError(f"Public CIDR rejected by scope policy: {raw!r}")
        if not any(net.version == a.version and net.subnet_of(a) for a in self._allowed_nets):
            raise ScopeViolationError(f"CIDR outside approved scope: {raw!r}")
        if net.num_addresses == 1 and net.network_address in self._excluded_ips:
            raise ScopeViolationError(f"CIDR targets excluded IP: {raw!r}")
        return str(net)

    def validate_domain(self, raw: str) -> str:
        _reject_shell_chars(raw, "domain")
        candidate = raw.lower().rstrip(".")
        if not DOMAIN_RE.match(candidate):
            raise ScopeViolationError(f"Invalid domain name: {raw!r}")
        if not any(
            candidate == allowed or candidate.endswith(f".{allowed}")
            for allowed in self._allowed_domains
        ):
            raise ScopeViolationError(f"Domain outside approved scope: {raw!r}")
        return candidate

    def validate_target(self, raw: str) -> str:
        _reject_shell_chars(raw, "target")
        if "/" in raw:
            return self.validate_cidr(raw)
        try:
            return self.validate_ip(raw)
        except ScopeViolationError:
            return self.validate_domain(raw)

    def validate_port(self, port: int) -> int:
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            raise ScopeViolationError(f"Invalid port: {port!r}")
        return port

    def validate_url(self, raw: str, resolve_dns: bool = False) -> tuple[str, str, int]:
        _reject_shell_chars(raw, "url")
        parsed = urlparse(raw)
        if parsed.scheme not in {"http", "https"}:
            raise ScopeViolationError(f"Unsupported URL scheme: {parsed.scheme!r}")
        if parsed.username or parsed.password or "@" in parsed.netloc:
            raise ScopeViolationError("URL userinfo is not allowed")
        hostname = parsed.hostname
        if not hostname:
            raise ScopeViolationError(f"URL missing hostname: {raw!r}")
        try:
            validated_host = self.validate_ip(hostname)
        except ScopeViolationError:
            validated_host = self.validate_domain(hostname)
            if resolve_dns:
                try:
                    infos = socket.getaddrinfo(validated_host, None)
                    for info in infos:
                        self.validate_ip(info[4][0])
                except socket.gaierror as exc:
                    raise ScopeViolationError(f"DNS resolution failed for {validated_host}") from exc
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.validate_port(port)
        return raw, validated_host, port

    def check_rate_limit(self) -> None:
        now = time.monotonic()
        while self._timestamps and now - self._timestamps[0] >= 60.0:
            self._timestamps.popleft()
        if len(self._timestamps) >= self.config.rate_limit_rpm:
            raise RateLimitError(
                f"Rate limit exceeded ({self.config.rate_limit_rpm} requests/min)"
            )
        self._timestamps.append(now)

    def resolve_zone(self, ip: str) -> str:
        if ip in self.config.host_zones:
            return self.config.host_zones[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "Unknown"
        for key, zone in self.config.host_zones.items():
            if "/" in key:
                try:
                    net = ipaddress.ip_network(key, strict=True)
                    if addr.version == net.version and addr in net:
                        return zone
                except ValueError:
                    continue
        return "Unknown"


class AuditLogger:
    """Append-only JSONL audit trail for every tool invocation."""

    def __init__(self, log_path: Path, engagement_id: str) -> None:
        self.log_path = log_path
        self.engagement_id = engagement_id
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, tool: str, args: dict[str, Any], status: str, detail: str = "") -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "engagement_id": self.engagement_id,
            "tool": tool,
            "args": args,
            "status": status,
            "detail": detail,
        }
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
