import json
from pathlib import Path

import pytest

from netrecon_mcp.scope import AuditLogger, RateLimitError, ScopeConfig, ScopeGuard, ScopeViolationError


def _guard(rpm: int = 60) -> ScopeGuard:
    cfg = ScopeConfig(
        engagement_id="test-eng",
        allowed_cidrs=["192.168.75.0/24"],
        allowed_ips=["10.0.0.5"],
        allowed_domains=["lab.local"],
        excluded_ips=["192.168.75.1"],
        allow_public_ips=False,
        rate_limit_rpm=rpm,
        host_zones={"192.168.75.10": "DMZ", "192.168.75.0/24": "Internal"},
    )
    return ScopeGuard(cfg)


def test_allows_in_scope_targets():
    g = _guard()
    assert g.validate_ip("192.168.75.10") == "192.168.75.10"
    assert g.validate_ip("10.0.0.5") == "10.0.0.5"
    assert g.validate_target("192.168.75.0/24") == "192.168.75.0/24"
    assert g.validate_domain("web.lab.local") == "web.lab.local"
    assert g.resolve_zone("192.168.75.10") == "DMZ"
    assert g.resolve_zone("192.168.75.20") == "Internal"


@pytest.mark.parametrize(
    "bad_ip",
    [
        "192.168.75.1",        # excluded IP
        "10.0.0.6",            # out-of-scope private IP
        "8.8.8.8",             # public IP
        "0177.0.0.1",          # octal
        "192.168.075.10",      # leading zero octal octet
        "0x7f000001",          # hex
        "3232254730",          # integer form
        "127.1",               # shorthand
        "::ffff:192.168.75.10",# IPv4-mapped IPv6
        "::ffff:c0a8:4b0a",    # IPv4-mapped IPv6 hex
        "192.168.75.10; id",   # shell injection
        "$(whoami)",           # command substitution
    ],
)
def test_blocks_unsafe_and_out_of_scope_ips(bad_ip: str):
    g = _guard()
    with pytest.raises(ScopeViolationError):
        g.validate_ip(bad_ip)


@pytest.mark.parametrize(
    "bad_target",
    [
        "8.8.8.0/24",
        "192.168.75.10 && cat /etc/passwd",
        "evil.com",
        "192.168.75.10 | nc 1.2.3.4 4444",
    ],
)
def test_blocks_unsafe_targets(bad_target: str):
    g = _guard()
    with pytest.raises(ScopeViolationError):
        g.validate_target(bad_target)


def test_url_validation_blocks_userinfo_and_out_of_scope():
    g = _guard()
    url, host, port = g.validate_url("http://192.168.75.10:8080/login")
    assert (host, port) == ("192.168.75.10", 8080)
    with pytest.raises(ScopeViolationError):
        g.validate_url("http://user:pass@192.168.75.10/")
    with pytest.raises(ScopeViolationError):
        g.validate_url("file:///etc/passwd")
    with pytest.raises(ScopeViolationError):
        g.validate_url("https://example.com/")


def test_rate_limit_and_audit_log(tmp_path: Path):
    g = _guard(rpm=2)
    g.check_rate_limit()
    g.check_rate_limit()
    with pytest.raises(RateLimitError):
        g.check_rate_limit()

    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path, "test-eng")
    logger.log("probe_ftp", {"host": "8.8.8.8"}, "blocked", "out of scope")
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["status"] == "blocked"
    assert rec["engagement_id"] == "test-eng"
