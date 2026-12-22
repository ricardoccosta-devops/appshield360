from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from app.core.config import settings


def _is_forbidden_address(raw_ip: str) -> bool:
    ip = ipaddress.ip_address(raw_ip.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # Link-local covers cloud metadata services (169.254.169.254), never a legitimate scan target.
    return ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved


def evaluate_probe_target(base_url: str) -> str | None:
    """Return None when the server may contact base_url, otherwise the blocking reason."""
    if not settings.live_probe_enabled:
        return "blocked_live_probe_disabled"

    try:
        parsed = urlsplit(base_url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return "blocked_invalid_url"
    if parsed.scheme not in {"http", "https"} or not host or parsed.username or parsed.password:
        return "blocked_invalid_url"

    if host not in settings.probe_allowed_hosts:
        return "blocked_host_not_allowlisted"

    try:
        resolved = {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except OSError:
        return "blocked_dns_resolution_failed"
    if not resolved or any(_is_forbidden_address(addr) for addr in resolved):
        return "blocked_forbidden_address"

    return None
