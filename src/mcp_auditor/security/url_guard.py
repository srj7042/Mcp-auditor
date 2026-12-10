"""URL validation, authorization enforcement, SSRF protection, and safe redirect-validated HTTP fetch."""

import ipaddress
import socket
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

import httpx


class URLSecurityError(ValueError):
    """Raised when a URL fails authorization or SSRF safety checks."""


_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_THIS_NET = ipaddress.IPv4Network("0.0.0.0/8")
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def is_ip_allowed(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_local: bool = False,
) -> bool:
    """Return True iff ip_obj is a globally routable unicast address (or loopback when allow_local=True)."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj.is_loopback:
        return allow_local

    if isinstance(ip_obj, ipaddress.IPv4Address) and (
        ip_obj in _CGNAT_NET or ip_obj in _THIS_NET
    ):
        return False

    return bool(ip_obj.is_global) and not ip_obj.is_multicast


def validate_and_resolve_url(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
) -> tuple[str, str]:
    """Validate URL scheme, authorization, and all DNS A/AAAA records; return (canonical_url, validated_ip)."""
    if not authorized:
        raise URLSecurityError(
            "Explicit authorization is required before scanning any website or URL "
            "(pass authorized=True only for targets you own or are authorized to test)."
        )

    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise URLSecurityError(f"Unsupported URL scheme '{parsed.scheme}'. Use http or https.")
    if not parsed.hostname:
        raise URLSecurityError("URL must include a valid hostname.")

    hostname = parsed.hostname.lower()
    if hostname in ("localhost", "localhost.localdomain") and not allow_local:
        raise URLSecurityError(
            "Scanning localhost is blocked by default to prevent SSRF. "
            "Pass allow_local=True only when explicitly auditing a local dev server."
        )

    # Check literal IP addresses directly
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if not is_ip_allowed(ip_obj, allow_local=allow_local):
            raise URLSecurityError(
                f"Target IP '{ip_obj}' is in a restricted/non-global range (SSRF protection)."
            )
        return parsed.geturl(), str(ip_obj)
    except URLSecurityError:
        raise
    except ValueError:
        pass

    # Resolve all A/AAAA records and reject if ANY record is non-global/restricted
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise URLSecurityError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    validated_ips: list[str] = []
    for _, _, _, _, sockaddr in addr_info:
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if not is_ip_allowed(ip_obj, allow_local=allow_local):
            raise URLSecurityError(
                f"Hostname '{hostname}' resolves to restricted IP '{ip_obj}' (SSRF protection)."
            )
        if ip_str not in validated_ips:
            validated_ips.append(ip_str)

    if not validated_ips:
        raise URLSecurityError(f"No valid IP addresses resolved for '{hostname}'.")

    return parsed.geturl(), validated_ips[0]


def validate_target_url(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
) -> str:
    """Validate URL scheme, explicit authorization, and SSRF IP restrictions."""
    safe_url, _ = validate_and_resolve_url(url, authorized=authorized, allow_local=allow_local)
    return safe_url


def _build_pinned_url(original_url: str, validated_ip: str) -> tuple[str, str, str]:
    """Rewrite URL to connect directly to validated_ip while preserving Host and SNI hostname."""
    parsed = urlparse(original_url)
    ip_obj = ipaddress.ip_address(validated_ip)
    host_part = f"[{validated_ip}]" if isinstance(ip_obj, ipaddress.IPv6Address) else validated_ip
    port_suffix = f":{parsed.port}" if parsed.port else ""
    pinned_netloc = f"{host_part}{port_suffix}"
    pinned_url = urlunparse(
        (parsed.scheme, pinned_netloc, parsed.path or "/", parsed.params, parsed.query, "")
    )
    return pinned_url, parsed.netloc, (parsed.hostname or "")


def safe_http_get(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
    timeout_seconds: int = 15,
    headers: dict[str, str] | None = None,
    max_redirects: int = 5,
    client: httpx.Client | None = None,
) -> tuple[str, httpx.Response]:
    """Perform an SSRF-safe HTTP GET, pinning DNS to validated IP and re-validating every redirect hop."""
    current_url = url
    own_client = client is None
    http_client = client or httpx.Client(timeout=timeout_seconds, follow_redirects=False)

    try:
        for _hop in range(max_redirects + 1):
            safe_url, validated_ip = validate_and_resolve_url(
                current_url, authorized=authorized, allow_local=allow_local
            )
            pinned_url, orig_host, sni_host = _build_pinned_url(safe_url, validated_ip)
            req_headers = dict(headers or {})
            req_headers.setdefault("Host", orig_host)
            extensions: dict[str, Any] = {}
            if urlparse(safe_url).scheme == "https" and sni_host:
                extensions["sni_hostname"] = sni_host

            resp = http_client.get(pinned_url, headers=req_headers, extensions=extensions)
            if resp.status_code in _REDIRECT_STATUSES and "location" in resp.headers:
                next_url = urljoin(safe_url, resp.headers["location"])
                current_url = next_url
                continue
            return safe_url, resp

        raise URLSecurityError(f"Exceeded maximum redirect hops ({max_redirects}).")
    finally:
        if own_client:
            http_client.close()
