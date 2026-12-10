"""URL validation, authorization enforcement, and SSRF protection."""

import ipaddress
import socket
from urllib.parse import urlparse


class URLSecurityError(ValueError):
    """Raised when a URL fails authorization or SSRF safety checks."""


def _is_restricted_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_target_url(
    url: str,
    *,
    authorized: bool = False,
    allow_local: bool = False,
) -> str:
    """Validate URL scheme, explicit authorization, and SSRF IP restrictions."""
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
        if _is_restricted_ip(ip_obj) and not (allow_local and ip_obj.is_loopback):
            raise URLSecurityError(
                f"Target IP '{ip_obj}' is in a restricted/private range (SSRF protection)."
            )
        return parsed.geturl()
    except ValueError:
        pass

    # Resolve DNS to prevent DNS rebinding / internal IP targeting
    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise URLSecurityError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    for _, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_restricted_ip(ip_obj) and not (allow_local and ip_obj.is_loopback):
            raise URLSecurityError(
                f"Hostname '{hostname}' resolves to restricted IP '{ip_obj}' (SSRF protection)."
            )

    return parsed.geturl()
