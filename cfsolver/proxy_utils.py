"""Proxy URL helpers shared by the solver clients and the transparent proxy."""

from __future__ import annotations

from typing import Optional

# Proxy-side hostname resolution. libcurl treats socks5:// as "resolve locally,
# send the proxy an IP" and socks5h:// as "send the proxy the hostname". The
# local resolver stalls on Windows inside curl_cffi's asyncio multi loop (the
# SOCKS greeting completes, then no CONNECT request is sent for a hostname
# target), while socks5h:// works. Asking the proxy to resolve is also what a
# proxy is for, and pywssocks already sends the hostname to the proxy.
_SESSION_PROXY_SCHEMES = {
    "socks5": "socks5h",
    "socks4": "socks4a",
}

# pproxy only knows the base protocol names; its SOCKS5 connect already sends
# the target as a domain name.
_PPROXY_SCHEMES = {
    "socks": "socks5",
    "socks5h": "socks5",
    "socks4a": "socks4",
}


def normalize_session_proxy(proxy_url: Optional[str]) -> Optional[str]:
    """Return the proxy URL to hand to curl_cffi (proxy-side DNS for SOCKS)."""
    if not proxy_url:
        return proxy_url
    scheme, sep, rest = proxy_url.partition("://")
    if not sep:
        return proxy_url
    mapped = _SESSION_PROXY_SCHEMES.get(scheme.lower())
    return f"{mapped}://{rest}" if mapped else proxy_url


def normalize_pproxy_scheme(scheme: str) -> str:
    """Map a proxy URL scheme onto the protocol names pproxy understands."""
    lowered = (scheme or "").lower()
    return _PPROXY_SCHEMES.get(lowered, lowered)
