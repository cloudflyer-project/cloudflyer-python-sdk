"""Client hint header helpers shared by the solver clients and proxy."""

from __future__ import annotations

import re

# Client hint headers a Chromium browser sends; they must stay consistent with
# the effective User-Agent. Forwarding hints captured from a different client
# while substituting the solver's User-Agent trips bot protection
# (ScienceDirect answers CPE00001).
_CLIENT_HINT_HEADERS = (
    "sec-ch-ua",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-full-version",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-mobile",
    "sec-ch-ua-model",
    "sec-ch-ua-platform",
    "sec-ch-ua-platform-version",
    "sec-ch-ua-wow64",
)

# Chromium sends these by default, so they are restored when they were
# present; the remaining hints are dropped because their values cannot be
# derived from a User-Agent.
_DEFAULT_CLIENT_HINT_HEADERS = (
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
)

_PLATFORM_MARKERS = (
    ("windows", "Windows"),
    ("android", "Android"),
    ("iphone", "iOS"),
    ("ipad", "iOS"),
    ("mac os", "macOS"),
    ("cros", "Chrome OS"),
    ("linux", "Linux"),
    ("x11", "Linux"),
)

_CHROME_VERSION_RE = re.compile(r"chrome/(\d+)")


def align_client_hints(headers, user_agent: str) -> None:
    """Rebuild client hint headers so they match *user_agent*.

    *headers* is a case-insensitive header mapping (curl_cffi ``Headers`` or
    mitmproxy headers). Hints whose values cannot be derived from the
    User-Agent are removed instead of being forwarded contradicting it.
    """
    if not user_agent:
        return

    ua = str(user_agent).lower()
    platform = next((value for marker, value in _PLATFORM_MARKERS if marker in ua), None)
    match = _CHROME_VERSION_RE.search(ua)
    version = match.group(1) if match else None

    present = [name for name in _DEFAULT_CLIENT_HINT_HEADERS if name in headers]

    for name in _CLIENT_HINT_HEADERS:
        if name in headers:
            del headers[name]

    if platform is None or version is None:
        return

    if "sec-ch-ua" in present:
        headers["sec-ch-ua"] = (
            f'"Not_A Brand";v="24", "Chromium";v="{version}", '
            f'"Google Chrome";v="{version}"'
        )
    if "sec-ch-ua-mobile" in present:
        headers["sec-ch-ua-mobile"] = "?1" if "mobile" in ua else "?0"
    if "sec-ch-ua-platform" in present:
        headers["sec-ch-ua-platform"] = f'"{platform}"'
