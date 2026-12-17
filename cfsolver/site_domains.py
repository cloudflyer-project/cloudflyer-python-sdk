"""Public Suffix List backed site-domain resolution and hierarchical lookup."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import threading
import time
import urllib.request
from datetime import date
from pathlib import Path
from typing import Callable, Iterable, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

PUBLIC_SUFFIX_LIST_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
CACHE_FILENAME = "public_suffix_list.dat"
CACHE_MAX_AGE_DAYS = 1
_FETCH_TIMEOUT = 5.0
_RULE_LINE_RE = re.compile(r"^[^\s/<>=\"']+$")


def normalize_host(host: str) -> str:
    host = (host or "").strip()
    if not host:
        return ""
    if "://" in host:
        try:
            host = urlparse(host).hostname or ""
        except ValueError:
            host = host.split("://", 1)[1]
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    if "/" in host:
        host = host.split("/", 1)[0]
    if host.startswith("["):
        end = host.find("]")
        if end != -1:
            host = host[1:end]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.strip().lower().rstrip(".")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def default_cache_dir() -> Path:
    configured = os.environ.get("CFSOLVER_PSL_DIR")
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".cfsolver"


def _download(
    url: str = PUBLIC_SUFFIX_LIST_URL, timeout: float = _FETCH_TIMEOUT
) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "cfsolver"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def _valid_psl(text: Optional[str]) -> bool:
    """Reject empty downloads and non-PSL payloads such as HTML error pages."""
    if not text or not text.strip():
        return False
    rules = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if not _RULE_LINE_RE.match(line):
            return False
        rules += 1
    return rules > 0


class _RuleSet:
    """Parsed PSL rules supporting exact, wildcard and exception entries."""

    def __init__(self, text: str):
        self.exact: set[str] = set()
        self.wildcards: set[str] = set()
        self.exceptions: set[str] = set()
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0]
            if rule.startswith("!"):
                self.exceptions.add(rule[1:].lower())
            elif rule.startswith("*."):
                self.wildcards.add(rule[2:].lower())
            else:
                self.exact.add(rule.lower())

    def public_suffix(self, host: str) -> Optional[str]:
        """Return the longest matching public suffix, or None when none matches."""
        labels = host.split(".")
        best: Optional[tuple[int, str]] = None
        for index in range(len(labels)):
            candidate = ".".join(labels[index:])
            if candidate in self.exceptions:
                suffix = ".".join(labels[index + 1 :])
                return suffix or None
            count = len(labels) - index
            wildcard_parent = (
                ".".join(labels[index + 1 :]) if index + 1 < len(labels) else ""
            )
            if candidate in self.exact or wildcard_parent in self.wildcards:
                if best is None or count > best[0]:
                    best = (count, candidate)
        return best[1] if best else None


class SiteDomainResolver:
    """Resolve registrable site domains using a locally cached Public Suffix List."""

    def __init__(
        self,
        cache_dir: Optional[os.PathLike] = None,
        *,
        fetcher: Optional[Callable[[], str]] = None,
        today: Optional[Callable[[], date]] = None,
    ):
        self.cache_dir = (
            Path(cache_dir) if cache_dir is not None else default_cache_dir()
        )
        self.cache_path = self.cache_dir / CACHE_FILENAME
        self._fetcher = fetcher
        self._today = today or date.today
        self._rules: Optional[_RuleSet] = None
        self._fallback = False
        self._lock = threading.Lock()
        self._loaded = False

    def _fetch(self) -> str:
        if self._fetcher is not None:
            return self._fetcher()
        return _download()

    def _record_date(self, path: Path) -> date:
        return date.fromtimestamp(path.stat().st_mtime)

    def _is_stale(self, path: Path) -> bool:
        stale_before = date.fromordinal(self._today().toordinal() - CACHE_MAX_AGE_DAYS)
        return self._record_date(path) < stale_before

    def _load(self) -> None:
        with self._lock:
            if self._loaded:
                return
            path = self.cache_path
            text: Optional[str] = None
            need_fetch = not path.exists()
            if not need_fetch:
                try:
                    need_fetch = self._is_stale(path)
                except OSError:
                    need_fetch = True
            if need_fetch:
                try:
                    downloaded = self._fetch()
                    if not _valid_psl(downloaded):
                        raise ValueError("invalid public suffix list")
                    os.makedirs(self.cache_dir, exist_ok=True)
                    temp_path = path.with_suffix(
                        f".tmp.{os.getpid()}.{int(time.time() * 1000)}"
                    )
                    temp_path.write_text(downloaded, encoding="utf-8")
                    os.replace(temp_path, path)
                    text = downloaded
                except Exception as exc:
                    logger.warning("Public Suffix List refresh failed: %s", exc)
                    if path.exists():
                        try:
                            text = path.read_text(encoding="utf-8")
                        except OSError:
                            text = None
                    if text is None:
                        self._fallback = True
                        self._rules = None
                        self._loaded = True
                        return
            if text is None:
                try:
                    text = path.read_text(encoding="utf-8")
                except OSError:
                    self._fallback = True
                    self._loaded = True
                    return
            self._rules = _RuleSet(text) if _valid_psl(text) else None
            self._fallback = self._rules is None
            self._loaded = True

    def ensure_loaded(self) -> None:
        """Load the cached list and refresh it when stale (startup warm-up)."""
        self._load()

    def _suffix(self, host: str) -> Optional[str]:
        self._load()
        if self._rules is not None:
            return self._rules.public_suffix(host)
        return None

    def site(self, host: str) -> str:
        """Return the registrable site domain for a host.

        Falls back to the last two labels (or the single label for one-label
        hosts) when the suffix list is unavailable.
        """
        host = normalize_host(host)
        if not host or _is_ip(host) or "." not in host:
            return host
        suffix = self._suffix(host)
        labels = host.split(".")
        if suffix and labels[-len(suffix.split(".")) :] == suffix.split("."):
            suffix_labels = suffix.split(".")
            remaining = labels[: len(labels) - len(suffix_labels)]
            if remaining:
                return ".".join(remaining[-1:] + suffix_labels)
            return suffix
        return ".".join(labels[-2:])

    def domain_levels(self, host: str) -> list[str]:
        """Return candidate hosts from the exact host up to its site domain."""
        host = normalize_host(host)
        if not host:
            return []
        site = self.site(host)
        if not site or host == site:
            return [host]
        labels = host.split(".")
        site_labels = site.split(".")
        levels = []
        for index in range(len(labels) - len(site_labels) + 1):
            levels.append(".".join(labels[index:]))
        return levels or [host]

    def related_hosts(self, host: str, known_hosts: Iterable[str]) -> list[str]:
        """Order cached hosts to try: exact host, then parents, checking
        siblings/subdomains at each level before moving further up."""
        host = normalize_host(host)
        if not host:
            return []
        known = {normalize_host(item) for item in known_hosts if item}
        ordered: list[str] = []
        seen: set[str] = set()
        if host in known:
            ordered.append(host)
            seen.add(host)
        for level in self.domain_levels(host)[1:]:
            if level in known and level not in seen:
                ordered.append(level)
                seen.add(level)
            suffix = "." + level
            for candidate in sorted(item for item in known if item.endswith(suffix)):
                if candidate not in seen:
                    ordered.append(candidate)
                    seen.add(candidate)
        return ordered


_resolver: Optional[SiteDomainResolver] = None
_resolver_lock = threading.Lock()


def get_resolver() -> SiteDomainResolver:
    """Return the process-wide PSL resolver (initialised at startup)."""
    global _resolver
    if _resolver is None:
        with _resolver_lock:
            if _resolver is None:
                _resolver = SiteDomainResolver()
    return _resolver


def related_hosts(
    host: str, known_hosts: Iterable[str], resolver: Optional[SiteDomainResolver] = None
) -> list[str]:
    return (resolver or get_resolver()).related_hosts(host, known_hosts)
