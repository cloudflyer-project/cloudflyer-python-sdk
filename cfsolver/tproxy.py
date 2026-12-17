"""
Transparent proxy with Cloudflare challenge detection using cloud API.

This module provides a MITM proxy that automatically detects and solves
Cloudflare challenges using the CloudFlyer cloud API, without requiring
a local browser instance.
"""

import asyncio
import functools
import logging
import socket
import threading
import time
import signal
from collections import OrderedDict
from typing import Optional, Dict, Any, Tuple
from urllib.parse import urlparse

from mitmproxy import http, options, ctx
from mitmproxy.tools.dump import DumpMaster

from .async_client import AsyncCloudflareSolver
from .connection_pool import (
    MODE_DEFAULT,
    MODE_PINNED,
    NoPinnedConnection,
    PinnedConnectionClosed,
    PinnedConnectionError,
    PinnedConnectionPool,
    normalize_mode,
)
from .cookie_utils import find_cookie_value as _find_cookie_value
from .detection import Detection, detect as detect_challenge
from .exceptions import CFSolverProxyError
from .proxy_utils import normalize_pproxy_scheme
from .site_domains import get_resolver, normalize_host

logger = logging.getLogger(__name__)


def _is_cleared_response(response: http.Response) -> bool:
    """A solved response may only seed the cache when the challenge is gone."""
    if not 200 <= response.status_code < 400:
        return False
    return not detect_challenge(response)


class _SolveFlight:
    """One in-flight solve; its result outlives cache-disabled/expired entries."""

    def __init__(self):
        self.done = asyncio.Event()
        self.clearance: Optional[Tuple[str, str, Optional[str], Optional[str]]] = None


# Header used to exclude a single request from cf_clearance injection and
# caching. It never reaches the upstream server.
DEFAULT_SKIP_HEADER = "X-CFSolver-Skip"


class BypassRule:
    """A direct pass-through rule for the transparent proxy.

    Matching requests skip challenge detection, solving and caching entirely.

    Supported specs (one per rule string):
        host:example.com       exact host
        host:*.example.com     a host and all of its subdomains
        suffix:.jpg            URL path suffix (query string is ignored)

    An explicit ``=direct`` action suffix is accepted; ``direct`` is the only
    supported action.
    """

    def __init__(self, spec: str):
        raw = (spec or "").strip()
        if not raw:
            raise ValueError("empty rule")

        pattern, _, action = raw.partition("=")
        action = action.strip().lower()
        if action and action != "direct":
            raise ValueError(
                f"unsupported rule action {action!r} in {raw!r}; "
                "only 'direct' is supported"
            )

        kind, sep, value = pattern.strip().partition(":")
        kind = kind.strip().lower()
        value = value.strip().lower()
        if not sep or kind not in ("host", "suffix") or not value:
            raise ValueError(
                f"invalid rule {raw!r}; expected 'host:PATTERN', "
                "'host:*.example.com' or 'suffix:.jpg'"
            )

        self.spec = raw
        self.kind = kind
        self.value = value
        self.host_suffix = False
        if kind == "host":
            if self.value.startswith("*.") or self.value.startswith("."):
                self.host_suffix = True
                self.value = self.value.lstrip("*.")
                if not self.value:
                    raise ValueError(f"invalid rule {raw!r}: empty host pattern")

    def matches(self, host: str, url: str) -> bool:
        """Check whether a request host and URL match this rule."""
        host = (host or "").lower()
        if self.kind == "host":
            if self.host_suffix:
                return host == self.value or host.endswith("." + self.value)
            return host == self.value
        return urlparse(url).path.lower().endswith(self.value)


class CloudflareDetector:
    """Cloudflare challenge detection logic."""

    def __init__(
        self,
        extra_title_indicators: Optional[list] = None,
        extra_cf_indicators: Optional[list] = None,
    ):
        """
        Initialize detector with optional extra indicators.

        Args:
            extra_title_indicators: Additional title patterns to detect challenge pages
            extra_cf_indicators: Additional Cloudflare-specific indicators
        """
        self.user_markers = list(extra_title_indicators or []) + list(
            extra_cf_indicators or []
        )

    def detect(self, response: http.Response, url: str = "") -> Detection:
        """Classify a response, reporting blocks and near misses."""
        result = detect_challenge(response, overrides=self.user_markers)
        if result.is_block:
            logger.warning(
                f"Cloudflare block ({result.reason}) for {url}: "
                "not a challenge, leaving the response untouched"
            )
        elif result.is_suspicious:
            logger.debug(
                f"Challenge not confirmed for {url} "
                f"(weak markers only: {', '.join(result.markers)})"
            )
        return result

    def is_cloudflare_challenge(self, response: http.Response) -> bool:
        """Check if response contains Cloudflare challenge."""
        if not response or not response.content:
            return False
        return bool(self.detect(response))


class CloudAPIProxyAddon:
    """MITM addon for transparent proxy with cloud-based challenge solving."""

    # Flow metadata key marking a request that carries the skip header
    _SKIP_CACHE_META = "cfsolver_skip_cache"
    # Flow metadata key marking a request already answered from a pinned connection
    _PINNED_META = "cfsolver_pinned_response"
    _MAX_CACHE_HOSTS = 1024
    _MAX_USER_AGENTS_PER_HOST = 16

    def __init__(
        self,
        api_key: str,
        api_base: str = "https://solver.zetx.site",
        user_proxy: Optional[str] = None,
        api_proxy: Optional[str] = None,
        impersonate: str = "chrome",
        enable_detection: bool = True,
        no_cache: bool = False,
        timeout: int = 120,
        polling_interval: float = 2.0,
        extra_title_indicators: Optional[list] = None,
        extra_cf_indicators: Optional[list] = None,
        rules: Optional[list] = None,
        success_ttl: float = -1,
        failure_ttl: float = 0,
        skip_header: Optional[str] = DEFAULT_SKIP_HEADER,
        mode: str = MODE_DEFAULT,
    ):
        if success_ttl < -1 or failure_ttl < -1:
            raise ValueError(
                "success_ttl and failure_ttl must be -1 (forever), 0 or "
                "a positive number of seconds"
            )
        self.api_key = api_key
        self.api_base = api_base.rstrip("/")
        self.user_proxy = user_proxy
        self.api_proxy = api_proxy
        self.impersonate = impersonate
        self.enable_detection = enable_detection
        self.no_cache = no_cache
        self.timeout = timeout
        self.polling_interval = polling_interval
        self.success_ttl = success_ttl
        self.failure_ttl = failure_ttl
        self.rules = [BypassRule(spec) for spec in (rules or [])]
        self.skip_header = (skip_header or "").strip() or None
        self.mode = normalize_mode(mode)
        self._pinned_pool = (
            PinnedConnectionPool(proxy=user_proxy) if self.mode == MODE_PINNED else None
        )

        self.detector = (
            CloudflareDetector(
                extra_title_indicators=extra_title_indicators,
                extra_cf_indicators=extra_cf_indicators,
            )
            if enable_detection
            else None
        )

        # Coordination results are independent of the persistent clearance store.
        self.host_locks: Dict[str, _SolveFlight] = {}
        self.host_lock = asyncio.Lock()

        # Store cf_clearance cookies keyed by host and User-Agent
        # Structure: {host: {user_agent: (cf_clearance, stored_at)}}
        self.cf_clearance_store: (
            "OrderedDict[str, OrderedDict[str, Tuple[str, float]]]"
        ) = OrderedDict()
        # Failed-solve cooldown: {host: monotonic deadline}
        self.solve_failures: "OrderedDict[str, float]" = OrderedDict()
        # Solved host -> registrable site domain association (PSL backed)
        self.site_domains: Dict[str, str] = {}
        self._store_lock = threading.Lock()

    def _create_solver(self) -> AsyncCloudflareSolver:
        # A solver owns mutable TLS, UA, cookies and a tunnel. Never share it
        # between flows; only the proxy's explicit clearance policy is shared.
        kwargs: Dict[str, Any] = {}
        if self.mode == MODE_PINNED:
            kwargs["mode"] = MODE_PINNED
            kwargs["connection_pool"] = self._pinned_pool
        return AsyncCloudflareSolver(
            api_key=self.api_key,
            api_base=self.api_base,
            proxy=self.user_proxy,
            api_proxy=self.api_proxy,
            impersonate=self.impersonate,
            solve=True,
            on_challenge=True,
            use_cache=False,
            polling_interval=self.polling_interval,
            **kwargs,
        )

    @staticmethod
    def _remove_hop_by_hop_headers(headers: Dict[str, str]) -> None:
        excluded = {
            "connection",
            "proxy-connection",
            "keep-alive",
            "transfer-encoding",
            "te",
            "trailer",
            "upgrade",
            "proxy-authorization",
            "proxy-authenticate",
        }
        for name, value in headers.items():
            if name.lower() == "connection":
                excluded.update(token.strip().lower() for token in value.split(","))
        for name in list(headers):
            if name.lower() in excluded:
                del headers[name]

    @staticmethod
    def _cookie_fields(headers) -> list[str]:
        """Return every Cookie header field as sent, never comma-joined."""
        try:
            return list(headers.get_all("cookie"))
        except Exception:
            value = headers.get("Cookie", "")
            return [value] if value else []

    @classmethod
    def _join_cookie_fields(cls, fields) -> str:
        return "; ".join(
            p.strip() for field in fields for p in field.split(";") if p.strip()
        )

    def _prepare_forward_headers(
        self,
        flow: http.HTTPFlow,
        *,
        user_agent: Optional[str] = None,
        cf_clearance: Optional[str] = None,
    ) -> Dict[str, str]:
        """Build the headers forwarded to the target for a flow request."""
        headers = {
            key: value
            for key, value in flow.request.headers.items(multi=True)
            if (not self.skip_header or key.lower() != self.skip_header.lower())
            and key.lower() != "cookie"
        }
        cookie_fields = self._cookie_fields(flow.request.headers)
        if user_agent:
            headers = {k: v for k, v in headers.items() if k.lower() != "user-agent"}
            headers["User-Agent"] = user_agent

        if cf_clearance or cookie_fields:
            # Ensure cf_clearance is present for this fetch. Multiple Cookie
            # fields arrive joined with commas in .items(); join with "; ".
            cookie_parts = [
                p.strip()
                for field in cookie_fields
                for p in field.split(";")
                if p.strip()
                and (
                    not cf_clearance
                    or not p.strip().lower().startswith("cf_clearance=")
                )
            ]
            if cf_clearance:
                cookie_parts.append(f"cf_clearance={cf_clearance}")
            if cookie_parts:
                headers["Cookie"] = "; ".join(cookie_parts)

        self._remove_hop_by_hop_headers(headers)
        headers = {k: v for k, v in headers.items() if k.lower() != "host"}
        return headers

    def _build_mitm_response(
        self,
        status_code: int,
        header_items,
        content: bytes,
        method: str,
    ) -> http.Response:
        response_headers = http.Headers(
            (
                name.encode("utf-8", "surrogateescape"),
                value.encode("utf-8", "surrogateescape"),
            )
            for name, value in header_items
        )
        self._remove_hop_by_hop_headers(response_headers)
        if method == "HEAD" or status_code in (204, 304):
            # These headers describe the representation, not the empty wire body.
            response = http.Response.make(status_code)
            response.headers = response_headers
            response.raw_content = b""
            return response
        return http.Response.make(status_code, content, response_headers)

    async def _fetch_via_solver(
        self,
        flow: http.HTTPFlow,
        url: str,
        *,
        solve: bool,
        solver: AsyncCloudflareSolver,
        user_agent: Optional[str] = None,
        cf_clearance: Optional[str] = None,
    ) -> Optional[http.Response]:
        """Fetch URL using AsyncCloudflareSolver and return mitmproxy Response."""
        try:
            if solve:
                # The upstream flow already confirmed a challenge. Solve before
                # sending the body again, rather than probing with another POST.
                await solver._solve_challenge(url, use_cache=False)
                user_agent, cf_clearance = (
                    await self._try_extract_clearance_from_solver(url, solver)
                )

            headers = self._prepare_forward_headers(
                flow, user_agent=user_agent, cf_clearance=cf_clearance
            )

            resp = await solver.request(
                flow.request.method,
                url,
                headers=headers,
                data=flow.request.raw_content or None,
                allow_redirects=False,
                solve=False,
                on_challenge=True,
                use_cache=False,
            )

            items = (
                resp.headers.multi_items()
                if hasattr(resp.headers, "multi_items")
                else resp.headers.items()
            )
            if flow.request.method == "HEAD" or resp.status_code in (204, 304):
                return self._build_mitm_response(
                    resp.status_code, items, b"", flow.request.method
                )
            return self._build_mitm_response(
                resp.status_code, items, resp.content, flow.request.method
            )
        except Exception as e:
            logger.error(f"Failed to fetch {url} via solver: {e}")
            return None

    async def _try_extract_clearance_from_solver(
        self, url: str, solver: AsyncCloudflareSolver
    ) -> Tuple[Optional[str], Optional[str]]:
        """Best-effort extract (user_agent, cf_clearance) from solver session state."""
        user_agent: Optional[str] = None
        cf_clearance: Optional[str] = None

        try:
            session = await solver._get_session()  # internal but stable in this SDK
            try:
                user_agent = session.headers.get("User-Agent")
            except Exception:
                user_agent = None

            try:
                cf_clearance = _find_cookie_value(session.cookies, "cf_clearance", url)
            except Exception:
                cf_clearance = None
        except Exception:
            return None, None

        return user_agent, cf_clearance

    async def _resolve_flow(self, flow, url, *, solve, clearance=None):
        """Fetch in a request-owned solver and return a shareable clearance snapshot."""
        async with self._create_solver() as solver:
            kwargs = {}
            if clearance:
                user_agent, cf_clearance, ja3, akamai = clearance
                await solver._reset_session(ja3=ja3, akamai=akamai)
                kwargs = {"user_agent": user_agent, "cf_clearance": cf_clearance}
            result = await asyncio.wait_for(
                self._fetch_via_solver(flow, url, solve=solve, solver=solver, **kwargs),
                timeout=float(self.timeout),
            )
            snapshot = None
            if result and _is_cleared_response(result):
                ua, cf = await self._try_extract_clearance_from_solver(url, solver)
                if ua and cf:
                    snapshot = (ua, cf, solver._ja3, solver._akamai)
            return result, snapshot

    def _find_stored_clearance(
        self, flow: http.HTTPFlow
    ) -> Optional[Tuple[str, str, str]]:
        """Resolve (host, user_agent, cf_clearance) from the clearances store."""
        host = normalize_host(flow.request.host)
        if not host:
            return None
        ua = flow.request.headers.get("User-Agent")
        with self._store_lock:
            known_hosts = list(self.cf_clearance_store.keys())
        candidates = (
            get_resolver().related_hosts(host, known_hosts) if known_hosts else []
        )
        for candidate in candidates:
            cf = self.get_cf_clearance(candidate, ua) if ua else None
            if cf:
                return candidate, ua, cf
            stored = self.get_cf_clearance_for_host(candidate)
            if stored:
                stored_ua, stored_cf = stored
                return candidate, (stored_ua or ua), stored_cf
        return None

    async def dispatch_pinned(self, flow: http.HTTPFlow) -> bool:
        """Answer a flow from a pinned connection when one matches.

        Returns True when the response was produced locally and the flow must
        not be forwarded upstream. A closed or invalidated pinned connection
        returns False so the normal flow retries with the stored clearance.
        """
        if self.mode != MODE_PINNED or self._pinned_pool is None or self.no_cache:
            return False
        if flow.response is not None:
            return False
        if flow.metadata.get(self._SKIP_CACHE_META) or self._is_direct(flow):
            return False
        found = self._find_stored_clearance(flow)
        if not found:
            return False
        _, user_agent, cf_clearance = found
        url = flow.request.pretty_url
        parsed = urlparse(url)
        host = normalize_host(parsed.hostname or "")
        if not host:
            return False
        scheme = (parsed.scheme or "https").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        headers = self._prepare_forward_headers(
            flow, user_agent=user_agent, cf_clearance=cf_clearance
        )
        body = flow.request.raw_content or None
        loop = asyncio.get_running_loop()
        try:
            response = await loop.run_in_executor(
                None,
                functools.partial(
                    self._pinned_pool.send,
                    host,
                    scheme,
                    port,
                    flow.request.method,
                    url,
                    headers=list(headers.items()),
                    body=body,
                    clearance=cf_clearance,
                    user_agent=user_agent,
                ),
            )
        except NoPinnedConnection:
            return False
        except PinnedConnectionClosed:
            logger.info(
                "[Pinned] Connection for %s closed; retrying with the stored "
                "clearance on a new connection",
                host,
            )
            return False
        except PinnedConnectionError as exc:
            logger.info(
                "[Pinned] Send to %s failed (%s); retrying with the stored "
                "clearance on a new connection",
                host,
                exc,
            )
            return False
        except Exception as exc:
            logger.debug("[Pinned] Dispatch error for %s: %s", host, exc)
            return False

        if self.detector and self.detector.detect(response, url).is_challenge:
            logger.info(
                "[Pinned] Clearance challenge on pinned connection for %s; "
                "invalidating it and re-solving",
                host,
            )
            self._pinned_pool.invalidate_clearance(cf_clearance, reason=host)
            return False

        flow.response = self._build_mitm_response(
            response.status_code,
            response.headers.multi_items(),
            response.content,
            flow.request.method,
        )
        flow.metadata[self._PINNED_META] = True
        logger.debug("[Pinned] Served %s from locked connection", url)
        return True

    def close(self) -> None:
        """Close pinned connections owned by this addon context."""
        pool = self._pinned_pool
        if pool is not None:
            pool.close()

    def done(self) -> None:
        self.close()

    @classmethod
    def inject_cookie(
        cls, flow: http.HTTPFlow, cookie_name: str, cookie_value: str
    ) -> None:
        """Safely inject or update a cookie in the request headers."""
        if not cookie_name or not cookie_value:
            return
        try:
            original = cls._join_cookie_fields(cls._cookie_fields(flow.request.headers))
            cookies = []
            cookie_name_lower = cookie_name.lower()
            target_updated = False
            for part in original.split(";"):
                part = part.strip()
                if not part:
                    continue
                current_name = part.split("=", 1)[0].strip() if "=" in part else part
                if current_name.lower() == cookie_name_lower:
                    if not target_updated:
                        cookies.append(f"{cookie_name}={cookie_value}")
                        target_updated = True
                    continue
                cookies.append(part)
            if not target_updated:
                cookies.append(f"{cookie_name}={cookie_value}")
            flow.request.headers["Cookie"] = "; ".join(cookies)
        except Exception as e:
            logger.debug(f"Failed to inject cookie {cookie_name}: {e}")
            try:
                existing = flow.request.headers.get("Cookie", "")
                if existing:
                    flow.request.headers["Cookie"] = (
                        f"{existing}; {cookie_name}={cookie_value}"
                    )
                else:
                    flow.request.headers["Cookie"] = f"{cookie_name}={cookie_value}"
            except Exception:
                pass

    def _is_direct(self, flow: http.HTTPFlow) -> bool:
        """Check whether the request matches a direct pass-through rule."""
        if not self.rules:
            return False
        host = flow.request.host
        url = flow.request.pretty_url
        return any(rule.matches(host, url) for rule in self.rules)

    def request(self, flow: http.HTTPFlow):
        """Handle incoming request - inject cached cf_clearance if available."""
        # The skip header is a control header: it is stripped before forwarding
        # and excludes this request from injection and cache writes.
        skip_cache = False
        if self.skip_header and self.skip_header in flow.request.headers:
            skip_cache = True
            flow.request.headers.pop(self.skip_header, None)
            flow.metadata[self._SKIP_CACHE_META] = True
            logger.debug(
                f"[Skip header] {self.skip_header} set for {flow.request.pretty_url}"
            )

        if self.no_cache:
            return

        if self._is_direct(flow):
            return

        if skip_cache:
            return

        # Inject stored cf_clearance for first request if available (keyed by host and UA).
        # Lookup walks the PSL hierarchy from the exact host up to its site domain.
        try:
            ua = flow.request.headers.get("User-Agent")
            host = normalize_host(flow.request.host)
            if host:
                with self._store_lock:
                    known_hosts = list(self.cf_clearance_store.keys())
                candidates = (
                    get_resolver().related_hosts(host, known_hosts)
                    if known_hosts
                    else []
                )
                for candidate in candidates:
                    cf_val = self.get_cf_clearance(candidate, ua) if ua else None
                    if cf_val:
                        self.inject_cookie(flow, "cf_clearance", cf_val)
                        logger.debug(
                            f"[Cache HIT] Injected cf_clearance for {host} from {candidate}"
                        )
                        break
                    # Fallback: reuse any stored cf_clearance for this host and align UA
                    stored = self.get_cf_clearance_for_host(candidate)
                    if stored:
                        stored_ua, stored_cf = stored
                        if stored_ua:
                            flow.request.headers["User-Agent"] = stored_ua
                        self.inject_cookie(flow, "cf_clearance", stored_cf)
                        logger.debug(
                            f"[Cache HIT fallback] Injected cf_clearance for {host} from {candidate}"
                        )
                        break
                else:
                    logger.debug(f"[Cache MISS] No cf_clearance for {host}")
        except Exception:
            # Do not block on injection errors
            pass

    async def response(self, flow: http.HTTPFlow):
        """Handle response - detect challenge and solve via cloud API."""
        if not self.enable_detection or not flow.response:
            return

        # Direct rules leave the flow untouched (no injection, solving or caching)
        if self._is_direct(flow):
            return

        # Skip CF internal API requests
        request_path = flow.request.path
        if (
            "/cdn-cgi/challenge-platform" in request_path
            or flow.request.host == "challenges.cloudflare.com"
        ):
            return

        # Check if this is a Cloudflare challenge
        detection = (
            self.detector.detect(flow.response, flow.request.pretty_url)
            if self.detector
            else None
        )
        if detection:
            host = flow.request.host.lower()
            skip_cache = bool(flow.metadata.get(self._SKIP_CACHE_META, False))
            flight = None
            is_solver = True

            # A host whose solve failed recently is passed through untouched
            if self.is_solve_blocked(host):
                logger.debug(f"[Failure hold] Not solving {flow.request.pretty_url}")
                return

            # Skip requests must not consume another flow's injected clearance.
            # They solve independently, just like no_cache requests.
            if not self.no_cache and not skip_cache:
                async with self.host_lock:
                    flight = self.host_locks.get(host)
                    if flight is None:
                        flight = self.host_locks[host] = _SolveFlight()
                    else:
                        is_solver = False

            url = flow.request.pretty_url
            try:
                if not is_solver:
                    await asyncio.wait_for(
                        flight.done.wait(), timeout=float(self.timeout)
                    )
                    if flight.clearance:
                        refetch_result, _ = await self._resolve_flow(
                            flow, url, solve=False, clearance=flight.clearance
                        )
                        if refetch_result:
                            flow.response = refetch_result
                    return

                # This is the solver thread
                logger.info(
                    f"Detected Cloudflare challenge for {url}, solving via cloud API..."
                )

                solved_response, clearance = await self._resolve_flow(
                    flow, url, solve=True
                )
                if not solved_response:
                    logger.error(
                        "Challenge solve failed: solver fetch returned no response"
                    )
                    if not skip_cache:
                        self.record_solve_failure(host)
                    return

                flow.response = solved_response

                if flight and _is_cleared_response(solved_response):
                    flight.clearance = clearance

                # Persist cf_clearance for future first-send usage when available.
                # An unusable solve (error status or a page that is still a
                # challenge) must not seed the cache, or every later request
                # gets a clearance that was never accepted.
                if self.no_cache or skip_cache:
                    if skip_cache:
                        logger.debug(f"[Cache SKIP] {self.skip_header} set for {url}")
                    return
                if not _is_cleared_response(solved_response):
                    logger.warning(
                        f"[Cache SKIP] Solve did not clear {host}: "
                        f"HTTP {solved_response.status_code}"
                    )
                    self.record_solve_failure(host)
                    return
                if clearance:
                    ua, cf, _, _ = clearance
                    self.set_cf_clearance(host, ua, cf)
                    self.clear_solve_failure(host)
                    if self.mode == MODE_PINNED and self._pinned_pool is not None:
                        _, _, ja3, akamai = clearance
                        self._pinned_pool.pin_clearance(
                            host,
                            clearance=cf,
                            user_agent=ua,
                            ja3=ja3,
                            akamai=akamai,
                        )
                    logger.info(f"[Cache STORE] Stored cf_clearance for {host}")
                else:
                    logger.warning(f"[Cache SKIP] No usable clearance for {host}")
                return

            except Exception as e:
                logger.error(f"Error resolving challenge for {url}: {e}")
                if is_solver and not skip_cache:
                    self.record_solve_failure(host)
            finally:
                # No await here: cancellation must still release every waiter.
                if flight and is_solver:
                    flight.done.set()
                    if self.host_locks.get(host) is flight:
                        del self.host_locks[host]

    # --- cf_clearance store helpers ---
    def set_cf_clearance(self, host: str, user_agent: str, cf_clearance: str) -> None:
        """Store cf_clearance for host and User-Agent."""
        if not host or not user_agent or not cf_clearance:
            return
        if self.success_ttl == 0:
            return
        key_host = normalize_host(host)
        site = get_resolver().site(key_host) or key_host
        with self._store_lock:
            self.site_domains[key_host] = site
            inner = self.cf_clearance_store.get(key_host)
            if inner is None:
                inner = OrderedDict()
                self.cf_clearance_store[key_host] = inner
            inner[user_agent] = (cf_clearance, time.monotonic())
            inner.move_to_end(user_agent)
            self.cf_clearance_store.move_to_end(key_host)
            while len(inner) > self._MAX_USER_AGENTS_PER_HOST:
                inner.popitem(last=False)
            while len(self.cf_clearance_store) > self._MAX_CACHE_HOSTS:
                evicted, _ = self.cf_clearance_store.popitem(last=False)
                self.site_domains.pop(evicted, None)

    def _clearance_expired(self, stored_at: float) -> bool:
        if self.success_ttl < 0:
            return False
        return time.monotonic() - stored_at > self.success_ttl

    def get_cf_clearance(self, host: str, user_agent: str) -> Optional[str]:
        """Retrieve cf_clearance for host and User-Agent if present."""
        if not host or not user_agent:
            return None
        key_host = normalize_host(host)
        with self._store_lock:
            inner = self.cf_clearance_store.get(key_host)
            if not inner:
                return None
            entry = inner.get(user_agent)
            if entry is None:
                return None
            cf_clearance, stored_at = entry
            if self._clearance_expired(stored_at):
                inner.pop(user_agent, None)
                if not inner:
                    self.cf_clearance_store.pop(key_host, None)
                    self.site_domains.pop(key_host, None)
                return None
            inner.move_to_end(user_agent)
            self.cf_clearance_store.move_to_end(key_host)
            return cf_clearance

    def get_cf_clearance_for_host(self, host: str) -> Optional[tuple]:
        """Get any stored cf_clearance for a host. Returns (user_agent, cf_clearance) tuple."""
        if not host:
            return None
        key_host = normalize_host(host)
        with self._store_lock:
            inner = self.cf_clearance_store.get(key_host)
            if not inner:
                return None
            found = None
            expired = []
            for ua, (cf, stored_at) in inner.items():
                if self._clearance_expired(stored_at):
                    expired.append(ua)
                    continue
                if ua and cf and found is None:
                    found = (ua, cf)
            for ua in expired:
                inner.pop(ua, None)
            if not inner:
                self.cf_clearance_store.pop(key_host, None)
                self.site_domains.pop(key_host, None)
            elif found:
                inner.move_to_end(found[0])
                self.cf_clearance_store.move_to_end(key_host)
            return found

    # --- failed-solve cooldown helpers ---
    def record_solve_failure(self, host: str) -> None:
        """Hold off solving a host for a while after a failed solve."""
        if not host or self.no_cache or self.failure_ttl == 0:
            return
        deadline = (
            float("inf")
            if self.failure_ttl < 0
            else time.monotonic() + self.failure_ttl
        )
        with self._store_lock:
            key_host = host.lower()
            self.solve_failures[key_host] = deadline
            self.solve_failures.move_to_end(key_host)
            while len(self.solve_failures) > self._MAX_CACHE_HOSTS:
                self.solve_failures.popitem(last=False)
        if self.failure_ttl < 0:
            logger.warning(f"[Solve FAIL] {host}: not solving again this session")
        else:
            logger.warning(
                f"[Solve FAIL] {host}: not solving again for {self.failure_ttl}s"
            )

    def is_solve_blocked(self, host: str) -> bool:
        """Check whether a recent failed solve puts the host in a cooldown."""
        if not host or self.no_cache or self.failure_ttl == 0:
            return False
        key_host = host.lower()
        with self._store_lock:
            deadline = self.solve_failures.get(key_host)
            if deadline is None:
                return False
            if time.monotonic() >= deadline:
                self.solve_failures.pop(key_host, None)
                return False
            self.solve_failures.move_to_end(key_host)
            return True

    def clear_solve_failure(self, host: str) -> None:
        """Drop the failed-solve cooldown for a host."""
        if not host:
            return
        with self._store_lock:
            self.solve_failures.pop(host.lower(), None)

    def clear_cf_clearance(
        self, host: Optional[str] = None, user_agent: Optional[str] = None
    ) -> None:
        """Clear stored cf_clearance entries."""
        with self._store_lock:
            if host is None and user_agent is None:
                self.cf_clearance_store.clear()
                self.site_domains.clear()
                return
            if host is None:
                for key_host in list(self.cf_clearance_store):
                    inner = self.cf_clearance_store[key_host]
                    inner.pop(user_agent, None)
                    if not inner:
                        self.cf_clearance_store.pop(key_host, None)
                        self.site_domains.pop(key_host, None)
                return
            if host is not None:
                key_host = normalize_host(host)
                if key_host in self.cf_clearance_store:
                    if user_agent is None:
                        self.cf_clearance_store.pop(key_host, None)
                        self.site_domains.pop(key_host, None)
                    else:
                        inner = self.cf_clearance_store.get(key_host, {})
                        inner.pop(user_agent, None)
                        if not inner:
                            self.cf_clearance_store.pop(key_host, None)
                            self.site_domains.pop(key_host, None)


class _PinnedRequestDispatchAddon:
    """Async hook that answers flows from pinned connections before upstream."""

    def __init__(self, addon: CloudAPIProxyAddon):
        self.addon = addon

    async def request(self, flow: http.HTTPFlow):
        try:
            await self.addon.dispatch_pinned(flow)
        except Exception as exc:  # pragma: no cover - defensive hook guard
            logger.debug("Pinned dispatch hook failed: %s", exc)


class CloudAPITransparentProxy:
    """Transparent proxy server using cloud API for challenge solving."""

    def __init__(
        self,
        api_key: str,
        api_base: str = "https://solver.zetx.site",
        host: str = "127.0.0.1",
        port: int = 8080,
        user_proxy: Optional[str] = None,
        api_proxy: Optional[str] = None,
        impersonate: str = "chrome",
        enable_detection: bool = True,
        no_cache: bool = False,
        timeout: int = 120,
        extra_title_indicators: Optional[list] = None,
        extra_cf_indicators: Optional[list] = None,
        rules: Optional[list] = None,
        success_ttl: float = -1,
        failure_ttl: float = 0,
        skip_header: Optional[str] = DEFAULT_SKIP_HEADER,
        mode: str = MODE_DEFAULT,
    ):
        self.api_key = api_key
        self.api_base = api_base
        self.host = host
        self.port = port
        self.user_proxy = user_proxy
        self.api_proxy = api_proxy
        self.impersonate = impersonate
        self.enable_detection = enable_detection
        self.no_cache = no_cache
        self.timeout = timeout
        self.mode = normalize_mode(mode)
        get_resolver().ensure_loaded()

        # pproxy bridge for SOCKS proxy support
        self._pproxy_server = None
        self._pproxy_thread = None
        self._pproxy_loop = None
        self._pproxy_ready = threading.Event()
        self._pproxy_port = None
        self._effective_upstream = None  # The actual upstream proxy for mitmproxy

        self.addon = CloudAPIProxyAddon(
            api_key=api_key,
            api_base=api_base,
            user_proxy=user_proxy,
            api_proxy=api_proxy,
            impersonate=impersonate,
            enable_detection=enable_detection,
            no_cache=no_cache,
            timeout=timeout,
            extra_title_indicators=extra_title_indicators,
            extra_cf_indicators=extra_cf_indicators,
            rules=rules,
            success_ttl=success_ttl,
            failure_ttl=failure_ttl,
            skip_header=skip_header,
            mode=self.mode,
        )
        self._pinned_dispatch = _PinnedRequestDispatchAddon(self.addon)

        self._master = None
        self._thread = None
        self._running = False
        self._loop = None
        self._started_event = threading.Event()

    def _find_free_port(self) -> int:
        """Find a free port for pproxy."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def _parse_proxy_url(
        self, proxy_url: str
    ) -> Tuple[str, Optional[str], Optional[str]]:
        """Parse proxy URL and return (scheme, host:port, auth)."""
        parsed = urlparse(proxy_url)
        scheme = parsed.scheme.lower()

        host_port = parsed.hostname
        if parsed.port:
            host_port = f"{parsed.hostname}:{parsed.port}"

        auth = None
        if parsed.username:
            if parsed.password:
                auth = f"{parsed.username}:{parsed.password}"
            else:
                auth = parsed.username

        return scheme, host_port, auth

    def _start_pproxy_bridge(self, socks_proxy: str) -> str:
        """Start pproxy as HTTP-to-SOCKS bridge and return local HTTP proxy URL."""
        try:
            import pproxy
        except ImportError:
            raise CFSolverProxyError(
                "pproxy is required for SOCKS proxy support. Install it with: pip install pproxy"
            )

        scheme, host_port, auth = self._parse_proxy_url(socks_proxy)
        scheme = normalize_pproxy_scheme(scheme)

        # Build pproxy remote URI
        if auth:
            remote_uri = f"{scheme}://{host_port}#{auth}"
        else:
            remote_uri = f"{scheme}://{host_port}"

        self._pproxy_port = self._find_free_port()
        local_uri = f"http://127.0.0.1:{self._pproxy_port}"

        logger.info(
            f"Starting pproxy bridge on port {self._pproxy_port} -> {scheme}://{host_port}"
        )

        self._pproxy_ready.clear()

        def run_pproxy():
            pproxy_loop = asyncio.new_event_loop()
            asyncio.set_event_loop(pproxy_loop)
            self._pproxy_loop = pproxy_loop

            try:
                server = pproxy.Server(local_uri)
                remote = pproxy.Connection(remote_uri)
                args = dict(
                    rserver=[remote], verbose=lambda x: logger.debug(f"pproxy: {x}")
                )

                handler = pproxy_loop.run_until_complete(server.start_server(args))
                self._pproxy_server = handler
                self._pproxy_ready.set()
                pproxy_loop.run_forever()
            except Exception as e:
                logger.error(f"pproxy error: {e}")
                self._pproxy_ready.set()
            finally:
                try:
                    if self._pproxy_server is not None:
                        self._pproxy_server.close()
                except Exception:
                    pass
                try:
                    pending = [
                        t for t in asyncio.all_tasks(pproxy_loop) if not t.done()
                    ]
                    for task in pending:
                        task.cancel()
                    if pending:
                        pproxy_loop.run_until_complete(
                            asyncio.gather(*pending, return_exceptions=True)
                        )
                    pproxy_loop.run_until_complete(pproxy_loop.shutdown_asyncgens())
                except Exception:
                    pass
                try:
                    pproxy_loop.close()
                except Exception:
                    pass

        self._pproxy_thread = threading.Thread(target=run_pproxy, daemon=True)
        self._pproxy_thread.start()

        if not self._pproxy_ready.wait(timeout=5) or self._pproxy_server is None:
            self._stop_pproxy_bridge()
            raise CFSolverProxyError("Failed to start pproxy bridge")

        return f"http://127.0.0.1:{self._pproxy_port}"

    def _stop_pproxy_bridge(self):
        """Stop the pproxy bridge."""
        loop = self._pproxy_loop
        thread = self._pproxy_thread
        if loop and not loop.is_closed():

            def _close():
                try:
                    if self._pproxy_server is not None:
                        self._pproxy_server.close()
                except Exception:
                    pass
                loop.stop()

            try:
                loop.call_soon_threadsafe(_close)
            except Exception:
                pass
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=3)
        self._pproxy_server = None
        self._pproxy_thread = None
        self._pproxy_loop = None
        self._pproxy_port = None

    def start(self):
        """Start the transparent proxy server."""
        if self._running:
            raise CFSolverProxyError("Proxy is already running")

        # Load or refresh the Public Suffix List before serving requests.
        get_resolver().ensure_loaded()

        # Determine effective upstream proxy for mitmproxy
        # mitmproxy doesn't support SOCKS5 upstream directly, so we use pproxy as bridge
        if self.user_proxy:
            parsed = urlparse(self.user_proxy)
            if parsed.scheme.lower() in (
                "socks5",
                "socks5h",
                "socks4",
                "socks4a",
                "socks",
            ):
                # Start pproxy bridge for SOCKS proxy
                self._effective_upstream = self._start_pproxy_bridge(self.user_proxy)
                logger.info(
                    f"Using pproxy bridge for SOCKS proxy: {self._effective_upstream}"
                )
            else:
                # HTTP proxy can be used directly
                self._effective_upstream = self.user_proxy
        else:
            self._effective_upstream = None

        def run_proxy():
            if hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
                asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

            def _ignore_winerror_64(loop, context):
                exc = context.get("exception")
                if isinstance(exc, OSError) and getattr(exc, "winerror", None) == 64:
                    logger.debug("Ignored WinError 64")
                    return
                loop.default_exception_handler(context)

            loop = asyncio.new_event_loop()
            self._loop = loop
            loop.set_exception_handler(_ignore_winerror_64)
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(self._run_proxy())
            finally:
                try:
                    pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                    for task in pending:
                        task.cancel()
                    if pending:
                        loop.run_until_complete(
                            asyncio.gather(*pending, return_exceptions=True)
                        )
                    loop.run_until_complete(loop.shutdown_asyncgens())
                except Exception:
                    pass
                try:
                    loop.close()
                except Exception:
                    pass

        self._thread = threading.Thread(target=run_proxy, daemon=True)
        self._thread.start()

        self._started_event.clear()
        started = self._started_event.wait(timeout=15)

        if not started or not self._running:
            try:
                self.stop()
            except Exception:
                pass
            raise CFSolverProxyError("Failed to start transparent proxy")

        logger.info(f"Transparent proxy started on {self.host}:{self.port}")

    async def _run_proxy(self):
        """Run the MITM proxy."""
        try:
            # Configure proxy options
            mode = []
            if self._effective_upstream:
                mode.append(f"upstream:{self._effective_upstream}")
            else:
                mode.append("regular")

            opts = options.Options(
                listen_host=self.host,
                listen_port=self.port,
                ssl_insecure=True,
                mode=mode,
            )

            self._master = DumpMaster(opts)
            self._master.addons.add(self.addon)
            if self.mode == MODE_PINNED:
                self._master.addons.add(self._pinned_dispatch)

            ctx.options.flow_detail = 0
            ctx.options.termlog_verbosity = "error"
            ctx.options.connection_strategy = "lazy"

            self._running = True
            self._started_event.set()

            await self._master.run()

        except Exception as e:
            logger.error(f"Error running transparent proxy: {e}")
            self._running = False
            self._started_event.set()
            raise
        finally:
            self._running = False
            master = self._master
            if master is not None:
                try:
                    master._legacy_log_events.uninstall()
                except Exception:
                    pass
                try:
                    master._termlog_addon and master._termlog_addon.uninstall()
                except Exception:
                    pass

    def stop(self):
        """Stop the transparent proxy server."""
        logger.info("Stopping transparent proxy")

        self._running = False

        master = self._master
        loop = self._loop
        if master is not None:
            try:
                master.shutdown()
            except Exception:
                pass

        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=10)
            if thread.is_alive():
                logger.warning("Proxy thread did not exit gracefully, canceling tasks")
                try:
                    if loop is not None and not loop.is_closed():

                        def _cancel_all():
                            for task in asyncio.all_tasks(loop):
                                task.cancel()
                            loop.call_later(0.2, loop.stop)

                        loop.call_soon_threadsafe(_cancel_all)
                except Exception:
                    pass
                thread.join(timeout=3)

        self._thread = None
        self._loop = None
        self._master = None

        # Stop pproxy bridge if running
        self._stop_pproxy_bridge()

        # Context teardown closes every locked target connection.
        self.addon.close()

        self._effective_upstream = None
        logger.info("Transparent proxy stopped")

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.stop()

    # Public API for cf_clearance management
    def set_cf_clearance(self, host: str, user_agent: str, cf_clearance: str) -> None:
        """Store cf_clearance for a host."""
        self.addon.set_cf_clearance(host, user_agent, cf_clearance)

    def get_cf_clearance(self, host: str, user_agent: str) -> Optional[str]:
        """Get stored cf_clearance for a host."""
        return self.addon.get_cf_clearance(host, user_agent)

    def clear_cf_clearance(
        self, host: Optional[str] = None, user_agent: Optional[str] = None
    ) -> None:
        """Clear stored cf_clearance entries."""
        self.addon.clear_cf_clearance(host, user_agent)


def start_transparent_proxy(
    api_key: str,
    api_base: str = "https://solver.zetx.site",
    host: str = "127.0.0.1",
    port: int = 8080,
    user_proxy: Optional[str] = None,
    api_proxy: Optional[str] = None,
    impersonate: str = "chrome",
    enable_detection: bool = True,
    no_cache: bool = False,
    timeout: int = 120,
    extra_title_indicators: Optional[list] = None,
    extra_cf_indicators: Optional[list] = None,
    rules: Optional[list] = None,
    success_ttl: float = -1,
    failure_ttl: float = 0,
    skip_header: Optional[str] = DEFAULT_SKIP_HEADER,
    mode: str = MODE_DEFAULT,
):
    """Start transparent proxy server with configuration.

    Args:
        api_key: CloudFlyer API key
        api_base: CloudFlyer API base URL
        host: Listen address (default: 127.0.0.1)
        port: Listen port (default: 8080)
        user_proxy: Proxy for all requests (mitmproxy upstream + linksocks tunnel)
        api_proxy: Proxy for API calls to CloudFlyer
        impersonate: Browser to impersonate (default: chrome)
        enable_detection: Enable Cloudflare challenge detection
        no_cache: Disable cf_clearance caching
        timeout: Challenge solve timeout in seconds
        extra_title_indicators: Additional title patterns to detect challenge pages
        extra_cf_indicators: Additional Cloudflare-specific indicators
        rules: Direct pass-through rules, e.g. ["suffix:.jpg", "host:*.example.com"]
        success_ttl: Seconds a solved cf_clearance stays cached
            (-1 = forever, 0 = do not cache)
        failure_ttl: Seconds to skip re-solving a host after a failed solve
            (0 = retry every time, -1 = for the rest of the session)
        skip_header: Request header that excludes a request from injection and
            caching; it is stripped before forwarding (None or "" disables)
        mode: "default" keeps the existing behavior; "pinned" locks the TCP/TLS
            connection verified by the cloud solver and serves later requests
            over it before opening a new connection
    """
    proxy = CloudAPITransparentProxy(
        api_key=api_key,
        api_base=api_base,
        host=host,
        port=port,
        user_proxy=user_proxy,
        api_proxy=api_proxy,
        impersonate=impersonate,
        enable_detection=enable_detection,
        no_cache=no_cache,
        timeout=timeout,
        extra_title_indicators=extra_title_indicators,
        extra_cf_indicators=extra_cf_indicators,
        rules=rules,
        success_ttl=success_ttl,
        failure_ttl=failure_ttl,
        skip_header=skip_header,
        mode=mode,
    )

    shutdown_event = threading.Event()

    def signal_handler(signum, frame):
        logger.info("Received interrupt signal, shutting down...")
        shutdown_event.set()

    signal.signal(signal.SIGINT, signal_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, signal_handler)

    try:
        proxy.start()

        logger.info(f"Proxy ready at http://{host}:{port}")
        logger.info(
            "Configure your application to use this proxy for automatic Cloudflare bypass"
        )
        logger.info("Press Ctrl+C to stop")

        while proxy._running and not shutdown_event.is_set():
            shutdown_event.wait(timeout=1)

    except KeyboardInterrupt:
        logger.info("Received interrupt signal")
    finally:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
        proxy.stop()
