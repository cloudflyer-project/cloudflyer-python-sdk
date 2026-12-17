"""
CFSolver - Asynchronous HTTP client with automatic Cloudflare challenge bypass.

This module provides an async drop-in replacement for httpx/aiohttp that automatically
detects and solves Cloudflare challenges using the CloudFlyer cloud API.

Features:
    - Automatic challenge detection and solving
    - Browser TLS fingerprint impersonation via curl-impersonate
    - LinkSocks tunnel support for challenge solving
    - Configurable polling strategy (long-polling vs interval polling)
    - Full async/await support

Example:
    >>> import asyncio
    >>> from cfsolver import AsyncCloudflareSolver
    >>> async def main():
    ...     async with AsyncCloudflareSolver("your-api-key") as solver:
    ...         response = await solver.get("https://protected-site.com")
    ...         print(response.text)
    >>> asyncio.run(main())

Copyright (c) 2024 CloudFlyer Team. MIT License.
"""

import asyncio
import functools
import json
import logging
import os
import time
from typing import Optional, Dict, Any, Tuple, Iterable
from urllib.parse import urlencode, urlparse, unquote

from curl_cffi.requests import AsyncSession, Response
from pywssocks import WSSocksClient

from .detection import is_challenge_response
from .cookie_utils import find_cookie_value
from .proxy_utils import normalize_session_proxy
from .connection_pool import (
    MODE_DEFAULT,
    MODE_PINNED,
    NoPinnedConnection,
    PinnedConnectionClosed,
    PinnedConnectionError,
    PinnedConnectionPool,
    PinnedResponse,
    normalize_mode,
)
from .pinned_tunnel import PinnedWSSocksClient
from .tls_utils import (
    is_fingerprint_configuration_error,
    is_fingerprint_incompatibility_error,
    request_body_rewinder,
    sanitize_ja3,
)
from .polling import retry_delay
from .clearance_cache import ClearanceCache, clearance_cookies
from .site_domains import get_resolver

from .exceptions import (
    CFSolverAPIError,
    CFSolverChallengeError,
    CFSolverTimeoutError,
    CFSolverConnectionError,
)

logger = logging.getLogger(__name__)

# Renew the LinkSocks tunnel once 90% of its TTL has elapsed, retrying failed
# attempts with backoff until the tunnel lapses.
_LINKSOCKS_RENEW_FRACTION = 0.9
_LINKSOCKS_RENEW_RETRY_MIN = 1.0
_LINKSOCKS_RENEW_RETRY_MAX = 30.0

# curl_cffi keyword arguments that cannot be replayed on a pinned connection.
_PINNED_UNSUPPORTED_KWARGS = (
    "files",
    "stream",
    "auth",
    "multipart",
    "proxies",
    "cert",
    "cookie",
)


def _parse_proxy(
    proxy_url: str,
) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    """Parse a proxy URL and return address, username, password, and type."""
    if not proxy_url:
        return None, None, None, None

    try:
        u = urlparse(proxy_url)
    except Exception:
        return None, None, None, None

    if u.scheme not in ("socks5", "socks5h", "http", "https"):
        return None, None, None, None

    username = unquote(u.username) if u.username else None
    password = unquote(u.password) if u.password else None

    host = u.hostname
    if u.scheme in ("socks5", "socks5h"):
        port = u.port or 1080
        proxy_type = "socks5"
    else:
        port = u.port or 8080
        proxy_type = "http"
    address = f"{host}:{port}"

    return address, username, password, proxy_type


def _raise_for_status(resp):
    """Raise exception with detailed error message from API response."""
    if resp.status_code >= 400:
        error_detail = f"HTTP {resp.status_code}"
        try:
            data = resp.json()
            if isinstance(data, dict):
                error_detail = (
                    data.get("error")
                    or data.get("detail")
                    or data.get("message")
                    or error_detail
                )
        except:
            if resp.text:
                error_detail = resp.text[:200]
        raise CFSolverAPIError(f"API request failed: {error_detail}")


class AsyncCloudflareSolver:
    """
    Async HTTP client that automatically bypasses Cloudflare challenges.

    Provides a curl_cffi-based async interface with automatic challenge detection and solving.
    Uses curl-impersonate to mimic browser TLS fingerprints for better anti-detection.

    Args:
        api_key: Your API key
        api_base: CloudFlyer service URL (default: $CLOUDFLYER_API_BASE or https://solver.zetx.site)
        solve: Enable automatic challenge solving (default: True)
        on_challenge: Solve only when challenge detected (default: True)
        proxy: HTTP proxy for your requests (optional)
        api_proxy: Proxy for service API calls (optional)
        impersonate: Browser to impersonate (default: "chrome")
        use_polling: Use interval polling instead of long-polling (default: False).
            When False, uses /waitTaskResult for efficient long-polling.
            When True, uses /getTaskResult with configurable intervals.
        use_cache: Cache clearance data per host within this client (default: True).
            Only cf_clearance, its user agent, and TLS fingerprints are retained.
        polling_interval: Interval in seconds between polling attempts when use_polling=True (default: 2.0)
        mode: "default" keeps the legacy behavior; "pinned" locks the TCP/TLS
            connection of the verification and sends matching requests over it.
        connection_pool: Shared PinnedConnectionPool for "pinned" mode
            (optional; a solver-owned pool is created when omitted).

    Examples:
        >>> async with AsyncCloudflareSolver("your_api_key") as solver:
        ...     response = await solver.get("https://protected-site.com")
        ...     print(response.text)
    """

    def __init__(
        self,
        api_key: str,
        api_base: Optional[str] = None,
        solve: bool = True,
        on_challenge: bool = True,
        proxy: Optional[str] = None,
        api_proxy: Optional[str] = None,
        impersonate: str = "chrome",
        use_polling: bool = False,
        use_cache: bool = True,
        polling_interval: float = 2.0,
        challenge_markers: Optional[Iterable[str]] = None,
        mode: str = MODE_DEFAULT,
        connection_pool: Optional[PinnedConnectionPool] = None,
    ):
        self.api_key = api_key
        self.api_base = (
            api_base
            or os.environ.get("CLOUDFLYER_API_BASE")
            or "https://solver.zetx.site"
        ).rstrip("/")
        self.solve = solve
        self.on_challenge = on_challenge
        self.user_proxy = proxy
        self.api_proxy = api_proxy
        self.impersonate = impersonate
        self.use_polling = use_polling
        self.use_cache = use_cache
        self.polling_interval = polling_interval
        self.challenge_markers = tuple(challenge_markers or ())
        self.mode = normalize_mode(mode)
        if self.mode != MODE_PINNED and connection_pool is not None:
            raise ValueError("connection_pool is only valid in pinned mode")
        self._owns_connection_pool = (
            self.mode == MODE_PINNED and connection_pool is None
        )
        self._connection_pool = (
            connection_pool
            if connection_pool is not None
            else (
                PinnedConnectionPool(proxy=proxy) if self.mode == MODE_PINNED else None
            )
        )
        self._pinned_target_url: Optional[str] = None

        self._client: Optional[WSSocksClient] = None
        self._client_task: Optional[asyncio.Task] = None
        self._linksocks_config: Optional[Dict[str, Any]] = None
        self._client_ready = asyncio.Event()
        self._client_failed = asyncio.Event()
        self._linksocks_connected_at: Optional[float] = None
        self._renew_task: Optional[asyncio.Task] = None

        # Session state (lazy initialization)
        self._session: Optional[AsyncSession] = None
        self._ja3: Optional[str] = None
        self._akamai: Optional[str] = None
        self._closed = False
        self._clearance_cache = ClearanceCache()

        # Concurrency lock for session operations
        self._lock = asyncio.Lock()
        self._request_lock = asyncio.Lock()

        # API client uses api_proxy, no impersonate (not needed for API calls)
        self._api_client = AsyncSession(
            verify=False,
            proxy=normalize_session_proxy(self.api_proxy),
        )

    async def _get_session(self) -> AsyncSession:
        """Get or create the HTTP session with current fingerprint settings."""
        if self._closed:
            raise RuntimeError("Session is closed")
        if self._session is None:
            session_proxy = normalize_session_proxy(self.user_proxy)
            if self._ja3 or self._akamai:
                self._session = AsyncSession(
                    verify=False,
                    proxy=session_proxy,
                    ja3=self._ja3,
                    akamai=self._akamai,
                )
            else:
                self._session = AsyncSession(
                    verify=False,
                    proxy=session_proxy,
                    impersonate=self.impersonate,
                )
        return self._session

    async def _reset_session(
        self, ja3: Optional[str] = None, akamai: Optional[str] = None
    ):
        """Reset session with new TLS fingerprints, preserving cookies and headers.

        Only rebuilds if fingerprints actually changed.
        """
        if self._ja3 == ja3 and self._akamai == akamai:
            return

        old_cookies = []
        old_headers = {}

        if self._session:
            # Copy cookie objects as-is so domain, path and secure flags
            # survive. A name->value dict would raise CookieConflict for
            # same-named cookies on unrelated domains and drop the domain.
            old_cookies = list(self._session.cookies.jar)
            old_headers = dict(self._session.headers)
            await self._session.close()
            self._session = None

        self._ja3 = ja3
        self._akamai = akamai

        try:
            session = await self._get_session()
        except Exception as e:
            if not is_fingerprint_configuration_error(e):
                raise
            logger.info(
                "Failed to apply TLS fingerprints (%s); falling back to impersonate=%s",
                str(e),
                self.impersonate,
            )
            self._ja3 = None
            self._akamai = None
            session = await self._get_session()
        for cookie in old_cookies:
            session.cookies.jar.set_cookie(cookie)
        for k, v in old_headers.items():
            session.headers[k] = v

    @staticmethod
    def _normalize_ws_url(url: str) -> str:
        """Convert http(s) URL to ws(s) URL if needed."""
        if url.startswith("https://"):
            return "wss://" + url[8:]
        elif url.startswith("http://"):
            return "ws://" + url[7:]
        return url

    async def _get_linksocks_config(self) -> Dict[str, Any]:
        url = f"{self.api_base}/getLinkSocks"
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        resp = await self._api_client.post(url, headers=headers)
        if resp.status_code != 200:
            error_detail = f"HTTP {resp.status_code}"
            try:
                error_data = resp.json()
                if isinstance(error_data, dict) and "detail" in error_data:
                    error_detail = error_data["detail"]
            except:
                error_detail = resp.text or error_detail
            raise CFSolverConnectionError(
                f"Failed to get linksocks config: {error_detail}"
            )
        config = resp.json()
        if "url" in config:
            config["url"] = self._normalize_ws_url(config["url"])
        return config

    async def _renew_linksocks(self) -> Optional[Dict[str, Any]]:
        """Extend the live tunnel in place via /renewLinkSocks.

        Returns the renewed config, or None when the service no longer
        recognises the credential (410) so the caller can request a new tunnel.
        """
        if not self._linksocks_config:
            return None
        payload = {
            "url": self._linksocks_config["url"],
            "token": self._linksocks_config["token"],
        }
        if self._linksocks_config.get("connector_token"):
            payload["connector_token"] = self._linksocks_config["connector_token"]
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        resp = await self._api_client.post(
            f"{self.api_base}/renewLinkSocks", json=payload, headers=headers
        )
        if resp.status_code == 410:
            return None
        if resp.status_code != 200:
            error_detail = f"HTTP {resp.status_code}"
            try:
                error_data = resp.json()
                if isinstance(error_data, dict) and "detail" in error_data:
                    error_detail = error_data["detail"]
            except Exception:
                error_detail = resp.text or error_detail
            raise CFSolverConnectionError(
                f"Failed to renew linksocks config: {error_detail}"
            )
        renewed = resp.json()
        if "url" in renewed:
            renewed["url"] = self._normalize_ws_url(renewed["url"])
        return renewed

    def _linksocks_ttl(self) -> float:
        if not self._linksocks_config:
            return 0.0
        try:
            return float(self._linksocks_config.get("ttl") or 0)
        except (TypeError, ValueError):
            return 0.0

    def _start_renewal(self) -> None:
        """Arm the background renewal loop when a TTL was reported."""
        if self._renew_task and not self._renew_task.done():
            return
        if self._linksocks_ttl() <= 0:
            return
        self._renew_task = asyncio.create_task(self._renew_loop())

    async def _stop_renewal(self) -> None:
        task = self._renew_task
        self._renew_task = None
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    async def _renew_loop(self) -> None:
        while True:
            ttl = self._linksocks_ttl()
            if ttl <= 0 or self._linksocks_connected_at is None:
                return
            wait = ttl * _LINKSOCKS_RENEW_FRACTION
            elapsed = time.time() - self._linksocks_connected_at
            if elapsed < wait:
                await asyncio.sleep(wait - elapsed)
            while True:
                current = self._linksocks_config
                if current is None:
                    return
                try:
                    renewed = await self._renew_linksocks()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("LinkSocks tunnel renewal failed: %s", exc)
                    renewed = False
                if renewed is None:
                    logger.warning(
                        "LinkSocks credential is no longer renewable; "
                        "dropping the tunnel so the next solve reconnects"
                    )
                    # The service no longer knows this credential; drop the dead
                    # client so the next connect() fetches a fresh tunnel.
                    await self._stop_linksocks_client()
                    return
                if renewed:
                    if self._linksocks_config is not current:
                        return
                    current.update(renewed)
                    self._linksocks_connected_at = time.time()
                    logger.info(
                        "LinkSocks tunnel renewed in place (ttl=%s)",
                        renewed.get("ttl"),
                    )
                    break
                delay = min(
                    max(ttl / 10.0, _LINKSOCKS_RENEW_RETRY_MIN),
                    _LINKSOCKS_RENEW_RETRY_MAX,
                )
                await asyncio.sleep(delay)

    async def _stop_linksocks_client(self) -> None:
        """Cancel the LinkSocks client task and clear its connection state."""
        task = self._client_task
        self._client_task = None
        self._client = None
        self._linksocks_config = None
        self._linksocks_connected_at = None
        self._client_ready.clear()
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception as e:
                logger.debug("Ignoring linksocks teardown error: %s", e)

    async def _connect(self, timeout: float = 10.0):
        """Establish connection to LinkSocks service.

        Args:
            timeout: Maximum time to wait for connection in seconds
        """
        if self._closed:
            raise RuntimeError("Session is closed")
        if self._client_task and not self._client_task.done():
            return

        # Clear connection state
        self._client_ready.clear()
        self._client_failed.clear()
        self._linksocks_config = None

        try:
            self._linksocks_config = await self._get_linksocks_config()
            if self._closed:
                raise RuntimeError("Session is closed")

            # Parse upstream proxy if provided (supports socks5:// and http://)
            upstream_host, upstream_username, upstream_password, upstream_type = (
                _parse_proxy(self.user_proxy)
            )

            if self.mode == MODE_PINNED:
                self._client = PinnedWSSocksClient(
                    ws_url=self._linksocks_config["url"],
                    token=self._linksocks_config["token"],
                    reverse=True,
                    upstream_proxy=upstream_host,
                    upstream_username=upstream_username,
                    upstream_password=upstream_password,
                    upstream_proxy_type=upstream_type,
                    pool=self._connection_pool,
                )
            else:
                self._client = WSSocksClient(
                    ws_url=self._linksocks_config["url"],
                    token=self._linksocks_config["token"],
                    reverse=True,
                    upstream_proxy=upstream_host,
                    upstream_username=upstream_username,
                    upstream_password=upstream_password,
                    upstream_proxy_type=upstream_type,
                )
            if self.mode == MODE_PINNED and self._pinned_target_url:
                self._client.set_target_url(self._pinned_target_url)
            # Own the task before waiting for readiness. wait_ready() creates
            # it internally and loses the handle if setup is cancelled.
            self._client_task = asyncio.create_task(self._client.connect())
            await asyncio.wait_for(self._client.connected.wait(), timeout=timeout)

            # Set ready flag after the tunnel is connected.
            self._client_ready.set()
            self._linksocks_connected_at = time.time()
            logger.info("LinkSocks Provider established")
            self._start_renewal()
        except BaseException as e:
            if self._client_task:
                self._client_task.cancel()
                try:
                    await self._client_task
                except (asyncio.CancelledError, Exception):
                    pass
            self._client_task = None
            self._client = None
            self._linksocks_config = None
            if not isinstance(e, Exception):
                raise
            logger.error(f"Connection setup failed: {e}")
            self._last_connect_error = str(e)
            self._client_failed.set()
            if self.solve and not self.on_challenge:
                raise CFSolverConnectionError(
                    f"Failed to connect to CloudFlyer service: {e}"
                )

    def is_connected(self) -> bool:
        """Check if currently connected to LinkSocks service.

        Returns:
            True if connected and ready, False otherwise
        """
        return (
            not self._closed
            and self._client is not None
            and self._client_task is not None
            and not self._client_task.done()
            and self._client_ready.is_set()
            and not self._client_failed.is_set()
        )

    async def ensure_connected(self, timeout: float = 10.0) -> bool:
        """Manually establish connection to LinkSocks before first solve.

        This can be used to pre-connect and reduce latency on the first solve.

        Args:
            timeout: Maximum time to wait for connection in seconds

        Returns:
            True if connection successful, False otherwise
        """
        try:
            await self._connect(timeout=timeout)
            return self.is_connected()
        except Exception as e:
            logger.error(f"Failed to ensure connection: {e}")
            return False

    def _detect_challenge(self, resp: Response) -> bool:
        return is_challenge_response(resp, overrides=self.challenge_markers)

    def _get_cache_key(self, url: str, host: Optional[str] = None) -> tuple:
        """Bind clearance to its site domain, egress and client configuration."""
        host = host or urlparse(url).hostname or ""
        resolver = get_resolver()
        site = resolver.site(host) or host
        return (site, self.user_proxy, self.impersonate, self.api_base, self.api_key)

    def _cache_scope(self) -> tuple:
        return (self.user_proxy, self.impersonate, self.api_base, self.api_key)

    def _find_cached_clearance(self, url: str):
        host = urlparse(url).hostname or ""
        resolver = get_resolver()
        scope = self._cache_scope()
        known = [key[0] for key in self._clearance_cache.keys() if key[1:] == scope]
        for candidate in resolver.related_hosts(host, known) or [
            resolver.site(host) or host
        ]:
            cached = self._clearance_cache.get((candidate,) + scope)
            if cached and cached.get("cookies"):
                return cached
        return None

    async def _load_from_cache(self, url: str) -> bool:
        """Load clearance data from cache if available. Returns True if loaded."""
        if not self.use_cache:
            return False

        cached = self._find_cached_clearance(url)
        if not cached or not cached.get("cookies"):
            return False

        ja3 = sanitize_ja3(cached.get("ja3"))
        akamai = cached.get("akamai")
        await self._reset_session(ja3=ja3, akamai=akamai)

        session = await self._get_session()
        domain = urlparse(url).hostname
        for k, v in cached["cookies"].items():
            session.cookies.set(k, v, domain=domain)
        if cached.get("user_agent"):
            session.headers["User-Agent"] = cached["user_agent"]
        return True

    async def _save_to_cache(
        self,
        url: str,
        cookies: Dict[str, str],
        user_agent: Optional[str],
        ja3: Optional[str],
        akamai: Optional[str],
    ):
        """Save clearance data to cache."""
        if not self.use_cache:
            return

        cache_key = self._get_cache_key(url)
        cookies = clearance_cookies(cookies)
        if not cookies:
            # A solve without cookies carries no clearance; caching it would
            # make later requests believe they were already cleared.
            return
        self._clearance_cache.set(
            cache_key,
            {
                "cookies": cookies,
                "user_agent": user_agent,
                "ja3": ja3,
                "akamai": akamai,
            },
        )

    @staticmethod
    async def clear_cache(host: Optional[str] = None):
        """Clear clearance cache.

        Args:
            host: If provided, only clear cache for this host. Otherwise clear all.
        """
        ClearanceCache.clear_all(host)

    def _pin_solved_connection(
        self,
        url: str,
        cookies: Dict[str, str],
        user_agent: Optional[str],
        ja3: Optional[str],
        akamai: Optional[str],
    ) -> None:
        """Bind the verification target connection to the fresh clearance."""
        if self.mode != MODE_PINNED or self._connection_pool is None:
            return
        clearance = (cookies or {}).get("cf_clearance")
        if not clearance:
            return
        host = urlparse(url).hostname or ""
        entry = self._connection_pool.pin_clearance(
            host,
            clearance=clearance,
            user_agent=user_agent,
            ja3=ja3,
            akamai=akamai,
        )
        if entry is not None:
            logger.info(
                "Pinned verification connection #%s for %s",
                entry.connection.connection_id,
                host,
            )
        else:
            logger.debug("No live verification connection to pin for %s", host)

    @staticmethod
    def _pinned_body_from_kwargs(kwargs: Dict[str, Any]):
        """Build a replayable body for a pinned send, or None when unsupported."""
        if kwargs.get("json") is not None:
            payload = json.dumps(kwargs["json"]).encode("utf-8")
            return payload, "application/json"
        data = kwargs.get("data")
        if data is None:
            return b"", None
        if isinstance(data, str):
            return data.encode("utf-8"), None
        if isinstance(data, (bytes, bytearray)):
            return bytes(data), None
        return None

    def _build_pinned_headers(
        self,
        session: AsyncSession,
        url: str,
        kwargs: Dict[str, Any],
        *,
        user_agent: Optional[str],
        clearance: Optional[str],
    ):
        headers: list[tuple[str, str]] = []
        seen = set()

        def add(name: str, value: str):
            key = name.lower()
            if key in seen:
                headers[:] = [item for item in headers if item[0].lower() != key]
            seen.add(key)
            headers.append((name, value))

        for name, value in getattr(session.headers, "items", list)():
            if name.lower() in ("host", "content-length"):
                continue
            add(str(name), str(value))
        request_headers = kwargs.get("headers") or {}
        request_items = (
            request_headers.items()
            if hasattr(request_headers, "items")
            else request_headers
        )
        for name, value in request_items:
            add(str(name), str(value))
        if user_agent:
            add("User-Agent", user_agent)
        cookie_header = kwargs.get("headers") or {}
        if hasattr(cookie_header, "get"):
            existing_cookie = cookie_header.get("Cookie") or cookie_header.get("cookie")
        else:
            existing_cookie = None
        if existing_cookie:
            add("Cookie", existing_cookie)
        elif clearance:
            add("Cookie", f"cf_clearance={clearance}")
        return headers

    def _resolve_effective_cookies(
        self,
        session: AsyncSession,
        url: str,
        kwargs: Dict[str, Any],
    ):
        headers = kwargs.get("headers") or {}
        if hasattr(headers, "get"):
            provided = headers.get("Cookie") or headers.get("cookie")
            if provided:
                return provided, find_cookie_value(session.cookies, "cf_clearance", url)
        return None, find_cookie_value(session.cookies, "cf_clearance", url)

    async def _try_pinned_request(
        self, method: str, url: str, session: AsyncSession, kwargs: Dict[str, Any]
    ) -> Optional[PinnedResponse]:
        """Send over a pinned connection when the context has a live match."""
        if self.mode != MODE_PINNED or self._connection_pool is None:
            return None
        if self._connection_pool.closed:
            return None
        if any(kwargs.get(name) is not None for name in _PINNED_UNSUPPORTED_KWARGS):
            return None
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        try:
            body, body_content_type = self._pinned_body_from_kwargs(kwargs)
        except (TypeError, ValueError):
            return None
        if body is None:
            return None
        params = kwargs.get("params")
        request_url = url
        if params:
            try:
                query = urlencode(params, doseq=True)
            except (TypeError, ValueError):
                return None
            if query:
                separator = "&" if parsed.query else "?"
                request_url = f"{url}{separator}{query}"
        provided_cookie, clearance = self._resolve_effective_cookies(
            session, url, kwargs
        )
        user_agent = None
        headers = kwargs.get("headers") or {}
        if hasattr(headers, "get"):
            user_agent = headers.get("User-Agent") or headers.get("user-agent")
        if not user_agent:
            try:
                user_agent = session.headers.get("User-Agent")
            except Exception:
                user_agent = None
        pinned_headers = self._build_pinned_headers(
            session,
            url,
            kwargs,
            user_agent=user_agent,
            clearance=clearance,
        )
        if provided_cookie:
            pinned_headers = [
                item for item in pinned_headers if item[0].lower() != "cookie"
            ]
            pinned_headers.append(("Cookie", provided_cookie))
        if (
            body
            and body_content_type
            and not any(name.lower() == "content-type" for name, _ in pinned_headers)
        ):
            pinned_headers.append(("Content-Type", body_content_type))
        try:
            return await asyncio.get_running_loop().run_in_executor(
                None,
                functools.partial(
                    self._connection_pool.send,
                    parsed.hostname or "",
                    parsed.scheme,
                    parsed.port or (443 if parsed.scheme == "https" else 80),
                    method,
                    request_url,
                    headers=pinned_headers,
                    body=body,
                    timeout=kwargs.get("timeout"),
                    clearance=clearance,
                    user_agent=user_agent,
                    ja3=self._ja3,
                    akamai=self._akamai,
                ),
            )
        except NoPinnedConnection:
            return None
        except PinnedConnectionClosed:
            logger.info(
                "Pinned connection closed for %s; retrying with the existing "
                "clearance on a new connection",
                parsed.hostname,
            )
            return None
        except PinnedConnectionError as exc:
            logger.debug("Pinned send failed for %s: %s", url, exc)
            if clearance:
                logger.info(
                    "Pinned send failed for %s; retrying with the existing "
                    "clearance on a new connection",
                    parsed.hostname,
                )
            return None

    async def _solve_challenge(
        self, url: str, html: Optional[str] = None, use_cache: Optional[bool] = None
    ):
        _use_cache = self.use_cache if use_cache is None else use_cache
        async with self._lock:
            if self.mode == MODE_PINNED:
                self._pinned_target_url = url
            # Lazy connect: only connect to linksocks when actually solving a challenge
            await self._connect()

            if not self._linksocks_config:
                error_detail = getattr(self, "_last_connect_error", "connection failed")
                raise CFSolverConnectionError(
                    f"CloudFlyer service unavailable: {error_detail}"
                )

            logger.info(f"Starting challenge solve: {url}")

            resp = await self._api_client.post(
                f"{self.api_base}/api/createTask",
                json={
                    "apiKey": self.api_key,
                    "task": {
                        "type": "CloudflareTask",
                        "websiteURL": url,
                        "linksocks": {
                            "url": self._linksocks_config["url"],
                            "token": self._linksocks_config["connector_token"],
                        },
                    },
                },
            )
            _raise_for_status(resp)
            data = resp.json()

            if data.get("errorId"):
                raise CFSolverChallengeError(
                    f"Challenge solve failed: {data.get('errorDescription')}"
                )

            task_id = data["taskId"]
            logger.debug(f"Task created: {task_id}")

            result = await self._wait_for_result(task_id)

            # Extract normalized solution from worker result structure
            worker_result = result.get("result") or {}
            logger.debug(f"Retrieved task result:\n{worker_result}")
            if isinstance(worker_result.get("result"), dict):
                solution = worker_result["result"]
            else:
                solution = worker_result

            if not isinstance(solution, dict):
                raise CFSolverChallengeError(
                    "Challenge solve failed: invalid response from server"
                )

            cookies = clearance_cookies(solution.get("cookies", {}))
            user_agent = solution.get("userAgent")
            headers = solution.get("headers")
            if not user_agent and isinstance(headers, dict):
                user_agent = headers.get("User-Agent")

            # Apply TLS fingerprints if provided
            ja3_text = sanitize_ja3(solution.get("ja3_text"))
            akamai_text = solution.get("akamai_text")
            if ja3_text or akamai_text:
                logger.debug(
                    f"Applying TLS fingerprints - JA3: {ja3_text[:50] if ja3_text else 'N/A'}..."
                )
                await self._reset_session(ja3=ja3_text, akamai=akamai_text)

            # Apply cookies and user agent
            session = await self._get_session()
            domain = urlparse(url).hostname
            for k, v in cookies.items():
                session.cookies.set(k, v, domain=domain)

            if user_agent:
                session.headers["User-Agent"] = user_agent

            # Save to cache
            if _use_cache:
                await self._save_to_cache(
                    url, cookies, user_agent, ja3_text, akamai_text
                )

            self._pin_solved_connection(url, cookies, user_agent, ja3_text, akamai_text)

            logger.info("Challenge solved successfully")

    async def _wait_for_result(
        self, task_id: str, timeout: int = 120
    ) -> Dict[str, Any]:
        """
        Wait for task result using either long-polling or interval polling.

        Args:
            task_id: The task ID to wait for
            timeout: Maximum time to wait in seconds

        Returns:
            The task result dictionary

        Raises:
            CFSolverChallengeError: If task fails
            CFSolverTimeoutError: If timeout is reached
        """
        deadline = time.monotonic() + timeout
        failures = 0

        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            # Choose endpoint based on polling strategy
            if self.use_polling:
                endpoint = f"{self.api_base}/api/getTaskResult"
                request_timeout = min(remaining, 30)
            else:
                endpoint = f"{self.api_base}/api/waitTaskResult"
                request_timeout = min(remaining, 310)

            try:
                res = await asyncio.wait_for(
                    self._api_client.post(
                        endpoint,
                        json={"apiKey": self.api_key, "taskId": task_id},
                        timeout=request_timeout,
                    ),
                    timeout=remaining,
                )
            except Exception as e:
                if isinstance(e, asyncio.TimeoutError) or time.monotonic() >= deadline:
                    raise CFSolverTimeoutError("Task timed out") from e
                raise

            if time.monotonic() >= deadline:
                break

            if res.status_code != 200:
                if res.status_code == 429 or 500 <= res.status_code < 600:
                    failures += 1
                    await asyncio.sleep(
                        min(
                            retry_delay(res, failures),
                            max(0, deadline - time.monotonic()),
                        )
                    )
                else:
                    _raise_for_status(res)
                    raise CFSolverAPIError(
                        f"Unexpected API status: HTTP {res.status_code}"
                    )
                continue

            failures = 0
            result = res.json()
            status = result.get("status")

            # Still processing - wait and retry
            if status in ("processing", "timeout"):
                delay = max(0.1, self.polling_interval) if self.use_polling else 0.1
                await asyncio.sleep(min(delay, max(0, deadline - time.monotonic())))
                continue

            # Determine success
            success_field = result.get("success")
            if isinstance(success_field, bool):
                success = success_field
            else:
                success = (status in ("completed", "ready")) and (
                    result.get("error") in (None, "")
                )

            if not success:
                worker_result = result.get("result") or {}
                error = (
                    result.get("error")
                    or worker_result.get("error")
                    or f"Unknown error (full response: {result})"
                )
                raise CFSolverChallengeError(f"Task failed: {error}")

            return result

        raise CFSolverTimeoutError("Task timed out")

    async def solve_turnstile(self, url: str, sitekey: str) -> str:
        """
        Solve a Turnstile challenge and return the token.

        Args:
            url: The website URL containing the Turnstile widget
            sitekey: The Turnstile sitekey (found in the page's cf-turnstile element)

        Returns:
            The solved Turnstile token to submit with your form

        Raises:
            CFSolverChallengeError: If task creation or solving fails
            CFSolverTimeoutError: If solving takes too long
        """
        logger.info(f"Starting Turnstile solve: {url}")

        resp = await self._api_client.post(
            f"{self.api_base}/api/createTask",
            json={
                "apiKey": self.api_key,
                "task": {
                    "type": "TurnstileTask",
                    "websiteURL": url,
                    "websiteKey": sitekey,
                },
            },
        )
        _raise_for_status(resp)
        data = resp.json()

        if data.get("errorId"):
            raise CFSolverChallengeError(
                f"Turnstile solve failed: {data.get('errorDescription')}"
            )

        task_id = data["taskId"]
        logger.debug(f"Turnstile task created: {task_id}")

        try:
            result = await self._wait_for_result(task_id)
        except CFSolverChallengeError as e:
            raise CFSolverChallengeError(f"Turnstile solve failed: {e}")
        except CFSolverTimeoutError:
            raise CFSolverTimeoutError("Turnstile solve timed out")

        worker_result = result.get("result") or {}
        if isinstance(worker_result.get("result"), dict):
            solution = worker_result["result"]
        else:
            solution = worker_result

        token = solution.get("token")
        if not token:
            raise CFSolverChallengeError("Turnstile solve failed: no token returned")

        logger.info("Turnstile solved successfully")
        return token

    async def request(
        self,
        method: str,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        """Send a request with stable session state throughout solving and sending.

        A solver owns one mutable TLS/UA/cookie context. Concurrent callers on
        the same instance are serialized; independent instances run in parallel.
        """
        async with self._request_lock:
            return await self._request(
                method,
                url,
                solve=solve,
                on_challenge=on_challenge,
                use_cache=use_cache,
                **kwargs,
            )

    async def _request(
        self,
        method: str,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        """
        Send an HTTP request with optional Cloudflare challenge bypass.

        Args:
            method: HTTP method (GET, POST, etc.)
            url: Target URL
            solve: Override instance-level solve setting for this request
            on_challenge: Override instance-level on_challenge setting for this request
            use_cache: Override instance-level use_cache setting for this request
            **kwargs: Additional arguments passed to curl_cffi session.request()

        Returns:
            Response object
        """
        # Use per-request overrides or fall back to instance defaults
        _solve = self.solve if solve is None else solve
        _on_challenge = self.on_challenge if on_challenge is None else on_challenge
        _use_cache = self.use_cache if use_cache is None else use_cache

        # Try to load from cache first
        if _use_cache:
            await self._load_from_cache(url)

        session = await self._get_session()

        async def _request_with_fallback() -> Response:
            nonlocal session
            rewind_body = request_body_rewinder(kwargs.get("data"))
            try:
                return await session.request(method, url, **kwargs)
            except Exception as e:
                fingerprints = (
                    self._ja3
                    or self._akamai
                    or kwargs.get("ja3")
                    or kwargs.get("akamai")
                )
                if (
                    not fingerprints
                    or not is_fingerprint_configuration_error(e)
                    or rewind_body is None
                ):
                    raise
                try:
                    rewind_body()
                except (OSError, ValueError):
                    raise e

                logger.info(
                    "Request failed with TLS fingerprints (%s); retrying with impersonate=%s",
                    str(e),
                    self.impersonate,
                )
                await self._reset_session(ja3=None, akamai=None)
                session = await self._get_session()
                fallback_kwargs = {
                    key: value
                    for key, value in kwargs.items()
                    if key not in ("ja3", "akamai")
                }
                return await session.request(method, url, **fallback_kwargs)

        if not _solve:
            if self.mode == MODE_PINNED:
                pinned = await self._try_pinned_request(method, url, session, kwargs)
                if pinned is not None:
                    return pinned
            return await _request_with_fallback()

        if not _on_challenge:
            # Always pre-solve
            try:
                await self._solve_challenge(url, use_cache=_use_cache)
                session = await self._get_session()
            except Exception as e:
                logger.warning(f"Pre-solve failed: {e}")

        if self.mode == MODE_PINNED:
            pinned = await self._try_pinned_request(method, url, session, kwargs)
            if pinned is not None:
                if _on_challenge and self._detect_challenge(pinned):
                    logger.info("Cloudflare challenge detected on pinned connection")
                    await self._solve_challenge(url, pinned.text, use_cache=_use_cache)
                    session = await self._get_session()
                    retried = await self._try_pinned_request(
                        method, url, session, kwargs
                    )
                    if retried is not None:
                        return retried
                    resp = await _request_with_fallback()
                else:
                    resp = pinned
                return resp

        resp = await _request_with_fallback()

        if _on_challenge and self._detect_challenge(resp):
            logger.info("Cloudflare challenge detected")
            await self._solve_challenge(url, resp.text, use_cache=_use_cache)
            session = await self._get_session()
            if self.mode == MODE_PINNED:
                pinned = await self._try_pinned_request(method, url, session, kwargs)
                if pinned is not None:
                    return pinned
            resp = await _request_with_fallback()

        return resp

    async def get(
        self,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        return await self.request(
            "GET",
            url,
            solve=solve,
            on_challenge=on_challenge,
            use_cache=use_cache,
            **kwargs,
        )

    async def post(
        self,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        return await self.request(
            "POST",
            url,
            solve=solve,
            on_challenge=on_challenge,
            use_cache=use_cache,
            **kwargs,
        )

    async def put(
        self,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        return await self.request(
            "PUT",
            url,
            solve=solve,
            on_challenge=on_challenge,
            use_cache=use_cache,
            **kwargs,
        )

    async def delete(
        self,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        return await self.request(
            "DELETE",
            url,
            solve=solve,
            on_challenge=on_challenge,
            use_cache=use_cache,
            **kwargs,
        )

    async def head(
        self,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        return await self.request(
            "HEAD",
            url,
            solve=solve,
            on_challenge=on_challenge,
            use_cache=use_cache,
            **kwargs,
        )

    async def options(
        self,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        return await self.request(
            "OPTIONS",
            url,
            solve=solve,
            on_challenge=on_challenge,
            use_cache=use_cache,
            **kwargs,
        )

    async def patch(
        self,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        return await self.request(
            "PATCH",
            url,
            solve=solve,
            on_challenge=on_challenge,
            use_cache=use_cache,
            **kwargs,
        )

    async def aclose(self):
        if self._closed:
            return
        self._closed = True
        await self._stop_renewal()
        try:
            if self._session:
                try:
                    await self._session.close()
                except Exception as e:
                    if is_fingerprint_incompatibility_error(e):
                        logger.info("Ignoring aclose() error: %s", str(e))
                    else:
                        raise
                finally:
                    self._session = None
        finally:
            try:
                await self._api_client.close()
            finally:
                if self._client_task:
                    self._client_task.cancel()
                    try:
                        await self._client_task
                    except asyncio.CancelledError:
                        pass
                    except Exception as e:
                        logger.info("LinkSocks client stopped with error: %s", e)
                self._client = None
                self._client_task = None
                self._linksocks_config = None
                self._client_ready.clear()
                self._clearance_cache.clear()
                if self._owns_connection_pool and self._connection_pool is not None:
                    self._connection_pool.close()
                    self._connection_pool = None
        logger.info("Async session closed")

    async def __aenter__(self):
        # Don't connect to linksocks eagerly - it will be connected lazily
        # when _solve_challenge is called (for CloudflareTask only)
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.aclose()
