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
import hashlib
import logging
import os
import re
import time
from typing import Optional, Dict, Any, Tuple, Iterable
from urllib.parse import urlparse, unquote

from curl_cffi import CurlOpt
from curl_cffi.requests import AsyncSession, Response
from pywssocks import WSSocksClient

from .detection import is_challenge_response
from .tls_utils import (
    is_fingerprint_configuration_error,
    is_fingerprint_incompatibility_error,
    request_body_rewinder,
    sanitize_ja3,
)
from .polling import retry_delay
from .clearance_cache import ClearanceCache, clearance_cookies

from .exceptions import (
    CFSolverError,
    CFSolverAPIError,
    CFSolverChallengeError,
    CFSolverTimeoutError,
    CFSolverConnectionError,
)

logger = logging.getLogger(__name__)

# Renew the LinkSocks tunnel once 90% of its TTL has elapsed, retrying failed
# attempts with exponential backoff until the tunnel lapses.
_LINKSOCKS_RENEW_FRACTION = 0.9
_LINKSOCKS_RENEW_RETRY_MIN = 1.0
_LINKSOCKS_RENEW_RETRY_MAX = 30.0

# How many solve rounds one challenge may consume before the caller gets the
# challenge page back. Kept in step with cfsolver.tproxy's budget.
_SOLVE_MAX_ROUNDS = 3


def _replay_debug_options() -> dict:
    if os.getenv("CFSOLVER_DEBUG_REPLAY", "").strip().lower() not in ("1", "true", "yes", "on"):
        return {}

    def log_outgoing_headers(kind: int, data: bytes) -> None:
        if kind != 2:
            return
        try:
            headers: Dict[str, str] = {}
            cookie_names = []
            for line in data.decode("iso-8859-1").splitlines():
                if line.lower().startswith(":authority:"):
                    headers["host"] = line[len(":authority:"):].strip()
                    continue
                name, sep, value = line.partition(":")
                if not sep:
                    continue
                name = name.strip().lower()
                if name == "cookie":
                    for part in value.split(";"):
                        key, sep, _ = part.strip().partition("=")
                        if sep and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", key):
                            cookie_names.append(key)
                elif name in ("host", "user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"):
                    headers[name] = value.strip()[:256]
            if headers.get("host"):
                logger.info(
                    "[replay-wire] host=%r ua=%r hints=%r mobile=%r platform=%r cookies=%s",
                    headers.get("host"), headers.get("user-agent"),
                    headers.get("sec-ch-ua"), headers.get("sec-ch-ua-mobile"),
                    headers.get("sec-ch-ua-platform"), cookie_names,
                )
        except Exception:
            logger.debug("[replay-wire] Could not inspect outgoing headers", exc_info=True)

    return {CurlOpt.VERBOSE: 1, CurlOpt.DEBUGFUNCTION: log_outgoing_headers}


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

    if u.scheme not in ("socks5", "http", "https"):
        return None, None, None, None

    username = unquote(u.username) if u.username else None
    password = unquote(u.password) if u.password else None

    host = u.hostname
    if u.scheme == "socks5":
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

        self._client: Optional[WSSocksClient] = None
        self._client_task: Optional[asyncio.Task] = None
        self._linksocks_config: Optional[Dict[str, Any]] = None
        self._linksocks_connected_at: Optional[float] = None
        self._client_ready = asyncio.Event()
        self._client_failed = asyncio.Event()
        self._renew_task: Optional[asyncio.Task] = None
        # Challenge page handed over by a caller that cannot pass it through
        # _solve_challenge()'s signature (e.g. a proxy pre-solve call that must
        # stay compatible with upstream test doubles); consumed once.
        self._pending_challenge_html: Optional[str] = None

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
            proxy=self.api_proxy,
        )

    async def _get_session(self) -> AsyncSession:
        """Get or create the HTTP session with current fingerprint settings."""
        if self._closed:
            raise RuntimeError("Session is closed")
        if self._session is None:
            if self._ja3 or self._akamai:
                self._session = AsyncSession(
                    verify=False,
                    proxy=self.user_proxy,
                    ja3=self._ja3,
                    akamai=self._akamai,
                    curl_options=_replay_debug_options(),
                )
            else:
                self._session = AsyncSession(
                    verify=False,
                    proxy=self.user_proxy,
                    impersonate=self.impersonate,
                    curl_options=_replay_debug_options(),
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
        recognises the credential (410) so the caller can fetch a fresh one.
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
            except:  # noqa: E722 - mirror _get_linksocks_config error handling
                error_detail = resp.text or error_detail
            raise CFSolverConnectionError(
                f"Failed to renew linksocks config: {error_detail}"
            )
        config = resp.json()
        if "url" in config:
            config["url"] = self._normalize_ws_url(config["url"])
        return config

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

    def _linksocks_ttl(self) -> float:
        if not self._linksocks_config:
            return 0.0
        try:
            return float(self._linksocks_config.get("ttl") or 0)
        except (TypeError, ValueError):
            return 0.0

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
                    logger.warning(f"LinkSocks tunnel renewal failed: {exc}")
                    renewed = False
                if renewed is None:
                    logger.warning(
                        "LinkSocks credential is no longer renewable; "
                        "marking it expired so the next connect rebuilds the tunnel"
                    )
                    # Force the next connect() to drop the dead client and fetch
                    # a fresh tunnel from /getLinkSocks.
                    self._linksocks_connected_at = 0.0
                    return
                if renewed:
                    if self._linksocks_config is not current:
                        return
                    current.update(renewed)
                    self._linksocks_connected_at = time.time()
                    logger.info(
                        f"LinkSocks tunnel renewed in place (ttl={renewed.get('ttl')})"
                    )
                    break
                delay = min(
                    max(ttl / 10.0, _LINKSOCKS_RENEW_RETRY_MIN),
                    _LINKSOCKS_RENEW_RETRY_MAX,
                )
                await asyncio.sleep(delay)
            if renewed is None:
                return

    async def _connect(self, timeout: float = 10.0, force: bool = False):
        """Establish connection to LinkSocks service.

        Args:
            timeout: Maximum time to wait for connection in seconds
            force: Drop a live client and fetch a new LinkSocks config. The
                client's internal reconnect loop only retries the token it
                was built with, so a lapsed token cannot recover without a
                fresh config.
        """
        if self._closed:
            raise RuntimeError("Session is closed")
        if force or self._linksocks_expired():
            await self._reset_linksocks()
        elif self._client_task and not self._client_task.done():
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

            self._client = WSSocksClient(
                ws_url=self._linksocks_config["url"],
                token=self._linksocks_config["token"],
                reverse=True,
                upstream_proxy=upstream_host,
                upstream_username=upstream_username,
                upstream_password=upstream_password,
                upstream_proxy_type=upstream_type,
            )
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

    async def _reset_linksocks(self):
        """Drop the current LinkSocks client so the next connect can fetch a
        fresh config; the client's own reconnect loop would otherwise retry
        an expired token forever."""
        await self._stop_renewal()
        task = self._client_task
        self._client_task = None
        self._client = None
        self._linksocks_config = None
        self._linksocks_connected_at = None
        self._client_ready.clear()
        self._client_failed.clear()
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception as e:
                logger.debug(f"Ignoring linksocks teardown error: {e}")

    def _linksocks_expired(self, margin: float = 120.0) -> bool:
        """True when the LinkSocks config is missing or its token TTL is
        about to lapse (the service issues ttl seconds, default 1800)."""
        if not self._linksocks_config or self._linksocks_connected_at is None:
            return True
        try:
            ttl = float(self._linksocks_config.get("ttl") or 0)
        except (TypeError, ValueError):
            ttl = 0.0
        if ttl <= 0:
            return False
        return time.time() - self._linksocks_connected_at >= max(ttl - margin, ttl * 0.5)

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

    def _get_cache_key(self, url: str) -> tuple:
        """Bind clearance to its host, egress and client configuration."""
        host = urlparse(url).hostname or ""
        return (host, self.user_proxy, self.impersonate, self.api_base, self.api_key)

    async def _load_from_cache(self, url: str) -> bool:
        """Load clearance data from cache if available. Returns True if loaded."""
        if not self.use_cache:
            return False

        cache_key = self._get_cache_key(url)
        cached = self._clearance_cache.get(cache_key)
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

    async def _solve_challenge(
        self, url: str, html: Optional[str] = None, use_cache: Optional[bool] = None
    ):
        _use_cache = self.use_cache if use_cache is None else use_cache
        async with self._lock:
            if html is None:
                html = self._pending_challenge_html
            self._pending_challenge_html = None
            # Lazy connect: only connect to linksocks when actually solving a challenge
            await self._connect()

            if not self._linksocks_config:
                error_detail = getattr(self, "_last_connect_error", "connection failed")
                raise CFSolverConnectionError(
                    f"CloudFlyer service unavailable: {error_detail}"
                )

            logger.info(f"Starting challenge solve: {url}")

            task = {
                "type": "CloudflareTask",
                "websiteURL": url,
                "linksocks": {
                    "url": self._linksocks_config["url"],
                    "token": self._linksocks_config["connector_token"],
                },
            }
            if html:
                # Let the executor reuse the challenge page the caller already
                # fetched; otherwise it refetches from its own exit and may not
                # be served a challenge at all.
                task["html"] = html

            resp = await self._api_client.post(
                f"{self.api_base}/api/createTask",
                json={"apiKey": self.api_key, "task": task},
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

            effective = (
                "solver-fingerprints"
                if (self._ja3 or self._akamai)
                else f"impersonate={self.impersonate}"
            )
            cookie_names = (
                ",".join(sorted(str(k) for k in cookies)) if isinstance(cookies, dict) else ""
            )
            logger.info(
                "[diag] solver result: ja3=%s akamai=%s ua=%s cookies=%s[%s] -> session=%s",
                f"len{len(ja3_text)}" if ja3_text else "MISSING",
                f"len{len(akamai_text)}" if akamai_text else "MISSING",
                "set" if user_agent else "MISSING",
                len(cookies) if isinstance(cookies, dict) else -1,
                cookie_names[:120],
                effective,
            )
            if _replay_debug_options():
                logger.info(
                    "[replay-config] ja3_sha256=%s akamai_sha256=%s",
                    hashlib.sha256(self._ja3.encode()).hexdigest()[:12] if self._ja3 else "none",
                    hashlib.sha256(self._akamai.encode()).hexdigest()[:12] if self._akamai else "none",
                )

            # Save to cache
            if _use_cache:
                await self._save_to_cache(
                    url, cookies, user_agent, ja3_text, akamai_text
                )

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

    async def solve_turnstile(
        self,
        url: str,
        sitekey: str,
        *,
        action: Optional[str] = None,
        use_linksocks: bool = False,
    ) -> str:
        """
        Solve a Turnstile challenge and return the token.

        Args:
            url: The website URL containing the Turnstile widget
            sitekey: The Turnstile sitekey (found in the page's cf-turnstile element)
            action: Optional action configured on the site's Turnstile widget
            use_linksocks: Route the solver browser through this client's network
                using LinkSocks.

        Returns:
            The solved Turnstile token to submit with your form

        Raises:
            CFSolverChallengeError: If task creation or solving fails
            CFSolverTimeoutError: If solving takes too long
        """
        logger.info(f"Starting Turnstile solve: {url}")

        task = {
            "type": "TurnstileTask",
            "websiteURL": url,
            "websiteKey": sitekey,
        }
        if action:
            task["action"] = action
        if use_linksocks:
            await self._connect(force=self._linksocks_expired())
            config = self._linksocks_config or {}
            if not self.is_connected() or not config.get("connector_token"):
                raise CFSolverConnectionError(
                    "LinkSocks is required for this Turnstile solve but is unavailable"
                )
            task["linksocks"] = {
                "url": config["url"],
                "token": config["connector_token"],
            }

        resp = await self._api_client.post(
            f"{self.api_base}/api/createTask",
            json={
                "apiKey": self.api_key,
                "task": task,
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
        challenge_html: Optional[str] = None,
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
                challenge_html=challenge_html,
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
        challenge_html: Optional[str] = None,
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
            challenge_html: Challenge page the caller already received; passed to
                the remote executor so it does not have to refetch the URL.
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
            return await _request_with_fallback()

        if not _on_challenge:
            # Always pre-solve
            try:
                await self._solve_challenge(
                    url, html=challenge_html, use_cache=_use_cache
                )
                session = await self._get_session()
            except Exception as e:
                logger.warning(f"Pre-solve failed: {e}")

        resp = await _request_with_fallback()

        round_no = 0
        while (
            _on_challenge
            and round_no < _SOLVE_MAX_ROUNDS
            and self._detect_challenge(resp)
        ):
            # A fresh clearance is not always accepted on the very first
            # replay; give each challenge the same retry budget the
            # transparent proxy uses before giving up on it.
            round_no += 1
            logger.info(
                f"Cloudflare challenge detected (round {round_no}/{_SOLVE_MAX_ROUNDS})"
            )
            await self._solve_challenge(url, resp.text, use_cache=_use_cache)
            session = await self._get_session()
            resp = await _request_with_fallback()

        return resp

    async def get(
        self,
        url: str,
        *,
        solve: Optional[bool] = None,
        on_challenge: Optional[bool] = None,
        use_cache: Optional[bool] = None,
        challenge_html: Optional[str] = None,
        **kwargs,
    ) -> Response:
        return await self.request(
            "GET",
            url,
            solve=solve,
            on_challenge=on_challenge,
            use_cache=use_cache,
            challenge_html=challenge_html,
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
        logger.info("Async session closed")

    async def __aenter__(self):
        # Don't connect to linksocks eagerly - it will be connected lazily
        # when _solve_challenge is called (for CloudflareTask only)
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.aclose()
