"""Offline regressions for pinned (mode 2) connection locking.

The tests do not touch the network: a local threaded origin, a real
WSSocksServer/Client pair and mocked cloud API responses cover the pinned
connection pool, the tunnel takeover and the closed-connection state machine.
"""

import asyncio
import importlib.util
import json
import os
import socket
import ssl
import threading
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from cfsolver.connection_pool import (
    MODE_DEFAULT,
    MODE_PINNED,
    PinnedConnectionClosed,
    PinnedConnectionPool,
    PinnedHTTPConnection,
    normalize_mode,
)
from cfsolver.site_domains import SiteDomainResolver

PSL = """// ===BEGIN ICANN DOMAINS===
com
org
co.uk
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
eu.org
github.io
// ===END PRIVATE DOMAINS===
"""

CHALLENGE_BODY = (
    b"Just a moment... <noscript>Please enable JavaScript and cookies</noscript>"
)


def _psl_file(tmp_path):
    path = tmp_path / "public_suffix_list.dat"
    path.write_text(PSL, encoding="utf-8")
    timestamp = datetime.combine(date.today(), datetime.min.time()).timestamp()
    os.utime(path, (timestamp, timestamp))
    return path


@pytest.fixture
def pinned_psl(tmp_path, monkeypatch):
    _psl_file(tmp_path)
    resolver = SiteDomainResolver(cache_dir=tmp_path)
    import cfsolver.async_client as async_client
    import cfsolver.client as client
    import cfsolver.connection_pool as connection_pool
    import cfsolver.tproxy as tproxy

    monkeypatch.setattr(connection_pool, "get_resolver", lambda: resolver)
    monkeypatch.setattr(client, "get_resolver", lambda: resolver)
    monkeypatch.setattr(async_client, "get_resolver", lambda: resolver)
    monkeypatch.setattr(tproxy, "get_resolver", lambda: resolver)
    return resolver


class _OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.server.connection_count += 1
        self._cid = self.server.connection_count

    def _record(self, body=b""):
        self.server.observations.append(
            {
                "cid": self._cid,
                "method": self.command,
                "path": self.path,
                "cookie": self.headers.get("Cookie", ""),
                "user_agent": self.headers.get("User-Agent", ""),
                "body": body,
            }
        )

    def _respond(self, body, status=200, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, payload, status=200, headers=()):
        body = json.dumps(payload).encode()
        self._respond(body, status=status, headers=headers)
        return body

    def _echo_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length else b""

    def do_GET(self):
        self._record()
        path = self.path.split("?", 1)[0]
        if path == "/echo":
            self._json(
                {
                    "cid": self._cid,
                    "method": self.command,
                    "path": self.path,
                    "cookie": self.headers.get("Cookie", ""),
                    "user_agent": self.headers.get("User-Agent", ""),
                }
            )
        elif path == "/guard":
            cookie = self.headers.get("Cookie", "")
            if "cf_clearance=new" in cookie:
                self._json(
                    {
                        "cid": self._cid,
                        "cookie": cookie,
                        "path": self.path,
                    }
                )
            else:
                self._respond(
                    CHALLENGE_BODY, status=403, headers=[("Server", "cloudflare")]
                )
        elif path == "/challenge":
            self._respond(
                CHALLENGE_BODY, status=403, headers=[("Server", "cloudflare")]
            )
        elif path == "/close":
            self._respond(b'{"closed": true}', headers=[("Connection", "close")])
            self.close_connection = True
        elif path == "/hop":
            self._respond(
                b"ok",
                headers=[
                    ("Connection", "X-Private"),
                    ("X-Private", "secret"),
                    ("X-End-To-End", "keep"),
                ],
            )
        elif path == "/not-modified":
            self.send_response(304)
            self.send_header("ETag", '"v1"')
            self.end_headers()
        elif path == "/chunked":
            body = json.dumps({"cid": self._cid, "chunked": True}).encode()
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (body[:7], body[7:]):
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        else:
            self._respond(b"unknown", status=404)

    def do_HEAD(self):
        self._record()
        self._respond(b"ignored", headers=[("Content-Encoding", "gzip")])

    def do_POST(self):
        body = self._echo_body()
        self._record(body)
        self._json(
            {
                "cid": self._cid,
                "method": self.command,
                "path": self.path,
                "cookie": self.headers.get("Cookie", ""),
                "user_agent": self.headers.get("User-Agent", ""),
                "body": body.decode("utf-8", "replace"),
            }
        )


@pytest.fixture
def origin():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
    server.daemon_threads = True
    server.connection_count = 0
    server.observations = []
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield SimpleNamespace(
            url=f"http://127.0.0.1:{server.server_port}",
            host="127.0.0.1",
            port=server.server_port,
            count=lambda: server.connection_count,
            observations=server.observations,
        )
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)


def _open_pinned(origin, scheme="http"):
    return PinnedHTTPConnection(origin.host, origin.port, scheme)


def test_pinned_connection_reuses_same_tcp_connection(origin):
    connection = _open_pinned(origin)
    first = connection.exchange("GET", origin.url + "/echo")
    assert first.status_code == 200
    assert first.json()["cid"] == 1

    second = connection.exchange("POST", origin.url + "/echo", body=b"order=1")
    assert second.status_code == 200
    assert second.json()["cid"] == 1
    assert second.json()["body"] == "order=1"

    chunked = connection.exchange("GET", origin.url + "/chunked")
    assert chunked.json() == {"cid": 1, "chunked": True}

    head = connection.exchange("HEAD", origin.url + "/echo")
    assert head.status_code == 200
    assert head.content == b""

    not_modified = connection.exchange("GET", origin.url + "/not-modified")
    assert not_modified.status_code == 304
    assert not_modified.content == b""

    assert origin.count() == 1
    assert connection.is_alive() is True

    closing = connection.exchange("GET", origin.url + "/close")
    assert closing.status_code == 200
    assert connection.is_alive() is False
    with pytest.raises(PinnedConnectionClosed):
        connection.exchange("GET", origin.url + "/echo")
    connection.close()


def test_pool_lookup_follows_psl_hierarchy_and_exact_host(pinned_psl, origin):
    pool = PinnedConnectionPool()
    connections = []
    try:
        for host in (
            "b.c.eu.org",
            "neighbor.b.c.eu.org",
            "c.eu.org",
            "other.else.eu.org",
        ):
            connection = _open_pinned(origin)
            connections.append(connection)
            pool.pin_connection(
                host,
                connection,
                clearance="cf-shared",
                user_agent="ua",
                ja3="ja",
                akamai="ak",
                port=origin.port,
                scheme="http",
            )

        entry = pool.lookup(
            "a.b.c.eu.org",
            scheme="http",
            port=origin.port,
            clearance="cf-shared",
            user_agent="ua",
            ja3="ja",
            akamai="ak",
        )
        assert entry is not None and entry.host == "b.c.eu.org"

        exact = _open_pinned(origin)
        connections.append(exact)
        pool.pin_connection(
            "a.b.c.eu.org",
            exact,
            clearance="cf-shared",
            user_agent="ua",
            ja3="ja",
            akamai="ak",
            port=origin.port,
            scheme="http",
        )
        entry = pool.lookup(
            "a.b.c.eu.org",
            scheme="http",
            port=origin.port,
            clearance="cf-shared",
            user_agent="ua",
            ja3="ja",
            akamai="ak",
        )
        assert entry is not None and entry.host == "a.b.c.eu.org"

        assert (
            pool.lookup(
                "a.b.c.eu.org",
                scheme="http",
                port=origin.port,
                clearance="cf-other",
                user_agent="ua",
            )
            is None
        )
        assert (
            pool.lookup(
                "a.b.c.eu.org",
                scheme="http",
                port=origin.port,
                clearance="cf-shared",
                user_agent="other-ua",
            )
            is None
        )
        assert (
            pool.lookup(
                "a.b.c.eu.org",
                scheme="http",
                port=origin.port,
                clearance="cf-shared",
                user_agent="ua",
                ja3="other-ja",
            )
            is None
        )
        assert (
            pool.lookup(
                "x.github.io",
                scheme="http",
                port=origin.port,
                clearance="cf-shared",
                user_agent="ua",
            )
            is None
        )
    finally:
        for connection in connections:
            connection.close()
        pool.close()


def test_pool_contexts_are_isolated_and_close_cleans_up(pinned_psl, origin):
    pool_a = PinnedConnectionPool()
    pool_b = PinnedConnectionPool()
    connection_a = _open_pinned(origin)
    connection_b = _open_pinned(origin)
    try:
        pool_a.pin_connection(
            "a.c.eu.org",
            connection_a,
            clearance="cf-a",
            user_agent="ua",
            port=origin.port,
            scheme="http",
        )
        pool_b.pin_connection(
            "a.c.eu.org",
            connection_b,
            clearance="cf-a",
            user_agent="ua",
            port=origin.port,
            scheme="http",
        )
        assert (
            pool_b.lookup(
                "a.c.eu.org",
                scheme="http",
                port=origin.port,
                clearance="cf-a",
                user_agent="ua",
            ).connection
            is connection_b
        )

        pool_a.close()
        assert pool_a.closed is True
        assert connection_a.closed is True
        assert pool_b.closed is False
        assert connection_b.is_alive() is True
        assert (
            pool_b.lookup(
                "a.c.eu.org",
                scheme="http",
                port=origin.port,
                clearance="cf-a",
                user_agent="ua",
            )
            is not None
        )
    finally:
        pool_a.close()
        pool_b.close()
        connection_a.close()
        connection_b.close()


def test_pool_ingress_reconnects_when_connection_dies(pinned_psl, origin):
    pool = PinnedConnectionPool()
    try:
        first = pool.ingress_exchange(
            origin.host, origin.port, "http", "GET", "/echo", [], None
        )
        assert first.json()["cid"] == 1
        closing = pool.ingress_exchange(
            origin.host, origin.port, "http", "GET", "/close", [], None
        )
        assert closing.status_code == 200
        second = pool.ingress_exchange(
            origin.host, origin.port, "http", "GET", "/echo", [], None
        )
        assert second.json()["cid"] == 2
        assert origin.count() == 2
    finally:
        pool.close()


def _guard_observations(origin):
    return [
        record
        for record in origin.observations
        if record["path"].split("?", 1)[0] == "/guard"
    ]


async def _pinned_solver_with_closed_connection(origin, pinned_psl):
    from cfsolver import AsyncCloudflareSolver

    solver = AsyncCloudflareSolver(
        "key",
        api_base="http://api.invalid",
        mode="pinned",
        on_challenge=True,
        use_cache=True,
    )
    connection = _open_pinned(origin)
    solver._connection_pool.pin_connection(
        origin.host,
        connection,
        clearance="old",
        user_agent="agent-old",
        port=origin.port,
        scheme="http",
    )
    await solver._save_to_cache(
        origin.url + "/guard", {"cf_clearance": "old"}, "agent-old", None, None
    )
    # Close the verification connection from the origin side.
    connection.exchange("GET", origin.url + "/close")
    assert connection.is_alive() is False
    return solver, connection


@pytest.mark.asyncio
async def test_closed_pinned_connection_retries_with_old_clearance_then_solves(
    origin, pinned_psl
):
    solver, connection = await _pinned_solver_with_closed_connection(origin, pinned_psl)
    solves = []

    async def solve(url, html=None, use_cache=None):
        session = await solver._get_session()
        from cfsolver.cookie_utils import find_cookie_value

        solves.append(find_cookie_value(session.cookies, "cf_clearance", url))
        await solver._save_to_cache(
            url, {"cf_clearance": "new"}, "agent-new", None, None
        )
        session.cookies.set("cf_clearance", "new", domain=origin.host)
        session.headers["User-Agent"] = "agent-new"

    solver._solve_challenge = AsyncMock(side_effect=solve)
    try:
        response = await solver.get(origin.url + "/guard")
        assert response.status_code == 200
        assert solver._solve_challenge.await_count == 1
        # The old clearance was still in place when the solve started.
        assert solves == ["old"]
        records = _guard_observations(origin)
        assert len(records) == 2
        assert "cf_clearance=old" in records[0]["cookie"]
        assert "cf_clearance=new" in records[1]["cookie"]
        # The retry happened on a new connection, not the closed pinned one.
        assert records[0]["cid"] != 1
        assert (
            solver._connection_pool.lookup(
                origin.host,
                scheme="http",
                port=origin.port,
                clearance="old",
                user_agent="agent-old",
            )
            is None
        )
    finally:
        await solver.aclose()


@pytest.mark.asyncio
async def test_closed_pinned_connection_retry_that_succeeds_does_not_resolve(
    origin, pinned_psl
):
    from cfsolver import AsyncCloudflareSolver

    solver = AsyncCloudflareSolver(
        "key",
        api_base="http://api.invalid",
        mode="pinned",
        on_challenge=True,
        use_cache=True,
    )
    connection = _open_pinned(origin)
    solver._connection_pool.pin_connection(
        origin.host,
        connection,
        clearance="old",
        user_agent="agent-old",
        port=origin.port,
        scheme="http",
    )
    await solver._save_to_cache(
        origin.url + "/echo", {"cf_clearance": "old"}, "agent-old", None, None
    )
    connection.exchange("GET", origin.url + "/close")
    solver._solve_challenge = AsyncMock()
    try:
        response = await solver.get(origin.url + "/echo")
        assert response.status_code == 200
        solver._solve_challenge.assert_not_called()
        assert response.json()["cookie"] == "cf_clearance=old"
        assert response.json()["cid"] == 2
        # The stored clearance is untouched after an ordinary retry.
        session = await solver._get_session()
        from cfsolver.cookie_utils import find_cookie_value

        assert (
            find_cookie_value(session.cookies, "cf_clearance", origin.url + "/echo")
            == "old"
        )
    finally:
        await solver.aclose()


def test_sync_closed_pinned_connection_retries_with_old_clearance_then_solves(
    origin, pinned_psl
):
    from cfsolver import CloudflareSolver

    solver = CloudflareSolver(
        "key",
        api_base="http://api.invalid",
        mode="pinned",
        on_challenge=True,
        use_cache=True,
    )
    connection = _open_pinned(origin)
    solver._connection_pool.pin_connection(
        origin.host,
        connection,
        clearance="old",
        user_agent="agent-old",
        port=origin.port,
        scheme="http",
    )
    solver._save_to_cache(
        origin.url + "/guard", {"cf_clearance": "old"}, "agent-old", None, None
    )
    connection.exchange("GET", origin.url + "/close")

    solves = []

    def solve(url, html=None, use_cache=None):
        from cfsolver.cookie_utils import find_cookie_value

        session = solver._get_session()
        solves.append(find_cookie_value(session.cookies, "cf_clearance", url))
        solver._save_to_cache(url, {"cf_clearance": "new"}, "agent-new", None, None)
        session.cookies.set("cf_clearance", "new", domain=origin.host)
        session.headers["User-Agent"] = "agent-new"

    solver._solve_challenge = solve
    try:
        response = solver.get(origin.url + "/guard")
        assert response.status_code == 200
        assert solves == ["old"]
        records = _guard_observations(origin)
        assert len(records) == 2
        assert "cf_clearance=old" in records[0]["cookie"]
        assert "cf_clearance=new" in records[1]["cookie"]
        assert records[0]["cid"] != 1
        assert (
            solver._connection_pool.lookup(
                origin.host,
                scheme="http",
                port=origin.port,
                clearance="old",
                user_agent="agent-old",
            )
            is None
        )
    finally:
        solver.close()


def test_sync_pinned_connect_uses_pinned_client(monkeypatch):
    import cfsolver.client as module

    created = {}

    class Tunnel:
        def __init__(self, **kwargs):
            created.update(kwargs)
            self.connected = asyncio.Event()

        def set_target_url(self, url):
            created["target_url"] = url

        async def connect(self):
            self.connected.set()
            await asyncio.Event().wait()

    monkeypatch.setattr(module, "PinnedWSSocksClient", Tunnel)
    solver = module.CloudflareSolver("key", mode="pinned")
    solver._get_linksocks_config = lambda: {"url": "ws://local", "token": "t"}
    try:
        assert solver.ensure_connected(timeout=1)
        assert created["pool"] is solver._connection_pool
        assert created["reverse"] is True
        solver._pinned_target_url = "https://example.com/path"
    finally:
        solver.close()


@pytest.mark.asyncio
async def test_async_pinned_connect_uses_pinned_client(monkeypatch):
    import cfsolver.async_client as module

    created = {}

    class Tunnel:
        def __init__(self, **kwargs):
            created.update(kwargs)
            self.connected = asyncio.Event()

        def set_target_url(self, url):
            created["target_url"] = url

        async def connect(self):
            self.connected.set()
            await asyncio.Event().wait()

    monkeypatch.setattr(module, "PinnedWSSocksClient", Tunnel)
    solver = module.AsyncCloudflareSolver("key", mode="pinned")
    solver._get_linksocks_config = AsyncMock(
        return_value={"url": "ws://local", "token": "t"}
    )
    solver._pinned_target_url = "https://example.com/path"
    try:
        assert await solver.ensure_connected(timeout=1)
        assert created["pool"] is solver._connection_pool
        assert created["target_url"] == "https://example.com/path"
    finally:
        await solver.aclose()


@pytest.mark.asyncio
async def test_solver_pool_ownership(origin, pinned_psl):
    from cfsolver import AsyncCloudflareSolver, CloudflareSolver

    standalone = AsyncCloudflareSolver("key", mode="pinned")
    assert standalone._owns_connection_pool is True
    assert standalone._connection_pool is not None
    await standalone.aclose()
    assert standalone._connection_pool is None

    shared = PinnedConnectionPool()
    borrowed = AsyncCloudflareSolver("key", mode="pinned", connection_pool=shared)
    assert borrowed._owns_connection_pool is False
    connection = _open_pinned(origin)
    shared.pin_connection(
        origin.host,
        connection,
        clearance="cf",
        user_agent="ua",
        port=origin.port,
        scheme="http",
    )
    await borrowed.aclose()
    assert shared.closed is False
    assert connection.is_alive() is True
    shared.close()
    assert connection.closed is True

    default = AsyncCloudflareSolver("key")
    assert default.mode == MODE_DEFAULT
    assert default._connection_pool is None
    with pytest.raises(ValueError):
        AsyncCloudflareSolver("key", connection_pool=PinnedConnectionPool())
    await default.aclose()

    sync_default = CloudflareSolver("key", solve=False)
    assert sync_default.mode == MODE_DEFAULT
    assert sync_default._connection_pool is None
    sync_default.close()
    with pytest.raises(ValueError):
        normalize_mode("unsupported")
    assert normalize_mode("mode2") == MODE_PINNED
    assert normalize_mode("standard") == MODE_DEFAULT


@pytest.mark.skipif(
    importlib.util.find_spec("mitmproxy") is None, reason="optional proxy dependency"
)
class TestPinnedProxyDispatch:
    @staticmethod
    def _flow(url, method="GET", body=b"", headers=None):
        from mitmproxy import http

        return SimpleNamespace(
            request=http.Request.make(
                method,
                url,
                body,
                headers or {"User-Agent": "agent"},
            ),
            response=None,
            metadata={},
        )

    @staticmethod
    def _addon(origin, clearance="cf-pin", user_agent="agent"):
        from cfsolver.tproxy import CloudAPIProxyAddon

        addon = CloudAPIProxyAddon("test", mode="pinned")
        connection = PinnedHTTPConnection(origin.host, origin.port, "http")
        addon._pinned_pool.pin_connection(
            origin.host,
            connection,
            clearance=clearance,
            user_agent=user_agent,
            port=origin.port,
            scheme="http",
        )
        addon.set_cf_clearance(origin.host, user_agent, clearance)
        return addon, connection

    @pytest.mark.asyncio
    async def test_dispatch_serves_pinned_requests(self, origin, pinned_psl):
        addon, connection = self._addon(origin)
        try:
            flow = self._flow(
                origin.url + "/echo",
                "POST",
                b"order=1",
                {"User-Agent": "agent", "Cookie": "session=private"},
            )
            addon.request(flow)
            assert await addon.dispatch_pinned(flow) is True
            assert flow.metadata[addon._PINNED_META] is True
            payload = flow.response.json()
            assert payload["cid"] == 1
            assert payload["method"] == "POST"
            assert payload["body"] == "order=1"
            assert payload["user_agent"] == "agent"
            assert "cf_clearance=cf-pin" in payload["cookie"]
            assert "session=private" in payload["cookie"]

            second = self._flow(origin.url + "/echo")
            addon.request(second)
            assert await addon.dispatch_pinned(second) is True
            assert second.response.json()["cid"] == 1
            assert origin.count() == 1
        finally:
            addon.close()
            connection.close()

    @pytest.mark.asyncio
    async def test_dispatch_removes_hop_by_hop_and_handles_empty_bodies(
        self, origin, pinned_psl
    ):
        addon, connection = self._addon(origin)
        try:
            hop = self._flow(origin.url + "/hop")
            addon.request(hop)
            assert await addon.dispatch_pinned(hop) is True
            assert "X-Private" not in hop.response.headers
            assert "Connection" not in hop.response.headers
            assert hop.response.headers["X-End-To-End"] == "keep"

            head = self._flow(origin.url + "/echo", "HEAD")
            addon.request(head)
            assert await addon.dispatch_pinned(head) is True
            assert head.response.status_code == 200
            assert head.response.raw_content == b""
            assert head.response.headers["Content-Encoding"] == "gzip"

            not_modified = self._flow(origin.url + "/not-modified")
            addon.request(not_modified)
            assert await addon.dispatch_pinned(not_modified) is True
            assert not_modified.response.status_code == 304
            assert not_modified.response.raw_content == b""
        finally:
            addon.close()
            connection.close()

    @pytest.mark.asyncio
    async def test_dispatch_invalidates_clearance_on_challenge(
        self, origin, pinned_psl
    ):
        addon, connection = self._addon(origin)
        try:
            flow = self._flow(origin.url + "/challenge")
            addon.request(flow)
            assert await addon.dispatch_pinned(flow) is False
            assert flow.response is None
            # The stale clearance stops matching, the connection stays usable.
            assert (
                addon._pinned_pool.lookup(
                    origin.host,
                    scheme="http",
                    port=origin.port,
                    clearance="cf-pin",
                    user_agent="agent",
                )
                is None
            )
            assert connection.is_alive() is True
            assert addon.get_cf_clearance(origin.host, "agent") == "cf-pin"
        finally:
            addon.close()
            connection.close()

    @pytest.mark.asyncio
    async def test_dispatch_falls_back_when_connection_closed(self, origin, pinned_psl):
        addon, connection = self._addon(origin)
        try:
            connection.exchange("GET", origin.url + "/close")
            flow = self._flow(origin.url + "/echo")
            addon.request(flow)
            assert await addon.dispatch_pinned(flow) is False
            assert flow.response is None
            # The stored clearance survives the dead connection.
            assert addon.get_cf_clearance(origin.host, "agent") == "cf-pin"
        finally:
            addon.close()
            connection.close()

    @pytest.mark.asyncio
    async def test_dispatch_skips_no_cache_and_skip_header(self, origin, pinned_psl):
        addon, connection = self._addon(origin)
        try:
            addon.no_cache = True
            flow = self._flow(origin.url + "/echo")
            addon.request(flow)
            assert await addon.dispatch_pinned(flow) is False
        finally:
            addon.no_cache = False
            addon.close()
            connection.close()

        addon, connection = self._addon(origin)
        try:
            flow = self._flow(
                origin.url + "/echo",
                headers={"User-Agent": "agent", "X-CFSolver-Skip": "1"},
            )
            addon.request(flow)
            assert await addon.dispatch_pinned(flow) is False
        finally:
            addon.close()
            connection.close()

    def test_addon_context_isolated_from_other_addons(self, origin, pinned_psl):
        from cfsolver.tproxy import CloudAPIProxyAddon

        addon_a = CloudAPIProxyAddon("test", mode="pinned")
        addon_b = CloudAPIProxyAddon("test", mode="pinned")
        try:
            assert addon_a._pinned_pool is not addon_b._pinned_pool
            addon_a.close()
            assert addon_a._pinned_pool.closed is True
            assert addon_b._pinned_pool.closed is False
        finally:
            addon_a.close()
            addon_b.close()

    @pytest.mark.asyncio
    async def test_response_pins_ingress_connection_for_clearance(
        self, origin, pinned_psl
    ):
        from mitmproxy import http
        from cfsolver.tproxy import CloudAPIProxyAddon

        addon = CloudAPIProxyAddon("test", mode="pinned")
        try:
            pool = addon._pinned_pool
            first = pool.ingress_exchange(
                origin.host, origin.port, "http", "GET", "/echo", [], None
            )
            assert first.json()["cid"] == 1
            addon._resolve_flow = AsyncMock(
                return_value=(
                    http.Response.make(200, b"<html>ok</html>"),
                    ("agent", "fresh", None, None),
                )
            )
            flow = SimpleNamespace(
                request=http.Request.make(
                    "GET",
                    origin.url + "/protected",
                    headers={"User-Agent": "agent"},
                ),
                response=http.Response.make(
                    403, CHALLENGE_BODY, {"Server": "cloudflare"}
                ),
                metadata={},
            )
            await addon.response(flow)
            assert addon.get_cf_clearance(origin.host, "agent") == "fresh"
            ingress = pool.ingress_connections()
            assert len(ingress) == 1
            entry = pool.lookup(
                origin.host,
                scheme="http",
                port=origin.port,
                clearance="fresh",
                user_agent="agent",
            )
            assert entry is not None
            assert entry.connection is ingress[0]
            assert entry.connection.is_alive() is True
            assert origin.count() == 1
        finally:
            addon.close()


def test_proxy_and_cli_accept_pinned_mode(pinned_psl, tmp_path, monkeypatch):
    from click.testing import CliRunner

    from cfsolver.cli import main
    from cfsolver.tproxy import CloudAPITransparentProxy

    proxy = CloudAPITransparentProxy(
        api_key="test",
        host="127.0.0.1",
        port=0,
        mode="pinned",
    )
    try:
        assert proxy.mode == MODE_PINNED
        assert proxy.addon.mode == MODE_PINNED
        assert proxy.addon._pinned_pool is not None
    finally:
        proxy.stop()

    runner = CliRunner()
    result = runner.invoke(main, ["proxy", "--help"])
    assert result.exit_code == 0
    assert "--mode" in result.output


# --- Real tunnel takeover tests -------------------------------------------------


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _tls_context(directory, host="127.0.0.1"):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import ipaddress

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    import datetime as _datetime

    now = _datetime.datetime.now(_datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _datetime.timedelta(minutes=5))
        .not_valid_after(now + _datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(host))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_path = directory / "key.pem"
    cert_path = directory / "cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    context.set_alpn_protocols(["http/1.1"])
    return context


class _TlsOrigin:
    def __init__(self):
        self.connections = 0

    async def handler(self, reader, writer):
        self.connections += 1
        cid = self.connections
        try:
            while True:
                request = await reader.readuntil(b"\r\n\r\n")
                lines = request.decode("latin1").split("\r\n")
                method, path, _ = lines[0].split(" ")
                headers = {}
                for line in lines[1:]:
                    if ":" in line:
                        name, value = line.split(":", 1)
                        headers[name.strip().lower()] = value.strip()
                length = int(headers.get("content-length", "0"))
                if length:
                    await reader.readexactly(length)
                payload = json.dumps(
                    {
                        "cid": cid,
                        "path": path,
                        "method": method,
                        "cookie": headers.get("cookie", ""),
                        "user_agent": headers.get("user-agent", ""),
                    }
                ).encode()
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    b"Content-Length: "
                    + str(len(payload)).encode()
                    + b"\r\nConnection: keep-alive\r\n\r\n"
                    + payload
                )
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()


async def _start_socks_upstream():
    counter = {"connections": 0}

    async def handler(reader, writer):
        try:
            version, count = await reader.readexactly(2)
            methods = await reader.readexactly(count)
            assert version == 5 and 0 in methods
            writer.write(b"\x05\x00")
            await writer.drain()
            version, command, _, kind = await reader.readexactly(4)
            assert version == 5 and command == 1
            if kind == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif kind == 3:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode()
            else:
                raise RuntimeError("unsupported address type")
            port = int.from_bytes(await reader.readexactly(2), "big")
            remote_reader, remote_writer = await asyncio.open_connection(host, port)
            counter["connections"] += 1
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()

            async def pipe(source, destination):
                try:
                    while data := await source.read(65536):
                        destination.write(data)
                        await destination.drain()
                except (ConnectionError, OSError):
                    pass
                finally:
                    destination.close()

            await asyncio.gather(
                pipe(reader, remote_writer), pipe(remote_reader, writer)
            )
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1], counter


@pytest.mark.asyncio
@pytest.mark.parametrize("use_user_proxy", [False, True])
async def test_full_tunnel_handoff_keeps_pinned_connection(tmp_path, use_user_proxy):
    pytest.importorskip("cryptography")
    import httpx
    from pywssocks import WSSocksServer

    from cfsolver import AsyncCloudflareSolver

    origin = _TlsOrigin()
    context = _tls_context(tmp_path)
    target = await asyncio.start_server(origin.handler, "127.0.0.1", 0, ssl=context)
    target_port = target.sockets[0].getsockname()[1]
    ws_port, socks_port = _free_port(), _free_port()
    server = WSSocksServer(
        ws_host="127.0.0.1",
        ws_port=ws_port,
        socks_host="127.0.0.1",
        socks_port_pool=[socks_port],
        socks_grace=0,
    )
    token, allocated = server.add_reverse_token("pinned-e2e")
    assert allocated == socks_port
    server_task = await server.wait_ready(timeout=5)
    upstream_server = upstream_port = None
    upstream = {"connections": 0}
    if use_user_proxy:
        upstream_server, upstream_port, upstream = await _start_socks_upstream()
    user_proxy = f"socks5://127.0.0.1:{upstream_port}" if use_user_proxy else None

    class _ApiResponse:
        def __init__(self, status_code, payload):
            self.status_code = status_code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    async def fake_post(url, json=None, headers=None, timeout=None):
        if url.endswith("createTask"):
            return _ApiResponse(200, {"taskId": "local-task"})
        async with httpx.AsyncClient(
            proxy=f"socks5://127.0.0.1:{socks_port}",
            verify=False,
            http2=False,
            trust_env=False,
            timeout=10,
            headers={"User-Agent": "cloud-agent"},
        ) as cloud:
            response = await cloud.get(f"https://127.0.0.1:{target_port}/verify")
            assert response.status_code == 200
            assert response.json()["cid"] == 1
        return _ApiResponse(
            200,
            {
                "status": "ready",
                "success": True,
                "result": {
                    "cookies": {"cf_clearance": "pin-e2e"},
                    "userAgent": "cloud-agent",
                },
            },
        )

    solver = AsyncCloudflareSolver(
        "key",
        api_base="http://api.invalid",
        mode="pinned",
        on_challenge=False,
        use_cache=True,
        proxy=user_proxy,
    )
    solver._get_linksocks_config = AsyncMock(
        return_value={
            "url": f"ws://127.0.0.1:{ws_port}",
            "token": token,
            "connector_token": token,
        }
    )
    solver._api_client.post = fake_post
    try:
        url = f"https://127.0.0.1:{target_port}/verify"
        await solver._solve_challenge(url)
        entries = solver._connection_pool.entries()
        assert len(entries) == 1
        pinned = entries[0].connection
        assert pinned.is_alive() is True

        # The tunnel ends; the pinned target connection must survive it.
        await solver._stop_linksocks_client()
        await asyncio.sleep(0.1)
        assert pinned.is_alive() is True

        response = await solver.get(
            f"https://127.0.0.1:{target_port}/after", solve=False
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["cid"] == 1
        assert payload["cookie"] == "cf_clearance=pin-e2e"
        assert payload["user_agent"] == "cloud-agent"
        assert origin.connections == 1
        if use_user_proxy:
            assert upstream["connections"] >= 1
    finally:
        await solver.aclose()
        server_task.cancel()
        await asyncio.gather(server_task, return_exceptions=True)
        if upstream_server is not None:
            upstream_server.close()
            await upstream_server.wait_closed()
        target.close()
        await target.wait_closed()
