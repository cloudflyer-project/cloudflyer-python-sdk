"""Renew the LinkSocks tunnel in place before its token TTL lapses."""

import asyncio
import threading
import time
from unittest.mock import AsyncMock

from cfsolver import AsyncCloudflareSolver, CloudflareSolver


class _RenewResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload
        self.text = str(payload)

    def json(self):
        return self._payload


def _config(age: float = 0.0, ttl: float = 1800.0):
    return {
        "url": "wss://relay.test/socket",
        "token": "relay-token",
        "connector_token": "connector-token",
        "ttl": ttl,
        "_connected_at": time.time() - age,
    }


def _apply(solver, config):
    connected_at = config.pop("_connected_at")
    solver._linksocks_config = config
    solver._linksocks_connected_at = connected_at


def _renew_payload(ttl: float = 1800.0):
    return {
        "url": "wss://relay.test/socket",
        "token": "relay-token",
        "connector_token": "connector-token",
        "ttl": ttl,
    }


def test_async_renew_uses_current_credentials():
    async def run():
        solver = AsyncCloudflareSolver("test-key", api_base="https://solver.test")
        _apply(solver, _config())
        solver._api_client.post = AsyncMock(
            return_value=_RenewResponse(200, _renew_payload(ttl=900.0))
        )

        renewed = await solver._renew_linksocks()

        assert renewed["ttl"] == 900.0
        solver._api_client.post.assert_awaited_once()
        args, kwargs = solver._api_client.post.call_args
        assert args[0] == "https://solver.test/renewLinkSocks"
        assert kwargs["json"] == {
            "url": "wss://relay.test/socket",
            "token": "relay-token",
            "connector_token": "connector-token",
        }
        await solver.aclose()

    asyncio.run(run())


def test_async_renew_returns_none_on_gone_and_raises_on_error():
    async def run():
        solver = AsyncCloudflareSolver("test-key", api_base="https://solver.test")
        _apply(solver, _config())
        solver._api_client.post = AsyncMock(
            return_value=_RenewResponse(410, {"detail": "expired"})
        )

        assert await solver._renew_linksocks() is None

        solver._api_client.post = AsyncMock(
            return_value=_RenewResponse(500, {"detail": "boom"})
        )
        try:
            await solver._renew_linksocks()
            raise AssertionError("expected CFSolverConnectionError")
        except Exception as exc:
            assert "boom" in str(exc)
        await solver.aclose()

    asyncio.run(run())


def test_async_renew_loop_waits_for_ninety_percent():
    async def run():
        solver = AsyncCloudflareSolver("test-key", api_base="https://solver.test")
        _apply(solver, _config(ttl=10.0))
        calls = []

        async def fake_renew():
            calls.append(time.time())
            return _renew_payload(ttl=20.0)

        solver._renew_linksocks = fake_renew
        solver._start_renewal()
        await asyncio.sleep(0.05)
        assert calls == []
        await solver._stop_renewal()
        await solver.aclose()

    asyncio.run(run())


def test_async_renew_loop_renews_and_rearms():
    async def run():
        solver = AsyncCloudflareSolver("test-key", api_base="https://solver.test")
        _apply(solver, _config(age=9.05, ttl=10.0))
        calls = []

        async def fake_renew():
            calls.append(time.time())
            return _renew_payload(ttl=20.0)

        solver._renew_linksocks = fake_renew
        solver._start_renewal()
        await asyncio.sleep(0.2)
        await solver._stop_renewal()
        assert len(calls) == 1
        assert solver._linksocks_config["ttl"] == 20.0
        await solver.aclose()

    asyncio.run(run())


def test_async_renew_loop_drops_tunnel_on_gone(monkeypatch):
    async def run():
        import cfsolver.async_client as module

        class Tunnel:
            def __init__(self, **kwargs):
                self.connected = asyncio.Event()
                self.closed = False

            async def connect(self):
                self.connected.set()
                await asyncio.Event().wait()

        monkeypatch.setattr(module, "WSSocksClient", Tunnel)
        solver = AsyncCloudflareSolver("test-key", api_base="https://solver.test")
        solver._get_linksocks_config = AsyncMock(
            return_value={"url": "ws://local", "token": "local", "ttl": 10.0}
        )
        assert await solver.ensure_connected(timeout=1)
        _apply(solver, _config(age=9.5, ttl=10.0))

        async def gone():
            return None

        solver._renew_linksocks = gone
        await solver._renew_loop()
        assert not solver.is_connected()
        assert solver._linksocks_config is None
        await solver.aclose()

    asyncio.run(run())


def test_sync_renew_uses_current_credentials(monkeypatch):
    import cfsolver.client as module

    solver = CloudflareSolver("test-key", api_base="https://solver.test")
    _apply(solver, _config())

    class _Session:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, headers=None, json=None):
            assert url == "https://solver.test/renewLinkSocks"
            assert json == {
                "url": "wss://relay.test/socket",
                "token": "relay-token",
                "connector_token": "connector-token",
            }
            return _RenewResponse(200, _renew_payload(ttl=600.0))

    monkeypatch.setattr(module, "Session", _Session)
    renewed = solver._renew_linksocks()
    assert renewed["ttl"] == 600.0
    solver.close()


def test_sync_renew_loop_drops_tunnel_on_gone(monkeypatch):
    import cfsolver.client as module

    class Tunnel:
        def __init__(self, **kwargs):
            self.connected = asyncio.Event()

        async def connect(self):
            self.connected.set()
            await asyncio.Event().wait()

    monkeypatch.setattr(module, "WSSocksClient", Tunnel)
    solver = CloudflareSolver("test-key", api_base="https://solver.test")
    solver._get_linksocks_config = lambda: {
        "url": "ws://local",
        "token": "local",
        "ttl": 10.0,
    }
    solver._stop_renewal = lambda: None
    assert solver.ensure_connected(timeout=1)
    _apply(solver, _config(age=9.5, ttl=10.0))

    solver._renew_linksocks = lambda: None
    solver._renew_loop(threading.Event())
    assert solver._linksocks_config is None
    assert not solver.is_connected()
    solver.close()
