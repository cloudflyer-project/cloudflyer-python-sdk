import asyncio
import threading
import time
from unittest.mock import AsyncMock

from cfsolver.async_client import AsyncCloudflareSolver
from cfsolver.client import CloudflareSolver


class APIResponse:
    status_code = 200

    @staticmethod
    def json():
        return {"taskId": "task-1"}


def _async_solver():
    solver = AsyncCloudflareSolver("test-key", api_base="https://solver.test")
    solver._api_client.post = AsyncMock(return_value=APIResponse())
    solver._wait_for_result = AsyncMock(return_value={"result": {"token": "token-1"}})
    solver._connect = AsyncMock()
    return solver


def _fresh_config(age: float, ttl: float = 1800.0):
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


def test_expired_without_config():
    assert _async_solver()._linksocks_expired() is True


def test_expired_past_ttl():
    solver = _async_solver()
    _apply(solver, _fresh_config(age=1800))
    assert solver._linksocks_expired() is True


def test_not_expired_within_margin():
    solver = _async_solver()
    _apply(solver, _fresh_config(age=60))
    assert solver._linksocks_expired() is False


def test_expired_near_end_of_ttl():
    solver = _async_solver()
    _apply(solver, _fresh_config(age=1750))
    assert solver._linksocks_expired() is True


def test_no_ttl_never_expires():
    solver = _async_solver()
    config = _fresh_config(age=999999, ttl=0)
    _apply(solver, config)
    assert solver._linksocks_expired() is False


def test_reset_clears_state_and_cancels_task():
    async def run():
        solver = _async_solver()
        _apply(solver, _fresh_config(age=10))
        solver._client = object()

        async def forever():
            await asyncio.sleep(1000)

        stale_task = asyncio.create_task(forever())
        solver._client_task = stale_task

        await solver._reset_linksocks()

        assert solver._client is None
        assert solver._client_task is None
        assert solver._linksocks_config is None
        assert solver._linksocks_connected_at is None
        await asyncio.sleep(0)
        assert stale_task.cancelled()

    asyncio.run(run())


def test_solve_turnstile_forces_reconnect_when_expired():
    async def run():
        solver = _async_solver()
        _apply(solver, _fresh_config(age=1800))
        solver.is_connected = lambda: True

        token = await solver.solve_turnstile(
            "https://example.test/challenge",
            "0x4AAAAAAAIJB5yGm8wJK_4V",
            use_linksocks=True,
        )

        assert token == "token-1"
        solver._connect.assert_awaited_once_with(force=True)

    asyncio.run(run())


def test_solve_turnstile_keeps_fresh_connection():
    async def run():
        solver = _async_solver()
        _apply(solver, _fresh_config(age=60))
        solver.is_connected = lambda: True

        await solver.solve_turnstile(
            "https://example.test/challenge",
            "0x4AAAAAAAIJB5yGm8wJK_4V",
            use_linksocks=True,
        )

        solver._connect.assert_awaited_once_with(force=False)

    asyncio.run(run())


def test_sync_expired_and_reset():
    solver = CloudflareSolver("test-key", api_base="https://solver.test")
    assert solver._linksocks_expired() is True

    config = _fresh_config(age=1800)
    connected_at = config.pop("_connected_at")
    solver._linksocks_config = config
    solver._linksocks_connected_at = connected_at
    assert solver._linksocks_expired() is True

    solver._reset_linksocks()
    assert solver._linksocks_config is None
    assert solver._linksocks_connected_at is None
    assert solver._client_thread is None


class RenewResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload
        self.text = str(payload)

    def json(self):
        return self._payload


def _renew_payload(ttl: float = 1800.0):
    return {
        "url": "wss://relay.test/socket",
        "token": "relay-token",
        "connector_token": "connector-token",
        "ttl": ttl,
    }


def test_async_renew_uses_current_credentials_and_updates_ttl(monkeypatch):
    async def run():
        solver = _async_solver()
        _apply(solver, _fresh_config(age=0))
        solver._api_client.post = AsyncMock(
            return_value=RenewResponse(200, _renew_payload(ttl=900.0))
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
        assert solver._linksocks_config["url"] == "wss://relay.test/socket"

    asyncio.run(run())


def test_async_renew_returns_none_on_gone():
    async def run():
        solver = _async_solver()
        _apply(solver, _fresh_config(age=0))
        solver._api_client.post = AsyncMock(
            return_value=RenewResponse(410, {"detail": "expired"})
        )

        assert await solver._renew_linksocks() is None

        solver._api_client.post = AsyncMock(
            return_value=RenewResponse(500, {"detail": "boom"})
        )
        try:
            await solver._renew_linksocks()
            assert False, "expected CFSolverConnectionError"
        except Exception as exc:
            assert "boom" in str(exc)

    asyncio.run(run())


def test_async_renew_loop_renews_in_place_after_ninety_percent(monkeypatch):
    async def run():
        solver = _async_solver()
        _apply(solver, _fresh_config(age=0, ttl=10.0))
        calls = []

        async def fake_renew():
            calls.append(time.time())
            return _renew_payload(ttl=20.0)

        solver._renew_linksocks = fake_renew
        solver._start_renewal()
        await asyncio.sleep(0.05)
        # 90% of 10s has not elapsed yet: no renewal request was made.
        assert calls == []
        await solver._stop_renewal()

    asyncio.run(run())


def test_async_renew_loop_renews_in_place_once_due():
    async def run():
        solver = _async_solver()
        _apply(solver, _fresh_config(age=9.05, ttl=10.0))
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
        assert solver._linksocks_ttl() == 20.0

    asyncio.run(run())


def test_async_renew_loop_marks_expired_on_gone():
    async def run():
        solver = _async_solver()
        _apply(solver, _fresh_config(age=10.0, ttl=10.0))

        async def gone():
            return None

        solver._renew_linksocks = gone
        await solver._renew_loop()
        assert solver._linksocks_expired() is True
        assert solver._linksocks_connected_at == 0.0

    asyncio.run(run())


def test_sync_renew_uses_current_credentials():
    solver = CloudflareSolver("test-key", api_base="https://solver.test")
    _apply(solver, _fresh_config(age=0))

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
            return RenewResponse(200, _renew_payload(ttl=600.0))

    import cfsolver.client as client_module

    original = client_module.Session
    client_module.Session = _Session
    try:
        renewed = solver._renew_linksocks()
    finally:
        client_module.Session = original
    assert renewed["ttl"] == 600.0


def test_sync_renew_loop_marks_expired_on_gone():
    solver = CloudflareSolver("test-key", api_base="https://solver.test")
    _apply(solver, _fresh_config(age=10.0, ttl=10.0))
    solver._renew_linksocks = lambda: None
    solver._renew_loop(threading.Event())
    assert solver._linksocks_expired() is True
    assert solver._linksocks_connected_at == 0.0
