import asyncio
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
