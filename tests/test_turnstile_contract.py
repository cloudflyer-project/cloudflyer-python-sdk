import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from cfsolver.async_client import AsyncCloudflareSolver
from cfsolver.client import CloudflareSolver
from cfsolver.exceptions import CFSolverConnectionError


class APIResponse:
    status_code = 200

    @staticmethod
    def json():
        return {"taskId": "task-1"}


def test_async_turnstile_passes_action_and_linksocks(monkeypatch):
    async def run():
        solver = AsyncCloudflareSolver("test-key", api_base="https://solver.test")
        solver._api_client.post = AsyncMock(return_value=APIResponse())
        solver._wait_for_result = AsyncMock(return_value={"result": {"token": "token-1"}})
        solver._connect = AsyncMock()
        solver._linksocks_config = {
            "url": "wss://relay.test/socket",
            "connector_token": "connector-token",
        }
        monkeypatch.setattr(solver, "is_connected", lambda: True)

        token = await solver.solve_turnstile(
            "https://pdf.sciencedirectassets.com/craft/capi/cfts/init?signature=opaque",
            "0x4AAAAAAAIJB5yGm8wJK_4V",
            action="pdf_country_code_mismatch",
            use_linksocks=True,
        )

        assert token == "token-1"
        solver._connect.assert_awaited_once()
        payload = solver._api_client.post.call_args.kwargs["json"]["task"]
        assert payload == {
            "type": "TurnstileTask",
            "websiteURL": "https://pdf.sciencedirectassets.com/craft/capi/cfts/init?signature=opaque",
            "websiteKey": "0x4AAAAAAAIJB5yGm8wJK_4V",
            "action": "pdf_country_code_mismatch",
            "linksocks": {"url": "wss://relay.test/socket", "token": "connector-token"},
        }

    asyncio.run(run())


def test_async_turnstile_requires_requested_linksocks_connection():
    async def run():
        solver = AsyncCloudflareSolver("test-key", api_base="https://solver.test")
        solver._api_client.post = AsyncMock()
        solver._connect = AsyncMock()
        solver._linksocks_config = {"url": "wss://relay.test/socket"}
        solver.is_connected = lambda: False

        with pytest.raises(CFSolverConnectionError, match="LinkSocks is required"):
            await solver.solve_turnstile("https://target.test/init", "test-sitekey", use_linksocks=True)
        solver._api_client.post.assert_not_awaited()

    asyncio.run(run())


def test_sync_turnstile_passes_action_and_linksocks(monkeypatch):
    solver = CloudflareSolver("test-key", api_base="https://solver.test")
    api = MagicMock()
    api.__enter__.return_value = api
    api.post.return_value = APIResponse()
    monkeypatch.setattr("cfsolver.client.Session", lambda **kwargs: api)
    monkeypatch.setattr(solver, "_connect", MagicMock())
    monkeypatch.setattr(solver, "is_connected", lambda: True)
    solver._linksocks_config = {
        "url": "wss://relay.test/socket",
        "connector_token": "connector-token",
    }
    monkeypatch.setattr(solver, "_wait_for_result", lambda task_id: {"result": {"token": "token-1"}})

    token = solver.solve_turnstile(
        "https://pdf.sciencedirectassets.com/craft/capi/cfts/init?signature=opaque",
        "0x4AAAAAAAIJB5yGm8wJK_4V",
        action="pdf_country_code_mismatch",
        use_linksocks=True,
    )

    assert token == "token-1"
    task = api.post.call_args.kwargs["json"]["task"]
    assert task["action"] == "pdf_country_code_mismatch"
    assert task["linksocks"] == {"url": "wss://relay.test/socket", "token": "connector-token"}
