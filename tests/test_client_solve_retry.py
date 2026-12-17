"""Client-side solve retry: a fresh clearance may need another round.

The transparent proxy spends up to ``_SOLVE_MAX_ROUNDS`` solve rounds on one
challenge; the direct clients mirror that budget, because the first replay
after a solve is not always accepted by Cloudflare.
"""

import asyncio
from types import SimpleNamespace

from cfsolver import AsyncCloudflareSolver, CloudflareSolver


def _challenge() -> SimpleNamespace:
    return SimpleNamespace(
        status_code=403,
        text="<html><title>Just a moment...</title></html>",
        content=b"challenge",
        headers={},
    )


def _ok() -> SimpleNamespace:
    return SimpleNamespace(
        status_code=200,
        text="<html>welcome</html>",
        content=b"welcome",
        headers={},
    )


class ScriptedSession:
    """``request`` replays the scripted responses in order."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def request(self, method, url, **kwargs):
        self.calls += 1
        index = min(self.calls - 1, len(self._responses) - 1)
        return self._responses[index]


class AsyncScriptedSession(ScriptedSession):
    async def request(self, method, url, **kwargs):
        return super().request(method, url, **kwargs)


def test_sync_client_retries_until_clearance_accepted(monkeypatch):
    session = ScriptedSession([_challenge(), _challenge(), _ok()])
    solver = CloudflareSolver(
        api_key="test", api_base="http://127.0.0.1:1", use_cache=False
    )
    monkeypatch.setattr(solver, "_get_session", lambda: session)
    monkeypatch.setattr(
        solver, "_detect_challenge", lambda resp: resp.status_code == 403
    )
    solves = []
    monkeypatch.setattr(
        solver,
        "_solve_challenge",
        lambda url, html=None, use_cache=None: solves.append(url),
    )

    resp = solver.request("GET", "https://example.test/page")

    assert resp.status_code == 200
    assert len(solves) == 2
    assert session.calls == 3


def test_sync_client_gives_up_after_max_rounds(monkeypatch):
    session = ScriptedSession([_challenge()] * 4)
    solver = CloudflareSolver(
        api_key="test", api_base="http://127.0.0.1:1", use_cache=False
    )
    monkeypatch.setattr(solver, "_get_session", lambda: session)
    monkeypatch.setattr(
        solver, "_detect_challenge", lambda resp: resp.status_code == 403
    )
    solves = []
    monkeypatch.setattr(
        solver,
        "_solve_challenge",
        lambda url, html=None, use_cache=None: solves.append(url),
    )

    resp = solver.request("GET", "https://example.test/page")

    assert resp.status_code == 403
    assert len(solves) == 3
    assert session.calls == 4


def test_async_client_retries_until_clearance_accepted(monkeypatch):
    session = AsyncScriptedSession([_challenge(), _ok()])
    solver = AsyncCloudflareSolver(
        api_key="test", api_base="http://127.0.0.1:1", use_cache=False
    )

    async def fake_get_session():
        return session

    monkeypatch.setattr(solver, "_get_session", fake_get_session)
    monkeypatch.setattr(
        solver, "_detect_challenge", lambda resp: resp.status_code == 403
    )
    solves = []

    async def fake_solve(url, html=None, use_cache=None):
        solves.append(url)

    monkeypatch.setattr(solver, "_solve_challenge", fake_solve)

    resp = asyncio.run(solver.request("GET", "https://example.test/page"))

    assert resp.status_code == 200
    assert len(solves) == 1
    assert session.calls == 2


def test_async_client_gives_up_after_max_rounds(monkeypatch):
    session = AsyncScriptedSession([_challenge()] * 4)
    solver = AsyncCloudflareSolver(
        api_key="test", api_base="http://127.0.0.1:1", use_cache=False
    )

    async def fake_get_session():
        return session

    monkeypatch.setattr(solver, "_get_session", fake_get_session)
    monkeypatch.setattr(
        solver, "_detect_challenge", lambda resp: resp.status_code == 403
    )
    solves = []

    async def fake_solve(url, html=None, use_cache=None):
        solves.append(url)

    monkeypatch.setattr(solver, "_solve_challenge", fake_solve)

    resp = asyncio.run(solver.request("GET", "https://example.test/page"))

    assert resp.status_code == 403
    assert len(solves) == 3
    assert session.calls == 4
