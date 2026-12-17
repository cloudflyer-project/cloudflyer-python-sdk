import os
from datetime import date, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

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


@pytest.fixture
def psl(tmp_path, monkeypatch):
    path = tmp_path / "public_suffix_list.dat"
    path.write_text(PSL, encoding="utf-8")
    timestamp = datetime.combine(date.today(), datetime.min.time()).timestamp()
    os.utime(path, (timestamp, timestamp))
    resolver = SiteDomainResolver(cache_dir=tmp_path)
    import cfsolver.async_client as async_client
    import cfsolver.client as client
    import cfsolver.tproxy as tproxy

    monkeypatch.setattr(client, "get_resolver", lambda: resolver)
    monkeypatch.setattr(async_client, "get_resolver", lambda: resolver)
    monkeypatch.setattr(tproxy, "get_resolver", lambda: resolver)
    return resolver


def test_tproxy_lookup_order_matches_psl_hierarchy(psl):
    from mitmproxy import http
    from cfsolver.tproxy import CloudAPIProxyAddon

    addon = CloudAPIProxyAddon("test")
    addon.set_cf_clearance("other.c.eu.org", "ua", "clearance-c")
    addon.set_cf_clearance("b.c.eu.org", "ua", "clearance-b")
    flow = SimpleNamespace(
        request=http.Request.make(
            "GET", "https://a.b.c.eu.org/page", headers={"User-Agent": "ua"}
        ),
        metadata={},
    )
    addon.request(flow)
    assert "cf_clearance=clearance-b" in flow.request.headers["Cookie"]

    flow2 = SimpleNamespace(
        request=http.Request.make(
            "GET", "https://x.other.c.eu.org/page", headers={"User-Agent": "ua"}
        ),
        metadata={},
    )
    addon.request(flow2)
    assert "cf_clearance=clearance-c" in flow2.request.headers["Cookie"]
    assert "cf_clearance=clearance-b" not in flow2.request.headers["Cookie"]

    flow3 = SimpleNamespace(
        request=http.Request.make(
            "GET", "https://a.b.c.eu.org/page", headers={"User-Agent": "ua-2"}
        ),
        metadata={},
    )
    addon.request(flow3)
    assert "cf_clearance=clearance-b" in flow3.request.headers["Cookie"]
    assert flow3.request.headers["User-Agent"] == "ua"


@pytest.mark.asyncio
async def test_tproxy_solve_caches_site_and_serves_hierarchy(psl):
    from mitmproxy import http
    from cfsolver.tproxy import CloudAPIProxyAddon

    addon = CloudAPIProxyAddon("test")
    flow = SimpleNamespace(
        request=http.Request.make(
            "GET",
            "https://a.b.c.eu.org/challenge",
            headers={"User-Agent": "ua"},
        ),
        response=http.Response.make(403, b"Just a moment...", {"Server": "cloudflare"}),
        metadata={},
    )
    addon._fetch_via_solver = AsyncMock(
        return_value=http.Response.make(200, b"<html>ok</html>")
    )
    addon._try_extract_clearance_from_solver = AsyncMock(return_value=("ua", "fresh"))
    await addon.response(flow)
    assert addon.get_cf_clearance("a.b.c.eu.org", "ua") == "fresh"
    assert addon.site_domains["a.b.c.eu.org"] == "c.eu.org"

    sibling = SimpleNamespace(
        request=http.Request.make(
            "GET", "https://sibling.c.eu.org/article", headers={"User-Agent": "ua"}
        ),
        metadata={},
    )
    addon.request(sibling)
    assert "cf_clearance=fresh" in sibling.request.headers["Cookie"]


@pytest.mark.asyncio
async def test_solver_cache_uses_site_domain_and_hierarchy(psl):
    from cfsolver import async_client, client

    sync_solver = client.CloudflareSolver("test-key", solve=False)
    try:
        sync_solver._save_to_cache(
            "https://a.b.c.eu.org/page",
            {"cf_clearance": "site"},
            "ua",
            None,
            None,
        )
        assert sync_solver._load_from_cache("https://other.c.eu.org/") is True
        assert sync_solver._get_cache_key("https://a.b.c.eu.org/page")[0] == "c.eu.org"
    finally:
        sync_solver.close()

    async_solver = async_client.AsyncCloudflareSolver("test-key", solve=False)
    try:
        await async_solver._save_to_cache(
            "https://a.b.c.eu.org/page",
            {"cf_clearance": "site"},
            "ua",
            None,
            None,
        )
        assert await async_solver._load_from_cache("https://other.c.eu.org/") is True
        assert async_solver._get_cache_key("https://a.b.c.eu.org/page")[0] == "c.eu.org"
    finally:
        await async_solver.aclose()
