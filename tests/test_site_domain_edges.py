import os
import threading
import time
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from cfsolver.site_domains import SiteDomainResolver, _valid_psl, normalize_host

PSL = """// comment line
// ===BEGIN ICANN DOMAINS===
com
org
co.uk
*.ck
!www.ck
// ===END ICANN DOMAINS===

// ===BEGIN PRIVATE DOMAINS===
eu.org
github.io
// ===END PRIVATE DOMAINS===
"""


def _write_cache(path, text=PSL, day=None):
    path.write_text(text, encoding="utf-8")
    if day is not None:
        ts = datetime.combine(day, datetime.min.time()).timestamp()
        os.utime(path, (ts, ts))


@pytest.fixture
def resolver(tmp_path):
    path = tmp_path / "public_suffix_list.dat"
    _write_cache(path, day=date.today())
    return SiteDomainResolver(cache_dir=tmp_path)


@pytest.fixture
def tproxy_resolver(tmp_path, monkeypatch):
    path = tmp_path / "public_suffix_list.dat"
    _write_cache(path, day=date.today())
    resolver = SiteDomainResolver(cache_dir=tmp_path)
    import cfsolver.site_domains as site_domains
    import cfsolver.tproxy as tproxy

    monkeypatch.setattr(tproxy, "get_resolver", lambda: resolver)
    monkeypatch.setattr(site_domains, "get_resolver", lambda: resolver)
    return resolver


def test_psl_comments_and_blank_lines_are_ignored(tmp_path):
    path = tmp_path / "public_suffix_list.dat"
    _write_cache(path, day=date.today())
    res = SiteDomainResolver(cache_dir=tmp_path)
    assert res.site("a.b.c.eu.org") == "c.eu.org"
    assert _valid_psl("// only comments\n\n") is False
    assert _valid_psl("<html>not psl</html>") is False


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("https://example.com:8443/path", "example.com"),
        ("example.com:8443", "example.com"),
        ("USER:pass@Sub.Example.COM", "sub.example.com"),
        ("user:pass@example.com", "example.com"),
        ("Example.COM.:8443", "example.com"),
        ("[2001:db8::1]:8443", "2001:db8::1"),
        ("[::1]", "::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("EXAMPLE.COM.", "example.com"),
        ("", ""),
    ],
)
def test_normalize_host_handles_urls_ports_and_userinfo(raw, expected):
    assert normalize_host(raw) == expected


@pytest.mark.parametrize(
    "host,site",
    [
        ("https://example.com:8443/path", "example.com"),
        ("EXAMPLE.COM.", "example.com"),
        ("example.com:8443", "example.com"),
        ("127.0.0.1", "127.0.0.1"),
        ("127.0.0.1:8080", "127.0.0.1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("[2001:db8::1]:8443", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("localhost", "localhost"),
        ("intranet", "intranet"),
        ("a.b.unknown", "b.unknown"),
        ("a.b.ck", "a.b.ck"),
        ("a.www.ck", "www.ck"),
        ("www.ck", "www.ck"),
    ],
)
def test_site_handles_urls_ips_and_wildcards(resolver, host, site):
    assert resolver.site(host) == site


def test_unknown_suffix_falls_back_to_last_two_labels(resolver):
    assert resolver.site("a.b.unknown.example") == "unknown.example"
    assert resolver.site("unknown") == "unknown"


def test_cache_yesterday_not_refreshed_day_before_refreshed(tmp_path):
    path = tmp_path / "public_suffix_list.dat"
    today = date(2026, 12, 17)
    _write_cache(path, day=date(2026, 12, 16))
    calls = []
    res = SiteDomainResolver(
        cache_dir=tmp_path,
        fetcher=lambda: calls.append(1) or PSL,
        today=lambda: today,
    )
    assert res.site("a.b.c.eu.org") == "c.eu.org"
    assert calls == []

    _write_cache(path, day=date(2026, 12, 15))
    calls.clear()
    res2 = SiteDomainResolver(
        cache_dir=tmp_path,
        fetcher=lambda: calls.append(1) or PSL,
        today=lambda: today,
    )
    assert res2.site("a.b.c.eu.org") == "c.eu.org"
    assert calls == [1]


@pytest.mark.parametrize("bad", ["", "   \n", "<html>error</html>"])
def test_invalid_refresh_keeps_old_cache_and_still_uses_it(tmp_path, bad):
    path = tmp_path / "public_suffix_list.dat"
    _write_cache(path, day=date(2026, 12, 15))
    res = SiteDomainResolver(
        cache_dir=tmp_path,
        fetcher=lambda: bad,
        today=lambda: date(2026, 12, 17),
    )
    assert res.site("a.b.c.eu.org") == "c.eu.org"
    assert path.read_text(encoding="utf-8") == PSL


def test_concurrent_ensure_loaded_is_thread_safe(tmp_path):
    calls = []
    gate = threading.Event()

    def fetch():
        calls.append(1)
        gate.wait(1)
        return PSL

    res = SiteDomainResolver(cache_dir=tmp_path, fetcher=fetch)
    threads = [threading.Thread(target=res.ensure_loaded) for _ in range(8)]
    for t in threads:
        t.start()
    time.sleep(0.05)
    gate.set()
    for t in threads:
        t.join(2)
        assert not t.is_alive()
    assert len(calls) == 1
    assert res.site("a.b.c.eu.org") == "c.eu.org"


def test_tproxy_request_without_ua_uses_fallback_and_overrides_ua(tproxy_resolver):
    from mitmproxy import http
    from cfsolver.tproxy import CloudAPIProxyAddon

    addon = CloudAPIProxyAddon("test")
    addon.set_cf_clearance("a.b.c.eu.org", "stored-ua", "clearance-1")
    flow = SimpleNamespace(
        request=http.Request.make(
            "GET",
            "https://a.b.c.eu.org/",
            headers={"User-Agent": "other-ua"},
        ),
        metadata={},
    )
    addon.request(flow)
    assert "cf_clearance=clearance-1" in flow.request.headers["Cookie"]
    assert flow.request.headers["User-Agent"] == "stored-ua"

    flow2 = SimpleNamespace(
        request=http.Request.make("GET", "https://a.b.c.eu.org/"),
        metadata={},
    )
    addon.request(flow2)
    assert "cf_clearance=clearance-1" in flow2.request.headers["Cookie"]
    assert flow2.request.headers["User-Agent"] == "stored-ua"


def test_tproxy_request_preserves_existing_cookies(tproxy_resolver):
    from mitmproxy import http
    from cfsolver.tproxy import CloudAPIProxyAddon

    addon = CloudAPIProxyAddon("test")
    addon.set_cf_clearance("a.b.c.eu.org", "ua", "clearance-1")
    flow = SimpleNamespace(
        request=http.Request.make(
            "GET", "https://a.b.c.eu.org/", headers={"User-Agent": "ua"}
        ),
        metadata={},
    )
    flow.request.headers.add("Cookie", "session=abc")
    flow.request.headers.add("Cookie", "theme=dark")
    addon.request(flow)
    assert (
        flow.request.headers["Cookie"]
        == "session=abc; theme=dark; cf_clearance=clearance-1"
    )


def _origin_server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append(self.headers.get_all("Cookie") or [])
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, seen


@pytest.mark.asyncio
async def test_tproxy_multiple_cookies_survive_injection_and_forwarding(
    tproxy_resolver,
):
    from mitmproxy import http
    from cfsolver.async_client import AsyncCloudflareSolver
    from cfsolver.tproxy import CloudAPIProxyAddon

    server, thread, seen = _origin_server()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        addon = CloudAPIProxyAddon("local")
        async with AsyncCloudflareSolver(
            "local", solve=False, use_cache=False
        ) as solver:
            # Scenario 1: request() injects a cached clearance into a request
            # that already carries two Cookie fields.
            addon.set_cf_clearance("127.0.0.1", "ua", "test-clearance")
            injected = SimpleNamespace(
                request=http.Request.make("GET", url, headers={"User-Agent": "ua"}),
                metadata={},
            )
            injected.request.headers.add("Cookie", "alpha=1")
            injected.request.headers.add("Cookie", "beta=2")
            injected.request.headers.add("Cookie", "gamma=3")
            addon.request(injected)
            assert injected.request.headers.get_all("cookie") == [
                "alpha=1; beta=2; gamma=3; cf_clearance=test-clearance"
            ]
            response = await addon._fetch_via_solver(
                injected, url, solve=False, solver=solver
            )
            assert response is not None and response.status_code == 200

            # Scenario 2: no cached clearance, keep every Cookie field as-is.
            request = http.Request.make("GET", url)
            for value in ("alpha=1", "beta=2", "gamma=3"):
                request.headers.add("cookie", value)
            response = await addon._fetch_via_solver(
                SimpleNamespace(request=request), url, solve=False, solver=solver
            )
            assert response is not None and response.status_code == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)

    assert len(seen) == 2
    assert seen[0] == ["alpha=1; beta=2; gamma=3; cf_clearance=test-clearance"]
    assert seen[1] == ["alpha=1; beta=2; gamma=3"]


@pytest.mark.asyncio
async def test_tproxy_clean_request_without_cookies_stays_clean():
    from mitmproxy import http
    from cfsolver.async_client import AsyncCloudflareSolver
    from cfsolver.tproxy import CloudAPIProxyAddon

    server, thread, seen = _origin_server()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        addon = CloudAPIProxyAddon("local")
        async with AsyncCloudflareSolver(
            "local", solve=False, use_cache=False
        ) as solver:
            request = http.Request.make("GET", url, headers={"User-Agent": "probe"})
            response = await addon._fetch_via_solver(
                SimpleNamespace(request=request), url, solve=False, solver=solver
            )
            assert response is not None and response.status_code == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)
    assert seen == [[]]


@pytest.mark.asyncio
@pytest.mark.parametrize("async_mode", [False, True])
async def test_solver_cache_does_not_cross_sites_or_scopes(
    monkeypatch, tmp_path, async_mode
):
    from cfsolver import async_client, client
    from cfsolver.site_domains import SiteDomainResolver

    path = tmp_path / "public_suffix_list.dat"
    _write_cache(path, day=date.today())
    resolver = SiteDomainResolver(cache_dir=tmp_path)
    monkeypatch.setattr(client, "get_resolver", lambda: resolver)
    monkeypatch.setattr(async_client, "get_resolver", lambda: resolver)

    if async_mode:
        solver = async_client.AsyncCloudflareSolver(
            "key", api_base="https://a.test", impersonate="chrome", solve=False
        )
        try:
            await solver._save_to_cache(
                "https://acs.org/", {"cf_clearance": "org-cookie"}, "ua", None, None
            )
            assert await solver._load_from_cache("https://other.org/") is False
            assert await solver._load_from_cache("https://acs.org/") is True

            solver._clearance_cache.set(
                ("other.org", "http://proxy:1", "chrome", "https://a.test", "key"),
                {"cookies": {"cf_clearance": "x"}, "user_agent": "ua"},
            )
            assert await solver._load_from_cache("https://other.org/") is False

            for changed in [
                ("http://proxy:1", "chrome", "https://a.test", "key"),
                (None, "firefox", "https://a.test", "key"),
                (None, "chrome", "https://b.test", "key"),
                (None, "chrome", "https://a.test", "other-key"),
            ]:
                solver._clearance_cache.clear()
                solver._clearance_cache.set(
                    ("other.org",) + changed,
                    {"cookies": {"cf_clearance": "x"}, "user_agent": "ua"},
                )
                assert await solver._load_from_cache("https://other.org/") is False
        finally:
            await solver.aclose()
    else:
        solver = client.CloudflareSolver(
            "key", api_base="https://a.test", impersonate="chrome", solve=False
        )
        try:
            solver._save_to_cache(
                "https://acs.org/", {"cf_clearance": "org-cookie"}, "ua", None, None
            )
            assert solver._load_from_cache("https://other.org/") is False
            assert solver._load_from_cache("https://acs.org/") is True

            for changed in [
                ("http://proxy:1", "chrome", "https://a.test", "key"),
                (None, "firefox", "https://a.test", "key"),
                (None, "chrome", "https://b.test", "key"),
                (None, "chrome", "https://a.test", "other-key"),
            ]:
                solver._clearance_cache.clear()
                solver._clearance_cache.set(
                    ("other.org",) + changed,
                    {"cookies": {"cf_clearance": "x"}, "user_agent": "ua"},
                )
                assert solver._load_from_cache("https://other.org/") is False
        finally:
            solver.close()


def test_tproxy_site_domains_legacy_keys_and_clearing(tproxy_resolver):
    from cfsolver.tproxy import CloudAPIProxyAddon

    addon = CloudAPIProxyAddon("test")
    addon.set_cf_clearance("A.B.C.EU.ORG.", "ua", "cf")
    assert addon.get_cf_clearance_for_host("a.b.c.eu.org") == ("ua", "cf")
    assert addon.get_cf_clearance("A.B.C.EU.ORG:443", "ua") == "cf"
    assert addon.site_domains["a.b.c.eu.org"] == "c.eu.org"

    addon.clear_cf_clearance("a.b.c.eu.org", "ua")
    assert not addon.cf_clearance_store
    assert "a.b.c.eu.org" not in addon.site_domains

    addon.set_cf_clearance("x.c.eu.org", "ua1", "c1")
    addon.set_cf_clearance("x.c.eu.org", "ua2", "c2")
    addon.clear_cf_clearance(user_agent="ua1")
    assert addon.get_cf_clearance_for_host("x.c.eu.org") == ("ua2", "c2")

    addon.clear_cf_clearance("X.C.EU.ORG")
    assert not addon.cf_clearance_store
    assert "x.c.eu.org" not in addon.site_domains

    addon.set_cf_clearance("a.eu.org", "ua", "a")
    addon.set_cf_clearance("b.eu.org", "ua", "b")
    addon.clear_cf_clearance()
    assert not addon.cf_clearance_store
    assert not addon.site_domains


def test_tproxy_eviction_clears_site_domains(tproxy_resolver):
    from mitmproxy import http
    from cfsolver.tproxy import CloudAPIProxyAddon

    addon = CloudAPIProxyAddon("test")
    addon._MAX_CACHE_HOSTS = 1
    addon.set_cf_clearance("a.eu.org", "ua", "old")
    addon.set_cf_clearance("b.eu.org", "ua", "new")
    assert "a.eu.org" not in addon.site_domains
    assert addon.site_domains["b.eu.org"] == "b.eu.org"

    evicted = SimpleNamespace(
        request=http.Request.make(
            "GET", "https://a.eu.org/", headers={"User-Agent": "ua"}
        ),
        metadata={},
    )
    addon.request(evicted)
    assert "cf_clearance" not in evicted.request.headers.get("Cookie", "")


@pytest.mark.asyncio
@pytest.mark.parametrize("async_mode", [False, True])
async def test_clear_cache_host_follows_site_domain(monkeypatch, tmp_path, async_mode):
    from cfsolver import async_client, client
    from cfsolver import site_domains as site_domains_module
    from cfsolver.site_domains import SiteDomainResolver

    path = tmp_path / "public_suffix_list.dat"
    _write_cache(path, day=date.today())
    resolver = SiteDomainResolver(cache_dir=tmp_path)
    monkeypatch.setattr(client, "get_resolver", lambda: resolver)
    monkeypatch.setattr(async_client, "get_resolver", lambda: resolver)
    monkeypatch.setattr(site_domains_module, "get_resolver", lambda: resolver)

    cls = async_client.AsyncCloudflareSolver if async_mode else client.CloudflareSolver
    solver = cls("key", solve=False)
    try:
        args = ("https://a.b.c.eu.org/", {"cf_clearance": "cf"}, "ua", None, None)
        if async_mode:
            await solver._save_to_cache(*args)
            await cls.clear_cache("b.c.eu.org")
            assert await solver._load_from_cache("https://a.b.c.eu.org/") is False
        else:
            solver._save_to_cache(*args)
            cls.clear_cache("b.c.eu.org")
            assert solver._load_from_cache("https://a.b.c.eu.org/") is False
    finally:
        if async_mode:
            await solver.aclose()
        else:
            solver.close()


def test_tproxy_ttl_expiry_does_not_cross_subdomains(tproxy_resolver):
    from mitmproxy import http
    from cfsolver.tproxy import CloudAPIProxyAddon

    addon = CloudAPIProxyAddon("test", success_ttl=0.05)
    addon.set_cf_clearance("a.c.eu.org", "ua", "cf")
    time.sleep(0.1)
    flow = SimpleNamespace(
        request=http.Request.make(
            "GET", "https://b.c.eu.org/", headers={"User-Agent": "ua"}
        ),
        metadata={},
    )
    addon.request(flow)
    assert "cf_clearance" not in flow.request.headers.get("Cookie", "")
    assert "a.c.eu.org" not in addon.site_domains
