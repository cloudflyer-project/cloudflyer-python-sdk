"""SOCKS proxy URL normalization and proxy shutdown regressions."""

from cfsolver.proxy_utils import normalize_pproxy_scheme, normalize_session_proxy


def test_socks5_is_switched_to_proxy_side_dns_for_sessions():
    assert (
        normalize_session_proxy("socks5://127.0.0.1:1080") == "socks5h://127.0.0.1:1080"
    )
    assert (
        normalize_session_proxy("socks4://user:pass@host:1080")
        == "socks4a://user:pass@host:1080"
    )
    assert (
        normalize_session_proxy("socks5h://127.0.0.1:1080")
        == "socks5h://127.0.0.1:1080"
    )
    assert normalize_session_proxy("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert normalize_session_proxy(None) is None


def test_pproxy_only_accepts_base_schemes():
    assert normalize_pproxy_scheme("socks5h") == "socks5"
    assert normalize_pproxy_scheme("socks4a") == "socks4"
    assert normalize_pproxy_scheme("socks") == "socks5"
    assert normalize_pproxy_scheme("socks5") == "socks5"


def test_parse_proxy_accepts_socks5h():
    from cfsolver.async_client import _parse_proxy as async_parse
    from cfsolver.client import _parse_proxy as sync_parse

    for parse in (sync_parse, async_parse):
        assert parse("socks5h://127.0.0.1:1080") == (
            "127.0.0.1:1080",
            None,
            None,
            "socks5",
        )
        assert parse("socks5://u:p@127.0.0.1:1080") == (
            "127.0.0.1:1080",
            "u",
            "p",
            "socks5",
        )


def test_transparent_proxy_session_uses_socks5h(monkeypatch):
    from cfsolver import tproxy

    captured = {}

    class Solver:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(tproxy, "AsyncCloudflareSolver", Solver)
    addon = tproxy.CloudAPIProxyAddon("k", user_proxy="socks5://127.0.0.1:1080")
    addon._create_solver()
    # The public addon attribute stays untouched; the solver normalizes its own
    # session proxy, and the solver receives the original URL.
    assert captured["proxy"] == "socks5://127.0.0.1:1080"


def test_addon_session_proxy_is_normalized(monkeypatch):
    import asyncio

    from cfsolver.tproxy import CloudAPIProxyAddon

    addon = CloudAPIProxyAddon("k", user_proxy="socks5://127.0.0.1:1080")
    solver = addon._create_solver()

    async def go():
        session = await solver._get_session()
        assert session.proxies == {"all": "socks5h://127.0.0.1:1080"}
        await solver.aclose()

    asyncio.run(go())
