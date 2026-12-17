import os
from datetime import date, datetime

import pytest

from cfsolver.site_domains import SiteDomainResolver, related_hosts

PSL = """// ===BEGIN ICANN DOMAINS===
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


def _cache_with_date(path, day):
    path.write_text(PSL, encoding="utf-8")
    timestamp = datetime.combine(day, datetime.min.time()).timestamp()
    os.utime(path, (timestamp, timestamp))


def test_related_hosts_follow_parent_then_sibling_order(tmp_path):
    _cache_with_date(tmp_path / "public_suffix_list.dat", date.today())
    resolver = SiteDomainResolver(cache_dir=tmp_path)
    hosts = [
        "other.c.eu.org",
        "c.eu.org",
        "neighbor.b.c.eu.org",
        "b.c.eu.org",
        "a.b.c.eu.org",
        "other.else.eu.org",
    ]
    assert related_hosts("a.b.c.eu.org", hosts, resolver) == [
        "a.b.c.eu.org",
        "b.c.eu.org",
        "neighbor.b.c.eu.org",
        "c.eu.org",
        "other.c.eu.org",
    ]


@pytest.mark.parametrize(
    "host,site",
    [
        ("A.B.C.EU.ORG.", "c.eu.org"),
        ("docs.service.co.uk", "service.co.uk"),
        ("a.github.io", "a.github.io"),
        ("a.b.ck", "a.b.ck"),
        ("a.www.ck", "www.ck"),
        ("127.0.0.1", "127.0.0.1"),
        ("localhost", "localhost"),
    ],
)
def test_site_domain_uses_public_and_private_suffixes(tmp_path, host, site):
    _cache_with_date(tmp_path / "public_suffix_list.dat", date.today())
    resolver = SiteDomainResolver(cache_dir=tmp_path)
    assert resolver.site(host) == site


def test_initial_fetch_saves_public_suffix_list(tmp_path):
    calls = []
    resolver = SiteDomainResolver(
        cache_dir=tmp_path, fetcher=lambda: calls.append(1) or PSL
    )
    assert resolver.site("a.b.c.eu.org") == "c.eu.org"
    assert calls == [1]
    assert (tmp_path / "public_suffix_list.dat").read_text(encoding="utf-8") == PSL


@pytest.mark.parametrize(
    "day,should_fetch",
    [
        (date(2026, 12, 17), False),
        (date(2026, 12, 16), False),
        (date(2026, 12, 15), True),
    ],
)
def test_list_refresh_uses_calendar_date(tmp_path, day, should_fetch):
    _cache_with_date(tmp_path / "public_suffix_list.dat", day)
    calls = []
    resolver = SiteDomainResolver(
        cache_dir=tmp_path,
        fetcher=lambda: calls.append(1) or PSL,
        today=lambda: date(2026, 12, 17),
    )
    assert resolver.site("a.b.c.eu.org") == "c.eu.org"
    assert bool(calls) is should_fetch


def test_refresh_failure_keeps_existing_list(tmp_path):
    path = tmp_path / "public_suffix_list.dat"
    _cache_with_date(path, date(2026, 12, 15))

    def fail():
        raise OSError("offline")

    resolver = SiteDomainResolver(
        cache_dir=tmp_path, fetcher=fail, today=lambda: date(2026, 12, 17)
    )
    assert resolver.site("a.b.c.eu.org") == "c.eu.org"
    assert date.fromtimestamp(path.stat().st_mtime) == date(2026, 12, 15)


def test_first_download_failure_falls_back_to_tld(tmp_path):
    def fail():
        raise OSError("offline")

    resolver = SiteDomainResolver(cache_dir=tmp_path, fetcher=fail)
    assert resolver.site("a.b.c.eu.org") == "eu.org"
    assert not (tmp_path / "public_suffix_list.dat").exists()


def test_failed_or_invalid_download_never_overwrites_cached_list(tmp_path):
    path = tmp_path / "public_suffix_list.dat"
    _cache_with_date(path, date(2026, 12, 15))
    resolver = SiteDomainResolver(
        cache_dir=tmp_path,
        fetcher=lambda: "<html>error</html>",
        today=lambda: date(2026, 12, 17),
    )
    assert resolver.site("a.b.c.eu.org") == "c.eu.org"
    assert path.read_text(encoding="utf-8") == PSL
