from curl_cffi.requests import Headers
from mitmproxy import http

from cfsolver.header_utils import align_client_hints


LINUX_CHROME = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/133.0.0.0 Safari/537.36"
)


def test_curl_cffi_headers_are_rewritten_to_match_the_solved_agent():
    headers = Headers({
        "User-Agent": LINUX_CHROME,
        "sec-ch-ua": '"Chromium";v="136", "Google Chrome";v="136", "Not_A Brand";v="24"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"macOS"',
        "sec-ch-ua-full-version": '"136.0.0.0"',
    })

    align_client_hints(headers, LINUX_CHROME)

    assert 'v="133"' in headers["sec-ch-ua"]
    assert 'v="136"' not in headers["sec-ch-ua"]
    assert headers["sec-ch-ua-platform"] == '"Linux"'
    assert headers["sec-ch-ua-mobile"] == "?0"
    assert "sec-ch-ua-full-version" not in headers


def test_mitmproxy_headers_are_rewritten_to_match_the_solved_agent():
    headers = http.Headers([
        (b"User-Agent", LINUX_CHROME.encode()),
        (b"Sec-Ch-Ua", b'"Chromium";v="136", "Google Chrome";v="136"'),
        (b"Sec-Ch-Ua-Platform", b'"Windows"'),
    ])

    align_client_hints(headers, LINUX_CHROME)

    assert 'v="133"' in headers["sec-ch-ua"]
    assert headers["sec-ch-ua-platform"] == '"Linux"'


def test_hints_absent_from_the_request_are_not_invented():
    headers = Headers({"User-Agent": LINUX_CHROME})

    align_client_hints(headers, LINUX_CHROME)

    assert "sec-ch-ua" not in headers
    assert "sec-ch-ua-platform" not in headers


def test_non_chromium_agent_drops_conflicting_hints():
    headers = Headers({
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua": '"Chromium";v="136"',
    })

    align_client_hints(headers, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0")

    assert "sec-ch-ua" not in headers
    assert "sec-ch-ua-platform" not in headers
