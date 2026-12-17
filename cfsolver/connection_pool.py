"""Pinned target connections bound to clearance and browser identity.

A pinned connection is an HTTP/1.1 connection to a target origin whose TCP
(and TLS) state was established while a clearance was verified. Callers send
requests over that connection directly instead of opening a new one. When the
connection is closed or fails, it is invalidated and the caller must retry on
a new connection carrying the existing clearance before solving again.
"""

from __future__ import annotations

import base64
import datetime
import json
import logging
import select
import socket
import ssl
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlparse

from .site_domains import get_resolver, normalize_host

logger = logging.getLogger(__name__)

MODE_DEFAULT = "default"
MODE_PINNED = "pinned"
_MODE_ALIASES = {
    "default": MODE_DEFAULT,
    "standard": MODE_DEFAULT,
    "mode1": MODE_DEFAULT,
    "1": MODE_DEFAULT,
    "pinned": MODE_PINNED,
    "pin": MODE_PINNED,
    "mode2": MODE_PINNED,
    "2": MODE_PINNED,
}


def normalize_mode(mode: Optional[str]) -> str:
    """Normalize a solver/proxy mode name; default is the legacy behavior."""
    value = (mode or MODE_DEFAULT).strip().lower()
    normalized = _MODE_ALIASES.get(value)
    if normalized is None:
        raise ValueError(f"unsupported mode {mode!r}; expected 'default' or 'pinned'")
    return normalized


MAX_PINNED_PER_SITE = 4
MAX_PINNED_TOTAL = 64
MAX_INGRESS_ENDPOINTS = 256


class PinnedConnectionError(OSError):
    """Base error for pinned connection operations."""


class PinnedConnectionClosed(PinnedConnectionError):
    """The pinned connection is closed or no longer usable."""


class NoPinnedConnection(LookupError):
    """No pinned connection matches the requested context."""


class PinnedTunnelUnavailable(RuntimeError):
    """TLS interception or target connection support is unavailable."""


class PinnedHeaders:
    """Small case-insensitive multi-value header container."""

    def __init__(self, items: Iterable[tuple[str, str]] = ()):
        self._items = [(str(name), str(value)) for name, value in items]

    def multi_items(self):
        return list(self._items)

    def items(self, multi: bool = False):
        if multi:
            return list(self._items)
        return self._unique_items()

    def _unique_items(self):
        result = []
        positions = {}
        for name, value in self._items:
            key = name.lower()
            if key in positions:
                index = positions[key]
                existing_name, existing_value = result[index]
                result[index] = (existing_name, f"{existing_value}, {value}")
            else:
                positions[key] = len(result)
                result.append((name, value))
        return result

    def get_all(self, name: str):
        target = name.lower()
        return [value for key, value in self._items if key.lower() == target]

    def get(self, name: str, default=None):
        values = self.get_all(name)
        return values[0] if values else default

    def __getitem__(self, name: str):
        value = self.get(name)
        if value is None:
            raise KeyError(name)
        return value

    def __contains__(self, name: str) -> bool:
        return self.get(name) is not None

    def __iter__(self):
        return iter(dict(self._unique_items()))

    def __len__(self) -> int:
        return len(self._unique_items())

    def keys(self):
        return [name for name, _ in self._unique_items()]

    def values(self):
        return [value for _, value in self._unique_items()]


class PinnedResponse:
    """Minimal curl_cffi-compatible response returned by pinned sends."""

    def __init__(
        self,
        *,
        url: str,
        method: str,
        status_code: int,
        reason: str,
        headers: Iterable[tuple[str, str]],
        content: bytes,
        http_version: str = "HTTP/1.1",
    ):
        self.url = url
        self.method = method
        self.status_code = status_code
        self.reason = reason
        self.headers = PinnedHeaders(headers)
        self.content = content
        self.http_version = http_version
        self.ok = 200 <= status_code < 400

    @property
    def raw_content(self) -> bytes:
        return self.content

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self.text)

    def __repr__(self):
        return f"<PinnedResponse [{self.status_code}]>"


def _proxy_config(proxy_url: Optional[str]):
    if not proxy_url:
        return None
    parsed = urlparse(proxy_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("socks5", "socks5h", "http", "https"):
        raise PinnedConnectionError(f"Unsupported proxy scheme: {scheme or proxy_url}")
    if not parsed.hostname:
        raise PinnedConnectionError(f"Invalid proxy URL: {proxy_url}")
    if scheme in ("socks5", "socks5h"):
        proxy_type = "socks5"
        port = parsed.port or 1080
    else:
        proxy_type = "http"
        port = parsed.port or 8080
    return {
        "type": proxy_type,
        "scheme": scheme,
        "host": parsed.hostname,
        "port": port,
        "username": parsed.username,
        "password": parsed.password,
    }


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise PinnedConnectionClosed("connection closed while reading")
        data.extend(chunk)
    return bytes(data)


def _connect_via_socks5(sock: socket.socket, host: str, port: int, cfg: dict) -> None:
    username = cfg.get("username")
    password = cfg.get("password")
    if username is not None and password is not None:
        sock.sendall(bytes([0x05, 0x01, 0x02]))
        response = _recv_exact(sock, 2)
        if response != b"\x05\x02":
            raise PinnedConnectionError("SOCKS5 proxy rejected authentication method")
        user_bytes = username.encode("utf-8")
        pass_bytes = password.encode("utf-8")
        packet = bytes([0x01, len(user_bytes)]) + user_bytes
        packet += bytes([len(pass_bytes)]) + pass_bytes
        sock.sendall(packet)
        auth = _recv_exact(sock, 2)
        if auth != b"\x01\x00":
            raise PinnedConnectionError("SOCKS5 proxy authentication failed")
    else:
        sock.sendall(bytes([0x05, 0x01, 0x00]))
        response = _recv_exact(sock, 2)
        if response[0] != 0x05 or response[1] != 0x00:
            raise PinnedConnectionError("SOCKS5 proxy rejected connection")

    try:
        address_bytes = socket.inet_pton(socket.AF_INET, host)
        address = bytes([0x01]) + address_bytes
    except OSError:
        try:
            address_bytes = socket.inet_pton(socket.AF_INET6, host)
            address = bytes([0x04]) + address_bytes
        except OSError:
            host_bytes = host.encode("idna")
            address = bytes([0x03, len(host_bytes)]) + host_bytes
    request = bytes([0x05, 0x01, 0x00]) + address + port.to_bytes(2, "big")
    sock.sendall(request)
    header = _recv_exact(sock, 4)
    if header[0] != 0x05:
        raise PinnedConnectionError("invalid SOCKS5 reply")
    if header[1] != 0x00:
        raise PinnedConnectionError(f"SOCKS5 connect failed: {header[1]}")
    kind = header[3]
    if kind == 0x01:
        _recv_exact(sock, 6)
    elif kind == 0x04:
        _recv_exact(sock, 18)
    elif kind == 0x03:
        length = _recv_exact(sock, 1)[0]
        _recv_exact(sock, length + 2)
    else:
        raise PinnedConnectionError("invalid SOCKS5 address type")


def _connect_via_http(sock: socket.socket, host: str, port: int, cfg: dict) -> None:
    target = f"{host}:{port}"
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    username = cfg.get("username")
    password = cfg.get("password")
    if username is not None and password is not None:
        credentials = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode(
            "ascii"
        )
        lines.append(f"Proxy-Authorization: Basic {credentials}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
    sock.sendall(request)
    response = bytearray()
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            raise PinnedConnectionError("proxy closed connection during CONNECT")
        response.extend(chunk)
        if len(response) > 65536:
            raise PinnedConnectionError("proxy CONNECT response too large")
    status_line = bytes(response).split(b"\r\n", 1)[0].decode("latin1")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or parts[1] != "200":
        raise PinnedConnectionError(f"proxy CONNECT failed: {status_line}")


def _open_socket(
    host: str,
    port: int,
    proxy: Optional[str],
    timeout: float,
) -> socket.socket:
    cfg = _proxy_config(proxy)
    if cfg is None:
        return socket.create_connection((host, port), timeout=timeout)
    sock = socket.create_connection((cfg["host"], cfg["port"]), timeout=timeout)
    try:
        if cfg["type"] == "http":
            if cfg["scheme"] == "https":
                sock = ssl._create_unverified_context().wrap_socket(
                    sock, server_hostname=cfg["host"]
                )
            _connect_via_http(sock, host, port, cfg)
        else:
            _connect_via_socks5(sock, host, port, cfg)
        return sock
    except Exception:
        sock.close()
        raise


def _client_ssl_context() -> ssl.SSLContext:
    context = ssl._create_unverified_context()
    context.set_alpn_protocols(["http/1.1"])
    return context


class PinnedHTTPConnection:
    """Blocking HTTP/1.1 connection to one target origin over a held socket."""

    _next_id = 0
    _id_lock = threading.Lock()

    def __init__(
        self,
        host: str,
        port: int,
        scheme: str,
        *,
        proxy: Optional[str] = None,
        timeout: float = 30.0,
        sock: Optional[socket.socket] = None,
    ):
        self.host = normalize_host(host)
        self.port = int(port)
        self.scheme = scheme.lower()
        self.proxy = proxy
        self.timeout = timeout
        self._lock = threading.RLock()
        self._closed = False
        self._buffer = bytearray()
        if sock is None:
            sock = _open_socket(self.host, self.port, proxy, timeout)
            try:
                if self.scheme == "https":
                    context = _client_ssl_context()
                    sock = context.wrap_socket(sock, server_hostname=self.host)
                sock.settimeout(timeout)
            except Exception:
                sock.close()
                raise
        self._sock: Optional[socket.socket] = sock
        with self._id_lock:
            PinnedHTTPConnection._next_id += 1
            self.connection_id = PinnedHTTPConnection._next_id
        self.created_at = time.monotonic()
        self.last_used = self.created_at

    @property
    def closed(self) -> bool:
        return self._closed

    def is_alive(self) -> bool:
        with self._lock:
            if self._closed or self._sock is None:
                return False
            sock = self._sock
            try:
                if sock.fileno() < 0:
                    return False
                readable, _, errored = select.select([sock], [], [sock], 0)
                if errored:
                    return False
                if readable:
                    if isinstance(sock, ssl.SSLSocket) and sock.pending():
                        return True
                    # An idle keep-alive HTTP/1.1 connection should not be
                    # readable. Any readable state means EOF or peer close.
                    return False
                if self._buffer:
                    return True
                return True
            except (OSError, ValueError):
                return False

    def close(self, reason: Optional[str] = None) -> None:
        with self._lock:
            self._closed = True
            self._buffer.clear()
            sock = self._sock
            self._sock = None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        if reason:
            logger.debug(
                "Closed pinned connection #%s to %s:%s (%s)",
                self.connection_id,
                self.host,
                self.port,
                reason,
            )

    def _mark_closed_locked(self, reason: str) -> None:
        self._closed = True
        self._buffer.clear()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        logger.debug(
            "Invalidated pinned connection #%s to %s:%s (%s)",
            self.connection_id,
            self.host,
            self.port,
            reason,
        )

    def _read_more(self, sock: socket.socket) -> None:
        chunk = sock.recv(65536)
        if not chunk:
            raise PinnedConnectionClosed("connection closed by peer")
        self._buffer.extend(chunk)

    def _read_until(self, sock: socket.socket, marker: bytes, limit: int) -> bytes:
        while True:
            index = self._buffer.find(marker)
            if index >= 0:
                end = index + len(marker)
                data = bytes(self._buffer[:end])
                del self._buffer[:end]
                return data
            if len(self._buffer) > limit:
                raise PinnedConnectionError("response headers too large")
            self._read_more(sock)

    def _read_exact(self, sock: socket.socket, size: int) -> bytes:
        while len(self._buffer) < size:
            self._read_more(sock)
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data

    def _read_line(self, sock: socket.socket) -> bytes:
        return self._read_until(sock, b"\r\n", 65536)[:-2]

    def _read_chunked(self, sock: socket.socket) -> bytes:
        body = bytearray()
        while True:
            line = self._read_line(sock).split(b";", 1)[0].strip()
            if not line:
                continue
            size = int(line, 16)
            if size == 0:
                while True:
                    trailer = self._read_line(sock)
                    if not trailer:
                        break
                return bytes(body)
            body.extend(self._read_exact(sock, size))
            if self._read_exact(sock, 2) != b"\r\n":
                raise PinnedConnectionError("invalid chunk terminator")

    def _read_response(
        self,
        sock: socket.socket,
        *,
        method: str,
        url: str,
    ) -> PinnedResponse:
        while True:
            header_block = self._read_until(sock, b"\r\n\r\n", 1024 * 1024)
            lines = header_block[:-4].decode("latin1").split("\r\n")
            if not lines:
                raise PinnedConnectionClosed("empty response")
            parts = lines[0].split(" ", 2)
            if len(parts) < 2 or not parts[0].startswith("HTTP/"):
                raise PinnedConnectionError(f"invalid status line: {lines[0]}")
            http_version = parts[0]
            status_code = int(parts[1])
            reason = parts[2] if len(parts) > 2 else ""
            headers = []
            for line in lines[1:]:
                if not line:
                    continue
                if ":" not in line:
                    continue
                name, value = line.split(":", 1)
                headers.append((name.strip(), value.strip()))
            if 100 <= status_code < 200 and status_code != 101:
                continue
            header_map = {}
            for name, value in headers:
                key = name.lower()
                if key in header_map:
                    header_map[key] = f"{header_map[key]}, {value}"
                else:
                    header_map[key] = value
            no_body = (
                method.upper() == "HEAD"
                or status_code in (204, 304)
                or 100 <= status_code < 200
            )
            if no_body:
                content = b""
            elif "chunked" in header_map.get("transfer-encoding", "").lower():
                content = self._read_chunked(sock)
            elif "content-length" in header_map:
                try:
                    length = int(header_map["content-length"].split(",")[0].strip())
                except ValueError as exc:
                    raise PinnedConnectionError(
                        f"invalid Content-Length: {header_map['content-length']}"
                    ) from exc
                content = self._read_exact(sock, max(0, length))
            elif (
                http_version == "HTTP/1.0"
                or "close" in header_map.get("connection", "").lower()
            ):
                body = bytearray()
                if self._buffer:
                    body.extend(self._buffer)
                    self._buffer.clear()
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    body.extend(chunk)
                content = bytes(body)
                self._mark_closed_locked("response body read until EOF")
            else:
                content = b""
            server_close = (
                http_version == "HTTP/1.0"
                and "keep-alive" not in header_map.get("connection", "").lower()
            ) or "close" in header_map.get("connection", "").lower()
            if server_close and not self._closed:
                self._mark_closed_locked("server requested connection close")
            return PinnedResponse(
                url=url,
                method=method,
                status_code=status_code,
                reason=reason,
                headers=headers,
                content=content,
                http_version=http_version,
            )

    def exchange(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Iterable[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        timeout: Optional[float] = None,
    ) -> PinnedResponse:
        """Send one request on this exact connection; never reconnects."""
        parsed = urlparse(url)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        method = method.upper()
        header_items = [(str(name), str(value)) for name, value in (headers or [])]
        names = {name.lower() for name, _ in header_items}
        if "host" not in names:
            host_header = self.host
            if not (
                (self.scheme == "http" and self.port == 80)
                or (self.scheme == "https" and self.port == 443)
            ):
                host_header = f"{host_header}:{self.port}"
            header_items.insert(0, ("Host", host_header))
        if body is not None:
            header_items = [
                (name, value)
                for name, value in header_items
                if name.lower() != "content-length"
            ]
            header_items.append(("Content-Length", str(len(body))))
            if "content-type" not in {name.lower() for name, _ in header_items}:
                header_items.append(("Content-Type", "application/octet-stream"))
        elif method in ("POST", "PUT", "PATCH"):
            header_items.append(("Content-Length", "0"))

        with self._lock:
            if self._closed or self._sock is None:
                raise PinnedConnectionClosed("pinned connection is closed")
            sock = self._sock
            effective_timeout = self.timeout if timeout is None else float(timeout)
            try:
                sock.settimeout(effective_timeout)
                if not self.is_alive():
                    self._mark_closed_locked("connection no longer alive")
                    raise PinnedConnectionClosed("pinned connection is closed")
                self._buffer.clear()
                request_lines = [f"{method} {path} HTTP/1.1"]
                for name, value in header_items:
                    request_lines.append(f"{name}: {value}")
                raw = ("\r\n".join(request_lines) + "\r\n\r\n").encode("latin1")
                if body:
                    raw += body
                sock.sendall(raw)
                response = self._read_response(sock, method=method, url=url)
                self.last_used = time.monotonic()
                return response
            except PinnedConnectionClosed:
                self._mark_closed_locked("closed during exchange")
                raise
            except (OSError, ssl.SSLError, ValueError, TimeoutError) as exc:
                if not isinstance(exc, PinnedConnectionClosed):
                    self._mark_closed_locked(f"exchange failed: {exc}")
                    raise PinnedConnectionClosed(str(exc)) from exc
                raise

    def __repr__(self):
        state = "closed" if self._closed else "open"
        return (
            f"<PinnedHTTPConnection #{self.connection_id} "
            f"{self.scheme}://{self.host}:{self.port} {state}>"
        )


class PinnedEntry:
    def __init__(
        self,
        connection: PinnedHTTPConnection,
        *,
        host: str,
        port: int,
        scheme: str,
        site: str,
        clearance: str,
        user_agent: Optional[str],
        ja3: Optional[str],
        akamai: Optional[str],
    ):
        self.connection = connection
        self.host = normalize_host(host)
        self.port = int(port)
        self.scheme = scheme
        self.site = site
        self.clearance = clearance
        self.user_agent = user_agent
        self.ja3 = ja3
        self.akamai = akamai
        self.created_at = time.monotonic()
        self.last_used = self.created_at

    def matches(
        self,
        *,
        clearance: Optional[str],
        user_agent: Optional[str],
        ja3: Optional[str],
        akamai: Optional[str],
    ) -> bool:
        if clearance is not None and self.clearance != clearance:
            return False
        if user_agent is not None and self.user_agent is not None:
            if self.user_agent != user_agent:
                return False
        if user_agent is not None and self.user_agent is None:
            return False
        if ja3 is not None and self.ja3 is not None and self.ja3 != ja3:
            return False
        if akamai is not None and self.akamai is not None and self.akamai != akamai:
            return False
        return True

    def __repr__(self):
        return (
            f"<PinnedEntry {self.site} {self.host}:{self.port} "
            f"conn=#{self.connection.connection_id}>"
        )


class PinnedConnectionPool:
    """Context-owned registry of ingress connections and pinned clearances."""

    def __init__(
        self,
        proxy: Optional[str] = None,
        *,
        connect_timeout: float = 30.0,
        max_pinned_total: int = MAX_PINNED_TOTAL,
        max_pinned_per_site: int = MAX_PINNED_PER_SITE,
    ):
        self.proxy = proxy
        self.connect_timeout = connect_timeout
        self._max_pinned_total = max_pinned_total
        self._max_pinned_per_site = max_pinned_per_site
        self._lock = threading.RLock()
        self._closed = False
        # Latest connection used by tunnel ingress for each origin endpoint.
        self._ingress: "OrderedDict[tuple[str, int, str], PinnedHTTPConnection]" = (
            OrderedDict()
        )
        # Latest alive ingress connection per normalized host.
        self._latest_by_host: dict[str, PinnedHTTPConnection] = {}
        self._pinned: list[PinnedEntry] = []
        self._idle_connections: set[PinnedHTTPConnection] = set()

    @property
    def closed(self) -> bool:
        return self._closed

    def _open_target_connection(
        self, host: str, port: int, scheme: str, timeout: Optional[float] = None
    ) -> PinnedHTTPConnection:
        return PinnedHTTPConnection(
            host,
            port,
            scheme,
            proxy=self.proxy,
            timeout=self.connect_timeout if timeout is None else timeout,
        )

    def _endpoint(self, host: str, port: int, scheme: str):
        return (normalize_host(host), int(port), scheme.lower())

    def _record_ingress(
        self, host: str, port: int, scheme: str, connection: PinnedHTTPConnection
    ) -> PinnedHTTPConnection:
        key = self._endpoint(host, port, scheme)
        with self._lock:
            if self._closed:
                connection.close("pool closed")
                raise PinnedConnectionClosed("connection pool is closed")
            previous = self._ingress.get(key)
            self._ingress[key] = connection
            self._ingress.move_to_end(key)
            self._latest_by_host[normalize_host(host)] = connection
            for stale_key, stale in list(self._ingress.items()):
                if stale is connection:
                    continue
                if not stale.is_alive():
                    self._ingress.pop(stale_key, None)
                    stale.close("stale ingress connection")
            while len(self._ingress) > MAX_INGRESS_ENDPOINTS:
                old_key, old_conn = self._ingress.popitem(last=False)
                old_conn.close("ingress endpoint cache evicted")
            if previous is not None and previous is not connection:
                pinned_using_previous = any(
                    entry.connection is previous for entry in self._pinned
                )
                if not pinned_using_previous and not previous.is_alive():
                    previous.close("replaced ingress connection")
            return connection

    def ingress_exchange(
        self,
        host: str,
        port: int,
        scheme: str,
        method: str,
        path: str,
        headers: Iterable[tuple[str, str]],
        body: Optional[bytes],
        *,
        timeout: float = 30.0,
    ) -> PinnedResponse:
        """Forward one request arriving from the intercepted tunnel."""
        host = normalize_host(host)
        scheme = scheme.lower()
        url = f"{scheme}://{host}"
        if not (
            (scheme == "http" and int(port) == 80)
            or (scheme == "https" and int(port) == 443)
        ):
            url += f":{port}"
        url += path if path.startswith("/") else "/" + path
        key = self._endpoint(host, port, scheme)
        with self._lock:
            if self._closed:
                raise PinnedConnectionClosed("connection pool is closed")
            current = self._ingress.get(key)
            if current is not None and not current.is_alive():
                self._ingress.pop(key, None)
                if self._latest_by_host.get(host) is current:
                    self._latest_by_host.pop(host, None)
                current.close("dead before ingress request")
                current = None
        connection = current
        last_error = None
        for attempt in range(2):
            if connection is None:
                connection = self._open_target_connection(host, port, scheme, timeout)
                connection = self._record_ingress(host, port, scheme, connection)
            try:
                response = connection.exchange(
                    method,
                    url,
                    headers=headers,
                    body=body,
                    timeout=timeout,
                )
                with self._lock:
                    connection.last_used = time.monotonic()
                return response
            except PinnedConnectionClosed as exc:
                last_error = exc
                with self._lock:
                    if self._ingress.get(key) is connection:
                        self._ingress.pop(key, None)
                    if self._latest_by_host.get(host) is connection:
                        self._latest_by_host.pop(host, None)
                    self._remove_pinned_connection(connection, close=False)
                connection = None
                if attempt == 0:
                    continue
        raise PinnedConnectionError(
            f"failed to forward request to {host}:{port}: {last_error}"
        )

    def _remove_pinned_connection(
        self, connection: PinnedHTTPConnection, *, close: bool = True
    ) -> None:
        remaining = []
        for entry in self._pinned:
            if entry.connection is connection:
                if close:
                    entry.connection.close("entry invalidated")
            else:
                remaining.append(entry)
        self._pinned = remaining

    def pin_connection(
        self,
        host: str,
        connection: PinnedHTTPConnection,
        *,
        clearance: str,
        user_agent: Optional[str] = None,
        ja3: Optional[str] = None,
        akamai: Optional[str] = None,
        site: Optional[str] = None,
        port: Optional[int] = None,
        scheme: Optional[str] = None,
    ) -> Optional[PinnedEntry]:
        """Bind an existing connection to a clearance and browser identity."""
        if not clearance:
            return None
        host = normalize_host(host)
        resolver = get_resolver()
        site = normalize_host(site) if site else (resolver.site(host) or host)
        port = int(port if port is not None else getattr(connection, "port", 443))
        scheme = (scheme or getattr(connection, "scheme", "https")).lower()
        with self._lock:
            if self._closed:
                connection.close("pool closed")
                return None
            if not connection.is_alive():
                connection.close("connection not alive when pinning")
                self._remove_pinned_connection(connection, close=False)
                return None
            stale = [
                entry
                for entry in self._pinned
                if entry.site == site
                and entry.host == host
                and entry.port == port
                and entry.scheme == scheme
                and entry.user_agent == user_agent
                and entry.ja3 == ja3
                and entry.akamai == akamai
                and entry.connection is not connection
            ]
            for entry in stale:
                entry.connection.close("superseded pinned connection")
            self._pinned = [entry for entry in self._pinned if entry not in stale]
            existing = next(
                (entry for entry in self._pinned if entry.connection is connection),
                None,
            )
            if existing is not None:
                existing.site = site
                existing.clearance = clearance
                existing.user_agent = user_agent
                existing.ja3 = ja3
                existing.akamai = akamai
                return existing
            entry = PinnedEntry(
                connection,
                host=host,
                port=port,
                scheme=scheme,
                site=site,
                clearance=clearance,
                user_agent=user_agent,
                ja3=ja3,
                akamai=akamai,
            )
            self._pinned.append(entry)
            self._enforce_bounds_locked()
            return entry

    def pin_clearance(
        self,
        host: str,
        *,
        clearance: str,
        user_agent: Optional[str] = None,
        ja3: Optional[str] = None,
        akamai: Optional[str] = None,
    ) -> Optional[PinnedEntry]:
        """Pin the latest live ingress connection for a solved site."""
        host = normalize_host(host)
        if not host or not clearance:
            return None
        resolver = get_resolver()
        claimed = None
        with self._lock:
            if self._closed:
                return None
            known_hosts = list(self._latest_by_host.keys())
            candidates = resolver.related_hosts(host, known_hosts) or [host]
            for candidate in candidates:
                connection = self._latest_by_host.get(candidate)
                if connection is None:
                    continue
                if connection.is_alive():
                    claimed = candidate, connection
                    break
                self._latest_by_host.pop(candidate, None)
        if claimed is None:
            return None
        candidate_host, connection = claimed
        return self.pin_connection(
            candidate_host,
            connection,
            clearance=clearance,
            user_agent=user_agent,
            ja3=ja3,
            akamai=akamai,
            site=resolver.site(host) or host,
        )

    def _enforce_bounds_locked(self) -> None:
        while len(self._pinned) > self._max_pinned_total:
            entry = self._pinned.pop(0)
            entry.connection.close("pinned pool limit evicted")
        counts: dict[str, int] = {}
        for entry in list(self._pinned):
            counts[entry.site] = counts.get(entry.site, 0) + 1
        for entry in list(self._pinned):
            if counts.get(entry.site, 0) <= self._max_pinned_per_site:
                continue
            self._pinned.remove(entry)
            counts[entry.site] -= 1
            entry.connection.close("site pinned limit evicted")

    def lookup(
        self,
        host: str,
        *,
        scheme: Optional[str] = None,
        port: Optional[int] = None,
        clearance: Optional[str] = None,
        user_agent: Optional[str] = None,
        ja3: Optional[str] = None,
        akamai: Optional[str] = None,
    ) -> Optional[PinnedEntry]:
        """Find the best pinned entry following PSL hierarchy order.

        The exact host is tried first, then parent hosts and their subdomains
        in :meth:`SiteDomainResolver.related_hosts` order. Entries only match
        within the same PSL site domain.
        """
        host = normalize_host(host)
        if not host:
            return None
        resolver = get_resolver()
        with self._lock:
            if self._closed:
                return None
            known_hosts = {entry.host for entry in self._pinned}
            candidates = resolver.related_hosts(host, known_hosts)
            if not candidates:
                site = resolver.site(host) or host
                candidates = resolver.domain_levels(site)
            for candidate in candidates:
                matches = [
                    entry
                    for entry in self._pinned
                    if entry.host == candidate
                    and (scheme is None or entry.scheme == scheme.lower())
                    and (port is None or entry.port == int(port))
                    and entry.matches(
                        clearance=clearance,
                        user_agent=user_agent,
                        ja3=ja3,
                        akamai=akamai,
                    )
                ]
                if not matches:
                    continue
                live = []
                for entry in matches:
                    if entry.connection.is_alive():
                        live.append(entry)
                    else:
                        entry.connection.close("dead during lookup")
                        self._remove_pinned_connection(entry.connection, close=False)
                if not live:
                    continue
                live.sort(key=lambda entry: -entry.last_used)
                return live[0]
        return None

    def send(
        self,
        host: str,
        scheme: str,
        port: int,
        method: str,
        url: str,
        *,
        headers: Optional[Iterable[tuple[str, str]]] = None,
        body: Optional[bytes] = None,
        timeout: Optional[float] = None,
        clearance: Optional[str] = None,
        user_agent: Optional[str] = None,
        ja3: Optional[str] = None,
        akamai: Optional[str] = None,
    ) -> PinnedResponse:
        entry = self.lookup(
            host,
            scheme=scheme,
            port=port,
            clearance=clearance,
            user_agent=user_agent,
            ja3=ja3,
            akamai=akamai,
        )
        if entry is None:
            raise NoPinnedConnection(f"no pinned connection for {host}")
        try:
            response = entry.connection.exchange(
                method,
                url,
                headers=headers,
                body=body,
                timeout=timeout,
            )
        except PinnedConnectionClosed as exc:
            self.invalidate(entry, str(exc))
            raise
        entry.last_used = time.monotonic()
        return response

    def invalidate(self, entry_or_connection, reason: str = "invalidated") -> None:
        connection = (
            entry_or_connection.connection
            if isinstance(entry_or_connection, PinnedEntry)
            else entry_or_connection
        )
        with self._lock:
            self._remove_pinned_connection(connection, close=False)
            for key, value in list(self._latest_by_host.items()):
                if value is connection:
                    self._latest_by_host.pop(key, None)
            for key, value in list(self._ingress.items()):
                if value is connection:
                    self._ingress.pop(key, None)
        connection.close(reason)

    def clear_pinned(self) -> None:
        with self._lock:
            entries = list(self._pinned)
            self._pinned.clear()
        for entry in entries:
            entry.connection.close("pinned pool cleared")

    def invalidate_clearance(self, clearance: str, reason: str = "rejected") -> int:
        """Drop pinned entries for a rejected clearance.

        The underlying connections stay open so they can be re-pinned after
        a new solve; only the stale clearance association is removed.
        """
        if not clearance:
            return 0
        with self._lock:
            stale = [entry for entry in self._pinned if entry.clearance == clearance]
            if stale:
                self._pinned = [
                    entry for entry in self._pinned if entry.clearance != clearance
                ]
        if stale:
            logger.info(
                "Invalidated %s pinned entries for clearance rejected by %s",
                len(stale),
                reason,
            )
        return len(stale)

    def entries(self) -> list[PinnedEntry]:
        with self._lock:
            return list(self._pinned)

    def ingress_connections(self) -> list[PinnedHTTPConnection]:
        with self._lock:
            return list(self._latest_by_host.values())

    def cleanup(self) -> None:
        with self._lock:
            if self._closed:
                return
            for entry in list(self._pinned):
                if not entry.connection.is_alive():
                    self._remove_pinned_connection(entry.connection, close=True)
            for host, connection in list(self._latest_by_host.items()):
                if not connection.is_alive():
                    self._latest_by_host.pop(host, None)
                    for key, value in list(self._ingress.items()):
                        if value is connection:
                            self._ingress.pop(key, None)
                    connection.close("dead ingress cleanup")

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            pinned = list(self._pinned)
            ingress = list(self._ingress.values())
            latest = list(self._latest_by_host.values())
            self._pinned.clear()
            self._ingress.clear()
            self._latest_by_host.clear()
        seen = set()
        for entry in pinned:
            if id(entry.connection) in seen:
                continue
            seen.add(id(entry.connection))
            entry.connection.close("connection pool closed")
        for connection in ingress + latest:
            if id(connection) in seen:
                continue
            seen.add(id(connection))
            connection.close("connection pool closed")


_server_context: Optional[ssl.SSLContext] = None
_server_context_lock = threading.Lock()
_server_context_dir: Optional[Path] = None


def get_tunnel_server_ssl_context() -> ssl.SSLContext:
    """Return a self-signed TLS server context for intercepted connections."""
    global _server_context, _server_context_dir
    if _server_context is not None:
        return _server_context
    with _server_context_lock:
        if _server_context is not None:
            return _server_context
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.x509.oid import NameOID
        except ImportError as exc:  # pragma: no cover - dependency guard
            raise PinnedTunnelUnavailable(
                "cryptography is required for pinned TLS interception"
            ) from exc
        directory = Path(tempfile.mkdtemp(prefix="cfsolver-pinned-"))
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cfsolver.invalid")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("cfsolver.invalid")]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        key_path = directory / "key.pem"
        cert_path = directory / "cert.pem"
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert_path), str(key_path))
        context.set_alpn_protocols(["http/1.1"])
        _server_context = context
        _server_context_dir = directory
        return context
