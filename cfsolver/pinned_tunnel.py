"""LinkSocks tunnel takeover that pins verification target connections.

The reverse LinkSocks client normally relays opaque TCP bytes from the cloud
browser to the target. In pinned mode the tunnel redirects HTTP(S) target
connections into a local ingress that speaks TLS to the browser and sends the
forwarded requests over context-owned pinned connections to the target. The
pinned target connection survives tunnel teardown and is reused by later
requests in the same resolver context.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import socket
from typing import Iterable, Optional
from urllib.parse import urlparse

from pywssocks import WSSocksClient
from pywssocks.message import ConnectResponseMessage, DisconnectMessage, pack_message

from .connection_pool import (
    PinnedConnectionPool,
    PinnedTunnelUnavailable,
    get_tunnel_server_ssl_context,
)
from .site_domains import normalize_host

logger = logging.getLogger(__name__)

_HOP_BY_HOP = {
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
}

_MAX_REQUEST_HEADERS = 1024 * 1024


class PinnedWSSocksClient(WSSocksClient):
    """WSSocksClient that intercepts target HTTP(S) connections in pinned mode."""

    def __init__(self, *args, pool: Optional[PinnedConnectionPool] = None, **kwargs):
        super().__init__(*args, **kwargs)
        self._pool = pool
        self._tls_ports: set[int] = {443}
        self._http_ports: set[int] = set()
        self._channel_tasks: dict[str, asyncio.Task] = {}

    def set_target_url(self, url: str) -> None:
        """Register the explicit scheme and port of the site being solved."""
        parsed = urlparse(url or "")
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            return
        port = parsed.port or (443 if scheme == "https" else 80)
        if scheme == "https":
            self._tls_ports.add(port)
        else:
            self._http_ports.add(port)

    def _intercept_scheme(self, request_msg) -> Optional[str]:
        if request_msg.protocol != "tcp" or self._pool is None:
            return None
        port = request_msg.port
        if port in self._tls_ports:
            return "https"
        if port in self._http_ports:
            return "http"
        return None

    def disconnect_channel(self, channel_id: str, delay: float = 5.0) -> None:
        task = self._channel_tasks.pop(str(channel_id), None)
        if task is not None and not task.done():
            current = None
            try:
                current = asyncio.current_task()
            except RuntimeError:
                pass
            if task is not current:
                task.cancel()
        super().disconnect_channel(channel_id, delay=delay)

    async def connect(self) -> None:
        try:
            await super().connect()
        finally:
            tasks = [
                task
                for task in list(self._channel_tasks.values())
                if not task.done() and task is not asyncio.current_task()
            ]
            self._channel_tasks.clear()
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

    async def _handle_tcp_connection(self, websocket, request_msg):
        scheme = self._intercept_scheme(request_msg)
        if scheme is None:
            return await super()._handle_tcp_connection(websocket, request_msg)
        try:
            ssl_context = get_tunnel_server_ssl_context() if scheme == "https" else None
        except PinnedTunnelUnavailable as exc:
            logger.warning(
                "Pinned TLS interception unavailable (%s); relaying %s:%s directly",
                exc,
                request_msg.address,
                request_msg.port,
            )
            return await super()._handle_tcp_connection(websocket, request_msg)

        loop = asyncio.get_running_loop()
        channel_id = str(request_msg.channel_id)
        host = normalize_host(request_msg.address or "")
        port = int(request_msg.port)
        task = asyncio.current_task()
        if task is not None:
            self._channel_tasks[channel_id] = task
        server = None
        relay_sock: Optional[socket.socket] = None
        ingress_tasks: set[asyncio.Task] = set()

        async def handle_ingress(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ):
            current = asyncio.current_task()
            if current is not None:
                ingress_tasks.add(current)
            try:
                await self._serve_ingress(
                    reader, writer, host=host, port=port, scheme=scheme
                )
            except Exception as exc:  # pragma: no cover - defensive teardown
                logger.debug("Pinned ingress for %s:%s stopped: %s", host, port, exc)
            finally:
                if current is not None:
                    ingress_tasks.discard(current)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        try:
            server = await asyncio.start_server(
                handle_ingress,
                "127.0.0.1",
                0,
                ssl=ssl_context,
            )
            ingress_port = server.sockets[0].getsockname()[1]
            relay_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            relay_sock.setblocking(False)
            await loop.sock_connect(relay_sock, ("127.0.0.1", ingress_port))
            await websocket.send(
                pack_message(
                    ConnectResponseMessage(
                        success=True, channel_id=request_msg.channel_id
                    )
                )
            )
            try:
                await self._handle_remote_tcp_forward(websocket, relay_sock, channel_id)
            except asyncio.CancelledError:
                pass
        except Exception as exc:
            logger.debug("Pinned interception failed for %s:%s: %s", host, port, exc)
            try:
                await websocket.send(
                    pack_message(
                        ConnectResponseMessage(
                            success=False,
                            channel_id=request_msg.channel_id,
                            error=str(exc),
                        )
                    )
                )
            except Exception:
                pass
        finally:
            self._channel_tasks.pop(channel_id, None)
            if relay_sock is not None:
                try:
                    relay_sock.close()
                except OSError:
                    pass
            if server is not None:
                server.close()
                try:
                    await server.wait_closed()
                except Exception:
                    pass
            for ingress_task in list(ingress_tasks):
                if (
                    not ingress_task.done()
                    and ingress_task is not asyncio.current_task()
                ):
                    ingress_task.cancel()
            if ingress_tasks:
                await asyncio.gather(*ingress_tasks, return_exceptions=True)
            try:
                await websocket.send(
                    pack_message(DisconnectMessage(channel_id=request_msg.channel_id))
                )
            except Exception:
                pass
            self.disconnect_channel(channel_id, delay=0)

    async def _serve_ingress(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        host: str,
        port: int,
        scheme: str,
    ) -> None:
        loop = asyncio.get_running_loop()
        while True:
            request = await _read_ingress_request(reader, writer)
            if request is None:
                return
            method, path, headers, body, close_after = request
            forwarded = _strip_hop_by_hop(headers)
            try:
                response = await loop.run_in_executor(
                    None,
                    functools.partial(
                        self._pool.ingress_exchange,
                        host,
                        port,
                        scheme,
                        method,
                        path,
                        forwarded,
                        body,
                    ),
                )
            except Exception as exc:
                logger.debug(
                    "Pinned ingress request to %s:%s failed: %s", host, port, exc
                )
                writer.write(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
                await writer.drain()
                return
            try:
                _write_ingress_response(writer, method, response, close_after)
                await writer.drain()
            except (ConnectionError, OSError):
                return
            if close_after:
                return


async def _read_ingress_request(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
):
    try:
        request_line = await reader.readuntil(b"\r\n")
    except (
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
        ConnectionError,
        OSError,
    ):
        return None
    request_line = request_line.strip()
    if not request_line:
        return None
    parts = request_line.decode("latin1").split(" ")
    if len(parts) < 3:
        return None
    method, target, version = parts[0], parts[1], parts[2]
    headers: list[tuple[str, str]] = []
    try:
        while True:
            line = await reader.readuntil(b"\r\n")
            if line == b"\r\n":
                break
            if len(line) > _MAX_REQUEST_HEADERS:
                return None
            text = line[:-2].decode("latin1")
            if ":" not in text:
                continue
            name, value = text.split(":", 1)
            headers.append((name.strip(), value.strip()))
    except (
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
        ConnectionError,
        OSError,
    ):
        return None

    header_map = {}
    for name, value in headers:
        key = name.lower()
        header_map[key] = f"{header_map[key]}, {value}" if key in header_map else value

    if version.upper() == "HTTP/1.0":
        close_after = "keep-alive" not in header_map.get("connection", "").lower()
    else:
        close_after = "close" in header_map.get("connection", "").lower()

    body = b""
    expects_continue = (
        "expect" in header_map
        and "100-continue" in header_map["expect"].lower()
        and (
            "chunked" in header_map.get("transfer-encoding", "").lower()
            or header_map.get("content-length", "0").split(",")[0].strip()
            not in ("", "0")
        )
    )
    if expects_continue:
        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        await writer.drain()
    if "chunked" in header_map.get("transfer-encoding", "").lower():
        body = await _read_chunked_body(reader)
    elif "content-length" in header_map:
        try:
            length = int(header_map["content-length"].split(",")[0].strip())
        except ValueError:
            return None
        if length > 0:
            body = await reader.readexactly(length)

    if target.startswith("http://") or target.startswith("https://"):
        parsed = urlparse(target)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
    else:
        path = target or "/"
    return method.upper(), path, headers, body, close_after


async def _read_chunked_body(reader: asyncio.StreamReader) -> bytes:
    body = bytearray()
    while True:
        line = (await reader.readuntil(b"\r\n")).strip()
        size_text = line.split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            raise ConnectionError("invalid chunk size") from None
        if size == 0:
            while True:
                trailer = await reader.readuntil(b"\r\n")
                if trailer == b"\r\n":
                    break
            return bytes(body)
        body.extend(await reader.readexactly(size))
        terminator = await reader.readexactly(2)
        if terminator != b"\r\n":
            raise ConnectionError("invalid chunk terminator")


def _strip_hop_by_hop(headers: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    removed = set(_HOP_BY_HOP)
    for name, value in headers:
        if name.lower() == "connection":
            removed.update(token.strip().lower() for token in value.split(","))
    return [(name, value) for name, value in headers if name.lower() not in removed]


def _write_ingress_response(
    writer: asyncio.StreamWriter,
    method: str,
    response,
    close_after: bool,
) -> None:
    hop_by_hop = set(_HOP_BY_HOP)
    header_items = []
    for name, value in response.headers.multi_items():
        if name.lower() in hop_by_hop:
            continue
        if name.lower() == "connection":
            continue
        header_items.append((name, value))
    no_body = method.upper() == "HEAD" or response.status_code in (204, 304)
    if no_body:
        body = b""
    else:
        body = response.content or b""
        header_items = [
            (name, value)
            for name, value in header_items
            if name.lower() != "content-length"
        ]
        header_items.append(("Content-Length", str(len(body))))
    reason = response.reason or ""
    lines = [f"HTTP/1.1 {response.status_code} {reason}".rstrip()]
    for name, value in header_items:
        lines.append(f"{name}: {value}")
    if close_after:
        lines.append("Connection: close")
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin1"))
    if body:
        writer.write(body)
