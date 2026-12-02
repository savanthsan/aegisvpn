"""Encrypted SOCKS5 app-proxy tunnel over AegisVPN (works without Admin).

When Administrator rights or wintun.dll are unavailable, `--mode socks5`
starts a standard local SOCKS5 proxy (RFC 1928) on 127.0.0.1:1080 and
multiplexes TCP connections inside encrypted AegisVPN UDP frames:

  App / Browser / curl  -->  127.0.0.1:1080 (SOCKS5)
                                  |
                         [ChaCha20-Poly1305 UDP]
                                  |
  Target Server (HTTP)  <--  AegisVPN Server Relay
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import struct
from dataclasses import dataclass

from aegisvpn.client import VPNClient
from aegisvpn.protocol import MessageType
from aegisvpn.server import VPNServer
from aegisvpn.session import Session

STREAM_CHUNK_SIZE = 1200  # Keeps encrypted UDP packets comfortably below 1500B MTU.


def _pack_open(stream_id: int, host: str, port: int) -> bytes:
    return struct.pack("!IH", stream_id, port) + host.encode("utf-8")


def _unpack_open(payload: bytes) -> tuple[int, str, int]:
    stream_id, port = struct.unpack("!IH", payload[:6])
    host = payload[6:].decode("utf-8")
    return stream_id, host, port


def _pack_open_ack(stream_id: int, ok: bool) -> bytes:
    return struct.pack("!IB", stream_id, 1 if ok else 0)


def _unpack_open_ack(payload: bytes) -> tuple[int, bool]:
    stream_id, status = struct.unpack("!IB", payload[:5])
    return stream_id, status == 1


def _pack_data(stream_id: int, data: bytes) -> bytes:
    return struct.pack("!I", stream_id) + data


def _unpack_data(payload: bytes) -> tuple[int, bytes]:
    (stream_id,) = struct.unpack("!I", payload[:4])
    return stream_id, payload[4:]


def _pack_close(stream_id: int) -> bytes:
    return struct.pack("!I", stream_id)


def _unpack_close(payload: bytes) -> int:
    (stream_id,) = struct.unpack("!I", payload[:4])
    return stream_id


@dataclass(slots=True)
class _ServerStream:
    writer: asyncio.StreamWriter
    pump_task: asyncio.Task[None] | None = None


class ServerStreamRelay:
    """Server-side handler that opens outbound TCP connections for VPN clients."""

    def __init__(self, server: VPNServer, connect_timeout: float = 5.0) -> None:
        self.server = server
        self.connect_timeout = connect_timeout
        self._streams: dict[tuple[int, int], _ServerStream] = {}

    def handle_frame(self, session: Session, msg_type: MessageType, payload: bytes) -> None:
        key_prefix = session.session_id
        if msg_type == MessageType.STREAM_OPEN:
            stream_id, host, port = _unpack_open(payload)
            asyncio.create_task(self._open_stream(session, stream_id, host, port))
        elif msg_type == MessageType.STREAM_DATA:
            stream_id, data = _unpack_data(payload)
            entry = self._streams.get((key_prefix, stream_id))
            if entry is not None and not entry.writer.is_closing():
                entry.writer.write(data)
        elif msg_type == MessageType.STREAM_CLOSE:
            stream_id = _unpack_close(payload)
            self._close_stream(key_prefix, stream_id)

    async def _open_stream(
        self, session: Session, stream_id: int, host: str, port: int
    ) -> None:
        key = (session.session_id, stream_id)
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.connect_timeout,
            )
        except OSError:
            self.server.send_to_session(
                session, _pack_open_ack(stream_id, False), msg_type=MessageType.STREAM_OPEN_ACK
            )
            return
        except asyncio.TimeoutError:
            self.server.send_to_session(
                session, _pack_open_ack(stream_id, False), msg_type=MessageType.STREAM_OPEN_ACK
            )
            return

        entry = _ServerStream(writer=writer)
        self._streams[key] = entry
        self.server.send_to_session(
            session, _pack_open_ack(stream_id, True), msg_type=MessageType.STREAM_OPEN_ACK
        )
        entry.pump_task = asyncio.create_task(self._pump_remote_to_client(session, stream_id, reader))

    async def _pump_remote_to_client(
        self, session: Session, stream_id: int, reader: asyncio.StreamReader
    ) -> None:
        key = (session.session_id, stream_id)
        try:
            while True:
                chunk = await reader.read(STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                if self.server.sessions.get_by_id(session.session_id) is None:
                    break
                self.server.send_to_session(
                    session, _pack_data(stream_id, chunk), msg_type=MessageType.STREAM_DATA
                )
        except OSError:
            pass
        finally:
            if self.server.sessions.get_by_id(session.session_id) is not None:
                self.server.send_to_session(
                    session, _pack_close(stream_id), msg_type=MessageType.STREAM_CLOSE
                )
            self._close_stream(*key)

    def _close_stream(self, session_id: int, stream_id: int) -> None:
        entry = self._streams.pop((session_id, stream_id), None)
        if entry is None:
            return
        if not entry.writer.is_closing():
            entry.writer.close()

    async def close_all(self) -> None:
        for key in list(self._streams.keys()):
            entry = self._streams.pop(key)
            if entry.pump_task is not None:
                entry.pump_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await entry.pump_task
            entry.writer.close()


class SOCKS5TunnelProxy:
    """Local RFC 1928 SOCKS5 proxy forwarding connections through VPNClient."""

    def __init__(
        self,
        client: VPNClient,
        listen_host: str = "127.0.0.1",
        listen_port: int = 1080,
    ) -> None:
        self.client = client
        self.listen_host = listen_host
        self.listen_port = listen_port
        self._server: asyncio.Server | None = None
        self._next_stream_id = 1
        self._pending_acks: dict[int, asyncio.Future[bool]] = {}
        self._writers: dict[int, asyncio.StreamWriter] = {}

    @property
    def bound_port(self) -> int:
        if self._server is None or not self._server.sockets:
            return self.listen_port
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        self.client.on_stream_frame = self.handle_frame
        self._server = await asyncio.start_server(
            self._handle_local_client,
            host=self.listen_host,
            port=self.listen_port,
        )

    async def stop(self) -> None:
        for writer in list(self._writers.values()):
            if not writer.is_closing():
                writer.close()
        self._writers.clear()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def handle_frame(self, msg_type: MessageType, payload: bytes) -> None:
        if msg_type == MessageType.STREAM_OPEN_ACK:
            stream_id, ok = _unpack_open_ack(payload)
            fut = self._pending_acks.pop(stream_id, None)
            if fut is not None and not fut.done():
                fut.set_result(ok)
        elif msg_type == MessageType.STREAM_DATA:
            stream_id, data = _unpack_data(payload)
            writer = self._writers.get(stream_id)
            if writer is not None and not writer.is_closing():
                writer.write(data)
        elif msg_type == MessageType.STREAM_CLOSE:
            stream_id = _unpack_close(payload)
            writer = self._writers.pop(stream_id, None)
            if writer is not None and not writer.is_closing():
                writer.close()

    async def _handle_local_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        stream_id: int | None = None
        try:
            # 1. SOCKS5 greeting: VER | NMETHODS | METHODS...
            greeting = await reader.readexactly(2)
            ver, nmethods = greeting[0], greeting[1]
            if ver != 5:
                return
            await reader.readexactly(nmethods)
            writer.write(b"\x05\x00")  # Method 0x00 = No authentication
            await writer.drain()

            # 2. SOCKS5 request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
            req = await reader.readexactly(4)
            ver, cmd, _rsv, atyp = req
            if ver != 5 or cmd != 1:  # Only CONNECT (0x01) is supported
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return

            if atyp == 1:  # IPv4
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:  # Domain name
                (length,) = await reader.readexactly(1)
                host = (await reader.readexactly(length)).decode("utf-8")
            elif atyp == 4:  # IPv6
                host = str(ipaddress.IPv6Address(await reader.readexactly(16)))
            else:
                writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return

            (port,) = struct.unpack("!H", await reader.readexactly(2))

            # 3. Ask VPNServer to open the outbound TCP stream
            stream_id = self._next_stream_id
            self._next_stream_id += 1
            ack_fut: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
            self._pending_acks[stream_id] = ack_fut
            self._writers[stream_id] = writer

            self.client.send_stream_frame(
                MessageType.STREAM_OPEN, _pack_open(stream_id, host, port)
            )
            ok = await asyncio.wait_for(ack_fut, timeout=5.0)
            if not ok:
                writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return

            # Tell browser/curl the SOCKS5 tunnel is ready!
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()

            # 4. Pump local client bytes -> encrypted UDP tunnel
            while True:
                chunk = await reader.read(STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                self.client.send_stream_frame(
                    MessageType.STREAM_DATA, _pack_data(stream_id, chunk)
                )
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            pass
        finally:
            if stream_id is not None:
                self._pending_acks.pop(stream_id, None)
                self._writers.pop(stream_id, None)
                if self.client.connected:
                    self.client.send_stream_frame(
                        MessageType.STREAM_CLOSE, _pack_close(stream_id)
                    )
            if not writer.is_closing():
                writer.close()
