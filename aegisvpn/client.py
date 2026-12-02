"""Asynchronous UDP VPN client with authenticated handshake and keepalives."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable
from dataclasses import dataclass

from aegisvpn.crypto import CryptoError, EphemeralKeyPair, IdentityKeyPair, TunnelCipher
from aegisvpn.handshake import (
    HandshakeError,
    HandshakeResp,
    build_handshake_init,
    finalize_handshake_resp,
)
from aegisvpn.protocol import MessageType, PacketHeader, ProtocolError, VPNFrame

PacketCallback = Callable[[bytes], None]
StreamCallback = Callable[[MessageType, bytes], None]


@dataclass(slots=True)
class ClientStats:
    packets_sent: int = 0
    packets_recv: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    dropped_crypto: int = 0
    last_pong_rtt_ms: float | None = None


class _ClientUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, client: VPNClient) -> None:
        self._client = client

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._client._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, _addr: tuple[str, int]) -> None:
        self._client._handle_datagram(data)

    def connection_lost(self, exc: Exception | None) -> None:
        if self._client._closed_fut is not None and not self._client._closed_fut.done():
            self._client._closed_fut.set_result(None)


class VPNClient:
    """Async encrypted UDP VPN client."""

    def __init__(
        self,
        server_host: str,
        server_port: int,
        server_identity_pub: bytes,
        client_identity: IdentityKeyPair | None = None,
        keepalive_interval: float = 15.0,
        on_packet: PacketCallback | None = None,
        on_stream_frame: StreamCallback | None = None,
    ) -> None:
        self.server_host = server_host
        self.server_port = server_port
        self.server_identity_pub = server_identity_pub
        self.identity = client_identity or IdentityKeyPair.generate()
        self.keepalive_interval = keepalive_interval
        self.on_packet = on_packet
        self.on_stream_frame = on_stream_frame
        self.stats = ClientStats()

        self.session_id: int | None = None
        self.virtual_ip: str | None = None
        self.server_vpn_ip: str | None = None
        self.subnet_prefix: int | None = None
        self.cipher: TunnelCipher | None = None

        self._transport: asyncio.DatagramTransport | None = None
        self._closed_fut: asyncio.Future[None] | None = None
        self._recv_queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._keepalive_task: asyncio.Task[None] | None = None
        self._pending_handshake: tuple[
            EphemeralKeyPair, bytes, asyncio.Future[HandshakeResp]
        ] | None = None
        self._pending_session_id: int | None = None
        self._last_keepalive_sent_at: float | None = None

    @property
    def connected(self) -> bool:
        return self.cipher is not None and self.session_id is not None

    async def connect(self, timeout: float = 5.0) -> str:
        """Perform the authenticated X25519 handshake and return our assigned virtual IP."""
        loop = asyncio.get_running_loop()
        self._closed_fut = loop.create_future()
        await loop.create_datagram_endpoint(
            lambda: _ClientUDPProtocol(self),
            remote_addr=(self.server_host, self.server_port),
        )

        client_eph = EphemeralKeyPair.generate()
        init_msg = build_handshake_init(self.identity, client_eph)
        fut: asyncio.Future[HandshakeResp] = loop.create_future()
        self._pending_handshake = (client_eph, init_msg.nonce, fut)

        frame = VPNFrame(
            header=PacketHeader(msg_type=MessageType.HANDSHAKE_INIT, session_id=0, seq_num=0),
            payload=init_msg.pack(),
        )
        assert self._transport is not None
        self._transport.sendto(frame.to_bytes())

        try:
            resp = await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending_handshake = None

        assert self._pending_session_id is not None
        keys = finalize_handshake_resp(
            resp=resp,
            session_id=self._pending_session_id,
            client_ephemeral=client_eph,
            init_nonce=init_msg.nonce,
            expected_server_pub=self.server_identity_pub,
        )

        self.session_id = self._pending_session_id
        self.virtual_ip = resp.assigned_ip
        self.server_vpn_ip = resp.server_vpn_ip
        self.subnet_prefix = resp.subnet_prefix
        self.cipher = TunnelCipher(
            send_key=keys.client_to_server,
            recv_key=keys.server_to_client,
        )

        if self.keepalive_interval > 0:
            self._keepalive_task = asyncio.create_task(self._keepalive_loop())
        return self.virtual_ip

    async def disconnect(self) -> None:
        """Send an encrypted DISCONNECT notice and close the tunnel."""
        if self._keepalive_task is not None:
            self._keepalive_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._keepalive_task
            self._keepalive_task = None

        if self.connected and self._transport is not None:
            self._send_encrypted(MessageType.DISCONNECT, b"bye")
            await asyncio.sleep(0.01)

        if self._transport is not None:
            self._transport.abort()
            if self._closed_fut is not None:
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self._closed_fut, timeout=0.5)
            self._transport = None
            self._closed_fut = None

        self.cipher = None
        self.session_id = None

    async def _keepalive_loop(self) -> None:
        while True:
            await asyncio.sleep(self.keepalive_interval)
            if self.connected:
                self.send_keepalive()

    def send_keepalive(self) -> None:
        """Send an encrypted keepalive ping to measure RTT and keep NAT open."""
        self._last_keepalive_sent_at = time.monotonic()
        self._send_encrypted(MessageType.KEEPALIVE, b"")

    def send_packet(self, raw_ip: bytes) -> None:
        """Encrypt and transmit a raw IPv4 packet through the VPN tunnel."""
        self._send_encrypted(MessageType.DATA, raw_ip)

    def send_stream_frame(self, msg_type: MessageType, payload: bytes) -> None:
        """Encrypt and transmit a multiplexed stream control/data frame."""
        self._send_encrypted(msg_type, payload)

    async def recv_packet(self, timeout: float = 5.0) -> bytes:
        """Wait for the next decrypted IPv4 packet from the VPN tunnel."""
        return await asyncio.wait_for(self._recv_queue.get(), timeout=timeout)

    def _send_encrypted(self, msg_type: MessageType, payload: bytes) -> None:
        if not self.connected or self._transport is None:
            raise RuntimeError("VPNClient is not connected.")
        assert self.cipher is not None and self.session_id is not None

        seq = self.cipher.next_seq()
        header = PacketHeader(msg_type=msg_type, session_id=self.session_id, seq_num=seq)
        ciphertext = self.cipher.encrypt(seq, payload, aad=header.pack())
        wire = VPNFrame(header=header, payload=ciphertext).to_bytes()
        self._transport.sendto(wire)
        self.stats.packets_sent += 1
        self.stats.bytes_sent += len(payload)

    def _handle_datagram(self, data: bytes) -> None:
        try:
            frame = VPNFrame.from_bytes(data)
        except ProtocolError:
            return

        if frame.header.msg_type == MessageType.HANDSHAKE_RESP and self._pending_handshake:
            _eph, _nonce, fut = self._pending_handshake
            if fut.done():
                return
            try:
                resp = HandshakeResp.unpack(frame.payload)
                self._pending_session_id = frame.header.session_id
                fut.set_result(resp)
            except HandshakeError as exc:
                fut.set_exception(exc)
            return

        if not self.connected or frame.header.session_id != self.session_id:
            return
        assert self.cipher is not None

        try:
            plaintext = self.cipher.decrypt(
                frame.header.seq_num,
                frame.payload,
                aad=frame.header.pack(),
            )
        except CryptoError:
            self.stats.dropped_crypto += 1
            return

        if frame.header.msg_type == MessageType.KEEPALIVE:
            if self._last_keepalive_sent_at is not None:
                self.stats.last_pong_rtt_ms = (
                    time.monotonic() - self._last_keepalive_sent_at
                ) * 1000.0
            return

        if frame.header.msg_type == MessageType.DATA:
            self.stats.packets_recv += 1
            self.stats.bytes_recv += len(plaintext)
            if self.on_packet is not None:
                self.on_packet(plaintext)
            else:
                self._recv_queue.put_nowait(plaintext)
            return

        if frame.header.msg_type in (
            MessageType.STREAM_OPEN_ACK,
            MessageType.STREAM_DATA,
            MessageType.STREAM_CLOSE,
        ):
            if self.on_stream_frame is not None:
                self.on_stream_frame(frame.header.msg_type, plaintext)
