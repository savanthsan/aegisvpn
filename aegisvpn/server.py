"""Asynchronous UDP VPN server with virtual-IP routing and anti-spoofing."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable
from dataclasses import dataclass

from aegisvpn.crypto import CryptoError, IdentityKeyPair, TunnelCipher
from aegisvpn.handshake import HandshakeError, HandshakeInit, accept_handshake_init
from aegisvpn.packet import PacketParseError, parse_ipv4, try_icmp_echo_reply
from aegisvpn.protocol import MessageType, PacketHeader, ProtocolError, VPNFrame
from aegisvpn.session import IPPoolExhaustedError, PeerAddr, Session, SessionManager

OutboundHandler = Callable[[bytes, Session], None]
StreamFrameHandler = Callable[[Session, MessageType, bytes], None]
EventCallback = Callable[[str], None]


@dataclass(slots=True)
class ServerStats:
    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    dropped_invalid: int = 0
    dropped_crypto: int = 0
    spoof_blocked: int = 0


class _ServerUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: VPNServer) -> None:
        self._server = server

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._server._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: PeerAddr) -> None:
        self._server._handle_datagram(data, addr)

    def connection_lost(self, exc: Exception | None) -> None:
        if self._server._closed_fut is not None and not self._server._closed_fut.done():
            self._server._closed_fut.set_result(None)


class VPNServer:
    """Multi-client encrypted UDP VPN server."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 51820,
        server_identity: IdentityKeyPair | None = None,
        subnet: str = "10.8.0.0/24",
        allowed_clients: set[bytes] | None = None,
        outbound_handler: OutboundHandler | None = None,
        stream_handler: StreamFrameHandler | None = None,
        on_event: EventCallback | None = None,
        session_timeout: float = 120.0,
    ) -> None:
        self.host = host
        self.port = port
        self.identity = server_identity or IdentityKeyPair.generate()
        self.sessions = SessionManager(subnet=subnet, session_timeout=session_timeout)
        self.allowed_clients = allowed_clients
        self.outbound_handler = outbound_handler
        self.stream_handler = stream_handler
        self.on_event = on_event
        self.stats = ServerStats()

        self._transport: asyncio.DatagramTransport | None = None
        self._cleanup_task: asyncio.Task[None] | None = None
        self._closed_fut: asyncio.Future[None] | None = None

    @property
    def bound_port(self) -> int:
        if self._transport is None:
            return self.port
        sockname = self._transport.get_extra_info("sockname")
        return int(sockname[1]) if sockname else self.port

    def _emit(self, msg: str) -> None:
        if self.on_event is not None:
            self.on_event(msg)

    async def start(self) -> None:
        """Bind the UDP socket and begin serving encrypted VPN tunnels."""
        loop = asyncio.get_running_loop()
        self._closed_fut = loop.create_future()
        await loop.create_datagram_endpoint(
            lambda: _ServerUDPProtocol(self),
            local_addr=(self.host, self.port),
        )
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())
        self._emit(
            f"Server listening on {self.host}:{self.bound_port} "
            f"(VPN IP {self.sessions.server_vpn_ip}/{self.sessions.subnet_prefix})"
        )

    async def stop(self) -> None:
        """Stop background cleanup and close the UDP socket."""
        if self._cleanup_task is not None:
            self._cleanup_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._cleanup_task
            self._cleanup_task = None
        if self._transport is not None:
            self._transport.abort()
            if self._closed_fut is not None:
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self._closed_fut, timeout=0.5)
            self._transport = None
            self._closed_fut = None

    async def _cleanup_loop(self) -> None:
        while True:
            await asyncio.sleep(10.0)
            for expired in self.sessions.expire_stale():
                self._emit(f"Session {expired.session_id} ({expired.virtual_ip}) timed out")

    def _send_frame(self, addr: PeerAddr, frame: VPNFrame) -> None:
        if self._transport is None:
            return
        raw = frame.to_bytes()
        self._transport.sendto(raw, addr)
        self.stats.packets_out += 1
        self.stats.bytes_out += len(raw)

    def send_to_session(self, session: Session, raw_ip: bytes, msg_type: MessageType = MessageType.DATA) -> None:
        """Encrypt an IPv4 packet (or control payload) and send it to a client."""
        seq = session.cipher.next_seq()
        header = PacketHeader(msg_type=msg_type, session_id=session.session_id, seq_num=seq)
        ciphertext = session.cipher.encrypt(seq, raw_ip, aad=header.pack())
        self._send_frame(session.peer_addr, VPNFrame(header=header, payload=ciphertext))
        session.packets_sent += 1
        session.bytes_sent += len(raw_ip)

    def send_to_vip(self, virtual_ip: str, raw_ip: bytes) -> bool:
        """Send an IPv4 packet to a connected client by its virtual IP."""
        session = self.sessions.get_by_vip(virtual_ip)
        if session is None:
            return False
        self.send_to_session(session, raw_ip)
        return True

    def _handle_datagram(self, data: bytes, addr: PeerAddr) -> None:
        self.stats.packets_in += 1
        self.stats.bytes_in += len(data)
        try:
            frame = VPNFrame.from_bytes(data)
        except ProtocolError:
            self.stats.dropped_invalid += 1
            return

        if frame.header.msg_type == MessageType.HANDSHAKE_INIT:
            self._handle_handshake_init(frame, addr)
            return

        session = self.sessions.get_by_id(frame.header.session_id)
        if session is None:
            self.stats.dropped_invalid += 1
            return

        try:
            plaintext = session.cipher.decrypt(
                frame.header.seq_num,
                frame.payload,
                aad=frame.header.pack(),
            )
        except CryptoError:
            self.stats.dropped_crypto += 1
            return

        session.touch(addr)
        session.packets_recv += 1
        session.bytes_recv += len(plaintext)

        if frame.header.msg_type == MessageType.KEEPALIVE:
            # Reply with an encrypted keepalive ack so client knows tunnel is alive
            self.send_to_session(session, b"", msg_type=MessageType.KEEPALIVE)
            return

        if frame.header.msg_type == MessageType.DISCONNECT:
            self.sessions.remove(session.session_id)
            self._emit(f"Client disconnected: session={session.session_id} ({session.virtual_ip})")
            return

        if frame.header.msg_type == MessageType.DATA:
            self._route_client_packet(session, plaintext)
            return

        if frame.header.msg_type in (
            MessageType.STREAM_OPEN,
            MessageType.STREAM_DATA,
            MessageType.STREAM_CLOSE,
        ):
            if self.stream_handler is not None:
                self.stream_handler(session, frame.header.msg_type, plaintext)

    def _handle_handshake_init(self, frame: VPNFrame, addr: PeerAddr) -> None:
        try:
            init_msg = HandshakeInit.unpack(frame.payload)
            session_id = self.sessions.allocate_session_id()
            assigned_ip = self.sessions.ip_pool.allocate()
        except (HandshakeError, IPPoolExhaustedError):
            self.stats.dropped_invalid += 1
            return

        try:
            resp, keys = accept_handshake_init(
                init_msg=init_msg,
                server_identity=self.identity,
                session_id=session_id,
                assigned_ip=assigned_ip,
                server_vpn_ip=self.sessions.server_vpn_ip,
                subnet_prefix=self.sessions.subnet_prefix,
                allowed_clients=self.allowed_clients,
            )
        except CryptoError:
            self.sessions.ip_pool.release(assigned_ip)
            self.stats.dropped_crypto += 1
            return

        cipher = TunnelCipher(
            send_key=keys.server_to_client,
            recv_key=keys.client_to_server,
        )
        self.sessions.create_session(
            session_id=session_id,
            virtual_ip=assigned_ip,
            peer_addr=addr,
            client_identity_pub=init_msg.client_identity_pub,
            cipher=cipher,
        )
        resp_header = PacketHeader(
            msg_type=MessageType.HANDSHAKE_RESP,
            session_id=session_id,
            seq_num=0,
        )
        self._send_frame(addr, VPNFrame(header=resp_header, payload=resp.pack()))
        self._emit(
            f"Handshake OK: session={session_id}, virtual_ip={assigned_ip}, peer={addr[0]}:{addr[1]}"
        )

    def _route_client_packet(self, session: Session, raw_ip: bytes) -> None:
        try:
            pkt = parse_ipv4(raw_ip)
        except PacketParseError:
            self.stats.dropped_invalid += 1
            return

        # Anti-spoofing: a client may only send packets from its assigned virtual IP.
        if pkt.src_ip != session.virtual_ip:
            self.stats.spoof_blocked += 1
            return

        # 1. Traffic addressed directly to the VPN server (e.g. ping 10.8.0.1)
        if pkt.dst_ip == self.sessions.server_vpn_ip:
            reply = try_icmp_echo_reply(pkt)
            if reply is not None:
                self.send_to_session(session, reply)
            return

        # 2. Traffic addressed to another connected VPN client (Virtual LAN)
        peer_session = self.sessions.get_by_vip(pkt.dst_ip)
        if peer_session is not None:
            self.send_to_session(peer_session, raw_ip)
            return

        # 3. External/internet traffic handled by Step 4 TUN/NAT forwarder
        if self.outbound_handler is not None:
            self.outbound_handler(raw_ip, session)
