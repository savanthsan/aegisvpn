"""Unit & integration tests for Step 4: TUN Bridge and Encrypted SOCKS5 Tunnel."""

import asyncio
import queue
import socket
import struct
import unittest

from aegisvpn.client import VPNClient
from aegisvpn.crypto import IdentityKeyPair
from aegisvpn.packet import build_icmp_echo_request, parse_ipv4
from aegisvpn.server import VPNServer
from aegisvpn.socks5 import ServerStreamRelay, SOCKS5TunnelProxy
from aegisvpn.wintun import AsyncTunBridge


class InMemoryTun:
    """Thread-safe in-memory TunDevice for testing AsyncTunBridge without Admin."""

    def __init__(self) -> None:
        self.to_vpn: queue.Queue[bytes] = queue.Queue()
        self.to_os: queue.Queue[bytes] = queue.Queue()
        self.closed = False

    def read_packet(self, timeout_ms: int = 250) -> bytes | None:
        try:
            return self.to_vpn.get(timeout=timeout_ms / 1000.0)
        except queue.Empty:
            return None

    def write_packet(self, raw_ip: bytes) -> None:
        self.to_os.put(raw_ip)

    def close(self) -> None:
        self.closed = True


class TestStep4Adapters(unittest.IsolatedAsyncioTestCase):
    async def test_async_tun_bridge_roundtrip(self) -> None:
        server_id = IdentityKeyPair.generate()
        server = VPNServer("127.0.0.1", 0, server_identity=server_id)
        await server.start()

        tun = InMemoryTun()
        bridge: AsyncTunBridge | None = None
        client = VPNClient(
            "127.0.0.1",
            server.bound_port,
            server_id.public_bytes(),
            keepalive_interval=0,
        )
        try:
            vip = await client.connect()
            bridge = AsyncTunBridge(tun, on_outbound_ip=client.send_packet)
            client.on_packet = bridge.inject_inbound
            bridge.start()

            # Simulate Windows writing an outbound ICMP packet into the TUN adapter
            tun.to_vpn.put(build_icmp_echo_request(vip, "10.8.0.1", seq=12, data=b"tun-test"))

            # Wait briefly for the reader thread -> encrypted UDP -> server -> TUN reply
            reply_raw = await asyncio.to_thread(tun.to_os.get, True, 2.0)
            reply = parse_ipv4(reply_raw)
            self.assertEqual(reply.src_ip, "10.8.0.1")
            self.assertEqual(reply.dst_ip, vip)
            self.assertTrue(reply.payload.endswith(b"tun-test"))
        finally:
            if bridge is not None:
                bridge.stop()
            await client.disconnect()
            await server.stop()

    async def test_real_http_over_socks5_encrypted_tunnel(self) -> None:
        # 1. Start a tiny local HTTP test server
        async def http_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await reader.read(1024)
            body = b"Hello through AegisVPN!"
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            writer.write(resp)
            await writer.drain()
            writer.close()

        http_server = await asyncio.start_server(http_handler, "127.0.0.1", 0)
        http_port = http_server.sockets[0].getsockname()[1]

        # 2. Start VPNServer + ServerStreamRelay
        server_id = IdentityKeyPair.generate()
        vpn_server = VPNServer("127.0.0.1", 0, server_identity=server_id)
        relay = ServerStreamRelay(vpn_server)
        vpn_server.stream_handler = relay.handle_frame
        await vpn_server.start()

        # 3. Start VPNClient + SOCKS5TunnelProxy
        vpn_client = VPNClient(
            "127.0.0.1",
            vpn_server.bound_port,
            server_id.public_bytes(),
            keepalive_interval=0,
        )
        proxy = SOCKS5TunnelProxy(vpn_client, "127.0.0.1", 0)

        try:
            await vpn_client.connect()
            await proxy.start()

            # 4. Connect to the SOCKS5 proxy like a browser/curl would
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
            # Greeting: SOCKS5, 1 method, NO_AUTH
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), b"\x05\x00")

            # CONNECT 127.0.0.1:<http_port>
            req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", http_port)
            writer.write(req)
            await writer.drain()
            reply = await reader.readexactly(10)
            self.assertEqual(reply[:2], b"\x05\x00")

            # Send HTTP GET through the encrypted VPN tunnel
            writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            await writer.drain()
            response = await asyncio.wait_for(reader.read(4096), timeout=3.0)
            self.assertIn(b"200 OK", response)
            self.assertIn(b"Hello through AegisVPN!", response)
            writer.close()
        finally:
            await proxy.stop()
            await relay.close_all()
            await vpn_client.disconnect()
            await vpn_server.stop()
            http_server.close()
            await http_server.wait_closed()


if __name__ == "__main__":
    unittest.main()
