"""Unit & integration tests for Step 3: Async UDP Client/Server Tunnel."""

import asyncio
import unittest

from aegisvpn.client import VPNClient
from aegisvpn.crypto import AuthenticationError, IdentityKeyPair
from aegisvpn.packet import (
    IPProtocol,
    build_icmp_echo_request,
    build_ipv4_packet,
    parse_ipv4,
)
from aegisvpn.server import VPNServer


class TestEncryptedUDPTunnel(unittest.IsolatedAsyncioTestCase):
    async def test_handshake_and_ping_vpn_server(self) -> None:
        server_id = IdentityKeyPair.generate()
        server = VPNServer(host="127.0.0.1", port=0, server_identity=server_id)
        await server.start()

        client = VPNClient(
            server_host="127.0.0.1",
            server_port=server.bound_port,
            server_identity_pub=server_id.public_bytes(),
            keepalive_interval=0,
        )
        try:
            vip = await client.connect()
            self.assertEqual(vip, "10.8.0.2")
            self.assertEqual(client.server_vpn_ip, "10.8.0.1")

            # Send a real IPv4 ICMP ping to 10.8.0.1 through the encrypted UDP tunnel
            ping = build_icmp_echo_request(src_ip=vip, dst_ip="10.8.0.1", seq=7, data=b"hello")
            client.send_packet(ping)

            reply_raw = await client.recv_packet(timeout=2.0)
            reply = parse_ipv4(reply_raw)
            self.assertEqual(reply.src_ip, "10.8.0.1")
            self.assertEqual(reply.dst_ip, "10.8.0.2")
            self.assertEqual(reply.protocol, IPProtocol.ICMP)
            # ICMP type 0 = Echo Reply
            self.assertEqual(reply.payload[0], 0)
            self.assertTrue(reply.payload.endswith(b"hello"))
        finally:
            await client.disconnect()
            await asyncio.sleep(0.05)
            await server.stop()

    async def test_two_clients_virtual_lan_and_anti_spoofing(self) -> None:
        server_id = IdentityKeyPair.generate()
        server = VPNServer(host="127.0.0.1", port=0, server_identity=server_id)
        await server.start()

        c1 = VPNClient("127.0.0.1", server.bound_port, server_id.public_bytes(), keepalive_interval=0)
        c2 = VPNClient("127.0.0.1", server.bound_port, server_id.public_bytes(), keepalive_interval=0)

        try:
            ip1 = await c1.connect()
            ip2 = await c2.connect()
            self.assertEqual(ip1, "10.8.0.2")
            self.assertEqual(ip2, "10.8.0.3")

            # Client 1 sends a packet to Client 2 over the encrypted Virtual LAN
            msg = build_ipv4_packet(ip1, ip2, IPProtocol.UDP, b"hi-peer-client")
            c1.send_packet(msg)

            received = parse_ipv4(await c2.recv_packet(timeout=2.0))
            self.assertEqual(received.src_ip, "10.8.0.2")
            self.assertEqual(received.dst_ip, "10.8.0.3")
            self.assertEqual(received.payload, b"hi-peer-client")

            # Spoofing test: Client 1 claims to be 10.8.0.99 -> must be blocked
            spoofed = build_ipv4_packet("10.8.0.99", ip2, IPProtocol.UDP, b"spoof")
            c1.send_packet(spoofed)
            await asyncio.sleep(0.05)
            self.assertEqual(server.stats.spoof_blocked, 1)
        finally:
            await c1.disconnect()
            await c2.disconnect()
            await asyncio.sleep(0.05)
            await server.stop()

    async def test_rejects_wrong_server_key_and_unlisted_client(self) -> None:
        server_id = IdentityKeyPair.generate()
        wrong_id = IdentityKeyPair.generate()
        allowed_client = IdentityKeyPair.generate()

        server = VPNServer(
            host="127.0.0.1",
            port=0,
            server_identity=server_id,
            allowed_clients={allowed_client.public_bytes()},
        )
        await server.start()

        # 1. Authorized client with wrong expected server pubkey -> MITM check fails
        bad_server_client = VPNClient(
            "127.0.0.1",
            server.bound_port,
            wrong_id.public_bytes(),
            client_identity=allowed_client,
            keepalive_interval=0,
        )
        # 2. Unauthorized client -> server drops handshake init
        unlisted_client = VPNClient(
            "127.0.0.1",
            server.bound_port,
            server_id.public_bytes(),
            keepalive_interval=0,
        )

        try:
            with self.assertRaises(AuthenticationError):
                await bad_server_client.connect(timeout=1.0)
            with self.assertRaises(asyncio.TimeoutError):
                await unlisted_client.connect(timeout=0.3)
        finally:
            await bad_server_client.disconnect()
            await unlisted_client.disconnect()
            await server.stop()


if __name__ == "__main__":
    unittest.main()
