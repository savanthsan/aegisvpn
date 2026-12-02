"""Step 3 live demo: two clients talking over an encrypted UDP VPN server."""

import asyncio

from aegisvpn.client import VPNClient
from aegisvpn.crypto import IdentityKeyPair
from aegisvpn.packet import IPProtocol, build_icmp_echo_request, build_ipv4_packet, parse_ipv4
from aegisvpn.server import VPNServer


async def main() -> None:
    events: list[str] = []
    server_id = IdentityKeyPair.generate()
    server = VPNServer(
        host="127.0.0.1",
        port=0,
        server_identity=server_id,
        on_event=events.append,
    )
    await server.start()

    alice = VPNClient("127.0.0.1", server.bound_port, server_id.public_bytes(), keepalive_interval=0)
    bob = VPNClient("127.0.0.1", server.bound_port, server_id.public_bytes(), keepalive_interval=0)

    try:
        alice_ip = await alice.connect()
        bob_ip = await bob.connect()
        print(f"Alice connected -> Virtual IP: {alice_ip}")
        print(f"Bob connected   -> Virtual IP: {bob_ip}")

        # 1. Alice pings the VPN server (10.8.0.1)
        alice.send_packet(build_icmp_echo_request(alice_ip, "10.8.0.1", seq=1, data=b"ping!"))
        pong = parse_ipv4(await alice.recv_packet(timeout=2.0))
        print(f"Alice received ICMP reply from {pong.src_ip} (type={pong.payload[0]}, ttl={pong.ttl})")

        # 2. Alice sends an encrypted packet directly to Bob over the Virtual LAN
        alice.send_packet(build_ipv4_packet(alice_ip, bob_ip, IPProtocol.UDP, b"Secret hello Bob!"))
        from_alice = parse_ipv4(await bob.recv_packet(timeout=2.0))
        print(f"Bob received from {from_alice.src_ip}: {from_alice.payload!r}")

        # 3. Keepalive RTT measurement
        alice.send_keepalive()
        await asyncio.sleep(0.05)
        print(f"Alice tunnel keepalive RTT: {alice.stats.last_pong_rtt_ms:.2f} ms")
    finally:
        await alice.disconnect()
        await bob.disconnect()
        await asyncio.sleep(0.05)
        await server.stop()

    print("\nServer event log:")
    for line in events:
        print(f"  - {line}")


if __name__ == "__main__":
    asyncio.run(main())
