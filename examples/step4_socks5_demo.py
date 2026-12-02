"""Step 4 live demo: real HTTP request flowing through SOCKS5 -> AegisVPN."""

import asyncio
import socket
import struct

from aegisvpn.client import VPNClient
from aegisvpn.crypto import IdentityKeyPair
from aegisvpn.server import VPNServer
from aegisvpn.socks5 import ServerStreamRelay, SOCKS5TunnelProxy


async def main() -> None:
    # 1. Start a local target web server
    async def web_app(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        request = (await reader.read(1024)).decode(errors="replace").splitlines()[0]
        body = f"Target server received: {request}".encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()

    web_server = await asyncio.start_server(web_app, "127.0.0.1", 0)
    web_port = web_server.sockets[0].getsockname()[1]

    # 2. Start AegisVPN Server + Stream Relay
    server_id = IdentityKeyPair.generate()
    vpn_server = VPNServer("127.0.0.1", 0, server_identity=server_id)
    relay = ServerStreamRelay(vpn_server)
    vpn_server.stream_handler = relay.handle_frame
    await vpn_server.start()

    # 3. Connect AegisVPN Client + Local SOCKS5 Proxy
    vpn_client = VPNClient("127.0.0.1", vpn_server.bound_port, server_id.public_bytes(), keepalive_interval=0)
    proxy = SOCKS5TunnelProxy(vpn_client, "127.0.0.1", 0)

    try:
        vip = await vpn_client.connect()
        await proxy.start()
        print(f"Tunnel up! Virtual IP={vip}, SOCKS5 listening on 127.0.0.1:{proxy.bound_port}")

        # 4. Make an HTTP request via SOCKS5
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
        writer.write(b"\x05\x01\x00")
        await reader.readexactly(2)

        writer.write(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", web_port))
        await reader.readexactly(10)

        writer.write(b"GET /secret-page HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        await writer.drain()
        http_reply = await reader.read(4096)
        writer.close()

        print("\nHTTP response received through ChaCha20-Poly1305 tunnel:")
        print(http_reply.decode())
        print(
            f"\nStats -> Client sent {vpn_client.stats.bytes_sent} B | "
            f"Server encrypted {vpn_server.stats.bytes_out} B on wire"
        )
    finally:
        await proxy.stop()
        await relay.close_all()
        await vpn_client.disconnect()
        await vpn_server.stop()
        web_server.close()
        await web_server.wait_closed()


if __name__ == "__main__":
    asyncio.run(main())
