"""Command-line interface and live terminal dashboard for AegisVPN."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import time
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from aegisvpn import __version__
from aegisvpn.client import VPNClient
from aegisvpn.config import (
    DEFAULT_KEYS_DIR,
    format_bytes,
    generate_key_bundle,
    load_private_key,
    load_public_key,
)
from aegisvpn.crypto import EphemeralKeyPair, IdentityKeyPair, TunnelCipher, derive_session_keys
from aegisvpn.packet import build_icmp_echo_request, parse_ipv4
from aegisvpn.protocol import MessageType, PacketHeader
from aegisvpn.server import VPNServer
from aegisvpn.socks5 import ServerStreamRelay, SOCKS5TunnelProxy
from aegisvpn.wintun import AsyncTunBridge, WintunAdapter, WintunError

console = Console()


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    packets: int
    payload_bytes: int
    crypto_elapsed_s: float
    crypto_mb_per_s: float
    crypto_pps: float
    udp_packets: int
    udp_elapsed_s: float
    udp_avg_rtt_ms: float


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI parser for AegisVPN."""
    parser = argparse.ArgumentParser(
        prog="aegisvpn",
        description="AegisVPN — Custom Layer-3 Encrypted VPN built from scratch in Python.",
    )
    parser.add_argument("--version", action="version", version=f"aegisvpn {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. keygen
    p_keygen = sub.add_parser("keygen", help="Generate Ed25519 server and client keypairs.")
    p_keygen.add_argument("--dir", default=str(DEFAULT_KEYS_DIR), help="Output directory (default: keys)")

    # 2. server
    p_srv = sub.add_parser("server", help="Start the AegisVPN encrypted UDP server.")
    p_srv.add_argument("--host", default="0.0.0.0", help="Listen IP (default: 0.0.0.0)")
    p_srv.add_argument("--port", type=int, default=51820, help="UDP port (default: 51820)")
    p_srv.add_argument("--subnet", default="10.8.0.0/24", help="Virtual VPN subnet (default: 10.8.0.0/24)")
    p_srv.add_argument("--key", default="keys/server.key", help="Server Ed25519 private key file")
    p_srv.add_argument(
        "--allow-client",
        action="append",
        default=[],
        help="Optional client .pub file or hex key to enforce an allowlist (repeatable)",
    )
    p_srv.add_argument("--tun", action="store_true", help="Attach Windows Wintun L3 adapter (requires Admin)")
    p_srv.add_argument("--no-ui", action="store_true", help="Disable live Rich dashboard")

    # 3. connect
    p_cli = sub.add_parser("connect", help="Connect to an AegisVPN server.")
    p_cli.add_argument("--server", default="127.0.0.1:51820", help="Server host:port (default: 127.0.0.1:51820)")
    p_cli.add_argument("--server-pub", default="keys/server.pub", help="Server Ed25519 public key file or hex")
    p_cli.add_argument("--key", default="keys/client.key", help="Client Ed25519 private key file")
    p_cli.add_argument(
        "--mode",
        choices=("socks5", "tun", "sim"),
        default="socks5",
        help="Tunnel mode: socks5 (no Admin), tun (Wintun L3), or sim (ping test)",
    )
    p_cli.add_argument("--socks-port", type=int, default=1080, help="Local SOCKS5 port (default: 1080)")
    p_cli.add_argument("--inspect", action="store_true", help="Print parsed IPv4 packet headers (sim/tun)")
    p_cli.add_argument("--no-ui", action="store_true", help="Disable live Rich dashboard")

    # 4. bench
    p_bench = sub.add_parser("bench", help="Benchmark AEAD crypto throughput and local UDP tunnel RTT.")
    p_bench.add_argument("--packets", type=int, default=5000, help="Packets for crypto benchmark (default: 5000)")
    p_bench.add_argument("--size", type=int, default=1200, help="Payload bytes per packet (default: 1200)")

    return parser


def _parse_host_port(value: str) -> tuple[str, int]:
    if ":" not in value:
        return value, 51820
    host, port_s = value.rsplit(":", 1)
    return host, int(port_s)


def _render_server_panel(server: VPNServer, events: deque[str], started_at: float) -> Panel:
    uptime = int(time.monotonic() - started_at)
    table = Table(expand=True, show_header=True, header_style="bold cyan")
    table.add_column("Session ID")
    table.add_column("Virtual IP")
    table.add_column("Peer Address")
    table.add_column("TX / RX")
    table.add_column("Replay Blocked", justify="right")

    sessions = server.sessions.active_sessions()
    if not sessions:
        table.add_row("-", "Waiting for clients...", "-", "-", "-")
    else:
        for s in sessions:
            table.add_row(
                str(s.session_id),
                s.virtual_ip,
                f"{s.peer_addr[0]}:{s.peer_addr[1]}",
                f"{format_bytes(s.bytes_sent)} / {format_bytes(s.bytes_recv)}",
                str(s.cipher.replay_blocks),
            )

    summary = Table.grid(expand=True)
    summary.add_row(
        f"[bold green]Listening:[/] {server.host}:{server.bound_port}   "
        f"[bold]VPN IP:[/] {server.sessions.server_vpn_ip}/{server.sessions.subnet_prefix}   "
        f"[bold]Uptime:[/] {uptime}s"
    )
    summary.add_row(
        f"[bold]Wire TX/RX:[/] {format_bytes(server.stats.bytes_out)} / {format_bytes(server.stats.bytes_in)}   "
        f"[bold]Crypto Drops:[/] {server.stats.dropped_crypto}   "
        f"[bold]Spoof Blocked:[/] {server.stats.spoof_blocked}"
    )

    log_lines = "\n".join(events) if events else "No events yet."
    outer = Table.grid(expand=True)
    outer.add_row(summary)
    outer.add_row(table)
    outer.add_row(Panel(log_lines, title="Recent Events", border_style="dim"))
    return Panel(outer, title="[bold cyan]AegisVPN Server[/]", border_style="cyan")


def _render_client_panel(
    client: VPNClient,
    mode: str,
    endpoint_info: str,
    logs: deque[str],
    started_at: float,
) -> Panel:
    uptime = int(time.monotonic() - started_at)
    rtt = f"{client.stats.last_pong_rtt_ms:.2f} ms" if client.stats.last_pong_rtt_ms is not None else "measuring..."
    replay_blocks = client.cipher.replay_blocks if client.cipher else 0

    grid = Table.grid(expand=True)
    grid.add_row(
        f"[bold green]Status:[/] CONNECTED   [bold]Mode:[/] {mode.upper()}   "
        f"[bold]Virtual IP:[/] {client.virtual_ip}/{client.subnet_prefix}   [bold]Uptime:[/] {uptime}s"
    )
    grid.add_row(
        f"[bold]Server:[/] {client.server_host}:{client.server_port}   "
        f"[bold]Endpoint:[/] {endpoint_info}   [bold]RTT:[/] {rtt}"
    )
    grid.add_row(
        f"[bold]Cipher:[/] ChaCha20-Poly1305   [bold]Handshake:[/] X25519 + Ed25519   "
        f"[bold]Replay Blocked:[/] {replay_blocks}"
    )
    grid.add_row(
        f"[bold]TX:[/] {format_bytes(client.stats.bytes_sent)} ({client.stats.packets_sent} pkts)   "
        f"[bold]RX:[/] {format_bytes(client.stats.bytes_recv)} ({client.stats.packets_recv} pkts)   "
        f"[bold]Crypto Drops:[/] {client.stats.dropped_crypto}"
    )
    if logs:
        grid.add_row(Panel("\n".join(logs), title="Activity", border_style="dim"))
    return Panel(grid, title="[bold green]AegisVPN Client[/]", border_style="green")


def _cmd_keygen(args: argparse.Namespace) -> int:
    paths = generate_key_bundle(args.dir)
    table = Table(title="Generated Ed25519 Identity Keys", header_style="bold cyan")
    table.add_column("Role")
    table.add_column("File")
    table.add_column("Public Key (hex preview)")

    srv_pub = paths["server_pub"].read_text(encoding="utf-8").strip()
    cli_pub = paths["client_pub"].read_text(encoding="utf-8").strip()
    table.add_row("Server Private", str(paths["server_priv"]), "(keep secret)")
    table.add_row("Server Public", str(paths["server_pub"]), srv_pub[:24] + "...")
    table.add_row("Client Private", str(paths["client_priv"]), "(keep secret)")
    table.add_row("Client Public", str(paths["client_pub"]), cli_pub[:24] + "...")
    console.print(table)
    return 0


async def _run_server(args: argparse.Namespace) -> int:
    server_id = load_private_key(args.key)
    allowed = {load_public_key(item) for item in args.allow_client} if args.allow_client else None
    events: deque[str] = deque(maxlen=6)

    def on_event(msg: str) -> None:
        events.append(msg)
        if args.no_ui:
            console.print(f"[cyan][server][/] {msg}")

    server = VPNServer(
        host=args.host,
        port=args.port,
        server_identity=server_id,
        subnet=args.subnet,
        allowed_clients=allowed,
        on_event=on_event,
    )
    relay = ServerStreamRelay(server)
    server.stream_handler = relay.handle_frame

    tun_bridge: AsyncTunBridge | None = None
    if args.tun:
        adapter = WintunAdapter(name="AegisVPN-Server")
        net = ipaddress.IPv4Network(args.subnet, strict=False)
        adapter.configure_ip(server.sessions.server_vpn_ip, str(net.netmask))
        tun_bridge = AsyncTunBridge(adapter, on_outbound_ip=lambda raw: _route_server_tun(server, raw))
        server.outbound_handler = lambda raw, _sess: tun_bridge.inject_inbound(raw)

    await server.start()
    if tun_bridge is not None:
        tun_bridge.start()

    started_at = time.monotonic()
    try:
        if args.no_ui:
            while True:
                await asyncio.sleep(1.0)
        else:
            with Live(_render_server_panel(server, events, started_at), refresh_per_second=4, console=console) as live:
                while True:
                    await asyncio.sleep(0.25)
                    live.update(_render_server_panel(server, events, started_at))
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        if tun_bridge is not None:
            tun_bridge.stop()
        await relay.close_all()
        await server.stop()
    return 0


def _route_server_tun(server: VPNServer, raw_ip: bytes) -> None:
    try:
        pkt = parse_ipv4(raw_ip)
    except ValueError:
        return
    server.send_to_vip(pkt.dst_ip, raw_ip)


async def _run_connect(args: argparse.Namespace) -> int:
    host, port = _parse_host_port(args.server)
    server_pub = load_public_key(args.server_pub)
    client_id = load_private_key(args.key)
    logs: deque[str] = deque(maxlen=6)

    def log(msg: str) -> None:
        logs.append(msg)
        if args.no_ui:
            console.print(f"[green][client][/] {msg}")

    client = VPNClient(
        server_host=host,
        server_port=port,
        server_identity_pub=server_pub,
        client_identity=client_id,
        keepalive_interval=5.0,
    )

    vip = await client.connect()
    log(f"Authenticated! Assigned virtual IP {vip}")

    proxy: SOCKS5TunnelProxy | None = None
    tun_bridge: AsyncTunBridge | None = None
    endpoint_info = ""

    try:
        if args.mode == "socks5":
            proxy = SOCKS5TunnelProxy(client, "127.0.0.1", args.socks_port)
            await proxy.start()
            endpoint_info = f"SOCKS5 127.0.0.1:{proxy.bound_port}"
            log(f"SOCKS5 proxy ready at 127.0.0.1:{proxy.bound_port}")
        elif args.mode == "tun":
            adapter = WintunAdapter(name="AegisVPN")
            prefix = client.subnet_prefix or 24
            mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
            adapter.configure_ip(vip, mask)

            def on_tun_out(raw_ip: bytes) -> None:
                if args.inspect:
                    with contextlib.suppress(ValueError):
                        p = parse_ipv4(raw_ip)
                        log(f"OUT {p.protocol_name} {p.src_ip} -> {p.dst_ip} ({len(raw_ip)} B)")
                client.send_packet(raw_ip)

            tun_bridge = AsyncTunBridge(adapter, on_outbound_ip=on_tun_out)
            client.on_packet = tun_bridge.inject_inbound
            tun_bridge.start()
            endpoint_info = f"Wintun L3 ({vip})"
            log("Wintun virtual network adapter active")
        else:  # sim mode
            endpoint_info = "Sim ICMP Ping Loop"

        client.send_keepalive()
        started_at = time.monotonic()

        async def sim_ping_task() -> None:
            seq = 1
            while True:
                ping = build_icmp_echo_request(vip, client.server_vpn_ip or "10.8.0.1", seq=seq)
                client.send_packet(ping)
                try:
                    reply_raw = await client.recv_packet(timeout=2.0)
                    if args.inspect:
                        rp = parse_ipv4(reply_raw)
                        log(f"ICMP reply #{seq}: {rp.src_ip} -> {rp.dst_ip} ({len(reply_raw)} B)")
                except asyncio.TimeoutError:
                    log(f"ICMP ping #{seq} timed out")
                seq += 1
                await asyncio.sleep(1.0)

        bg_task = asyncio.create_task(sim_ping_task()) if args.mode == "sim" else None
        try:
            if args.no_ui:
                while True:
                    await asyncio.sleep(1.0)
            else:
                with Live(
                    _render_client_panel(client, args.mode, endpoint_info, logs, started_at),
                    refresh_per_second=4,
                    console=console,
                ) as live:
                    while True:
                        await asyncio.sleep(0.25)
                        live.update(_render_client_panel(client, args.mode, endpoint_info, logs, started_at))
        finally:
            if bg_task is not None:
                bg_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await bg_task
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        if tun_bridge is not None:
            tun_bridge.stop()
        if proxy is not None:
            await proxy.stop()
        await client.disconnect()
    return 0


async def run_benchmark(packets: int = 5000, payload_bytes: int = 1200) -> BenchmarkResult:
    """Measure ChaCha20-Poly1305 throughput and live localhost UDP tunnel RTT."""
    c_eph = EphemeralKeyPair.generate()
    s_eph = EphemeralKeyPair.generate()
    keys = derive_session_keys(
        c_eph.exchange(s_eph.public_bytes()),
        c_eph.public_bytes(),
        s_eph.public_bytes(),
        session_id=1,
    )
    sender = TunnelCipher(send_key=keys.client_to_server, recv_key=keys.server_to_client, window_size=256)
    receiver = TunnelCipher(send_key=keys.server_to_client, recv_key=keys.client_to_server, window_size=256)
    sample = b"A" * payload_bytes

    t0 = time.perf_counter()
    for _ in range(packets):
        seq = sender.next_seq()
        hdr = PacketHeader(MessageType.DATA, 1, seq).pack()
        ct = sender.encrypt(seq, sample, aad=hdr)
        receiver.decrypt(seq, ct, aad=hdr)
    crypto_elapsed = time.perf_counter() - t0
    total_mb = (packets * payload_bytes) / (1024 * 1024)

    # Live localhost UDP tunnel ping benchmark
    server_id = IdentityKeyPair.generate()
    server = VPNServer("127.0.0.1", 0, server_identity=server_id)
    await server.start()
    client = VPNClient("127.0.0.1", server.bound_port, server_id.public_bytes(), keepalive_interval=0)

    udp_count = 100
    try:
        vip = await client.connect()
        t1 = time.perf_counter()
        for seq in range(1, udp_count + 1):
            client.send_packet(build_icmp_echo_request(vip, "10.8.0.1", seq=seq))
            await client.recv_packet(timeout=2.0)
        udp_elapsed = time.perf_counter() - t1
    finally:
        await client.disconnect()
        await server.stop()

    return BenchmarkResult(
        packets=packets,
        payload_bytes=payload_bytes,
        crypto_elapsed_s=crypto_elapsed,
        crypto_mb_per_s=total_mb / crypto_elapsed,
        crypto_pps=packets / crypto_elapsed,
        udp_packets=udp_count,
        udp_elapsed_s=udp_elapsed,
        udp_avg_rtt_ms=(udp_elapsed / udp_count) * 1000.0,
    )


def _cmd_bench(args: argparse.Namespace) -> int:
    res = asyncio.run(run_benchmark(packets=args.packets, payload_bytes=args.size))
    table = Table(title="AegisVPN Performance Benchmark", header_style="bold cyan")
    table.add_column("Benchmark")
    table.add_column("Result")
    table.add_row(
        f"ChaCha20-Poly1305 Encrypt+Decrypt ({res.packets} x {res.payload_bytes} B)",
        f"{res.crypto_mb_per_s:.2f} MB/s ({res.crypto_pps:,.0f} pkts/sec)",
    )
    table.add_row(
        f"Live Localhost UDP Tunnel ({res.udp_packets} encrypted ICMP round-trips)",
        f"{res.udp_avg_rtt_ms:.3f} ms avg RTT ({res.udp_elapsed_s:.3f}s total)",
    )
    console.print(table)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            return _cmd_keygen(args)
        if args.command == "server":
            return asyncio.run(_run_server(args))
        if args.command == "connect":
            return asyncio.run(_run_connect(args))
        if args.command == "bench":
            return _cmd_bench(args)
    except FileNotFoundError as exc:
        console.print(f"[bold red]Missing file:[/] {exc}. Run `python -m aegisvpn keygen` first.")
        return 1
    except WintunError as exc:
        console.print(f"[bold red]Wintun error:[/] {exc}")
        return 1
    except KeyboardInterrupt:
        return 0
    return 0
