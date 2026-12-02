"""Step 1 interactive demo: inspect an IPv4 packet wrapped in an AegisVPN frame."""

from aegisvpn.packet import IPProtocol, build_ipv4_packet, parse_ipv4
from aegisvpn.protocol import MessageType, PacketHeader, VPNFrame


def main() -> None:
    # 1. Pretend your browser/OS created an IP packet going to 1.1.1.1
    raw_ip = build_ipv4_packet(
        src_ip="10.8.0.2",
        dst_ip="1.1.1.1",
        protocol=IPProtocol.UDP,
        payload=b"Hello DNS!",
    )
    ip_pkt = parse_ipv4(raw_ip)

    print("=== 1. Original IPv4 Packet (from your OS) ===")
    print(f"  {ip_pkt.src_ip} -> {ip_pkt.dst_ip} | {ip_pkt.protocol_name} | {len(raw_ip)} bytes")
    print(f"  Raw hex: {raw_ip.hex(' ')}")

    # 2. Wrap it inside our custom AegisVPN wire frame (Step 2 will encrypt the payload!)
    frame = VPNFrame(
        header=PacketHeader(
            msg_type=MessageType.DATA,
            session_id=1001,
            seq_num=1,
        ),
        payload=raw_ip,
    )
    wire_bytes = frame.to_bytes()

    print("\n=== 2. Wrapped in AegisVPN Frame (ready for UDP) ===")
    print(f"  Header (16 bytes): {wire_bytes[:16].hex(' ')}")
    print(f"  Payload ({len(frame.payload)} bytes): {wire_bytes[16:].hex(' ')}")

    # 3. Unpack on the receiving side
    received = VPNFrame.from_bytes(wire_bytes)
    inner_ip = parse_ipv4(received.payload)
    print("\n=== 3. Unpacked on VPN Server ===")
    print(f"  MsgType={received.header.msg_type.name}, Session={received.header.session_id}, Seq={received.header.seq_num}")
    print(f"  Inner IP: {inner_ip.src_ip} -> {inner_ip.dst_ip}, Data={inner_ip.payload!r}")


if __name__ == "__main__":
    main()
