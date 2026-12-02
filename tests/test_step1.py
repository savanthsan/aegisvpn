"""Unit tests for Step 1: AegisVPN binary protocol & IPv4 packet parser."""

import unittest

from aegisvpn.packet import (
    IPProtocol,
    PacketParseError,
    build_ipv4_packet,
    ip_checksum,
    parse_ipv4,
)
from aegisvpn.protocol import (
    HEADER_SIZE,
    MessageType,
    PacketHeader,
    ProtocolError,
    VPNFrame,
)


class TestWireProtocol(unittest.TestCase):
    def test_pack_unpack_roundtrip(self) -> None:
        header = PacketHeader(
            msg_type=MessageType.DATA,
            session_id=0x1234ABCD,
            seq_num=42,
        )
        frame = VPNFrame(header=header, payload=b"hello-tunnel")
        raw = frame.to_bytes()

        self.assertEqual(len(raw), HEADER_SIZE + len(b"hello-tunnel"))
        parsed = VPNFrame.from_bytes(raw)
        self.assertEqual(parsed, frame)

    def test_rejects_bad_magic(self) -> None:
        raw = b"XX" + b"\x01\x03\x00\x00\x00\x01" + (b"\x00" * 8)
        with self.assertRaises(ProtocolError):
            PacketHeader.unpack(raw)

    def test_rejects_short_packet(self) -> None:
        with self.assertRaises(ProtocolError):
            PacketHeader.unpack(b"AG\x01")


class TestIPv4Packet(unittest.TestCase):
    def test_build_and_parse_ipv4(self) -> None:
        payload = b"ping-payload"
        raw = build_ipv4_packet(
            src_ip="10.8.0.2",
            dst_ip="8.8.8.8",
            protocol=IPProtocol.ICMP,
            payload=payload,
            ttl=64,
        )
        pkt = parse_ipv4(raw)

        self.assertEqual(pkt.version, 4)
        self.assertEqual(pkt.ihl, 20)
        self.assertEqual(pkt.src_ip, "10.8.0.2")
        self.assertEqual(pkt.dst_ip, "8.8.8.8")
        self.assertEqual(pkt.protocol, IPProtocol.ICMP)
        self.assertEqual(pkt.protocol_name, "ICMP")
        self.assertEqual(pkt.ttl, 64)
        self.assertEqual(pkt.payload, payload)
        # RFC 1071 property: checksum over header including checksum is 0.
        self.assertEqual(ip_checksum(raw[: pkt.ihl]), 0)

    def test_rejects_non_ipv4(self) -> None:
        bad = bytes([0x60]) + (b"\x00" * 19)  # version = 6
        with self.assertRaises(PacketParseError):
            parse_ipv4(bad)


if __name__ == "__main__":
    unittest.main()
