"""Layer-3 IPv4 packet parser and builder implemented from scratch.

A VPN operates at Layer 3 (Network Layer): it reads raw IP packets from a
virtual network adapter, encrypts them, sends them over UDP, and injects the
decrypted IP packets back into the OS network stack on the other side.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from enum import IntEnum

IPV4_MIN_HEADER_LEN = 20
IPV4_HEADER_FORMAT = "!BBHHHBBH4s4s"


class PacketParseError(ValueError):
    """Raised when raw bytes do not form a valid IPv4 packet."""


class IPProtocol(IntEnum):
    """Common IPv4 protocol numbers."""

    ICMP = 1
    TCP = 6
    UDP = 17


@dataclass(frozen=True, slots=True)
class IPv4Packet:
    """Parsed representation of an IPv4 packet."""

    version: int
    ihl: int
    total_length: int
    ttl: int
    protocol: int
    checksum: int
    src_ip: str
    dst_ip: str
    payload: bytes

    @property
    def protocol_name(self) -> str:
        """Human-friendly name for common IP protocols."""
        try:
            return IPProtocol(self.protocol).name
        except ValueError:
            return f"PROTO_{self.protocol}"


def ip_checksum(data: bytes) -> int:
    """Compute the standard RFC 1071 16-bit one's-complement checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"

    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word
        # Fold carry bits back into the lower 16 bits.
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


def parse_ipv4(raw: bytes) -> IPv4Packet:
    """Parse raw Layer-3 bytes into an IPv4Packet."""
    if len(raw) < IPV4_MIN_HEADER_LEN:
        raise PacketParseError(
            f"IPv4 packet too short: {len(raw)} bytes (minimum is {IPV4_MIN_HEADER_LEN})."
        )

    (
        version_ihl,
        _tos,
        total_length,
        _ident,
        _flags_frag,
        ttl,
        protocol,
        checksum,
        src_bytes,
        dst_bytes,
    ) = struct.unpack(IPV4_HEADER_FORMAT, raw[:IPV4_MIN_HEADER_LEN])

    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4

    if version != 4:
        raise PacketParseError(f"Expected IPv4 (version 4), got version {version}.")
    if ihl < IPV4_MIN_HEADER_LEN:
        raise PacketParseError(f"Invalid IPv4 header length (IHL): {ihl} bytes.")
    if len(raw) < ihl:
        raise PacketParseError(f"Truncated IPv4 header: got {len(raw)}, need {ihl}.")
    if total_length < ihl or len(raw) < total_length:
        raise PacketParseError(
            f"Invalid total length {total_length} for {len(raw)}-byte buffer."
        )

    return IPv4Packet(
        version=version,
        ihl=ihl,
        total_length=total_length,
        ttl=ttl,
        protocol=protocol,
        checksum=checksum,
        src_ip=socket.inet_ntoa(src_bytes),
        dst_ip=socket.inet_ntoa(dst_bytes),
        payload=raw[ihl:total_length],
    )


def build_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    protocol: int,
    payload: bytes,
    ttl: int = 64,
    ident: int = 1,
) -> bytes:
    """Build a valid IPv4 packet with a computed header checksum."""
    version_ihl = (4 << 4) | 5  # IPv4, 5 * 4 = 20-byte header
    total_length = IPV4_MIN_HEADER_LEN + len(payload)
    src_bytes = socket.inet_aton(src_ip)
    dst_bytes = socket.inet_aton(dst_ip)

    header_no_checksum = struct.pack(
        IPV4_HEADER_FORMAT,
        version_ihl,
        0,
        total_length,
        ident,
        0,
        ttl,
        int(protocol),
        0,
        src_bytes,
        dst_bytes,
    )
    checksum = ip_checksum(header_no_checksum)

    header = struct.pack(
        IPV4_HEADER_FORMAT,
        version_ihl,
        0,
        total_length,
        ident,
        0,
        ttl,
        int(protocol),
        checksum,
        src_bytes,
        dst_bytes,
    )
    return header + payload


def build_icmp_echo_request(
    src_ip: str,
    dst_ip: str,
    ident: int = 1,
    seq: int = 1,
    data: bytes = b"aegisvpn-ping",
) -> bytes:
    """Build a valid IPv4 ICMP Echo Request ('ping') packet."""
    icmp_no_cksum = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF) + data
    cksum = ip_checksum(icmp_no_cksum)
    icmp = struct.pack("!BBHHH", 8, 0, cksum, ident & 0xFFFF, seq & 0xFFFF) + data
    return build_ipv4_packet(src_ip=src_ip, dst_ip=dst_ip, protocol=IPProtocol.ICMP, payload=icmp)


def try_icmp_echo_reply(pkt: IPv4Packet) -> bytes | None:
    """If pkt is an ICMP Echo Request (type 8), return a valid Echo Reply (type 0)."""
    if pkt.protocol != IPProtocol.ICMP or len(pkt.payload) < 8:
        return None
    icmp_type, icmp_code, _cksum, ident, seq = struct.unpack("!BBHHH", pkt.payload[:8])
    if icmp_type != 8 or icmp_code != 0:
        return None
    data = pkt.payload[8:]
    reply_no_cksum = struct.pack("!BBHHH", 0, 0, 0, ident, seq) + data
    cksum = ip_checksum(reply_no_cksum)
    reply_icmp = struct.pack("!BBHHH", 0, 0, cksum, ident, seq) + data
    return build_ipv4_packet(
        src_ip=pkt.dst_ip,
        dst_ip=pkt.src_ip,
        protocol=IPProtocol.ICMP,
        payload=reply_icmp,
    )

