"""Custom binary wire protocol for AegisVPN.

Every packet sent between the VPN client and server over UDP starts with a
fixed 16-byte header followed by a variable-length payload (or ciphertext):

    +--------+---------+----------+------------+-----------------+
    | Magic  | Version | Msg Type | Session ID | Sequence Number |
    | 2 B    | 1 B     | 1 B      | 4 B        | 8 B             |
    +--------+---------+----------+------------+-----------------+
    |                     Payload / Ciphertext                   |
    |                         (N bytes)                          |
    +------------------------------------------------------------+
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

PROTOCOL_MAGIC = b"AG"
PROTOCOL_VERSION = 1

# Network byte order (big-endian):
#   2s = 2-byte magic string
#   B  = 1-byte unsigned version
#   B  = 1-byte unsigned message type
#   I  = 4-byte unsigned session ID
#   Q  = 8-byte unsigned sequence number
HEADER_FORMAT = "!2sBBIQ"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 16 bytes


class ProtocolError(ValueError):
    """Raised when a received packet violates the AegisVPN wire format."""


class MessageType(IntEnum):
    """Types of control and data packets in AegisVPN."""

    HANDSHAKE_INIT = 1
    HANDSHAKE_RESP = 2
    DATA = 3
    KEEPALIVE = 4
    DISCONNECT = 5
    STREAM_OPEN = 6
    STREAM_OPEN_ACK = 7
    STREAM_DATA = 8
    STREAM_CLOSE = 9


@dataclass(frozen=True, slots=True)
class PacketHeader:
    """Fixed 16-byte header at the front of every AegisVPN UDP datagram."""

    msg_type: MessageType
    session_id: int
    seq_num: int
    version: int = PROTOCOL_VERSION
    magic: bytes = PROTOCOL_MAGIC

    def pack(self) -> bytes:
        """Serialize this header into 16 network-order bytes."""
        if len(self.magic) != 2:
            raise ProtocolError("Header magic must be exactly 2 bytes.")
        return struct.pack(
            HEADER_FORMAT,
            self.magic,
            self.version,
            int(self.msg_type),
            self.session_id,
            self.seq_num,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> PacketHeader:
        """Parse the first 16 bytes of a raw UDP datagram into a PacketHeader."""
        if len(raw) < HEADER_SIZE:
            raise ProtocolError(
                f"Packet too short: expected at least {HEADER_SIZE} bytes, got {len(raw)}."
            )

        magic, version, raw_type, session_id, seq_num = struct.unpack(
            HEADER_FORMAT, raw[:HEADER_SIZE]
        )

        if magic != PROTOCOL_MAGIC:
            raise ProtocolError(f"Invalid magic bytes: {magic!r}")
        if version != PROTOCOL_VERSION:
            raise ProtocolError(f"Unsupported protocol version: {version}")

        try:
            msg_type = MessageType(raw_type)
        except ValueError as exc:
            raise ProtocolError(f"Unknown message type: {raw_type}") from exc

        return cls(
            msg_type=msg_type,
            session_id=session_id,
            seq_num=seq_num,
            version=version,
            magic=magic,
        )


@dataclass(frozen=True, slots=True)
class VPNFrame:
    """A complete AegisVPN frame: 16-byte header + payload bytes."""

    header: PacketHeader
    payload: bytes = b""

    def to_bytes(self) -> bytes:
        """Serialize header and payload into a single UDP-ready byte string."""
        return self.header.pack() + self.payload

    @classmethod
    def from_bytes(cls, raw: bytes) -> VPNFrame:
        """Parse raw UDP bytes into a VPNFrame."""
        header = PacketHeader.unpack(raw)
        return cls(header=header, payload=raw[HEADER_SIZE:])
