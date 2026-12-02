"""Authenticated 2-message handshake for AegisVPN.

Flow:
  1. Client -> Server (HANDSHAKE_INIT):
       Sends client's ephemeral X25519 key, client's Ed25519 identity key,
       current UTC timestamp, random 16-byte nonce, and an Ed25519 signature.
  2. Server -> Client (HANDSHAKE_RESP):
       Assigns a session_id and virtual IP (e.g. 10.8.0.2), sends server's
       ephemeral X25519 key, and signs the entire transcript with server's
       Ed25519 identity key.

Both sides then compute the X25519 shared secret and derive independent
directional ChaCha20-Poly1305 keys via HKDF-SHA256.
"""

from __future__ import annotations

import os
import socket
import struct
import time
from dataclasses import dataclass

from aegisvpn.crypto import (
    KEY_SIZE,
    AuthenticationError,
    CryptoError,
    EphemeralKeyPair,
    IdentityKeyPair,
    SessionKeys,
    derive_session_keys,
)

SIGNATURE_SIZE = 64
NONCE_SIZE = 16
MAX_CLOCK_SKEW_SECONDS = 300

# Init: 32B eph_pub + 32B id_pub + 8B timestamp + 16B nonce + 64B sig = 152 bytes
INIT_FORMAT = "!32s32sQ16s64s"
INIT_SIZE = struct.calcsize(INIT_FORMAT)

# Resp: 32B eph_pub + 4B client_ip + 4B server_ip + 1B prefix + 64B sig = 105 bytes
RESP_FORMAT = "!32s4s4sB64s"
RESP_SIZE = struct.calcsize(RESP_FORMAT)


class HandshakeError(CryptoError):
    """Raised when handshake parsing, timestamp, or signature checks fail."""


@dataclass(frozen=True, slots=True)
class HandshakeInit:
    """Payload of a HANDSHAKE_INIT message sent by the client."""

    client_ephemeral_pub: bytes
    client_identity_pub: bytes
    timestamp: int
    nonce: bytes
    signature: bytes

    def pack(self) -> bytes:
        return struct.pack(
            INIT_FORMAT,
            self.client_ephemeral_pub,
            self.client_identity_pub,
            self.timestamp,
            self.nonce,
            self.signature,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> HandshakeInit:
        if len(raw) != INIT_SIZE:
            raise HandshakeError(
                f"Invalid HANDSHAKE_INIT length: expected {INIT_SIZE}, got {len(raw)}."
            )
        eph_pub, id_pub, timestamp, nonce, sig = struct.unpack(INIT_FORMAT, raw)
        return cls(
            client_ephemeral_pub=eph_pub,
            client_identity_pub=id_pub,
            timestamp=timestamp,
            nonce=nonce,
            signature=sig,
        )

    def transcript(self) -> bytes:
        return (
            b"AEGIS-INIT-v1"
            + self.client_ephemeral_pub
            + self.client_identity_pub
            + struct.pack("!Q", self.timestamp)
            + self.nonce
        )


@dataclass(frozen=True, slots=True)
class HandshakeResp:
    """Payload of a HANDSHAKE_RESP message sent by the server."""

    server_ephemeral_pub: bytes
    assigned_ip: str
    server_vpn_ip: str
    subnet_prefix: int
    signature: bytes

    def pack(self) -> bytes:
        return struct.pack(
            RESP_FORMAT,
            self.server_ephemeral_pub,
            socket.inet_aton(self.assigned_ip),
            socket.inet_aton(self.server_vpn_ip),
            self.subnet_prefix,
            self.signature,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> HandshakeResp:
        if len(raw) != RESP_SIZE:
            raise HandshakeError(
                f"Invalid HANDSHAKE_RESP length: expected {RESP_SIZE}, got {len(raw)}."
            )
        eph_pub, client_ip_b, server_ip_b, prefix, sig = struct.unpack(RESP_FORMAT, raw)
        return cls(
            server_ephemeral_pub=eph_pub,
            assigned_ip=socket.inet_ntoa(client_ip_b),
            server_vpn_ip=socket.inet_ntoa(server_ip_b),
            subnet_prefix=prefix,
            signature=sig,
        )

    @staticmethod
    def build_transcript(
        session_id: int,
        client_ephemeral_pub: bytes,
        server_ephemeral_pub: bytes,
        assigned_ip: str,
        server_vpn_ip: str,
        subnet_prefix: int,
        init_nonce: bytes,
    ) -> bytes:
        return (
            b"AEGIS-RESP-v1"
            + struct.pack("!I", session_id)
            + client_ephemeral_pub
            + server_ephemeral_pub
            + socket.inet_aton(assigned_ip)
            + socket.inet_aton(server_vpn_ip)
            + bytes([subnet_prefix])
            + init_nonce
        )


def build_handshake_init(
    client_identity: IdentityKeyPair,
    client_ephemeral: EphemeralKeyPair,
) -> HandshakeInit:
    """Create and sign a HANDSHAKE_INIT message."""
    timestamp = int(time.time())
    nonce = os.urandom(NONCE_SIZE)
    unsigned = HandshakeInit(
        client_ephemeral_pub=client_ephemeral.public_bytes(),
        client_identity_pub=client_identity.public_bytes(),
        timestamp=timestamp,
        nonce=nonce,
        signature=b"\x00" * SIGNATURE_SIZE,
    )
    signature = client_identity.sign(unsigned.transcript())
    return HandshakeInit(
        client_ephemeral_pub=unsigned.client_ephemeral_pub,
        client_identity_pub=unsigned.client_identity_pub,
        timestamp=timestamp,
        nonce=nonce,
        signature=signature,
    )


def accept_handshake_init(
    init_msg: HandshakeInit,
    server_identity: IdentityKeyPair,
    session_id: int,
    assigned_ip: str,
    server_vpn_ip: str,
    subnet_prefix: int,
    allowed_clients: set[bytes] | None = None,
    max_skew: int = MAX_CLOCK_SKEW_SECONDS,
) -> tuple[HandshakeResp, SessionKeys]:
    """Verify client's init, generate server ephemeral key, and derive session keys."""
    now = int(time.time())
    if abs(now - init_msg.timestamp) > max_skew:
        raise HandshakeError("Handshake timestamp outside allowed clock skew.")

    if allowed_clients is not None and init_msg.client_identity_pub not in allowed_clients:
        raise AuthenticationError("Client identity key is not in server allowlist.")

    IdentityKeyPair.verify(
        init_msg.client_identity_pub,
        init_msg.signature,
        init_msg.transcript(),
    )

    server_ephemeral = EphemeralKeyPair.generate()
    shared = server_ephemeral.exchange(init_msg.client_ephemeral_pub)
    keys = derive_session_keys(
        shared,
        init_msg.client_ephemeral_pub,
        server_ephemeral.public_bytes(),
        session_id,
    )

    transcript = HandshakeResp.build_transcript(
        session_id=session_id,
        client_ephemeral_pub=init_msg.client_ephemeral_pub,
        server_ephemeral_pub=server_ephemeral.public_bytes(),
        assigned_ip=assigned_ip,
        server_vpn_ip=server_vpn_ip,
        subnet_prefix=subnet_prefix,
        init_nonce=init_msg.nonce,
    )
    sig = server_identity.sign(transcript)

    resp = HandshakeResp(
        server_ephemeral_pub=server_ephemeral.public_bytes(),
        assigned_ip=assigned_ip,
        server_vpn_ip=server_vpn_ip,
        subnet_prefix=subnet_prefix,
        signature=sig,
    )
    return resp, keys


def finalize_handshake_resp(
    resp: HandshakeResp,
    session_id: int,
    client_ephemeral: EphemeralKeyPair,
    init_nonce: bytes,
    expected_server_pub: bytes,
) -> SessionKeys:
    """Verify server's response signature and derive matching session keys."""
    if len(expected_server_pub) != KEY_SIZE:
        raise HandshakeError("Invalid expected server public key.")

    transcript = HandshakeResp.build_transcript(
        session_id=session_id,
        client_ephemeral_pub=client_ephemeral.public_bytes(),
        server_ephemeral_pub=resp.server_ephemeral_pub,
        assigned_ip=resp.assigned_ip,
        server_vpn_ip=resp.server_vpn_ip,
        subnet_prefix=resp.subnet_prefix,
        init_nonce=init_nonce,
    )
    IdentityKeyPair.verify(expected_server_pub, resp.signature, transcript)

    shared = client_ephemeral.exchange(resp.server_ephemeral_pub)
    return derive_session_keys(
        shared,
        client_ephemeral.public_bytes(),
        resp.server_ephemeral_pub,
        session_id,
    )
