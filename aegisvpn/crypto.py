"""Cryptographic primitives and anti-replay protection for AegisVPN.

Security building blocks used here (same modern suite as WireGuard):
  - Ed25519: Digital signatures to prove server/client identity.
  - X25519:  Ephemeral Elliptic-Curve Diffie-Hellman for forward secrecy.
  - HKDF-SHA256: Key derivation splitting one shared secret into separate
    Client->Server and Server->Client keys.
  - ChaCha20-Poly1305: Authenticated encryption (confidentiality + tamper check).
  - Sliding Replay Window: Blocks attackers from re-sending captured packets.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 32
NONCE_SIZE = 12
DEFAULT_REPLAY_WINDOW = 64
HKDF_INFO = b"aegisvpn-v1-session-keys"


class CryptoError(Exception):
    """Base error for authentication, decryption, or replay-check failures."""


class ReplayError(CryptoError):
    """Raised when a packet sequence number is duplicated or too old."""


class AuthenticationError(CryptoError):
    """Raised when a signature or AEAD authentication tag is invalid."""


def _seq_to_nonce(seq_num: int) -> bytes:
    """Convert an unsigned 64-bit sequence number into a 12-byte AEAD nonce."""
    if seq_num < 0 or seq_num >= (1 << 64):
        raise CryptoError(f"Sequence number out of 64-bit range: {seq_num}")
    return struct.pack("!4xQ", seq_num)


class IdentityKeyPair:
    """Long-term Ed25519 identity keypair for authenticating peers."""

    def __init__(self, private_key: ed25519.Ed25519PrivateKey) -> None:
        self._private_key = private_key
        self._public_key = private_key.public_key()

    @classmethod
    def generate(cls) -> IdentityKeyPair:
        """Create a fresh random Ed25519 identity keypair."""
        return cls(ed25519.Ed25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> IdentityKeyPair:
        """Load an identity keypair from 32 raw private-key bytes."""
        if len(raw) != KEY_SIZE:
            raise CryptoError(f"Expected {KEY_SIZE}-byte private key, got {len(raw)}.")
        return cls(ed25519.Ed25519PrivateKey.from_private_bytes(raw))

    def private_bytes(self) -> bytes:
        """Return the raw 32-byte Ed25519 private key."""
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def public_bytes(self) -> bytes:
        """Return the raw 32-byte Ed25519 public key."""
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign(self, message: bytes) -> bytes:
        """Sign bytes using this identity private key (64-byte signature)."""
        return self._private_key.sign(message)

    @staticmethod
    def verify(public_bytes: bytes, signature: bytes, message: bytes) -> None:
        """Verify a peer's 64-byte Ed25519 signature, or raise AuthenticationError."""
        if len(public_bytes) != KEY_SIZE:
            raise AuthenticationError("Invalid peer public key length.")
        try:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(public_bytes)
            pub.verify(signature, message)
        except (ValueError, InvalidSignature) as exc:
            raise AuthenticationError("Ed25519 signature verification failed.") from exc


class EphemeralKeyPair:
    """Short-lived X25519 keypair generated fresh per VPN session."""

    def __init__(self, private_key: x25519.X25519PrivateKey) -> None:
        self._private_key = private_key
        self._public_key = private_key.public_key()

    @classmethod
    def generate(cls) -> EphemeralKeyPair:
        """Create a fresh random X25519 ephemeral keypair."""
        return cls(x25519.X25519PrivateKey.generate())

    def public_bytes(self) -> bytes:
        """Return the raw 32-byte X25519 public key."""
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def exchange(self, peer_public_bytes: bytes) -> bytes:
        """Compute the 32-byte X25519 shared secret with a peer's public key."""
        if len(peer_public_bytes) != KEY_SIZE:
            raise CryptoError("Invalid peer X25519 public key length.")
        try:
            peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_public_bytes)
            shared = self._private_key.exchange(peer_pub)
        except ValueError as exc:
            raise CryptoError("X25519 key exchange failed.") from exc

        # Reject the all-zero low-order point result as required by RFC 7748.
        if shared == b"\x00" * KEY_SIZE:
            raise CryptoError("Rejected weak all-zero X25519 shared secret.")
        return shared


@dataclass(frozen=True, slots=True)
class SessionKeys:
    """Directional 32-byte AEAD keys derived from a single handshake."""

    client_to_server: bytes
    server_to_client: bytes


def derive_session_keys(
    shared_secret: bytes,
    client_ephemeral_pub: bytes,
    server_ephemeral_pub: bytes,
    session_id: int,
) -> SessionKeys:
    """Derive independent send/receive keys using HKDF-SHA256."""
    salt = client_ephemeral_pub + server_ephemeral_pub + struct.pack("!I", session_id)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE * 2,
        salt=salt,
        info=HKDF_INFO,
    )
    key_material = hkdf.derive(shared_secret)
    return SessionKeys(
        client_to_server=key_material[:KEY_SIZE],
        server_to_client=key_material[KEY_SIZE:],
    )


class ReplayWindow:
    """Sliding bitmap window that rejects duplicate or stale sequence numbers.

    Allows legitimate UDP packets that arrive slightly out of order (within
    `window_size` packets behind the highest seen sequence number), while
    blocking replayed copies of already-received packets.
    """

    def __init__(self, window_size: int = DEFAULT_REPLAY_WINDOW) -> None:
        if window_size < 1:
            raise ValueError("window_size must be at least 1.")
        self.window_size = window_size
        self._max_seq = -1
        self._bitmap = 0

    def is_valid(self, seq_num: int) -> bool:
        """Return True if seq_num has not been seen and is inside the window."""
        if seq_num < 0:
            return False
        if self._max_seq == -1:
            return True
        if seq_num > self._max_seq:
            return True

        diff = self._max_seq - seq_num
        if diff >= self.window_size:
            return False
        return (self._bitmap & (1 << diff)) == 0

    def record(self, seq_num: int) -> None:
        """Mark seq_num as received (call ONLY after AEAD decryption succeeds)."""
        if not self.is_valid(seq_num):
            raise ReplayError(f"Rejected replayed or stale packet seq={seq_num}.")

        if self._max_seq == -1:
            self._max_seq = seq_num
            self._bitmap = 1
            return

        if seq_num > self._max_seq:
            shift = seq_num - self._max_seq
            if shift >= self.window_size:
                self._bitmap = 1
            else:
                mask = (1 << self.window_size) - 1
                self._bitmap = ((self._bitmap << shift) | 1) & mask
            self._max_seq = seq_num
        else:
            diff = self._max_seq - seq_num
            self._bitmap |= 1 << diff


class TunnelCipher:
    """Per-session ChaCha20-Poly1305 packet encryptor/decryptor with anti-replay."""

    def __init__(
        self,
        send_key: bytes,
        recv_key: bytes,
        window_size: int = DEFAULT_REPLAY_WINDOW,
    ) -> None:
        if len(send_key) != KEY_SIZE or len(recv_key) != KEY_SIZE:
            raise CryptoError(f"Session keys must be {KEY_SIZE} bytes each.")
        self._send_aead = ChaCha20Poly1305(send_key)
        self._recv_aead = ChaCha20Poly1305(recv_key)
        self._send_seq = 0
        self._replay = ReplayWindow(window_size=window_size)
        self.replay_blocks = 0

    def next_seq(self) -> int:
        """Allocate and return the next strictly increasing outbound sequence number."""
        self._send_seq += 1
        return self._send_seq

    def encrypt(self, seq_num: int, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypt plaintext and authenticate both plaintext and AAD header bytes."""
        nonce = _seq_to_nonce(seq_num)
        return self._send_aead.encrypt(nonce, plaintext, aad)

    def decrypt(self, seq_num: int, ciphertext: bytes, aad: bytes = b"") -> bytes:
        """Verify replay window, decrypt, authenticate tag + AAD, then record seq."""
        if not self._replay.is_valid(seq_num):
            self.replay_blocks += 1
            raise ReplayError(f"Blocked replayed/stale packet seq={seq_num}.")

        nonce = _seq_to_nonce(seq_num)
        try:
            plaintext = self._recv_aead.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise AuthenticationError("Packet tampered or wrong decryption key.") from exc

        # Update the replay window only after the Poly1305 tag passes!
        self._replay.record(seq_num)
        return plaintext
