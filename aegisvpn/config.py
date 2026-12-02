"""Key file persistence and formatting helpers for AegisVPN."""

from __future__ import annotations

from pathlib import Path

from aegisvpn.crypto import KEY_SIZE, CryptoError, IdentityKeyPair

DEFAULT_KEYS_DIR = Path("keys")


def generate_key_bundle(keys_dir: str | Path = DEFAULT_KEYS_DIR) -> dict[str, Path]:
    """Generate and save server and client Ed25519 keypairs as hex files."""
    target = Path(keys_dir)
    target.mkdir(parents=True, exist_ok=True)

    server_id = IdentityKeyPair.generate()
    client_id = IdentityKeyPair.generate()

    paths = {
        "server_priv": target / "server.key",
        "server_pub": target / "server.pub",
        "client_priv": target / "client.key",
        "client_pub": target / "client.pub",
    }
    paths["server_priv"].write_text(server_id.private_bytes().hex() + "\n", encoding="utf-8")
    paths["server_pub"].write_text(server_id.public_bytes().hex() + "\n", encoding="utf-8")
    paths["client_priv"].write_text(client_id.private_bytes().hex() + "\n", encoding="utf-8")
    paths["client_pub"].write_text(client_id.public_bytes().hex() + "\n", encoding="utf-8")
    return paths


def load_private_key(path: str | Path) -> IdentityKeyPair:
    """Load an Ed25519 private key from a hex-encoded .key file."""
    raw_hex = Path(path).read_text(encoding="utf-8").strip()
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise CryptoError(f"Invalid hex in private key file {path}.") from exc
    return IdentityKeyPair.from_private_bytes(raw)


def load_public_key(path_or_hex: str | Path) -> bytes:
    """Load a 32-byte Ed25519 public key from a .pub file or raw hex string."""
    candidate = Path(path_or_hex)
    text = candidate.read_text(encoding="utf-8").strip() if candidate.is_file() else str(path_or_hex).strip()
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise CryptoError(f"Invalid hex public key: {path_or_hex}") from exc
    if len(raw) != KEY_SIZE:
        raise CryptoError(f"Expected {KEY_SIZE}-byte public key, got {len(raw)} bytes.")
    return raw


def format_bytes(num_bytes: int) -> str:
    """Format byte counts into human-readable units."""
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            return f"{int(value)} B" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"
