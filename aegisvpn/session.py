"""Virtual IP pool and multi-client session state for AegisVPN."""

from __future__ import annotations

import ipaddress
import secrets
import time
from dataclasses import dataclass, field

from aegisvpn.crypto import TunnelCipher

PeerAddr = tuple[str, int]


class IPPoolExhaustedError(RuntimeError):
    """Raised when no free virtual IP addresses remain in the VPN subnet."""


class IPPool:
    """Allocates and recycles virtual IPv4 addresses inside a CIDR subnet."""

    def __init__(self, cidr: str = "10.8.0.0/24") -> None:
        self.network = ipaddress.IPv4Network(cidr, strict=False)
        hosts = list(self.network.hosts())
        if len(hosts) < 2:
            raise ValueError(f"Subnet {cidr} is too small for a VPN server and client.")
        self.server_ip = str(hosts[0])
        self._available = [str(ip) for ip in hosts[1:]]
        self._in_use: set[str] = set()

    @property
    def prefixlen(self) -> int:
        return self.network.prefixlen

    def allocate(self) -> str:
        """Reserve and return the next available client virtual IP."""
        if not self._available:
            raise IPPoolExhaustedError("No free virtual IPs left in VPN pool.")
        ip = self._available.pop(0)
        self._in_use.add(ip)
        return ip

    def release(self, ip: str) -> None:
        """Return a client virtual IP back to the pool."""
        if ip in self._in_use:
            self._in_use.remove(ip)
            self._available.append(ip)


@dataclass(slots=True)
class Session:
    """Active encrypted VPN tunnel session for one connected client."""

    session_id: int
    virtual_ip: str
    peer_addr: PeerAddr
    client_identity_pub: bytes
    cipher: TunnelCipher
    created_at: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets_sent: int = 0
    packets_recv: int = 0

    def touch(self, peer_addr: PeerAddr) -> None:
        """Update last-seen time and allow seamless client IP/port roaming."""
        self.last_seen = time.monotonic()
        self.peer_addr = peer_addr


class SessionManager:
    """Tracks active VPN sessions by session_id and by virtual IP."""

    def __init__(self, subnet: str = "10.8.0.0/24", session_timeout: float = 120.0) -> None:
        self.ip_pool = IPPool(subnet)
        self.session_timeout = session_timeout
        self._by_id: dict[int, Session] = {}
        self._by_vip: dict[str, Session] = {}

    @property
    def server_vpn_ip(self) -> str:
        return self.ip_pool.server_ip

    @property
    def subnet_prefix(self) -> int:
        return self.ip_pool.prefixlen

    def allocate_session_id(self) -> int:
        """Generate a unique non-zero 32-bit session ID."""
        while True:
            sid = secrets.randbelow(0xFFFFFFFF - 1) + 1
            if sid not in self._by_id:
                return sid

    def create_session(
        self,
        session_id: int,
        virtual_ip: str,
        peer_addr: PeerAddr,
        client_identity_pub: bytes,
        cipher: TunnelCipher,
    ) -> Session:
        session = Session(
            session_id=session_id,
            virtual_ip=virtual_ip,
            peer_addr=peer_addr,
            client_identity_pub=client_identity_pub,
            cipher=cipher,
        )
        self._by_id[session_id] = session
        self._by_vip[virtual_ip] = session
        return session

    def get_by_id(self, session_id: int) -> Session | None:
        return self._by_id.get(session_id)

    def get_by_vip(self, virtual_ip: str) -> Session | None:
        return self._by_vip.get(virtual_ip)

    def remove(self, session_id: int) -> Session | None:
        session = self._by_id.pop(session_id, None)
        if session is not None:
            self._by_vip.pop(session.virtual_ip, None)
            self.ip_pool.release(session.virtual_ip)
        return session

    def expire_stale(self) -> list[Session]:
        """Remove sessions that have been silent longer than session_timeout."""
        now = time.monotonic()
        expired_ids = [
            sid
            for sid, sess in self._by_id.items()
            if (now - sess.last_seen) > self.session_timeout
        ]
        removed = []
        for sid in expired_ids:
            sess = self.remove(sid)
            if sess is not None:
                removed.append(sess)
        return removed

    def active_sessions(self) -> list[Session]:
        return list(self._by_id.values())
