"""Windows Layer-3 Virtual Network Adapter (Wintun) wrapper via ctypes.

Wintun (https://www.wintun.net) is the high-performance Windows TUN driver
created for WireGuard. Unlike user-space proxies, Wintun creates a real
virtual network card in Windows so all OS traffic (browsers, ping, games, CLI
tools) flows through AegisVPN at Layer 3.

Using Wintun requires:
  1. Administrator privileges (to create a network interface and set its IP).
  2. `wintun.dll` placed in `drivers/wintun.dll`, the project root, or PATH.
"""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.wintypes as wintypes
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Protocol


class WintunError(RuntimeError):
    """Raised when Wintun cannot be loaded, opened, or configured."""


class TunDevice(Protocol):
    """Minimal Layer-3 TUN interface contract used by AegisVPN."""

    def read_packet(self, timeout_ms: int = 250) -> bytes | None: ...
    def write_packet(self, raw_ip: bytes) -> None: ...
    def close(self) -> None: ...


def is_admin() -> bool:
    """Return True if the current Windows process has Administrator rights."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def find_wintun_dll(explicit_path: str | Path | None = None) -> Path | None:
    """Locate wintun.dll in explicit path, local project folders, or PATH."""
    candidates: list[Path] = []
    if explicit_path is not None:
        candidates.append(Path(explicit_path))

    repo_root = Path(__file__).resolve().parent.parent
    candidates.extend(
        [
            repo_root / "drivers" / "wintun.dll",
            repo_root / "wintun.dll",
            Path(__file__).resolve().parent / "wintun.dll",
        ]
    )
    for path in candidates:
        if path.is_file():
            return path

    found = shutil.which("wintun.dll")
    return Path(found) if found else None


class WintunAdapter:
    """Direct ctypes binding to the official Wintun Windows Layer-3 driver."""

    RING_CAPACITY = 0x400000  # 4 MiB ring buffer (power of 2)

    def __init__(
        self,
        name: str = "AegisVPN",
        tunnel_type: str = "AegisVPN",
        dll_path: str | Path | None = None,
    ) -> None:
        if sys.platform != "win32":
            raise WintunError("WintunAdapter is only supported on Windows.")
        if not is_admin():
            raise WintunError(
                "Administrator rights are required to create a Windows TUN adapter. "
                "Run PowerShell as Administrator, or use '--mode socks5' without Admin."
            )

        resolved = find_wintun_dll(dll_path)
        if resolved is None:
            raise WintunError(
                "Could not find 'wintun.dll'. Download the official signed driver from "
                "https://www.wintun.net and place amd64/wintun.dll at 'drivers/wintun.dll'."
            )

        self.name = name
        self._dll = ctypes.WinDLL(str(resolved))
        self._kernel32 = ctypes.windll.kernel32
        self._bind_functions()

        self._adapter = self._dll.WintunCreateAdapter(name, tunnel_type, None)
        if not self._adapter:
            raise WintunError("WintunCreateAdapter failed (check Administrator rights).")

        self._session = self._dll.WintunStartSession(self._adapter, self.RING_CAPACITY)
        if not self._session:
            self._dll.WintunCloseAdapter(self._adapter)
            self._adapter = None
            raise WintunError("WintunStartSession failed.")

        self._read_event = self._dll.WintunGetReadWaitEvent(self._session)
        self._closed = False

    def _bind_functions(self) -> None:
        d = self._dll
        d.WintunCreateAdapter.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
        d.WintunCreateAdapter.restype = ctypes.c_void_p

        d.WintunCloseAdapter.argtypes = [ctypes.c_void_p]
        d.WintunCloseAdapter.restype = None

        d.WintunStartSession.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        d.WintunStartSession.restype = ctypes.c_void_p

        d.WintunEndSession.argtypes = [ctypes.c_void_p]
        d.WintunEndSession.restype = None

        d.WintunGetReadWaitEvent.argtypes = [ctypes.c_void_p]
        d.WintunGetReadWaitEvent.restype = wintypes.HANDLE

        d.WintunReceivePacket.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        d.WintunReceivePacket.restype = ctypes.POINTER(ctypes.c_ubyte)

        d.WintunReleaseReceivePacket.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte)]
        d.WintunReleaseReceivePacket.restype = None

        d.WintunAllocateSendPacket.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        d.WintunAllocateSendPacket.restype = ctypes.POINTER(ctypes.c_ubyte)

        d.WintunSendPacket.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte)]
        d.WintunSendPacket.restype = None

    def configure_ip(self, ip_address: str, subnet_mask: str = "255.255.255.0", mtu: int = 1400) -> None:
        """Assign an IPv4 address and MTU to this virtual adapter via netsh."""
        subprocess.run(
            [
                "netsh",
                "interface",
                "ipv4",
                "set",
                "address",
                f"name={self.name}",
                "source=static",
                f"addr={ip_address}",
                f"mask={subnet_mask}",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [
                "netsh",
                "interface",
                "ipv4",
                "set",
                "subinterface",
                self.name,
                f"mtu={mtu}",
                "store=active",
            ],
            check=True,
            capture_output=True,
            text=True,
        )

    def read_packet(self, timeout_ms: int = 250) -> bytes | None:
        """Read a single Layer-3 IP packet from Windows, or None on timeout."""
        if self._closed or not self._session:
            return None
        pkt_size = wintypes.DWORD(0)
        ptr = self._dll.WintunReceivePacket(self._session, ctypes.byref(pkt_size))
        if ptr:
            try:
                return ctypes.string_at(ptr, pkt_size.value)
            finally:
                self._dll.WintunReleaseReceivePacket(self._session, ptr)

        # Ring empty: wait briefly for Windows to signal a new outbound packet.
        self._kernel32.WaitForSingleObject(self._read_event, timeout_ms)
        if self._closed or not self._session:
            return None
        ptr = self._dll.WintunReceivePacket(self._session, ctypes.byref(pkt_size))
        if not ptr:
            return None
        try:
            return ctypes.string_at(ptr, pkt_size.value)
        finally:
            self._dll.WintunReleaseReceivePacket(self._session, ptr)

    def write_packet(self, raw_ip: bytes) -> None:
        """Inject a decrypted Layer-3 IP packet into Windows."""
        if self._closed or not self._session or not raw_ip:
            return
        size = len(raw_ip)
        ptr = self._dll.WintunAllocateSendPacket(self._session, size)
        if not ptr:
            raise WintunError("WintunAllocateSendPacket failed (send ring full).")
        ctypes.memmove(ptr, raw_ip, size)
        self._dll.WintunSendPacket(self._session, ptr)

    def close(self) -> None:
        """Tear down the Wintun session and remove the virtual network adapter."""
        if self._closed:
            return
        self._closed = True
        if getattr(self, "_session", None):
            self._dll.WintunEndSession(self._session)
            self._session = None
        if getattr(self, "_adapter", None):
            self._dll.WintunCloseAdapter(self._adapter)
            self._adapter = None


class AsyncTunBridge:
    """Bridges a blocking TunDevice reader thread with an asyncio VPN tunnel."""

    def __init__(
        self,
        tun: TunDevice,
        on_outbound_ip: Callable[[bytes], None],
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        self.tun = tun
        self.on_outbound_ip = on_outbound_ip
        self.loop = loop or asyncio.get_running_loop()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start reading packets from the TUN device on a background thread."""
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._read_loop, daemon=True, name="aegis-tun")
        self._thread.start()

    def _read_loop(self) -> None:
        while not self._stop_event.is_set():
            pkt = self.tun.read_packet(timeout_ms=100)
            if pkt:
                self.loop.call_soon_threadsafe(self.on_outbound_ip, pkt)

    def inject_inbound(self, raw_ip: bytes) -> None:
        """Write an incoming decrypted IP packet into the TUN adapter."""
        self.tun.write_packet(raw_ip)

    def stop(self) -> None:
        """Stop the reader thread and close the TUN device."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        self.tun.close()
