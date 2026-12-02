# AegisVPN

A custom **Layer-3 Encrypted VPN** built from scratch in Python using modern cryptography (`X25519`, `Ed25519`, `HKDF-SHA256`, `ChaCha20-Poly1305`), a custom binary UDP wire protocol, sliding-window anti-replay protection, a **Windows Wintun (`ctypes`) virtual network adapter**, and a **zero-admin SOCKS5 app-proxy tunnel**.

---

## Architecture

```mermaid
flowchart LR
    Apps["OS Apps / Browser"] -->|"Layer-3 IPv4 (Wintun TUN)"| Client
    Apps -->|"SOCKS5 127.0.0.1:1080"| Client
    Client["AegisVPN Client (X25519 + ChaCha20-Poly1305)"] -->|"16B Header + AEAD Ciphertext over UDP"| Server["AegisVPN Server (Virtual IP Router + Relay)"]
    Server -->|"Virtual LAN (10.8.0.x)"| Peer["Other VPN Clients"]
    Server -->|"Outbound TCP / Wintun"| Net["Target Network / Internet"]
```

---

## Security & Protocol Design

| Layer | Implementation | Purpose |
| :--- | :--- | :--- |
| **Wire Protocol** | Custom 16-byte binary header (`!2sBBIQ`) | Magic bytes (`AG`), version, message type, 32-bit `session_id`, 64-bit `seq_num` |
| **Authentication** | `Ed25519` digital signatures + timestamp + nonce | Prevents MITM impersonation and handshake replay |
| **Key Exchange** | Ephemeral `X25519` + `HKDF-SHA256` | Provides **Forward Secrecy** and splits directional `C->S` / `S->C` keys |
| **Packet Encryption** | `ChaCha20-Poly1305` AEAD (16B header as AAD) | Encrypts payload and detects 1-bit tampering in either header or data |
| **Replay Defense** | 64-packet sliding bitmap (`ReplayWindow`) | Blocks duplicate/stale packets while allowing UDP reordering; updated only after AEAD verification |
| **IP Routing & Safety** | Custom RFC 1071 IPv4 parser + source-IP check | Blocks virtual IP spoofing (`src_ip != session.virtual_ip`) and supports seamless client roaming |

---

## Quickstart

### 1. Generate Ed25519 Keys
```powershell
python -m aegisvpn keygen
```

### 2. Start the VPN Server
```powershell
python -m aegisvpn server --port 51820
```

### 3. Connect a Client

**Option A — Zero-Admin SOCKS5 Tunnel (works without Administrator rights):**
```powershell
python -m aegisvpn connect --server 127.0.0.1:51820 --mode socks5 --socks-port 1080
```
Point any browser or `curl` at `127.0.0.1:1080`:
```powershell
curl.exe --socks5 127.0.0.1:1080 https://example.com
```

**Option B — Real Windows Layer-3 Virtual Network Card (`Wintun`):**
Download `wintun.dll` from [wintun.net](https://www.wintun.net) into `drivers/wintun.dll`, open PowerShell as **Administrator**, and run:
```powershell
python -m aegisvpn connect --server 127.0.0.1:51820 --mode tun
```

**Option C — Simulated Encrypted ICMP Ping Loop:**
```powershell
python -m aegisvpn connect --server 127.0.0.1:51820 --mode sim --inspect
```

---

## Tests & Benchmarks

Run the full unit & integration test suite (21 tests across protocol, crypto, UDP tunnel, TUN bridge, SOCKS5 relay, and CLI):
```powershell
python -m unittest discover -s tests -v
```

Run the built-in performance benchmark:
```powershell
python -m aegisvpn bench
```

Measured locally on Python 3.14 (Windows):
- **ChaCha20-Poly1305 Encrypt + Decrypt (`5000 x 1200 B`):** `210.97 MB/s` (`184,351 pkts/sec`)
- **Live Localhost Encrypted UDP Tunnel (`100` ICMP round-trips):** `0.166 ms` avg RTT

---

## Project Structure

```text
aegisvpn/
  protocol.py   # Custom 16-byte binary wire frame & message types
  packet.py     # Layer-3 IPv4 & ICMP packet parser/builder + RFC 1071 checksum
  crypto.py     # Ed25519, X25519, HKDF-SHA256, ChaCha20-Poly1305, ReplayWindow
  handshake.py  # Mutually-authenticated 2-message handshake with clock-skew check
  session.py    # Virtual IP pool allocator, roaming support, and session table
  server.py     # Async UDP VPN server with anti-spoofing & virtual LAN routing
  client.py     # Async UDP VPN client with keepalive RTT measurement
  wintun.py     # Direct ctypes wrapper for Windows Wintun Layer-3 TUN driver
  socks5.py     # RFC 1928 SOCKS5 proxy & multiplexed encrypted TCP stream relay
  config.py     # Key generation/loading and formatting helpers
  cli.py        # CLI commands and live Rich terminal dashboard
tests/          # Step-by-step unit & integration tests (test_step1..5.py)
examples/       # Interactive step-by-step learning demos
```

---

## Resume Bullet Ideas

- **Built a custom Layer-3 encrypted VPN from scratch in Python**, designing a 16-byte binary UDP protocol, RFC 1071 IPv4/ICMP packet parser, and virtual IP routing engine with anti-spoofing and client roaming support.
- **Implemented a forward-secret cryptographic engine** using ephemeral `X25519`, `Ed25519` handshake signatures, `HKDF-SHA256`, `ChaCha20-Poly1305` AEAD, and a 64-packet sliding-bitmap anti-replay window (**210+ MB/s** AEAD throughput).
- **Integrated real OS and application traffic adapters**, building a direct `ctypes` wrapper for the Windows **Wintun** TUN driver alongside an async **RFC 1928 SOCKS5** multiplexed proxy mode with a live `Rich` terminal dashboard.
