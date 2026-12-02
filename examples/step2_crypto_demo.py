"""Step 2 interactive demo: encrypted packet + tampered packet + replay attack."""

from aegisvpn.crypto import (
    AuthenticationError,
    EphemeralKeyPair,
    IdentityKeyPair,
    ReplayError,
    TunnelCipher,
    derive_session_keys,
)
from aegisvpn.packet import IPProtocol, build_ipv4_packet, parse_ipv4
from aegisvpn.protocol import MessageType, PacketHeader, VPNFrame


def main() -> None:
    # 1. Server proves who it is with its Ed25519 identity key
    server_identity = IdentityKeyPair.generate()

    # 2. Both sides generate temporary X25519 keys for this session only
    client_eph = EphemeralKeyPair.generate()
    server_eph = EphemeralKeyPair.generate()

    session_id = 1001
    # Server signs both ephemeral keys so a hacker cannot swap them
    transcript = client_eph.public_bytes() + server_eph.public_bytes()
    sig = server_identity.sign(transcript)
    IdentityKeyPair.verify(server_identity.public_bytes(), sig, transcript)
    print("1. Identity verified & X25519 ephemeral shared secret computed!")

    # 3. Derive separate keys for Client->Server and Server->Client
    c_keys = derive_session_keys(
        client_eph.exchange(server_eph.public_bytes()),
        client_eph.public_bytes(),
        server_eph.public_bytes(),
        session_id,
    )
    s_keys = derive_session_keys(
        server_eph.exchange(client_eph.public_bytes()),
        client_eph.public_bytes(),
        server_eph.public_bytes(),
        session_id,
    )

    client_cipher = TunnelCipher(send_key=c_keys.client_to_server, recv_key=c_keys.server_to_client)
    server_cipher = TunnelCipher(send_key=s_keys.server_to_client, recv_key=s_keys.client_to_server)

    # 4. Encrypt a real IPv4 packet
    raw_ip = build_ipv4_packet("10.8.0.2", "1.1.1.1", IPProtocol.UDP, b"Secret DNS query")
    seq = client_cipher.next_seq()
    header_bytes = PacketHeader(MessageType.DATA, session_id, seq).pack()
    ciphertext = client_cipher.encrypt(seq, raw_ip, aad=header_bytes)
    wire = header_bytes + ciphertext

    print(f"2. Plain IP packet ({len(raw_ip)} B) -> Encrypted wire frame ({len(wire)} B)")
    print(f"   Ciphertext hex: {ciphertext.hex(' ')[:59]}...")

    # 5. Server unpacks and decrypts
    frame = VPNFrame.from_bytes(wire)
    decrypted_ip = server_cipher.decrypt(
        frame.header.seq_num, frame.payload, aad=frame.header.pack()
    )
    pkt = parse_ipv4(decrypted_ip)
    print(f"3. Server decrypted: {pkt.src_ip} -> {pkt.dst_ip} | data={pkt.payload!r}")

    # 6. Simulate a hacker replaying the exact same captured packet
    try:
        server_cipher.decrypt(frame.header.seq_num, frame.payload, aad=frame.header.pack())
    except ReplayError as err:
        print(f"4. Replay attack test: BLOCKED ({err})")

    # 7. Simulate a hacker flipping 1 byte of the encrypted payload
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0xFF
    try:
        server_cipher.decrypt(seq + 1, bytes(tampered), aad=PacketHeader(MessageType.DATA, session_id, seq + 1).pack())
    except AuthenticationError as err:
        print(f"5. Tampered packet test: BLOCKED ({err})")


if __name__ == "__main__":
    main()
