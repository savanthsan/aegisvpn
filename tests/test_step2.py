"""Unit tests for Step 2: Cryptography, AEAD tamper checks, and anti-replay."""

import unittest

from aegisvpn.crypto import (
    AuthenticationError,
    EphemeralKeyPair,
    IdentityKeyPair,
    ReplayError,
    ReplayWindow,
    TunnelCipher,
    derive_session_keys,
)
from aegisvpn.protocol import MessageType, PacketHeader


class TestIdentityAndKeyExchange(unittest.TestCase):
    def test_ed25519_sign_and_verify(self) -> None:
        id_key = IdentityKeyPair.generate()
        msg = b"handshake-transcript"
        sig = id_key.sign(msg)

        IdentityKeyPair.verify(id_key.public_bytes(), sig, msg)

        with self.assertRaises(AuthenticationError):
            IdentityKeyPair.verify(id_key.public_bytes(), sig, b"tampered")

    def test_x25519_and_hkdf_match_on_both_sides(self) -> None:
        client_eph = EphemeralKeyPair.generate()
        server_eph = EphemeralKeyPair.generate()

        client_secret = client_eph.exchange(server_eph.public_bytes())
        server_secret = server_eph.exchange(client_eph.public_bytes())
        self.assertEqual(client_secret, server_secret)

        c_keys = derive_session_keys(
            client_secret, client_eph.public_bytes(), server_eph.public_bytes(), 77
        )
        s_keys = derive_session_keys(
            server_secret, client_eph.public_bytes(), server_eph.public_bytes(), 77
        )
        self.assertEqual(c_keys, s_keys)
        self.assertNotEqual(c_keys.client_to_server, c_keys.server_to_client)


class TestReplayWindowAndCipher(unittest.TestCase):
    def _make_cipher_pair(self) -> tuple[TunnelCipher, TunnelCipher]:
        c_eph = EphemeralKeyPair.generate()
        s_eph = EphemeralKeyPair.generate()
        keys = derive_session_keys(
            c_eph.exchange(s_eph.public_bytes()),
            c_eph.public_bytes(),
            s_eph.public_bytes(),
            session_id=1,
        )
        client = TunnelCipher(send_key=keys.client_to_server, recv_key=keys.server_to_client)
        server = TunnelCipher(send_key=keys.server_to_client, recv_key=keys.client_to_server)
        return client, server

    def test_encrypt_decrypt_and_aad_protection(self) -> None:
        client, server = self._make_cipher_pair()
        seq = client.next_seq()
        header = PacketHeader(MessageType.DATA, session_id=1, seq_num=seq).pack()

        ct = client.encrypt(seq, b"secret-ip-packet", aad=header)
        pt = server.decrypt(seq, ct, aad=header)
        self.assertEqual(pt, b"secret-ip-packet")

        # Flip 1 bit in a fresh packet's header (AAD) -> must fail authentication
        seq2 = client.next_seq()
        header2 = PacketHeader(MessageType.DATA, session_id=1, seq_num=seq2).pack()
        ct2 = client.encrypt(seq2, b"second-packet", aad=header2)
        bad_header = bytearray(header2)
        bad_header[4] ^= 0x01
        with self.assertRaises(AuthenticationError):
            server.decrypt(seq2, ct2, aad=bytes(bad_header))

    def test_blocks_replay_and_allows_out_of_order(self) -> None:
        client, server = self._make_cipher_pair()
        packets = []
        for i in range(1, 5):
            seq = client.next_seq()
            hdr = PacketHeader(MessageType.DATA, session_id=1, seq_num=seq).pack()
            packets.append((seq, hdr, client.encrypt(seq, f"pkt-{i}".encode(), aad=hdr)))

        # Deliver packet #3 before #2 (simulates normal UDP reordering)
        self.assertEqual(server.decrypt(*packets[2][0:1], packets[2][2], aad=packets[2][1]), b"pkt-3")
        self.assertEqual(server.decrypt(*packets[1][0:1], packets[1][2], aad=packets[1][1]), b"pkt-2")

        # Replay packet #3 -> must be blocked!
        with self.assertRaises(ReplayError):
            server.decrypt(packets[2][0], packets[2][2], aad=packets[2][1])
        self.assertEqual(server.replay_blocks, 1)

    def test_forged_high_seq_does_not_poison_window(self) -> None:
        client, server = self._make_cipher_pair()
        # Attacker sends fake packet with huge seq_num=999999
        fake_hdr = PacketHeader(MessageType.DATA, session_id=1, seq_num=999_999).pack()
        with self.assertRaises(AuthenticationError):
            server.decrypt(999_999, b"garbage-ciphertext-123456", aad=fake_hdr)

        # Legitimate packet #1 must STILL work!
        seq = client.next_seq()
        hdr = PacketHeader(MessageType.DATA, session_id=1, seq_num=seq).pack()
        ct = client.encrypt(seq, b"legit", aad=hdr)
        self.assertEqual(server.decrypt(seq, ct, aad=hdr), b"legit")

    def test_replay_window_stale_boundary(self) -> None:
        win = ReplayWindow(window_size=64)
        win.record(100)
        self.assertTrue(win.is_valid(37))   # diff = 63 (inside 64-packet window)
        self.assertFalse(win.is_valid(36))  # diff = 64 (too old)


if __name__ == "__main__":
    unittest.main()
