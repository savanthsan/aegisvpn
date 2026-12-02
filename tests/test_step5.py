"""Unit tests for Step 5: Key persistence, CLI parsing, and benchmark runner."""

import asyncio
import tempfile
import unittest
from pathlib import Path

from aegisvpn.cli import build_parser, main, run_benchmark
from aegisvpn.config import format_bytes, generate_key_bundle, load_private_key, load_public_key


class TestStep5CLIAndConfig(unittest.TestCase):
    def test_generate_and_reload_key_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = generate_key_bundle(tmp)
            srv_priv = load_private_key(paths["server_priv"])
            srv_pub = load_public_key(paths["server_pub"])
            self.assertEqual(srv_priv.public_bytes(), srv_pub)

            cli_priv = load_private_key(paths["client_priv"])
            cli_pub = load_public_key(paths["client_pub"])
            self.assertEqual(cli_priv.public_bytes(), cli_pub)

    def test_cli_keygen_subcommand(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exit_code = main(["keygen", "--dir", tmp])
            self.assertEqual(exit_code, 0)
            self.assertTrue((Path(tmp) / "server.key").is_file())
            self.assertTrue((Path(tmp) / "server.pub").is_file())

    def test_parser_subcommands(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["connect", "--server", "10.0.0.1:51820", "--mode", "sim"])
        self.assertEqual(args.command, "connect")
        self.assertEqual(args.mode, "sim")

    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2048), "2.00 KB")

    def test_benchmark_runs(self) -> None:
        res = asyncio.run(run_benchmark(packets=200, payload_bytes=512))
        self.assertGreater(res.crypto_mb_per_s, 0.0)
        self.assertGreater(res.crypto_pps, 0.0)
        self.assertGreater(res.udp_avg_rtt_ms, 0.0)


if __name__ == "__main__":
    unittest.main()
