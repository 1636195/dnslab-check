import json
import os
import stat
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import dnslab


def response(wire, flags=0x8180, records=b"", count=0):
    return struct.pack("!6H", struct.unpack_from("!H", wire)[0], flags, 1, count, 0, 0) + wire[12:] + records


def rr(ip, owner=b"\xc0\x0c"):
    return owner + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)


def fake_answer(wire):
    name, _ = dnslab.read_name(wire, 12)
    if name == "ads.example.test":
        return response(wire, records=rr("0.0.0.0"), count=1)
    if name == "nx.example.test":
        return response(wire, flags=0x8183)
    if name == "empty.example.test":
        return response(wire)
    if name == "broken.example.test":
        return response(wire, flags=0x8182)
    return response(wire, records=rr("192.0.2.5"), count=1)


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        sock.sendto(fake_answer(wire), self.client_address)


class TCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        size = struct.unpack("!H", self.rfile.read(2))[0]
        wire = self.rfile.read(size)
        result = fake_answer(wire)
        self.wfile.write(struct.pack("!H", len(result)) + result)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.wire = dnslab.make_query("Example.Org.", 123)

    def test_normal_a_response(self):
        result = dnslab.parse_response(response(self.wire, records=rr("192.0.2.1"), count=1), 123, "example.org")
        self.assertEqual(result["addresses"], ["192.0.2.1"])

    def test_id_mismatch(self):
        with self.assertRaises(ValueError):
            dnslab.parse_response(response(self.wire), 124, "example.org")

    def test_question_mismatch(self):
        with self.assertRaises(ValueError):
            dnslab.parse_response(response(self.wire), 123, "other.test")

    def test_truncated_flag(self):
        self.assertTrue(dnslab.parse_response(response(self.wire, flags=0x8380), 123, "example.org")["truncated"])

    def test_malformed_record(self):
        with self.assertRaises(ValueError):
            dnslab.parse_response(response(self.wire, records=rr("192.0.2.1")[:-1], count=1), 123, "example.org")

    def test_pointer_cycle(self):
        with self.assertRaises(ValueError):
            dnslab.read_name(b"\xc0\x00", 0)

    def test_cname_chain(self):
        alias = dnslab.pack_name("alias.example.org")
        cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(alias)) + alias
        result = dnslab.parse_response(response(self.wire, records=cname + rr("192.0.2.9", alias), count=2), 123, "example.org")
        self.assertEqual(result["addresses"], ["192.0.2.9"])

    def test_cname_loop_rejected(self):
        alias = dnslab.pack_name("alias.example.org")
        target = dnslab.pack_name("example.org")
        cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(alias)) + alias
        cycle = alias + struct.pack("!HHIH", 5, 1, 60, len(target)) + target
        with self.assertRaises(ValueError):
            dnslab.parse_response(response(self.wire, records=cname + cycle, count=2), 123, "example.org")

    def test_html_escapes_untrusted_text(self):
        r = {"utc": "<script>", "server": "192.0.2.53", "port": 53, "summary": "<script>",
             "checks": [], "system_comparison": [{"domain": "<img>", "assessment": "<script>", "error": "<svg>"}]}
        h = dnslab.to_html(r)
        self.assertNotIn("<script>", h)
        self.assertNotIn("<img>", h)
        self.assertNotIn("<svg>", h)
        self.assertIn("&lt;script&gt;", h)

    def test_unrelated_a_not_counted(self):
        result = dnslab.parse_response(response(self.wire, records=rr("192.0.2.9", dnslab.pack_name("elsewhere.test")), count=1), 123, "example.org")
        self.assertEqual(result["addresses"], [])

    def test_classification(self):
        for rcode, addresses, expectation, status in (
            ("NOERROR", ["0.0.0.0"], "BLOCK", "PASS"),
            ("NXDOMAIN", [], "BLOCK", "WARN"),
            ("NOERROR", [], "BLOCK", "WARN"),
            ("SERVFAIL", [], "BLOCK", "FAIL"),
            ("NOERROR", ["192.0.2.1"], "BLOCK", "FAIL"),
            ("NOERROR", ["0.0.0.0"], "ALLOW", "FAIL"),
        ):
            with self.subTest(rcode=rcode, addresses=addresses):
                self.assertEqual(dnslab.classify({"rcode": rcode, "addresses": addresses, "truncated": False}, expectation, {"0.0.0.0"})[0], status)

    def test_system_inconclusive(self):
        with patch("dnslab.system_lookup", return_value={"error": "no answer"}):
            result = dnslab.system_comparison("example.org", {"0.0.0.0"}, 1, [{"domain": "example.org", "expect": "BLOCK", "status": "PASS"}])
            self.assertTrue(result["assessment"].startswith("INCONCLUSIVE"))

    def test_system_mismatch(self):
        with patch("dnslab.system_lookup", return_value={"addresses": ["192.0.2.1"]}):
            result = dnslab.system_comparison("example.org", {"0.0.0.0"}, 1, [{"domain": "example.org", "expect": "BLOCK", "status": "PASS"}])
            self.assertTrue(result["assessment"].startswith("POSSIBLE"))


class CLITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tcp = socketserver.TCPServer(("127.0.0.1", 0), TCPHandler)
        try:
            cls.udp = socketserver.UDPServer(cls.tcp.server_address, UDPHandler)
        except Exception:
            cls.tcp.server_close()
            raise
        for server in (cls.tcp, cls.udp):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for server in (cls.tcp, cls.udp):
            server.shutdown()
            server.server_close()

    def cli(self, blocked, *extra):
        return subprocess.run([sys.executable, str(Path(dnslab.__file__)), "--server", "127.0.0.1",
                               "--port", str(self.tcp.server_address[1]), "--allow", "allowed.example.test",
                               "--block", blocked, "--samples", "1", "--timeout", "1", *extra],
                              capture_output=True, text=True, timeout=10)

    def test_end_to_end_and_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            j, h = Path(tmp) / "report.json", Path(tmp) / "report.html"
            result = self.cli("ads.example.test", "--private-details", "--json", str(j), "--html", str(h))
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertEqual(json.loads(j.read_text())["counts"], {"PASS": 4, "FAIL": 0, "WARN": 0})
            self.assertIn("4 PASS", h.read_text())
            self.assertIn("ads.example.test", h.read_text())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(j.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(h.stat().st_mode), 0o600)
            self.assertEqual(self.cli("ads.example.test", "--json", str(j)).returncode, 2)

    def test_nxdomain(self):
        self.assertEqual(self.cli("nx.example.test").returncode, 2)
        self.assertEqual(self.cli("nx.example.test", "--block-mode", "nxdomain").returncode, 0)

    def test_nodata_inconclusive(self):
        self.assertEqual(self.cli("empty.example.test").returncode, 2)

    def test_unblocked(self):
        self.assertEqual(self.cli("notblocked.example.test").returncode, 1)

    def test_servfail(self):
        self.assertEqual(self.cli("broken.example.test").returncode, 1)

    def test_timeout_and_tcp_failure(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
            silent.bind(("127.0.0.1", 0))
            result = subprocess.run([sys.executable, str(Path(dnslab.__file__)), "--server", "127.0.0.1",
                                     "--port", str(silent.getsockname()[1]), "--allow", "allowed.example.test",
                                     "--block", "ads.example.test", "--samples", "1", "--timeout", "0.1"],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Timeout", result.stdout)

    def test_invalid_args(self):
        self.assertEqual(self.cli("ads.example.test", "--samples", "0").returncode, 2)

if __name__ == "__main__":
    unittest.main()
