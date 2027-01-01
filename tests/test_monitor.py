import contextlib
import json
import os
from pathlib import Path
import random
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import dnslab as d
import monitor as m
from test_dnslab import UDPHandler, TCPHandler, response, rr


def profile(port=53):
    return m.config({"targets": [{"ip": "127.0.0.1", "port": port, "allow": "allowed.example.test",
                                   "block": "ads.example.test"}]})


@contextlib.contextmanager
def servers():
    with socketserver.TCPServer(("127.0.0.1", 0), TCPHandler) as tcp, \
            socketserver.UDPServer(tcp.server_address, UDPHandler) as udp:
        for s in (tcp, udp):
            threading.Thread(target=s.serve_forever, args=(.02,), daemon=True).start()
        try:
            yield tcp.server_address[1]
        finally:
            tcp.shutdown()
            udp.shutdown()


class Clock:
    tick = 0

    def time(self):
        return 200000 + self.tick

    def monotonic(self):
        return self.tick

    def wait(self, seconds):
        self.tick += seconds

    def is_set(self):
        return self.tick > 300


class Monitor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.path = self.root / "test.sqlite"
        self.db = m.database(self.path)
        self.addCleanup(self.db.close)

    def cli(self, *args):
        return subprocess.run([sys.executable, d.__file__, *args], capture_output=True,
                              text=True, timeout=10)

    @unittest.skipUnless(os.name == "posix", "POSIX")
    def test_monitor_cli(self):
        with servers() as port:
            p = self.root / "profile"
            p.touch(mode=0o600)
            p.write_text(json.dumps(profile(port)))
            folder = self.root / "data"
            for expected in (0, 2):
                r = self.cli("monitor", p, "--once", "--data", folder)
                self.assertEqual(r.returncode, expected, r.stderr)
            h = (folder/"index.html").read_text()
            self.assertIn("UP", h)
            self.assertEqual(h.count("PASS"), 2)
            self.assertNotIn("127.0", h)
            self.assertNotIn(".test", h)
            self.assertEqual(folder.stat().st_mode & 511, 448)
            for path in folder.iterdir():
                self.assertEqual(path.stat().st_mode & 511, 384)
            with contextlib.closing(m.database(folder/"history.sqlite")) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM samples").fetchone()[0], 2)
            link = self.root / "link"
            link.symlink_to(folder)
            self.assertEqual(self.cli("monitor", p, "--once", "--data", link).returncode, 2)
            (folder/"index.html").unlink()
            (folder/"index.html").symlink_to(p)
            self.assertEqual(self.cli("monitor", p, "--once", "--data", folder).returncode, 2)
            folder.chmod(0o755)
            with self.assertRaises(ValueError):
                d.private_dir(folder)

    def test_redact(self):
        with servers() as port:
            j, h = self.root/"a.json", self.root/"a.html"
            r = self.cli("--server", "127.0.0.1", "--port", str(port), "--samples", "1",
                         "--allow", "allowed.example.test", "--block", "ads.example.test",
                         "--redact", "--html", h, "--json", j)
            self.assertEqual(r.returncode, 0, r.stderr)
            for term in (".test", "127.0", "192.0.2", "0.0.0.0", "sinkhole IPv4 addresses"):
                self.assertNotIn(term, h.read_text() + j.read_text())

    def test_limits(self):
        for key, value in (("udp", 59), ("timeout", 4), ("budget", 4000), ("days", True),
                           ("targets", []), ("targets", profile()["targets"] * 6)):
            with self.assertRaises(ValueError):
                m.config({**profile(), key: value})
        for ip in ("127.0.0.1/24", "localhost", "224.1.1.1", "0.0.0.0"):
            cfg = profile()
            cfg["targets"][0]["ip"] = ip
            with self.assertRaises(ValueError):
                m.config(cfg)

    def test_policy(self):
        with servers() as port:
            t = profile(port)["targets"][0]
            for name, result in (("nx", "INCONCLUSIVE"), ("broken", "INCONCLUSIVE"),
                                 ("empty", "INCONCLUSIVE"), ("ads", "PASS"), ("other", "FAIL")):
                t["block"] = name + ".example.test"
                good, policy, cause, _ = m.probe(t, "TCP", 2)
                self.assertEqual(policy, result)
                self.assertEqual(good, 1 if name == "broken" else 2)
            t.update(allow="ads.example.test", block="nx.example.test")
            self.assertEqual(m.probe(t, "UDP", 2)[1], "FAIL")
        for err, reason in ((TimeoutError, "TIMEOUT"), (OSError, "TRANSPORT"), (ValueError, "INVALID")):
            with patch.object(d, "query", side_effect=err):
                self.assertIn(reason, m.probe(t, "UDP", 2)[2])

    def test_scheduler(self):
        clock = Clock()
        calls = []

        def probe(_, proto, timeout):
            calls.append((proto, clock.tick))
            return 2, "PASS", "OK", 1

        with patch.object(m, "probe", probe):
            m.run(self.db, profile(), self.root, clock, clock=clock)
            self.assertEqual([t for p, t in calls if p == "UDP"], list(range(0,301,60)))
            self.assertEqual([t for p, t in calls if p == "TCP"], [0,300])
            clock.tick = 0
            calls.clear()
            m.run(self.db, {**profile(), "budget": 4}, self.root, clock, clock=clock)
            self.assertFalse(calls)
            with self.assertRaises(ValueError):
                m.run(self.db, profile(9999), self.root, clock, clock=clock)

    def test_no_catchup(self):
        clock = Clock()
        calls = []

        def slow(_, proto, timeout):
            calls.append(clock.tick)
            clock.tick += 100
            return 0, "INCONCLUSIVE", "TIMEOUT", None

        with patch.object(m, "probe", slow):
            m.run(self.db, profile(), self.root, clock, clock=clock)
        self.assertEqual(calls, [0,100,200])

    def test_incident(self):
        for i, good in enumerate([0,0,0,2,2]):
            m.record(self.db, "DNS-1", "UDP", i*60, (good, "FAIL", "<script>", None), 60)
            row = m.latest(self.db, "DNS-1", "UDP")
            self.assertEqual(m.state(row, i*60, 60), ["DEGRADED","DEGRADED","DOWN","DEGRADED","UP"][i])
        self.assertEqual(m.state(row, 1000, 60), "UNKNOWN")
        self.assertEqual(m.delay(60, -100), 240)
        h = m.dashboard(self.db, profile(), 300)
        self.assertIn("&lt;script&gt;", h)
        self.assertIn("40.00%", h)
        self.assertNotIn("<script>", h)
        m.record(self.db, "';DROP TABLE samples;--", "UDP", 300, (0,"FAIL","",None),60)
        m.prune(self.db, 300)
        self.assertIsNone(m.latest(self.db, "DNS-1", "UDP"))
        self.assertEqual(self.db.execute("SELECT count(*) FROM samples").fetchone()[0], 1)

    def test_parser(self):
        wire = d.make_query("a.test", 7)
        alias = d.pack_name("b.test")
        cname = b"\xc0\x0c" + struct.pack("!HHIH", 5,1,1,len(alias)) + alias
        a = rr("192.0.2.1")
        for pkt in [response(wire, records=x, count=2) for x in (cname*2,cname+a,a+cname)] + [
                response(wire, 0x8183, a, 1), response(wire, count=129), response(wire)+b"x",
                response(wire, records=rr("192.0.2.1", b"\xc0\x04"), count=1), b"x"*65536]:
            with self.assertRaises(ValueError):
                d.parse_response(pkt, 7, "a.test")
        rng = random.Random(2027)
        for _ in range(5000):
            packet = bytearray(response(wire, records=a, count=1))
            packet[rng.randrange(len(packet))] = rng.randrange(256)
            try:
                d.parse_response(bytes(packet[:rng.randrange(1,60)]), 7, "a.test")
            except ValueError:
                pass

    @unittest.skipUnless(os.name == "posix", "POSIX")
    def test_stop_and_lock(self):
        import time
        with servers() as port:
            p = self.root / "profile"
            p.touch(mode=0o600)
            p.write_text(json.dumps(profile(port)))
            folder = self.root / "live"
            args = ["monitor", p, "--data", folder]
            with subprocess.Popen([sys.executable, d.__file__, *args], stdout=subprocess.PIPE) as proc:
                try:
                    for _ in range(100):
                        if (folder/"index.html").exists():
                            break
                        time.sleep(.03)
                    self.assertTrue((folder/"index.html").exists())
                    self.assertEqual(self.cli(*args, "--once").returncode, 2)
                    proc.terminate()
                    self.assertEqual(proc.wait(timeout=4), 0)
                    self.assertIn("Monitor detenido", (folder/"index.html").read_text())
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_gaps_and_budget(self):
        for ts in (100, 160, 3000):
            m.record(self.db, "DNS-1", "UDP", ts, (0, "INCONCLUSIVE", "TIMEOUT", None), 60)
        self.assertEqual(m.latest(self.db, "DNS-1", "UDP")[5:7], (-1, 0))
        clock = Clock()
        with patch.object(m, "probe", return_value=(2, "PASS", "OK", 2)) as probe:
            m.run(self.db, {**profile(), "budget": 4}, self.root, clock, clock=clock)
            self.assertEqual(probe.call_count, 2)
        self.assertEqual(self.db.execute("PRAGMA user_version").fetchone()[0], 2)

    def test_local_panel(self):
        cfg = profile()
        target = cfg["targets"][0]
        self.assertNotIn("href=", m.dashboard(self.db, cfg, 1))
        target["admin_url"] = "https://127.0.0.1:8080/admin/"
        h = m.dashboard(self.db, m.config(cfg), 1)
        self.assertIn('href="https://127.0.0.1:8080/admin/"', h)
        self.assertIn('rel="noopener noreferrer"', h)
        for url in ("javascript:alert(1)", "https://127.0.0.1.evil.test/", "http://192.0.2.1/",
                    "http://user@127.0.0.1", "http://127.0.0.1:65536", "http://127.0.0.1/?token=x",
                    'http://127.0.0.1/"><script>', "http://127.0.0.1/#key", "file:///etc/hosts"):
            target["admin_url"] = url
            with self.assertRaises(ValueError):
                m.config(cfg)

    def test_empty_marker_and_code(self):
        marker = self.root / ".git"
        marker.mkdir(mode=0o700)
        d.private_dir(self.root)
        with self.assertRaises(ValueError):
            d.private_dir_parent(marker / "child")
        with self.assertRaises(ValueError):
            d.private_dir_parent(Path(d.__file__).resolve().parent / "reports")

    def test_git_metadata(self):
        marker = self.root / ".git"
        marker.mkdir()
        (marker / "HEAD").write_text("ref: refs/heads/main\n")
        for name in ("objects", "refs"):
            (marker / name).mkdir()
        with self.assertRaises(ValueError):
            d.private_dir_parent(self.root / "reports")
        with self.assertRaises(ValueError):
            d.private_dir_parent(marker / "objects")

    def test_worktree_gitfile(self):
        (self.root / ".git").write_text("gitdir: ../repo/.git/worktrees/test\n")
        with self.assertRaises(ValueError):
            d.private_dir_parent(self.root / "private")

    def test_redacted_console(self):
        with servers() as port:
            args = ("--server", "127.0.0.1", "--port", str(port), "--samples", "1",
                    "--allow", "allowed.example.test", "--block", "ads.example.test", "--redact")
            for extra in ((), ("--json", self.root / "private-name.json")):
                result = self.cli(*args, *extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), ["4 PASS, 0 FAIL, 0 WARN"] +
                                 (["Saved redacted report"] if extra else []))

    def test_policy_independent_restart(self):
        for i in range(5):
            m.record(self.db, "DNS-1", "UDP", 60*i, (2,"FAIL","NOERROR",1), 60)
        row = m.latest(self.db, "DNS-1", "UDP")
        self.assertEqual((row[6],row[9]), (0,1))
        self.assertEqual(m.state(row, 240, 60), "UP")
        self.assertIn("Policy incident", m.dashboard(self.db, profile(), 240))
        with contextlib.closing(m.database(self.path)) as db:
            for i, policy in enumerate(["PASS","INCONCLUSIVE","PASS","PASS"], 5):
                m.record(db, "DNS-1", "UDP", 60*i, (2,policy,"OK",1), 60)
                row = m.latest(db, "DNS-1", "UDP")
                self.assertEqual(row[9], int(i < 8))
            self.assertEqual(row[10], "RECOVERED")

    def test_block_modes(self):
        for rcode, ips, mode in [("NXDOMAIN", [], "nxdomain"), ("NOERROR", [], "nodata"),
                                 ("NOERROR", ["192.0.2.53"], "sinkhole")]:
            result = dict(truncated=False, rcode=rcode, addresses=ips)
            for choice in d.BLOCK_MODES:
                verdict = d.classify(result, "BLOCK", {"192.0.2.53"}, choice)[0]
                expected = "PASS" if choice == mode else "FAIL"
                if choice == "auto":
                    expected = "PASS" if ips else "WARN"
                self.assertEqual(verdict, expected)

    @unittest.skipUnless(os.name == "posix", "POSIX")
    def test_once_status(self):
        with servers() as port:
            p = self.root / "private"
            p.touch(mode=0o600)
            for i, (domain, mode, rc) in enumerate([("other","auto",1), ("nx","auto",2),
                                                  ("nx","nxdomain",0), ("empty","nodata",0),
                                                  ("broken","auto",1)]):
                cfg = profile(port)
                cfg["targets"][0].update(block=domain+".example.test", block_mode=mode)
                p.write_text(json.dumps(cfg))
                r = self.cli("monitor", p, "--once", "--data", self.root / str(i))
                self.assertEqual(r.returncode, rc, r.stderr)
                self.assertEqual(r.stdout.strip(), ("PASS","FAIL","INCONCLUSIVE")[rc])

    @unittest.skipUnless(os.name == "posix", "POSIX")
    def test_validate_profile(self):
        p = self.root / "config"
        p.write_text(json.dumps(profile()))
        p.chmod(0o644)
        folder = self.root / "unused"
        args = ("--check-config","--data",folder)
        self.assertEqual(self.cli("monitor",p,*args).returncode, 2)
        p.chmod(0o600)
        self.assertEqual(self.cli("monitor",p,*args).returncode, 0)
        link = self.root / "link"
        link.symlink_to(p)
        self.assertEqual(self.cli("monitor",link,*args).returncode, 2)
        self.assertFalse(folder.exists())

    def test_heartbeat(self):
        import hashlib
        import base64
        live = m.dashboard(self.db, profile(), 3456, "live")
        self.assertIn('data-ts="3456"', live)
        digest = base64.b64encode(hashlib.sha256(m.HEARTBEAT.encode()).digest()).decode()
        self.assertIn("sha256-"+digest, live)
        for mode in ("snapshot","stopped"):
            h = m.dashboard(self.db, profile(), 3456, mode)
            self.assertNotIn("<script>", h)
            self.assertNotIn('http-equiv="refresh"', h)

    def test_migration(self):
        import sqlite3
        path = self.root / "v1.sqlite"
        with contextlib.closing(sqlite3.connect(path)) as db:
            db.executescript("""CREATE TABLE samples(id INTEGER PRIMARY KEY,target,proto,ts,
                good,policy,cause,ms,streak,incident,event);
                INSERT INTO samples VALUES(1,'DNS-1','UDP',100,2,'FAIL','OK',1,1,0,'');
                PRAGMA user_version=1;""")
        with contextlib.closing(m.database(path)) as db:
            self.assertEqual(m.latest(db, "DNS-1", "UDP")[8:], (0,0,""))
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_chart_time_at_epoch(self):
        self.assertEqual(m.stamp(-60), "1969-12-31 23:59Z")
        self.assertEqual(m.stamp(0), "1970-01-01 00:00Z")
        self.assertEqual(m.stamp(None), "—")
