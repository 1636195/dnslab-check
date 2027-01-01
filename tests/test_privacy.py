"""Offline regression checks. All markers are synthetic."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import dnslab
import monitor
from test_monitor import servers, profile


class PrivacyTests(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run([sys.executable, dnslab.__file__, *args],
                              capture_output=True, text=True, timeout=10)

    def test_bad_arguments_are_never_echoed(self):
        marker = "private-example-marker"
        for args in (("--server","127.0.0.1","--block","x.test","--port",marker,"--redact"),
                     ("monitor", "sample", "--unknown", marker),
                     ("--server","127.0.0.1","--block","x.test","--block-mode",marker),
                     ("--server","127.0.0.1","--block","x.test","--private-details","--redact")):
            r = self.invoke(*args)
            self.assertEqual(r.returncode, 2)
            self.assertNotIn(marker,r.stdout + r.stderr)

    def test_default_reports_and_terminal(self):
        with tempfile.TemporaryDirectory() as tmp, servers() as port:
            j = Path(tmp)/"sensitive-name.json"
            h = j.with_suffix(".html")
            r = self.invoke("--server","127.0.0.1","--port",str(port),"--samples","1",
                            "--allow","allowed.example.test","--block","ads.example.test",
                            "--json",j,"--html",h)
            self.assertEqual(r.returncode, 0)
            self.assertTrue(json.loads(j.read_text())["redacted"])
            self.assertIn("Content-Security-Policy", h.read_text())
            output = r.stdout + r.stderr + j.read_text() + h.read_text()
            for marker in (".test","127.0.0.1","0.0.0.0","192.0.2.5","sensitive-name",tmp):
                self.assertNotIn(marker, output)

    def test_link_paths(self):
        cfg = profile()
        target = cfg["targets"][0]
        for suffix in ("/admin/private-example-marker", "/login/session", "/admin?key=example",
                       "/admin/#example", "/token", "//admin/"):
            target["admin_url"] = "https://127.0.0.1" + suffix
            with self.assertRaises(ValueError):
                monitor.config(cfg)
        for suffix in ("", "/", "/admin", "/admin/"):
            target["admin_url"] = "https://127.0.0.1" + suffix
            monitor.config(cfg)

    def test_no_credential_fields_or_duplicate_fields(self):
        cfg = profile()
        cfg["targets"][0]["api_key"] = "private-example-marker"
        with self.assertRaises(ValueError):
            monitor.config(cfg)
        with self.assertRaises(ValueError):
            json.loads('{"targets":[{"ip":"one","ip":"two"}]}', object_pairs_hook=monitor.unique_fields)

    def test_recognisable_identifiers_rejected_before_probe(self):
        marker = "gh" + "p_" + ("x"*20)
        for field in ("alias","allow","block"):
            cfg = profile()
            cfg["targets"][0][field] = marker
            with self.assertRaises(ValueError):
                monitor.config(cfg)
        with self.assertRaises(ValueError):
            dnslab.normalize_name(marker+".test")

    def test_lookup_minimizes_inheritance(self):
        with patch.dict(os.environ, {"EXAMPLE_PRIVATE_MARKER":"example"}), \
                patch("dnslab.subprocess.run") as run:
            run.return_value.stdout = '{"addresses":[]}'
            dnslab.system_lookup("private.example.test", 1)
            cmd = run.call_args.args[0]
            options = run.call_args.kwargs
            self.assertNotIn("EXAMPLE_PRIVATE_MARKER", options["env"])
            self.assertNotIn("private.example.test.", cmd)
            self.assertEqual(options["input"],"private.example.test.")
            self.assertIn("-I", cmd)

    def test_exception_text_excluded(self):
        with patch.object(dnslab,"query",side_effect=OSError("private-example-marker")):
            result = dnslab.run_check("127.0.0.1",53,"x.test","BLOCK","UDP",1,1,set())
            self.assertNotIn("private-example-marker",json.dumps(result))
            self.assertEqual(result["status"],"FAIL")
