from contextlib import closing
from html.parser import HTMLParser
import hashlib
import base64
import unittest

import monitor as m
from test_monitor import profile


class Markup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, name, attrs):
        self.tags.append((name, dict(attrs)))


class Panel(unittest.TestCase):
    def setUp(self):
        self.db = m.database(":memory:")
        self.addCleanup(self.db.close)
        self.cfg = profile()
        self.target = self.cfg["targets"][0]
        self.target.update(alias="Pi-hole 1", latency_ms=20)
        m.config(self.cfg)

    def test_windows_and_protocols(self):
        h = m.dashboard(self.db, self.cfg, 1800000000)
        parser = Markup()
        parser.feed(h)
        tags = parser.tags
        self.assertEqual({a["data-days"] for _,a in tags if "data-days" in a}, {"1","7","30"})
        self.assertEqual({a["data-proto"] for _,a in tags if "data-proto" in a}, {"UDP","TCP"})
        self.assertEqual({a["data-page"] for _,a in tags if "data-page" in a}, {"home","history","events"})
        self.assertNotIn("100.00%", h)
        self.assertNotIn("127.0.0.1", h)
        self.assertFalse(any("src" in a for _,a in tags))

    def test_latency_and_closure(self):
        m.record(self.db, "DNS-1", "UDP", 100, (2,"PASS","OK",31), 60)
        h = m.dashboard(self.db, self.cfg, 101)
        self.assertIn("Latencia elevada", h)
        self.assertIn("límite 20 ms", h)
        m.record(self.db, "DNS-1", "UDP", 160, (2,"PASS","OK",4), 60)
        h = m.dashboard(self.db, self.cfg, 161)
        self.assertIn("Resuelta", h)
        self.assertIn("17,50 ms", h)

    def test_alias_and_link(self):
        self.target.update(admin_url="https://127.0.0.1/admin/")
        h = m.dashboard(self.db, self.cfg, 123)
        self.assertIn("Abrir Pi-hole",h)
        for label in ["<img>", "", "  ", "a"*37]:
            self.target["alias"] = label
            with self.assertRaises(ValueError):
                m.config(self.cfg)

    def test_embedded_script(self):
        h = m.dashboard(self.db, self.cfg, 101,"live")
        ui = h.split('<script type="text/javascript">')[1].split('</script>')[0]
        digest = base64.b64encode(hashlib.sha256(ui.encode()).digest()).decode()
        self.assertIn("sha256-"+digest,h)
        for term in ("innerHTML", "fetch(", "XMLHttpRequest", "eval("):
            self.assertNotIn(term, ui)

    def test_policy_history(self):
        for i in range(5):
            m.record(self.db, "DNS-1", "UDP", 100+60*i,(2,"FAIL","NOERROR / NOERROR",4),60)
        h = m.dashboard(self.db,self.cfg,341)
        self.assertIn("5 fallos consecutivos", h)
        self.assertIn("Activa", h)
        self.assertIn("Comprueba las listas", h)
        for ts in (400,460):
            m.record(self.db,"DNS-1","UDP",ts,(2,"PASS","OK",4),60)
        h = m.dashboard(self.db,self.cfg,461)
        self.assertIn("Resuelta", h)
        self.assertNotIn(">Activa<", h)

    def test_privacy_and_coverage(self):
        h = m.dashboard(self.db, self.cfg, 1800000000)
        self.assertIn("72 sin muestras", h)
        self.assertIn("Vista privada · Datos locales", h)
        self.assertIn("Periodo de la gráfica", h)
        self.target["admin_url"] = "https://127.0.0.1/admin/"
        h = m.dashboard(self.db, self.cfg, 1800000000)
        self.assertIn("Los enlaces incluyen la dirección",h)
        self.assertIn("Generado",h)

    def test_partial_coverage(self):
        m.record(self.db, "DNS-1", "UDP", 1800000000, (2,"PASS","OK",2),60)
        h = m.dashboard(self.db, self.cfg, 1800000000)
        self.assertIn("71 sin muestras", h)
        self.assertIn("Pares con latencia · 1", h)
        demo = m.dashboard(self.db,self.cfg,1800000000,"demo")
        self.assertIn("Valores simulados", demo)
