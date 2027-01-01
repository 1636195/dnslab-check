"""Linux only. Local loopback fixture, synthetic timestamps, no user configuration."""
import contextlib
from pathlib import Path
import resource
import sys
import tempfile
import time

import monitor as m

sys.path.insert(0, str(Path(__file__).parent / "tests"))
from test_monitor import servers, profile


def bench(root):
    path = root / "history.sqlite"
    with servers() as port, contextlib.closing(m.database(path)) as db:
        cfg = profile(port)
        initial = path.stat().st_size
        start = time.process_time()
        now = 1800000000
        for i in range(600):
            for proto, period in (("UDP", 60), ("TCP", 300)):
                if i % (period//60):
                    continue
                result = m.probe(cfg["targets"][0], proto, 2)
                if result[1] != "PASS":
                    raise RuntimeError("fixture")
                if 240 <= i < 300:
                    result = 0, "INCONCLUSIVE", "TIMEOUT / TIMEOUT", None
                m.record(db, "DNS-1", proto, now + i*60, result, period)
            if i % 60 == 0:
                m.publish(root, m.dashboard(db, cfg, now+i*60))
        m.publish(root, m.dashboard(db, cfg, now+599*60))
        print("CPU s", round(time.process_time()-start, 3), "peak RSS KiB",
              resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
              "SQLite bytes", initial, "->", path.stat().st_size)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        bench(Path(tmp))
