"""Generate an interactive offline preview from synthetic data, without network I/O."""
import argparse
import math
import random
from contextlib import closing
from pathlib import Path
import monitor


def preview():
    rng = random.Random(42)
    now = 1783252800
    targets = [
        {"alias":"Pi-hole principal","ip":"192.0.2.53","latency_ms":15},
        {"alias":"DNS secundario","ip":"192.0.2.54","latency_ms":15}]
    for target in targets:
        target.update(allow="allowed.test", block="blocked.test")
    cfg = monitor.config({"targets":targets})
    with closing(monitor.database(":memory:")) as db:
        # Keep the older history sparse to illustrate missing observation periods.
        for i in range(2):
            for proto, period in (("UDP",60),("TCP",300)):
                for age in range(30*86400, -1, -period):
                    if age > 86400 and age % 3600:
                        continue
                    if 5*86400 < age < 6*86400:
                        continue
                    good, policy, cause = 2, "PASS", "NOERROR / SINKHOLE"
                    ms = 4.2 - .5*i + (proto=="TCP")*2 + .38*math.sin(age/2800) + rng.uniform(-.45,.45)
                    if proto=="UDP":
                        if not i and age < 300:
                            policy, cause = "FAIL", "NOERROR / NOERROR"
                        elif i and 11700 <= age < 11940:
                            good, policy, cause, ms = 0,"INCONCLUSIVE","TIMEOUT / TIMEOUT",None
                        elif not i and 20700 <= age < 21000:
                            ms = 18.5
                    monitor.record(db,f"DNS-{i+1}",proto,now-age,(good,policy,cause,ms),period)
        return monitor.dashboard(db,cfg,now,"demo")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with args.output.open("x", encoding="utf-8") as file:
        file.write(preview())
