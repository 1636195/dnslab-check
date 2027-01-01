"""DNSLab Monitor • consultas A explícitas, sin servicios ni servidor web."""
import argparse
import base64
import contextlib
import datetime
import hashlib
import html
import ipaddress
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
import random
import re
import signal
import sqlite3
import stat
import sys
import tempfile
import threading
import time

import dnslab

DAY = 86400
LIMITS = {"udp": (60, 3600), "tcp": (300, 7200), "timeout": (2, 3),
          "days": (30, 90), "budget": (3456, 3456), "jitter": (0, 3)}


def admin_link(target):
    """Only explicit links to the resolver itself. Never request the URL."""
    if "admin_url" not in target:
        return ""
    url = target["admin_url"]
    if not isinstance(url, str) or not re.fullmatch(
            r"https?://[0-9.]+(?::[0-9]{1,5})?(?:/|/admin/?)?", url):
        raise ValueError("admin_url")
    parsed = urlsplit(url)
    if parsed.hostname != target["ip"] or parsed.port == 0:
        raise ValueError("admin_url")
    label = "Abrir Pi-hole" if "pi-hole" in target.get("alias", "").lower() else "Abrir panel"
    return (f'<a href="{html.escape(url, quote=True)}" target="_blank" rel="noopener noreferrer" '
            f'referrerpolicy="no-referrer">{label} ↗</a>')


def config(raw):
    if not isinstance(raw, dict) or raw.keys() - (LIMITS.keys() | {"targets"}):
        raise ValueError("Configuración")
    for key, (default, high) in LIMITS.items():
        n = raw.setdefault(key, default)
        if type(n) != int or not (1 if key == "days" else 4 if key == "budget" else default) <= n <= high:
            raise ValueError(key)
    targets = raw["targets"]
    if not isinstance(targets, list) or not 1 <= len(targets) <= 5:
        raise ValueError("targets")
    seen = set()
    for t in targets:
        if not isinstance(t, dict) or t.keys() - {"ip", "allow", "block", "port", "admin_url", "alias", "latency_ms", "block_mode", "sinkhole"}:
            raise ValueError("target")
        if not all(isinstance(t[k], str) for k in ("ip", "allow", "block")):
            raise ValueError("perfil")
        ip = ipaddress.IPv4Address(t["ip"])
        port = t.setdefault("port", 53)
        if (ip in seen or ip.is_multicast or ip.is_reserved or ip.packed[0] == 0
                or type(port) != int or not 1 <= port <= 65535):
            raise ValueError("IPv4/puerto")
        if t.get("block_mode", "auto") not in dnslab.BLOCK_MODES:
            raise ValueError("block_mode")
        if "sinkhole" in t:
            if not isinstance(t["sinkhole"], str):
                raise ValueError("sinkhole")
            ipaddress.IPv4Address(t["sinkhole"])
        threshold = t.get("latency_ms", 100)
        if type(threshold) != int or not 1 <= threshold <= 3000:
            raise ValueError("latency_ms")
        alias = t.get("alias", "DNS")
        if not isinstance(alias, str) or not re.fullmatch(r"[\w -]{1,36}", alias) or not alias.strip():
            raise ValueError("alias")
        dnslab.check_identifier(alias)
        admin_link(t)
        seen.add(ip)
        for key in ("allow", "block"):
            t[key] = dnslab.normalize_name(t[key])
        if t["allow"] == t["block"]:
            raise ValueError("dominios")
    names = [t.get("alias", f"DNS-{i+1}").strip().casefold() for i, t in enumerate(targets)]
    if len(set(names)) != len(names):
        raise ValueError("alias duplicado")
    return raw


def probe(t, proto, timeout):
    causes, policies, times = [], [], []
    good = 0
    for role in ("allow", "block"):
        try:
            r = dnslab.query(t["ip"], t["port"], t[role], proto, timeout)
        except TimeoutError:
            cause = "TIMEOUT"
        except OSError:
            cause = "TRANSPORT"
        except ValueError:
            cause = "INVALID"
        else:
            times.append(r["latency_ms"])
            cause = "TRUNCATED" if r["truncated"] else r["rcode"]
            if cause in ("NXDOMAIN", "NOERROR"):
                good += 1
                sinks = {"0.0.0.0", t.get("sinkhole", "0.0.0.0")}
                verdict, _ = dnslab.classify(r, role.upper(), sinks, t.get("block_mode", "auto"))
                policies.append("INCONCLUSIVE" if verdict == "WARN" else verdict)
                if cause == "NOERROR" and not r["addresses"]:
                    cause = "NODATA"
                elif sinks.intersection(r["addresses"]):
                    cause = "SINKHOLE"
        causes.append(cause)
    policy = "FAIL" if "FAIL" in policies else "PASS" if policies == ["PASS"] * 2 else "INCONCLUSIVE"
    return good, policy, " / ".join(causes), round(sum(times) / len(times), 2) if times else None


def database(path):
    db = sqlite3.connect(path)
    try:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1, 2):
            raise ValueError("schema")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA secure_delete=ON")
        db.execute("PRAGMA max_page_count=32768")
        db.executescript("""
        BEGIN;
        CREATE TABLE IF NOT EXISTS samples(
          id INTEGER PRIMARY KEY, target TEXT, proto TEXT, ts INTEGER,
          good INTEGER, policy TEXT, cause TEXT, ms REAL, streak INTEGER,
          incident INTEGER, event TEXT);
        CREATE INDEX IF NOT EXISTS recent ON samples(target,proto,ts);
        CREATE INDEX IF NOT EXISTS expiry ON samples(ts);
        CREATE TABLE IF NOT EXISTS profile(digest TEXT PRIMARY KEY);
        """)
        if version < 2:
            db.execute("ALTER TABLE samples ADD COLUMN policy_streak INTEGER NOT NULL DEFAULT 0")
            db.execute("ALTER TABLE samples ADD COLUMN policy_open INTEGER NOT NULL DEFAULT 0")
            db.execute("ALTER TABLE samples ADD COLUMN policy_event TEXT NOT NULL DEFAULT ''")
            db.execute("PRAGMA user_version=2")
        db.commit()
        return db
    except Exception:
        db.close()
        raise


def latest(db, alias, proto):
    return db.execute("""SELECT ts,good,policy,cause,ms,streak,incident,event,
        policy_streak,policy_open,policy_event
        FROM samples WHERE target=? AND proto=? ORDER BY ts DESC,id DESC LIMIT 1""",
                      (alias, proto)).fetchone()


def prune(db, cutoff):
    while True:
        with db:
            if db.execute("DELETE FROM samples WHERE id IN (SELECT id FROM samples WHERE ts<? LIMIT 500)",
                          (cutoff,)).rowcount < 500:
                break


def transition(streak, opened, verdict):
    if verdict == "INCONCLUSIVE":
        return 0, opened, ""
    streak = max(0, streak) + 1 if verdict == "PASS" else min(0, streak) - 1
    if streak <= -3 and not opened:
        return streak, 1, "INCIDENT"
    if streak >= 2 and opened:
        return streak, 0, "RECOVERED"
    return streak, opened, ""


def record(db, alias, proto, now, result, period):
    good, policy, cause, ms = result
    prev = latest(db, alias, proto)
    streak, incident = prev[5:7] if prev else (0, 0)
    ps, opened = prev[8:10] if prev else (0, 0)
    if prev and not 0 <= now - prev[0] <= delay(period, streak) + 70:
        streak = ps = 0
    dns = transition(streak, incident, "PASS" if good == 2 else "FAIL")
    filtering = transition(ps, opened, policy)
    with db:
        db.execute("INSERT INTO samples VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (alias, proto, now, good, policy, cause, ms, *dns, *filtering))
    for label, event in (("DNS", dns[2]), ("POLICY", filtering[2])):
        if event:
            print(alias, proto, label, event, cause, file=sys.stderr, flush=True)
    return dns[0]


def delay(period, streak):
    return period * (4 if streak <= -4 else 2 if streak <= -3 else 1)


def stamp(ts):
    if ts is None:
        return "—"
    # Windows fromtimestamp rejects negative values in early chart windows.
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)
    return (epoch + datetime.timedelta(seconds=ts)).strftime("%Y-%m-%d %H:%MZ")


def state(row, now, period):
    if not row or now < row[0] or now - row[0] > delay(period, row[5]) + 70:
        return "UNKNOWN"
    if row[6]:
        return "DOWN" if not row[1] else "DEGRADED"
    return "UP" if row[1] == 2 else "DEGRADED"


HEARTBEAT = """const banner = document.getElementById("health");
function update() {
  const age = Date.now()/1000 - Number(banner.dataset.ts);
  const fresh = age >= -5 && age <= 150;
  document.body.classList.toggle("live", fresh);
  const label = fresh ? "Actualización reciente" : "Datos desactualizados";
  if (banner.textContent !== label) banner.textContent = label;
}
update();
setInterval(update, 5000);"""
SCRIPT_HASH = base64.b64encode(hashlib.sha256(HEARTBEAT.encode()).digest()).decode()


def dashboard(db, cfg, now, mode="snapshot"):
    from panel import render
    return render(db, cfg, now, mode, latest, state, stamp, admin_link, HEARTBEAT, SCRIPT_HASH)


def publish(folder, content):
    with tempfile.NamedTemporaryFile(dir=folder, delete=False, prefix=".snapshot-") as f:
        path = Path(f.name)
        try:
            f.write(content.encode())
            f.close()
            os.replace(path, folder / "index.html")
        finally:
            path.unlink(missing_ok=True)


def run(db, cfg, folder, stop, once=False, clock=time):
    identities = [{k: v for k, v in t.items() if k not in ("admin_url", "alias", "latency_ms")} for t in cfg["targets"]]
    fingerprint = hashlib.sha256(json.dumps(identities, sort_keys=True).encode()).hexdigest()
    with db:
        if db.execute("SELECT digest FROM profile").fetchall() not in ([], [(fingerprint,)]):
            raise ValueError("Cambio de perfil")
        db.execute("INSERT OR IGNORE INTO profile VALUES(?)", (fingerprint,))
    jobs = {}
    now = int(clock.time())
    prune(db, now - cfg["days"] * DAY)
    for i, target in enumerate(cfg["targets"]):
        alias = f"DNS-{i+1}"
        for proto in ("UDP", "TCP"):
            prev = latest(db, alias, proto)
            period = cfg[proto.lower()]
            wait = max(0, prev[0] + delay(period, prev[5]) - now) if prev else 0
            jobs[alias, proto] = [target, period, clock.monotonic() + wait]
    refresh = cleanup = 0
    results = []
    while not stop.is_set():
        for (alias, proto), job in jobs.items():
            target, period, due = job
            if stop.is_set() or clock.monotonic() < due:
                continue
            now = int(clock.time())
            count, oldest = db.execute("SELECT count(*),min(ts) FROM samples WHERE target=? AND ts>?",
                                       (alias, now - DAY)).fetchone()
            if 2 * (count + 1) > cfg["budget"]:
                job[2] = clock.monotonic() + max(1, oldest + DAY - now)
                continue
            started = clock.monotonic()
            result = probe(target, proto, cfg["timeout"])
            if once:
                results.append(result)
            streak = record(db, alias, proto, int(clock.time()), result, period)
            interval = delay(period, streak) + random.uniform(0, cfg["jitter"])
            job[2] = started + interval
            if job[2] <= clock.monotonic():
                job[2] = clock.monotonic() + interval
            refresh = 0
        now = int(clock.time())
        if now >= cleanup:
            prune(db, now - cfg["days"] * DAY)
            cleanup = now + 3600
        if once or clock.monotonic() >= refresh:
            publish(folder, dashboard(db, cfg, now, "snapshot" if once else "live"))
            refresh = clock.monotonic() + 60
        if once:
            if any(good < 2 or policy == "FAIL" for good, policy, *_ in results):
                return 1
            if len(results) != len(jobs) or any(row[1] != "PASS" for row in results):
                return 2
            return 0
        stop.wait(max(0, min(refresh, *(j[2] for j in jobs.values())) - clock.monotonic()))

    publish(folder, dashboard(db, cfg, int(clock.time()), "stopped"))
    return 0


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate profile field")
    return obj


def load_profile(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise PermissionError("Perfil privado requerido")
        raw = f.read(16385)
        if len(raw) > 16384:
            raise ValueError("Perfil demasiado grande")
        return config(json.loads(raw, object_pairs_hook=unique_fields))


def main(argv):
    parser = dnslab.SafeParser(allow_abbrev=False, prog="dnslab.py monitor", description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("--data", type=Path, default=Path.home()/".dnslab-monitor")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--once", action="store_true", help="Una ronda y diagnóstico de las pruebas nuevas")
    group.add_argument("--check-config", action="store_true", help="Validar perfil sin consultas ni escritura")
    args = parser.parse_args(argv)
    if os.name != "posix":
        parser.error("Monitor requiere POSIX. Windows: utilizar WSL con almacenamiento Linux.")
    import fcntl
    try:
        cfg = load_profile(args.profile)
        if args.check_config:
            print("Perfil válido / Valid profile")
            return 0
        folder = args.data.absolute()
        if not folder.exists():
            dnslab.private_dir_parent(folder)
            folder.mkdir(mode=0o700)
        dnslab.private_dir(folder)
        with contextlib.ExitStack() as stack:
            fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for path in folder.iterdir():
                info = path.lstat()
                if (path.name.startswith(".snapshot-") and stat.S_ISREG(info.st_mode)
                        and info.st_uid == os.getuid() and not info.st_mode & 0o077):
                    continue
                if (path.name not in ("history.sqlite", "history.sqlite-journal", "index.html")
                        or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_uid != os.getuid() or info.st_mode & 0o077):
                    raise ValueError("Directorio inseguro")
            path = folder / "history.sqlite"
            if not path.exists():
                path.touch(mode=0o600, exist_ok=False)
            db = stack.enter_context(contextlib.closing(database(path)))
            stop = threading.Event()
            for sig in (signal.SIGINT, signal.SIGTERM):
                stack.callback(signal.signal, sig, signal.signal(sig, lambda *_: stop.set()))
            if not args.once:
                print("Monitor iniciado · index.html", flush=True)
            result = run(db, cfg, folder, stop, args.once)
            if args.once:
                print(("PASS", "FAIL", "INCONCLUSIVE")[result])
                return result
    except PermissionError:
        parser.error("Verifica permisos y propietario del perfil (0600) y directorio (0700)")
    except (OSError, sqlite3.Error, KeyError, ValueError, RecursionError) as exc:
        parser.error(f"{type(exc).__name__}: revisa perfil, permisos, espacio y bloqueo")
    return 0
