#!/usr/bin/env python3
"""Read-only IPv4 DNS checks; Python 3.11+; use monitor --help for monitoring, no dependencies."""
import argparse
import datetime
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import stat
import statistics
import struct
import subprocess
import sys
import time
from pathlib import Path

VERSION = "0.3.0-beta.3"
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
MAX_PACKET = 65535


class SafeParser(argparse.ArgumentParser):
    """Never echo untrusted input in parser diagnostics."""

    def parse_args(self, *args, **kwargs):
        self._reading = True
        try:
            return super().parse_args(*args, **kwargs)
        finally:
            self._reading = False

    def error(self, message):
        if getattr(self, "_reading", False):
            message = "Invalid arguments. Check required fields and values with --help."
        super().error(message)


def check_identifier(text):
    # Narrow guard for common pasted credential prefixes, not a secret detector.
    if re.search(r"(?i)(?<![a-z0-9])(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-|AKIA|ASIA|AIza)[a-z0-9_-]{16,}", text):
        raise ValueError("Invalid identifier")


def normalize_name(name):
    check_identifier(name)
    name = name.rstrip(".").encode("idna").decode("ascii").lower()
    labels = name.split(".")
    if not name or len(name) > 253 or any(not x or len(x) > 63 for x in labels):
        raise ValueError("Invalid DNS name")
    if any(not all(c.isalnum() or c in "-_" for c in label) for label in labels):
        raise ValueError("Invalid DNS label")
    return name


def pack_name(name):
    return b"".join(bytes([len(x)]) + x.encode("ascii") for x in normalize_name(name).split(".")) + b"\0"


def read_name(packet, offset, boundaries=None):
    """Read a possibly compressed DNS name and the next wire offset."""
    parts, seen, end, size = [], set(), None, 1
    jumps = 0
    while True:
        if boundaries is not None:
            boundaries.add(offset)
        if offset >= len(packet) or offset in seen:
            raise ValueError("Invalid DNS name or compression loop")
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            return ".".join(parts).lower(), end if end is not None else offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated compression pointer")
            if end is None:
                end = offset + 2
            target = ((length & 0x3F) << 8) | packet[offset + 1]
            jumps += 1
            if jumps > 16 or not 12 <= target < offset or (boundaries is not None and target not in boundaries):
                raise ValueError("Invalid forward compression pointer")
            offset = target
            continue
        if length > 63 or offset + 1 + length > len(packet):
            raise ValueError("Invalid label length")
        size += length + 1
        if size > 255:
            raise ValueError("DNS name too long")
        if b"." in packet[offset + 1:offset + 1 + length]:
            raise ValueError("Embedded dot")
        parts.append(packet[offset + 1:offset + 1 + length].decode("ascii"))
        offset += 1 + length


def make_query(domain, query_id):
    return struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 0) + pack_name(domain) + struct.pack("!HH", 1, 1)


def parse_response(packet, expected_id, domain):
    if not 12 <= len(packet) <= MAX_PACKET:
        raise ValueError("Truncated DNS header")
    qid, flags, qd, an, ns, ar = struct.unpack_from("!6H", packet)
    if qid != expected_id or not flags & 0x8000 or flags & 0x7800 or qd != 1:
        raise ValueError("Response does not match DNS query")
    if an + ns + ar > 128 or flags & 0x40:
        raise ValueError("Record limit or reserved bit")
    boundaries = set()
    name, offset = read_name(packet, 12, boundaries)
    if offset + 4 > len(packet) or name != normalize_name(domain) or struct.unpack_from("!HH", packet, offset) != (1, 1):
        raise ValueError("Response question does not match")
    offset += 4
    rcode = RCODES.get(flags & 15, f"RCODE_{flags & 15}")
    if flags & 0x0200:
        return {"rcode": rcode, "truncated": True, "addresses": []}
    addresses, cnames = {}, {}
    for idx in range(an + ns + ar):
        owner, offset = read_name(packet, offset, boundaries)
        if offset + 10 > len(packet):
            raise ValueError("Truncated record")
        typ, cls, _, length = struct.unpack_from("!HHIH", packet, offset)
        start = offset + 10
        offset = start + length
        if offset > len(packet):
            raise ValueError("Truncated record data")
        if typ == 41 and packet[start - 6]:
            raise ValueError("Unsupported extended RCODE")
        if idx >= an:
            continue
        if cls != 1 or (flags & 15 and not (flags & 15 == 3 and typ == 5)):
            raise ValueError("Inconsistent answer")
        if typ not in (1, 5, 46):
            raise ValueError("Unexpected record for A query")
        if typ == 46:
            continue
        if typ == 1:
            if length != 4:
                raise ValueError("Invalid A record")
            addresses.setdefault(owner, []).append(str(ipaddress.IPv4Address(packet[start:offset])))
        elif typ == 5:
            alias, next_offset = read_name(packet, start, boundaries)
            if next_offset != offset or owner in cnames or not alias:
                raise ValueError("Invalid CNAME record")
            cnames[owner] = alias
    if offset != len(packet) or addresses.keys() & cnames.keys() or len(cnames) > 16:
        raise ValueError("Conflicting data or record limit")
    result, visited = set(), set()
    while True:
        if name in visited:
            raise ValueError("CNAME loop")
        visited.add(name)
        result.update(addresses.get(name, []))
        if name not in cnames:
            break
        name = cnames[name]
    if cnames.keys() - visited:
        raise ValueError("Disconnected alias")
    return {"rcode": rcode, "truncated": False, "addresses": sorted(result)}


def read_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DNS response timed out")
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ValueError("TCP connection closed before full DNS response")
        data.extend(chunk)
    return bytes(data)


def query(server, port, domain, transport, timeout):
    qid = secrets.randbelow(65536)
    wire = make_query(domain, qid)
    start = time.monotonic()
    deadline = start + timeout
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if transport == "TCP" else socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, port))
        if transport == "TCP":
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            sock.sendall(struct.pack("!H", len(wire)) + wire)
            length = struct.unpack("!H", read_exact(sock, 2, deadline))[0]
            response = read_exact(sock, length, deadline)
        else:
            sock.send(wire)
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            response = sock.recv(MAX_PACKET)
    result = parse_response(response, qid, domain)
    result["latency_ms"] = round((time.monotonic() - start) * 1000, 2)
    return result


BLOCK_MODES = ("auto", "sinkhole", "nxdomain", "nodata")


def classify(result, expect, sinkholes, mode="auto"):
    if result["truncated"]:
        return "WARN", "Truncated response; inspect corresponding TCP result"
    rcode, ips = result["rcode"], result["addresses"]
    if expect == "ALLOW":
        if rcode == "NOERROR" and ips and not set(ips) & sinkholes:
            return "PASS", "Domain resolved to non-sinkhole IPv4 addresses"
        return "FAIL", "Expected a normal IPv4 answer"
    if rcode == "NXDOMAIN":
        observed = "nxdomain"
    elif rcode == "NOERROR":
        if ips and not set(ips) <= sinkholes:
            return "FAIL", "Non-sinkhole IPv4 address returned"
        observed = "sinkhole" if ips else "nodata"
    else:
        return "FAIL", "Resolver error; filtering unknown"
    if mode == "auto" and observed != "sinkhole":
        return "WARN", f"{observed.upper()} is inconclusive without an expected mode"
    if mode not in ("auto", observed):
        return "FAIL", f"Expected {mode}, observed {observed}"
    return "PASS", f"{observed} matches expected response; verify the query log"


def run_check(server, port, domain, expect, protocol, timeout, samples, sinkholes, mode="auto"):
    attempts = []
    for _ in range(samples):
        try:
            result = query(server, port, domain, protocol, timeout)
            status, note = classify(result, expect, sinkholes, mode)
            attempts.append({**result, "status": status, "note": note})
        except (OSError, ValueError) as exc:
            attempts.append({"status": "FAIL", "note": type(exc).__name__, "addresses": []})
    statuses = {a["status"] for a in attempts}
    return {"domain": domain, "expect": expect, "transport": protocol,
            "status": "FAIL" if "FAIL" in statuses else "WARN" if "WARN" in statuses else "PASS",
            "attempts": attempts,
            "median_ms": round(statistics.median([a["latency_ms"] for a in attempts if "latency_ms" in a]), 2)
            if any("latency_ms" in a for a in attempts) else None}


_SYSTEM_LOOKUP = """
import json,socket,sys
try:
    records=socket.getaddrinfo(sys.stdin.read(),None,socket.AF_INET,socket.SOCK_STREAM)
    print(json.dumps({"addresses": sorted(set(r[4][0] for r in records))}))
except socket.gaierror as e:
    print(json.dumps({"error": "Lookup failed", "gai_errno": e.errno}))
"""


def system_lookup(domain, timeout):
    try:
        p = subprocess.run([sys.executable, "-I", "-S", "-c", _SYSTEM_LOOKUP],
                           input=domain + ".", env={k: os.environ[k] for k in ("SystemRoot", "WINDIR")
                                                   if k in os.environ},
                           capture_output=True, text=True, timeout=timeout, check=True)
        return json.loads(p.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"error": type(exc).__name__}


def system_comparison(domain, sinkholes, timeout, direct_rows):
    result = system_lookup(domain, timeout)
    ips = result.get("addresses", [])
    direct_pass = any(r["domain"] == domain and r["expect"] == "BLOCK" and r["status"] == "PASS" for r in direct_rows)
    if not direct_pass:
        assessment = "INCONCLUSIVE: direct DNS blocking was not demonstrated"
    elif set(ips) - sinkholes:
        assessment = "POSSIBLE policy mismatch; system resolver returned a non-sinkhole IPv4 address"
    elif ips:
        assessment = "CONSISTENT: system resolver returned only sinkhole addresses"
    else:
        assessment = "INCONCLUSIVE: system resolver returned no IPv4 answer"
    return {"domain": domain, **result, "assessment": assessment}


def to_html(report):
    esc = lambda x: html.escape(str(x), quote=True)
    label = {"PASS": "pass", "FAIL": "fail", "WARN": "warn"}
    rows = []
    for row in report["checks"]:
        observations = "; ".join(f"{a['status']}: {a.get('rcode', '—')} "
                                 f"{', '.join(a['addresses'])} — {a['note']}" for a in row["attempts"])
        rows.append(f"<tr><td>{esc(row['domain'])}</td><td>{esc(row['expect'])}</td>"
                    f"<td>{esc(row['transport'])}</td><td class='{label[row['status']]}'>{row['status']}</td>"
                    f"<td>{esc(row['median_ms'] if row['median_ms'] is not None else '—')}</td><td>{esc(observations)}</td></tr>")
    sysrows = "".join(f"<li><b>{esc(r['domain'])}</b> {esc(r['assessment'])} "
                      f"({esc(', '.join(r.get('addresses', [])) or r.get('error', 'no answer'))})</li>"
                      for r in report["system_comparison"])
    summary = esc(report["summary"])
    warning = "Redacted report" if report.get("redacted") else "Private report. Do not share."
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>DNSLab Check report</title><style>
body{{font:16px system-ui;background:#f4f7fb;color:#14243b;margin:0;padding:24px}}
main{{max-width:1100px;margin:auto;background:white;padding:28px;border-radius:12px}}
h1{{margin-top:0}}table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{padding:10px;text-align:left;border-bottom:1px solid #dfe6ee;overflow-wrap:anywhere}}th{{background:#edf3fa}}
.pass{{color:#087344;font-weight:bold}}.fail{{color:#b52428;font-weight:bold}}.warn{{color:#976000;font-weight:bold}}.scroll{{overflow-x:auto}}
small{{color:#536579}}@media(max-width:600px){{body{{padding:8px}}main{{padding:14px}}}}
</style><main><h1>DNSLab Check</h1><p><small>{esc(report['utc'])} · v{VERSION}</small></p>
<p>Resolver: <b>{esc(report['server'])}:{report['port']}</b> · {summary}</p>
<div class="scroll"><table><thead><tr><th>Domain</th><th>Expected</th><th>Transport</th><th>Outcome</th><th>Median ms</th><th>Evidence</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<h2>System resolver comparison (optional)</h2><ul>{sysrows or '<li>Not requested.</li>'}</ul>
<p><small>These controlled IPv4 A queries cannot establish network-wide enforcement, DoH/DoT, IPv6 leakage, or DNSSEC validity. Sinkhole/NXDOMAIN results are consistent with blocking, not causal proof. Verify the resolver query log and the domain's blocklist membership. {warning}</small></p></main></html>"""


def ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use an IPv4 address") from exc


def name_arg(value):
    try:
        return normalize_name(value)
    except (ValueError, UnicodeError) as exc:
        raise argparse.ArgumentTypeError("Invalid DNS name") from exc


def repository_boundary(directory):
    """Ignore only empty marker directories. Never follow a gitfile or symlink."""
    if directory.name.casefold() == ".git":
        return True
    marker = directory / ".git"
    try:
        mode = marker.lstat().st_mode
    except FileNotFoundError:
        # Also guard bare repositories and detached Git metadata.
        return (directory / "HEAD").is_file() and (
            (directory / "objects").is_dir() or (directory / "commondir").is_file())
    if not stat.S_ISDIR(mode) or getattr(marker, "is_junction", lambda: False)():
        return True
    # Errors inspecting a marker propagate to the caller and prevent writes.
    with os.scandir(marker) as entries:
        return next(entries, None) is not None


def private_dir_parent(path):
    # macOS places temporary files under the system /var -> /private/var link.
    if sys.platform == "darwin" and path.is_relative_to("/var") and Path("/var").resolve() == Path("/private/var"):
        path = Path("/private/var") / path.relative_to("/var")
    if ".." in path.parts or any(p.is_symlink() or getattr(p, "is_junction", lambda: False)()
                                 for p in (path, *path.parents)):
        raise ValueError("Unsafe path")
    path = path.resolve()
    if path.is_relative_to(Path(__file__).resolve().parent) or any(
            repository_boundary(p) for p in (path, *path.parents)):
        raise ValueError("Repository path")


def private_dir(path):
    private_dir_parent(path)
    info = path.stat()
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("Directory must be private")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["monitor"]:
        from monitor import main as monitor_main
        return monitor_main(argv[1:])
    parser = SafeParser(prog="dnslab.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--server", required=True, type=ipv4, help="IPv4 address of the DNS resolver")
    parser.add_argument("--port", type=int, default=53, help="DNS port (default 53)")
    parser.add_argument("--allow", type=name_arg, action="append", help="Known allowed domain; repeat (default example.org)")
    parser.add_argument("--block", type=name_arg, action="append", required=True, help="Known blocked, otherwise valid domain; repeat")
    parser.add_argument("--block-mode", choices=BLOCK_MODES, default="auto")
    parser.add_argument("--sinkhole", type=ipv4, action="append", default=[], help="Additional trusted sinkhole IPv4 address (default 0.0.0.0)")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--check-system", action="store_true", help="Compare system resolver; may send domains to configured DNS")
    parser.add_argument("--json", type=Path, help="Write machine-readable report (must not already exist)")
    parser.add_argument("--html", type=Path, help="Write standalone report (must not already exist)")
    privacy = parser.add_mutually_exclusive_group()
    privacy.add_argument("--redact", action="store_true", help="Explicit safe output (default)")
    privacy.add_argument("--private-details", action="store_true",
                         help="Include private DNS data in console and exports. Do not share.")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535 or not 1 <= args.samples <= 10 or not 0.1 <= args.timeout <= 15:
        parser.error("port 1–65535, samples 1–10 and timeout 0.1–15 seconds required")
    allow = list(dict.fromkeys(args.allow or ["example.org"]))
    block = list(dict.fromkeys(args.block))
    if set(allow) & set(block):
        parser.error("A domain cannot be both allowed and blocked")
    if len(allow) + len(block) > 30:
        parser.error("Maximum 30 domains per run")
    paths = [p for p in (args.json, args.html) if p]
    try:
        existing = any(p.is_symlink() or p.exists() for p in paths)
    except OSError:
        parser.error("Cannot inspect output directory")
    if existing or len({p.absolute() for p in paths}) != len(paths):
        parser.error("Report paths must be different and must not exist")
    for path in paths:
        try:
            private_dir(path.absolute().parent)
        except (ValueError, OSError, RuntimeError):
            parser.error("Use a private directory outside the repository")
    sinkholes = {"0.0.0.0", *args.sinkhole}
    rows = [run_check(args.server, args.port, domain, expected, proto, args.timeout, args.samples, sinkholes, args.block_mode)
            for expected, domains in (("ALLOW", allow), ("BLOCK", block)) for domain in domains for proto in ("UDP", "TCP")]
    comparison = [system_comparison(d, sinkholes, args.timeout, rows) for d in block] if args.check_system else []
    counts = {s: sum(r["status"] == s for r in rows) for s in ("PASS", "FAIL", "WARN")}
    summary = ", ".join(f"{n} {s}" for s, n in counts.items())
    report = {"version": VERSION, "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "server": args.server, "port": args.port, "sinkholes": sorted(sinkholes),
              "samples": args.samples, "timeout_seconds": args.timeout, "summary": summary,
              "counts": counts, "checks": rows, "system_comparison": comparison}
    if args.private_details:
        print(f"DNSLab Check v{VERSION} | {args.server}:{args.port}")
        for r in rows:
            print(f"{r['status']:4} {r['transport']:3} {r['expect']:5} {r['domain']:<32} {r['median_ms'] if r['median_ms'] is not None else '—'} ms")
            for a in r["attempts"]:
                print("  " + a["status"] + ": " + a["note"] + (" (" + ", ".join(a["addresses"]) + ")" if a["addresses"] else ""))
        for r in comparison:
            print(f"System {r['domain']}: {r['assessment']}")
    print(summary)
    if not args.private_details and not args.redact:
        for row in rows:
            if row["status"] != "PASS":
                print(row["transport"], row["expect"], row["status"],
                      ", ".join(a.get("rcode", a["note"]) for a in row["attempts"]))
        for item in comparison:
            print("System", item["assessment"].split(":")[0])
    if not args.private_details:
        report.update(redacted=True, server="resolver", port="-", sinkholes=[], system_comparison=[], utc="hidden")
        for i, row in enumerate(rows):
            row.update(domain=f"test-{i // 2 + 1}", median_ms=None)
            for attempt in row["attempts"]:
                status = attempt["status"]
                attempt.clear()
                attempt.update(status=status, addresses=[], note="redacted")
    for path, content in ((args.json, json.dumps(report, indent=2)), (args.html, to_html(report))):
        if path:
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as file:
                    file.write(content)
                print("Saved redacted report" if not args.private_details else "Saved private report. Do not share.")
            except OSError:
                print("Cannot write report", file=sys.stderr)
                return 2
    return 1 if counts["FAIL"] else 2 if counts["WARN"] else 0


if __name__ == "__main__":
    sys.exit(main())
