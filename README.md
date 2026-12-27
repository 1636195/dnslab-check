# DNSLab Check

A small, dependency-free DNS diagnostic tool for homelab operators, students and anyone running a DNS filtering resolver such as Pi-hole or AdGuard Home. It combines controlled, repeatable IPv4 DNS queries with a human-readable report. The initial release is an experimental utility, not a network security audit.

## Why this exists

Checking whether Pi-hole responds is not the same as checking whether it correctly filters traffic. DNSLab checks a known allowed domain and a known blocked domain over both UDP and TCP, repeats samples, records response codes and latency, and can compare results with the operating system resolver.

## Requirements

Python 3.9+ (prefer a currently supported Python release) on Linux, Windows or macOS. No package installation, root access, containers, credentials, or firewall changes are required. Run it on a client that can reach your resolver.

## Quick start

Download or clone this repository. Inside its directory:

```sh
python3 dnslab.py --server 192.0.2.53 --block doubleclick.net --html report.html --json report.json
```

On Windows use `py -3` instead of `python3`.

**Replace the example IP with your real DNS resolver.** Replace the ad domain with one you have confirmed is otherwise valid and in your own blocklist. For Pi-hole, the query log and domain management page can establish whether it is blocked. Do not query random URLs or generate ad clicks. The command sends only DNS queries. Report filenames must not already exist. On POSIX, new reports have owner-only read/write permissions. Windows uses the folder ACL. Reports are not anonymized; keep them outside any Git repository. By default, the allowed test is `example.org`. Use `--allow` and `--block` repeatedly for multiple domains.

To compare the client OS's own DNS results against the specified resolver:

```sh
python3 dnslab.py --server 192.0.2.53 --block doubleclick.net --check-system --html system-report.html
```

The optional comparison can send those domains to the currently configured OS resolver. It may show a possible policy mismatch, never a definitive leak. OS caching, local hosts files, VPNs and search behavior may affect results; this comparison does not enumerate resolver routes or detect browser DoH. It is not included in the mandatory checks or exit codes.

### Other options

- `--samples 3`: number of samples (1–10); default 3.
- `--timeout 2`: timeout per query, seconds (0.1–15).
- `--port 53`: custom DNS port, useful for an isolated test server.
- `--sinkhole 192.0.2.53`: additional sinkhole address; repeat as needed and only specify verified sinkholes. `0.0.0.0` is included by default.
- `--version` and `--help`: release and complete CLI details.

## Interpreting results

| Result | Meaning |
| --- | --- |
| PASS (ALLOW) | A domain returned IPv4 A addresses, with none configured as sinkholes. |
| PASS (BLOCK) | NXDOMAIN or only configured sinkhole addresses, consistent with the expected blocking policy. |
| WARN | A truncated answer or no A record for a blocked hostname; inconclusive. |
| FAIL | Timeout, malformed response, resolver error or policy mismatch. |

Exit codes: **0** all direct checks passed, **1** one or more failed, **2** an inconclusive direct check (or argument/report-writing error). Latency is an application-observed round trip including TCP connection overhead and may include cached responses. It is not a WAN benchmark.

**Limitations:** IPv4 A queries only, not a proof of network-wide blocking, browser ad blocking, IPv6 leakage, encrypted DNS, DNSSEC, DNS redirection, or upstream behavior. NXDOMAIN can occur without a blocklist match: independently confirm the domain exists and inspect resolver query logs to attribute the result to Pi-hole. A successful direct query does not prove DHCP correctly assigns the resolver. Test representative clients individually. Use appropriate permission for network testing. No background tasks, scanning, account changes, external telemetry or uploads. Reports may contain private IPs and query names; redact them before publishing.

## Development

From this repository root:

```sh
python3 -m unittest discover -s tests -v
```

The suite uses a fake DNS server bound to localhost, unit tests packet decoding, and runs the CLI against both transports, including JSON/HTML verification. It requires no public network or real Pi-hole.

## Status and roadmap

Initial prototype. No claim is made about downloads, adoption or published benchmark performance. Next steps: validate on real Pi-hole clients, collect opt-in anonymized examples, improve configuration diagnostics, and investigate IPv6/AAAA and encrypted DNS as separate features.

Contributions: file an issue with Python version, OS, expected result and redacted output; include tests for changes. Do not include passwords, tokens, private network topology or unredacted query logs.

License: MIT.
