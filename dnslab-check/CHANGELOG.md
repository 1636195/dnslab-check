# Change log

## 0.1.1 — pre-publication hardening

- Owner-only report permissions on POSIX; refuse existing report paths.
- Reject CNAME loops and add security-focused tests.
- Use documentation-only IPv4 examples and ignore generated reports.
- Pin CI actions to reviewed release commits; do not persist checkout credentials.

## 0.1.0 — initial prototype

- Read-only IPv4 DNS A queries over TCP and UDP.
- Configurable allowed and blocked domains, repeated latency samples, and sinkhole addresses.
- Explicit PASS, FAIL, and WARN classifications.
- Optional system resolver comparison, indicative only.
- JSON and standalone HTML reports.
- 18 local deterministic tests, including integration with a simulated resolver.

Real Pi-hole deployment and cross-platform CI have not yet been verified.
