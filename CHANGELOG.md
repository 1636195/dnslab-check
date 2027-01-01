# Change log

## 0.3.0-beta.3

- Hide CLI identifiers by default and require --private-details for raw reports.
- Suppress reflected argument values, minimize subprocess environment and harden report HTML.
- Limit administration paths and reject duplicate fields and common credential prefixes.
- Add privacy regression tests, local release instructions and a pinned Gitleaks check.

## 0.3.0-beta.2

- Show snapshot privacy, timestamp, observed coverage and text equivalents for timeline colors. Improve keyboard focus and touch controls.


## 0.3.0-beta.1

- Add responsive Spanish dashboard with offline navigation, dark mode and SVG latency charts.
- Include incident history, guided diagnostics, optional display aliases and latency warnings.
- Add synthetic preview generator. SQLite schema 2 stays unchanged.

## 0.2.0-beta.3

- Separate filtering incidents from DNS availability and migrate SQLite to schema 2.
- Share blocking modes and warn on ambiguous responses.
- Add offline profile checks, private profile enforcement and diagnostic exit codes for --once.
- Distinguish stale, stopped and one-shot snapshots.

## 0.2.0-beta.2

- Package the verified beta.1 source for GitHub with an example profile and Spanish release notes.
- Keep runtime behavior and SQLite schema unchanged.


## 0.2.0-beta.1 — local revision

- Accept empty .git markers while protecting repositories and worktrees.
- Suppress identifiers, diagnostics and paths on redacted standard output.

## 0.2.0-beta — local build

- Add foreground monitoring with per-transport incidents, SQLite history and local HTML with optional resolver console links.
- Add optional file redaction and require private report directories.
- Bound DNS decompression and reject conflicting answers.
- Refresh pinned actions, schedule Dependabot and target Python 3.11+.
- Keep the original CLI and its 20 tests.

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
