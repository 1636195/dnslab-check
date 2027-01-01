# Security and privacy
DNSLab Check is an experimental client-side diagnostic tool. It makes direct
IPv4 DNS A queries to the explicitly selected resolver and never operates a
server, scans networks, alters DNS settings, joins networks, opens firewall
ports, requires privileged access, collects telemetry or uploads reports.
The optional system comparison uses the OS resolver and may disclose the
specified domains to its configured service.

Only run on networks and resolvers you are authorized to test. No public
resolver is contacted by default unless you explicitly select it. Avoid
running with elevated privileges. Generated JSON and HTML may contain
network addresses or hostnames: store outside the Git checkout, do not
publish them, and redact before sharing. POSIX reports are created with
permissions 0600; on Windows use a private folder with appropriate ACLs.

For vulnerabilities, contact the repository maintainer privately through
GitHub private vulnerability reporting if enabled. Do not post secrets,
private topology or exploit-ready details in a public issue.

This project is beta-quality and has not undergone independent penetration
testing. A passing result is not proof of network-wide DNS enforcement.

## Local 0.2.0-beta review

Base main 18c1fe1e64dd1c21a0143450b00583ff0ccae4f2. Rechecked the latest release tags and exact pins against the official GitHub repositories. The supplied 27 December review reported 31 affected package entries (6 critical, 40 distinct advisories) versus 17 (0 critical). Fresh npm audit results below use each pinned package.json and package-lock.json in isolation with `npm audit --omit=dev --ignore-scripts --json`. No package installation, scripts or audit fix. Advisory data changes over time.

| Action | Moderate | High | Critical |
|---|---:|---:|---:|
| checkout 4.2.2 | 8 | 2 | 0 |
| setup-python 5.6.0 | 9 | 4 | 1 |
| [checkout 7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1) | 1 | 1 | 0 |
| [setup-python 7.1.0](https://github.com/actions/setup-python/releases/tag/v7.1.0) | 5 | 1 | 0 |

Remaining entries include semver and undici in both actions, plus @actions/cache, @actions/glob, fast-xml-parser and minimatch in setup-python. These counts describe dependency trees, not unique vulnerabilities, exploitability or the exact bundled JavaScript. No npm runtime dependency. CI has not run remotely. Review weekly Dependabot changes manually, retain full pins and read-only permissions. Enable CodeQL, secret scanning, push protection, branch protection with required checks, and private vulnerability reporting manually where available.

Use trusted, owner-controlled parent directories. The monitor requires POSIX directory locking and private storage (0700/0600), refuses symlinks and uses DELETE journaling. Native Windows monitor support awaits ACL verification. CLI users on Windows must restrict inherited ACLs themselves. Same-user adversaries, concurrent parent path replacement and offline inspection of the profile fingerprint are outside the protection offered. A crash may leave a private .snapshot- temporary file. Report redaction strips addresses, names, notes, system results, timestamps and per-check latency from exports. In beta.1, redacted standard output contains only counts and generic save confirmations. Shell history and process arguments are outside this protection. Empty .git directory markers are ignored. Gitfiles, nonempty metadata and the application directory remain blocked. Review before sharing. Snapshot aliases still reveal timing and availability.

DNS is unauthenticated. The bounded parser targets ordinary A/CNAME replies, checks framing but does not validate all authority/additional RDATA, and may reject unusual legal compression or unsupported answer types. IPv6, DNSSEC, encrypted DNS, real Pi-hole behavior and cross-platform performance remain unverified.

An opt-in admin_url exposes the resolver IPv4 in the private snapshot link. Never share that HTML. No credentials, automatic requests or login integration. Prefer authenticated HTTPS. DNSLab cannot verify the destination service or redirects.


## Beta 3

Use a regular single-link private profile owned by the current user. The offline check validates structure and permissions only. It cannot confirm authorization, reachability or filtering. A fixed local script pinned by SHA-256 in the Content Security Policy compares the snapshot time against the browser clock. It makes no requests. The freshness indicator cannot authenticate the monitor or establish that a process is still running. No external JavaScript is loaded.


## 0.3 dashboard

The offline UI embeds its CSS and two fixed, hash-authorized scripts (one for controls, one for live freshness). No remote libraries are used. Treat the source directory as trusted code. The optional alias is visible in the HTML, alongside any configured administration link. Keep snapshots private. The demo has no network targets to open.


## Secrets and publication checks · 0.3.0-beta.3

DNSLab requires no credentials. Keep all private files outside the checkout. Never put secrets in domains, aliases, URL paths, arguments or issue reports. Common prefixes are rejected as a precaution. Unknown credential formats can still pass. The local dashboard is private and can include server URLs. The one-shot CLI hides identifiers by default. Opting into --private-details changes both files and console output. --check-system remains optional and may disclose test names to the OS resolver.

Before committing, review staged names and the diff in a private terminal. Use a trusted local scanner outside the checkout. With Gitleaks 8.30.1 on PATH, run from the project root in a clean checkout.

```sh
git diff --cached --name-status
git diff --cached --check
gitleaks dir --redact=100 --ignore-gitleaks-allow .
gitleaks git --log-opts=--all --redact=100 --ignore-gitleaks-allow .
python3 -m unittest discover -s tests -q
```

The Linux CI job downloads the official [Gitleaks archive](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1), checks its pinned SHA-256 and scans Git changes locally. It uploads no report. Check the digest when updating. No change to the Python runtime. CI executes after a push. Enable [push protection](https://docs.github.com/en/code-security/concepts/secret-security/command-line-push-protection) and secret scanning in repository settings, then require tests and secrets-check in branch protection. Restrict changes to workflows through review. Never add write permissions or secrets to untrusted PR jobs.

If a real secret is suspected, stop sharing the artifact, revoke or rotate the credential at the issuer, review use and notify the maintainer privately. Review history, logs, caches, forks and releases for copies. Coordinate any history rewrite with maintainers. Deleting a file alone does not revoke a key. No scanner proves absence of secrets.

References include [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) and [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use).
