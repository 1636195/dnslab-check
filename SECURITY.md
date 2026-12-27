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
