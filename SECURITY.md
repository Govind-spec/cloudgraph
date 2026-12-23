# Security policy

Please report vulnerabilities privately through **Security → Report a vulnerability** in this repository, and not in a public issue. Remove account IDs, ARNs and policy documents of real environments from your report. A minimal synthetic snapshot that shows the problem is best.

Two kinds of problems are in scope:

- **CloudGraph itself**: for example a snapshot that executes script in the web app, escapes the terminal, or makes the CLI write outside the chosen folder.
- **Wrong answers**: a request that AWS allows and CloudGraph denies, or an escalation path it does not find. For a security tool these are vulnerabilities. Check [Limitations](docs/limitations.md) first.

Never attach a snapshot of a real account to an issue.
