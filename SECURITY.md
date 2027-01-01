# Security Policy

## Supported versions

Only the latest [release](https://github.com/asyncawakestudio/surface/releases)
is supported with security updates.

## Reporting a vulnerability

**Please do not open public issues for security vulnerabilities.**

Email **contact@asyncawake.studio** with:

- A description of the vulnerability and its impact.
- Steps to reproduce (commands, a proof-of-concept, or output).
- The affected component (CLI flag, scan stage, the MCP server, the Go API).

We will acknowledge your report within **3 business days** and aim to provide a
fix or mitigation within **14 days**, depending on severity.

## Scope

surface is a command-line tool you run yourself; it has no hosted service. In
scope is the security of the tool and how it handles input and its environment:

- The `surface` CLI and the MCP server (`surface mcp`).
- Input handling across the discovery stages (DNS, HTTP, TLS, ports, cloud).
- Reading of local files and environment (wordlists, probe files, API keys).
- Command, path, injection or resource-exhaustion issues in first-party code.

Out of scope:

- Findings that surface *reports* about a scanned target — that is the tool
  working as intended, not a vulnerability in surface.
- Scanning a host you are not authorized to scan — that is the operator's
  responsibility (see the Disclaimer in the README), not a flaw in the tool.
- Denial-of-service against third-party targets.
- Vulnerabilities in third-party dependencies (ProjectDiscovery libraries,
  nmap, Go standard library) — please report those upstream; we will bump the
  dependency once a fix is released.
- Social engineering, or issues requiring physical access.

## Recognition

We credit reporters in the fix's release notes (with permission). We do not
currently offer a monetary bounty.

## References

- [`docs/security-appsec-report.md`](docs/security-appsec-report.md) — latest source-code AppSec assessment.
