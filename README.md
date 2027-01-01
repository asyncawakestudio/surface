# surface

[![Downloads](https://img.shields.io/github/downloads/asyncawakestudio/surface/total)](https://github.com/asyncawakestudio/surface/releases)

How exposed are you?

> Only scan domains you own or are authorized to test. See
> [Disclaimer](#disclaimer).

## Table of Contents

- [Install](#install)
- [Usage](#usage)
- [Technology](#technology)
  - [Workflow (Agile)](#workflow-agile)
  - [Inventory](#inventory)
  - [Design](#design)
  - [Security](#security)
  - [Compliance](#compliance)
- [Product](#product)
  - [Roadmap](#roadmap)
- [Disclaimer](#disclaimer)
- [License](#license)

## Install

Download `surface` for your platform from
[Releases](https://github.com/asyncawakestudio/surface/releases), or build
from source (Go 1.27.3+; older Go versions download it automatically):

```sh
go install github.com/asyncawakestudio/surface/cmd/surface@latest
```

## Usage

```sh
surface example.com                      # default stages, txt report to stdout
surface --ports --services --vulns example.com
surface --tls-ciphers --output report.json example.com
surface mcp                              # run as an MCP server on stdio
```

See [docs/DOCS.md](docs/DOCS.md) for every flag, what each stage collects,
API keys, the MCP server and the Go API.

## Technology

### Workflow (Agile)

1. Planning
1. Requirements analysis
1. Design
1. Development
1. Testing
1. Deployment
1. Maintenance

### Inventory

- Language - Go
- Discovery - subfinder, dnsx, httpx, naabu, tlsx (ProjectDiscovery), nmap
- CVE intelligence - NVD, ProjectDiscovery vulnx
- Interfaces - CLI and an MCP server (stdio)
- Distribution - GoReleaser, GitHub Releases, `go install`

### Design

See [docs/design.md](docs/design.md) for how surface is built.

### Security

Report vulnerabilities via [SECURITY.md](SECURITY.md) — do not open public
issues. Latest assessment:
[`docs/security-appsec-report.md`](docs/security-appsec-report.md), a
source-code AppSec review (OWASP, NIST, PTES, MITRE).

### Compliance

Assessments are skills under [`.claude/skills/`](.claude/skills/), run on
demand rather than tracked on the roadmap. Each writes its report to `docs/`:

- [`docs/security-appsec-report.md`](docs/security-appsec-report.md) — source-code AppSec assessment

## Product

surface is an attack-surface discovery engine: given a domain, it maps the
externally reachable footprint — subdomains, DNS, hosting, HTTP, TLS and,
optionally, ports, services and known vulnerabilities.

### Roadmap

One PR per sub-task. Commit scopes (`fix()`, `feat()`, `chore()`) must match a
sub-task ID. Sub-tasks are tracked in [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Disclaimer

**For authorized use only**. This tool is provided for educational and
legitimate security testing purposes. You are solely responsible for obtaining
proper authorization before use. Unauthorized use may be illegal.

Provided "as is," with no warranties. The authors are not liable for any misuse
or damages.

_Use at your own risk._

## License

[MIT](LICENSE).
