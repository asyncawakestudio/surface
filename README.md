# surface

[![Downloads](https://img.shields.io/github/downloads/asyncawakestudio/surface/total)](https://github.com/asyncawakestudio/surface/releases)

How exposed are you?

> Only scan domains you own or are authorized to test. See
> [Disclaimer](#disclaimer).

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
API keys, the MCP server and the Go API, and [docs/design.md](docs/design.md)
for how surface is built.

## Disclaimer

**For authorized use only**. This tool is provided for educational and
legitimate security testing purposes. You are solely responsible for obtaining
proper authorization before use. Unauthorized use may be illegal.

Provided "as is," with no warranties. The authors are not liable for any misuse
or damages.

_Use at your own risk._

## License

[MIT](LICENSE).
