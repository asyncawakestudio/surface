# surface design

surface discovers a domain's external attack surface: the hosts it exposes,
what runs on them and how they are configured. This document describes how
the module is put together and the rules its code follows. For how to use it,
see the [README](../README.md).

## Goals

- **Collect, don't judge.** surface reports what it observes. Weak SPF, TLS
  1.0, missing post-quantum key exchange or a CVE are recorded as facts;
  deciding whether they break a policy (CNSA 2.0, an internal baseline) is
  left to the consumer, such as surface-cloud.
- **One engine, several front-ends.** The CLI, the MCP server and Go callers
  (surface-cloud) all drive the same `asm` package with the same options.
- **Safe defaults.** Anything that sends many requests, guesses names or
  probes infrastructure the domain's owner may not control is opt-in.
- **Comparable results.** A `Result` is plain JSON that can be stored and
  diffed against a later scan.

## Non-goals

- Exploitation, authentication or crawling. surface only connects, reads
  what is offered and fingerprints it.
- Scoring or prioritising findings.
- Continuous monitoring and storage; that is surface-cloud's job.

## Layout

```
cmd/surface         CLI entry point: flags, banner, progress, exit codes
internal/scan       Params shared by both front-ends -> asm.Options; run helper
internal/mcp        MCP server (JSON-RPC 2.0 over stdio), one tool: scan
internal/output     Result renderers: txt, json, csv, xml
internal/termui     Colour palette and terminal detection
asm                 The engine: stages, types, diffing
asm/data            Built-in data (subdomain wordlist)
```

Dependencies point one way: `cmd` and `internal/mcp` -> `internal/scan` ->
`asm`; `internal/output` reads `asm` types. `asm` imports nothing from
`internal`, so it can be used as a library.

## The engine (`asm`)

### API

```go
scanner := asm.New(asm.Options{...})          // zero values take defaults
res, err := scanner.Run(ctx, asm.Target{Domain: "example.com"}, progress)
diff := asm.Compare(prev, res)
```

- `Options` holds every knob; `withDefaults` fills zero values, so callers set
  only what they change. A `Scanner` is immutable and safe for concurrent use.
- `Target` is what to scan. `Target.Hosts` restricts the scan to an approved
  list (enumeration is skipped; hosts outside the domain fail with
  `ErrHostOutOfScope` before any traffic). `Target.KnownSubdomains` carries
  hosts from earlier scans forward so they are re-checked even when passive
  sources stop reporting them.
- `ProgressFunc` is called as each top-level stage starts.

### Pipeline

`Scanner.Run` validates the options up front, then runs the stages in a fixed
order, each feeding the next:

| Stage | Tool | Input | Output | Default |
|-------|------|-------|--------|---------|
| subdomains | subfinder, optional wordlist brute-force | domain | `Subdomains` | always |
| dns | dnsx, miekg/dns | subdomains | `DNSRecords`, `ZoneTransfers`, resolved hosts | always |
| ipdr | ipinfo.io | resolved IPs | `IPInfo` | on |
| cloud | IP ranges, CNAMEs, Entra ID endpoints | records, IPs | `CloudAssets`, `Identity`, `PublicBuckets` | on (guessing parts opt-in) |
| ports | naabu, nmap service probes | resolved IPs | `PortScans` | opt-in |
| web | httpx, wappalyzer | hosts, open ports | `Web` | on |
| vulns | NVD, vulnx | service and technology CPEs | `Vulnerabilities` | opt-in |
| certs | tlsx, ztls, crypto/tls, utls | hosts, TLS ports from ports and web | `TLSCerts` | on (cipher enumeration opt-in) |

Rules the pipeline keeps:

- **Fail early.** Invalid combinations (`--services` without `--ports`,
  `--tls-ciphers` with `--skip certs`, a missing nmap probes file) are
  rejected before any traffic, not after minutes of enumeration.
- **Record what ran.** Every stage, and every opt-in sub-check, appends to
  `Result.Stages`, so "nothing found" can be told apart from "not looked
  for". `Compare` only diffs a section when both results ran it.
- **Later stages reuse earlier ones.** The web stage probes open ports when
  there was a port scan; the certs stage adds HTTPS ports from the web stage
  and TLS ports from service detection; vulns works from services and web
  technologies.
- **Bounded concurrency.** Fan-out goes through `forEach`, a semaphore-bounded
  loop that stops on context cancellation. Each stage has its own concurrency
  and timeout option.
- **Cancellation.** Every stage takes the caller's context; cancelling it (CLI
  interrupt, MCP `notifications/cancelled`) stops the scan.

### TLS and post-quantum checks

The certs stage runs, for each `host:port`:

1. **Certificate:** a tlsx handshake (auto mode) records the leaf
   certificate, the negotiated version and cipher suite.
2. **Post-quantum key exchange:** a TLS 1.3 handshake with crypto/tls
   offering only ML-KEM groups (`MLKEM1024`, `SecP384r1MLKEM1024`,
   `X25519MLKEM768`, `SecP256r1MLKEM768`). If refused, a classical handshake
   confirms the endpoint is up, giving `none`; if both fail the field stays
   empty, so an unreachable host is not reported as lacking ML-KEM. Either
   handshake yields the certificate's key and signature algorithms
   (`ML-DSA-*` included).
3. **Protocol versions:** tlsx with ztls tries `ssl30` through `tls13`, one
   handshake each.
4. **Cipher suites (opt-in):** per accepted version, every suite is offered
   alone: about 340 via ztls for SSL 3.0 to TLS 1.2, and the three
   GCM/ChaCha20 TLS 1.3 suites via a utls Chrome-like ClientHello, since
   neither ztls nor crypto/tls can restrict TLS 1.3 suites. About a thousand
   handshakes per endpoint, hence opt-in.

Suites are reported by IANA name, without tlsx's weak/secure labels, in line
with "collect, don't judge". Certificates are never verified: the probes
inspect what is offered, they don't trust it. Only direct TLS is covered, not
STARTTLS or SSH.

### Diffing

`Compare(prev, cur)` produces a `Diff` with added, removed and changed items
per section. Items are keyed by identity (host, `host:port`, record
type and value, CVE ID). A certificate counts as changed when its fingerprint
changes, or when its post-quantum key exchange, protocol versions or cipher
suites change between two scans that both recorded them.

## Front-ends

- **`internal/scan`** defines `Params`, the knobs both front-ends expose, and
  converts them to `asm.Options`. It also sets front-end defaults that differ
  from the engine's, e.g. a connect port scan (no root needed) where the
  engine defaults to SYN.
- **CLI (`cmd/surface`)** parses flags, writes progress to stderr and the
  report to stdout or a file whose extension picks the format.
- **MCP (`internal/mcp`)** serves `initialize`, `tools/list` and `tools/call`
  over newline-delimited JSON-RPC. Scans run concurrently, one goroutine per
  call, each cancellable by request ID. The tool returns the full `Result`
  as JSON text.

### Output

`internal/output` renders a `Result` as:

- **txt:** one greppable line per finding, `[kind] subject [detail]...`,
  coloured on a terminal only.
- **json:** the `Result` itself, the stable format for machines.
- **csv / xml:** the same rows flattened to `type, host, ip, port, field,
  value`.

## Security and safety

- **Authorization.** The README and MCP description state that only owned or
  authorized targets may be scanned; `Target.Hosts` lets a caller pin the
  scope.
- **Opt-in for intrusive or noisy checks:** port scan, service probes, cloud
  name guessing, bucket listing, subdomain brute-force, CVE lookups and
  cipher enumeration.
- **Secrets from the environment only.** API keys are never flags or tool
  arguments, so they don't appear in `ps`, shell history or MCP transcripts.
- **Read-only.** Bucket checks read listings, never objects; TLS probes
  complete a handshake and close.

## Testing and release

- `make test`: `go vet` and unit tests with the race detector. Network
  behaviour is tested against local servers (`httptest`, local TLS listeners)
  so tests run offline.
- `make test-integration`: live tests behind the `integration` build tag.
- CI checks `gofmt`, a tidy `go.mod` with no `replace` directives, vet and
  tests on every pull request.
- Releases are cut by release-please from Conventional Commit messages and
  built by GoReleaser.

## Extending

To add a check:

1. Put the probe in its own file in `asm`, with its result type in the
   matching `Result` field (or a new one). Keep values factual.
2. If it is noisy or guesses names, add an `Options` flag, a `Stage` constant
   recorded in `Result.Stages`, and an early validation error for invalid
   combinations.
3. Teach `Compare` how to diff it, keyed by identity, only when both scans
   ran it.
4. Wire the flag through `internal/scan.Params`, the CLI and the MCP schema,
   render it in `internal/output`, and document it in the README.
5. Test it offline against a local server.
