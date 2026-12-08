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

## CLI

```shell
└─$ ./bin/surface --help
surface — attack surface discovery

Usage:
  surface [flags] <domain>
  surface mcp           run as an MCP server on stdio
  surface version

By default these stages run: subdomains, dns, ipdr, cloud, web, certs.
The port scan is opt-in (--ports) since it probes every IP the domain
resolves to, including hosting and CDN infrastructure you may not own.

Output:
  --output <dest>       where/how to write results (default: txt to stdout).
                        A file path picks the format by extension
                        (report.json, hosts.csv, out.xml, scan.txt); a bare
                        format name (json, csv, xml, txt) writes to stdout.
  --skip <stages>       comma-separated stages to skip: ipdr, cloud, web,
                        certs
                        (subdomains and dns are always run)
  --subdomain-brute-force
                        after subfinder, also try each label of a wordlist
                        as <label>.<domain> (one DNS query per label)
  --cloud-storage       also look for public AWS S3, Google Cloud and Azure
                        buckets named after the domain (guesses names)
  --cloud-services      also look for Azure, Google Cloud, Microsoft 365 and
                        Okta resources named after the domain (guesses names)
  --tls-ciphers         list every cipher suite each TLS endpoint accepts,
                        per protocol version (about 1,000 handshakes per
                        endpoint)
  --ports               also run the port scan (all 65535 TCP ports by default)
                        (not available in Windows ARM64 builds)
  --services            with --ports, identify the service on each open port
                        (product, version, CPEs) using nmap's service probes;
                        needs nmap installed or --service-probes
  --vulns               look up the CVEs affecting each detected service's
                        and web technology's version (NVD), with exploitation
                        data from ProjectDiscovery's vulnx (KEV, EPSS, PoCs)
  --quiet               suppress the banner and progress logging on stderr
  --no-color            don't colour the output (also: NO_COLOR=1); output
                        that isn't a terminal is never coloured

Tuning (all optional):
  --subfinder-config <f>    subfinder provider-config.yaml with API keys
                            (defaults to subfinder's own ~/.config path)
  --subdomain-wordlist <f>  wordlist for --subdomain-brute-force, one label per
                            line (default: built-in SecLists top 5,000)
  --resolvers <list>        comma-separated DNS resolvers, e.g. udp:1.1.1.1:53
  --max-time <dur>          subfinder enumeration cap, e.g. 90s or 10m
  --port-type <t>           connect | syn (default connect; syn needs root
                            and libpcap)
  --port-spec <s>           -, 1-1000, 80,443 (default -)
  --port-rate <n>           packets/sec for the port scan
  --service-probes <f>      nmap-service-probes file for --services
                            (defaults to a local nmap installation's copy)

API keys, from the environment only (all optional):
  <SOURCE>_API_KEY          subdomain sources, e.g. VIRUSTOTAL_API_KEY,
                            SHODAN_API_KEY (or --subfinder-config)
  IPINFO_TOKEN              ipinfo.io
  NVD_API_KEY               NVD, for --vulns: 10x higher rate limit
  PDCP_API_KEY              ProjectDiscovery Cloud, for --vulns
```

The txt report prints one line per finding, the kind first, then the details
in brackets, so it can be grepped (`surface example.com | grep '^\[web\]'`).
On a terminal it's coloured; progress goes to stderr:

```
[INF] Enumerating subdomains for example.com
[INF] Found 3 subdomains, 9 DNS records, 2 cloud assets, 2 web pages, 2 certificates in 41s
[subdomain] www.example.com [crtsh,virustotal]
[dns] www.example.com [A] [203.0.113.5]
[dns] _dmarc.example.com [TXT] [v=DMARC1; p=reject]
[cloud] www.example.com [AWS CloudFront] [cname]
[identity] example.com [Microsoft Entra ID] [tenant 0e7f1b6a-...] [EU] [managed] [openid]
[port] 203.0.113.5:443 [tcp] [http/tls nginx 1.25.3]
[web] https://www.example.com [200] [Example] [Nginx:1.25.3,WordPress:6.4.1] [cloudfront]
[vuln] 203.0.113.5:443 [CVE-2023-44487] [high] [7.5] [http/tls nginx 1.25.3] [KEV] [HTTP/2 Rapid Reset]
[cert] www.example.com:443 [www.example.com] [issuer: R3] [expires 2026-12-01] [tls12,tls13] [pq: X25519MLKEM768] [ECDSA-P256]
[cipher] www.example.com:443 [tls12] [TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256]
```

The `syn` port scan sends raw packets, so it needs root (or `CAP_NET_RAW`)
and libpcap installed at runtime (`apt install libpcap0.8`, preinstalled on
macOS). `connect` needs neither.

### Subdomains

Collected from passive sources with
[subfinder](https://github.com/projectdiscovery/subfinder) (certificate
transparency, VirusTotal, Chaos...). With `--subdomain-brute-force`, each
label of a wordlist is then tried as `<label>.<domain>` and kept if it
resolves; those names have source `bruteforce`.

- **Wordlist:** SecLists' top 5,000 subdomains by default (built in, MIT);
  pick another with `--subdomain-wordlist <file>`, one label per line.
- **Wildcard DNS:** random names are resolved first; a guess whose answer
  matches theirs is dropped, since under a wildcard every name resolves.
- **Opt-in:** one DNS query per label not already found (about 5,000 by
  default).

### Services (`--services`)

Identifies what runs on each open port: name, product, version, TLS, banner
and CPEs (CPE 2.3, the identifiers vulnerability databases use).

- **Requires** `--ports` and nmap's `nmap-service-probes` file, from a local
  nmap install (`apt install nmap`, `brew install nmap`) or `--service-probes`.
  Not bundled: it is under nmap's license. The scan stops at the start if it
  is missing.
- **Intrusive:** sends protocol probes to every open port, not just a
  connection attempt.

### Cloud (on by default)

Shows what runs where and who signs users in. No requests go to the target.

- **Hosts on cloud and edge services:** each host's addresses are matched
  against AWS's published IP ranges (naming the service and region, e.g.
  `AWS EC2 us-east-1`) and other providers' ranges (Azure, Google Cloud,
  Cloudflare, Akamai...), and its CNAME against known services
  (`*.elb.amazonaws.com` → Elastic Load Balancing, `*.azurewebsites.net` →
  App Service, `*.cloudfront.net`, Heroku, Vercel, Netlify...).
- **Identity:** the domain's Microsoft Entra ID tenant from Microsoft's
  public sign-in endpoints: tenant ID and region, whether sign-in is managed
  or federated (and the federation server, e.g. ADFS), and the other domains
  verified in the tenant, as far as Microsoft discloses them. Google
  Workspace is detected from MX records.
- **`--cloud-services`** (opt-in) guesses resources named after the domain
  (`example`, `example-dev`, `examplecom`...) and keeps those whose DNS name
  exists: Azure App Service, Key Vault, SQL Database, Container Registry,
  Cosmos DB, API Management, Service Bus, Redis, SharePoint, Google App
  Engine and Firebase, plus Okta orgs. About 300 DNS queries; services with
  wildcard DNS are skipped. A match may belong to someone else.
- **`--cloud-storage`** (opt-in) looks for AWS S3, Google Cloud Storage and
  Azure Blob containers named after the domain that anyone can list. It
  guesses names from the domain and common words (`example-backups`,
  `static-example`, `examplecom-dev`...): about 250 anonymous requests to S3,
  Google Cloud and Azure, plus 10 container guesses per Azure account that
  exists. It reads listings only, never objects. A bucket named after you may
  belong to someone else, so check its owner before acting.
- Turn it off with `--skip cloud`.

### DNS (always on)

Collects each host's A, AAAA, CNAME, MX, NS, TXT and CAA records, and tries a
zone transfer (AXFR) from each of the domain's nameservers, listing those that
allow one.

- **Email:** for the root domain and each host with MX records (domains
  without MX records are skipped), it also collects what email security
  depends on: SPF (TXT), DMARC (`_dmarc`), MTA-STS (`_mta-sts`), TLS-RPT
  (`_smtp._tls`), BIMI (`default._bimi`), DKIM keys under common selectors
  (`selector1`, `google`, `k1`, `s1`... DKIM keys can't be listed, so others
  are missed), the mail servers' TLSA records (DANE, `_25._tcp.<mx>`), and the
  SPF records of the domains SPF includes or redirects to (up to 20), which
  can be outside the domain. About 30 queries per mail domain.

surface reports what it finds and doesn't grade it: findings that can be
worked out from the results, such as weak SPF or DMARC records, missing CAA,
subdomain takeover risks or weak TLS settings, are left to whatever consumes
them.

### Web (on by default)

Requests each host over HTTPS, falling back to HTTP, with
[httpx](https://github.com/projectdiscovery/httpx) and records the status,
redirect target, title, web server, technologies with versions (Wappalyzer
fingerprints, e.g. `WordPress 6.4.1`) and the CDN or WAF in front of it.

- **Ports:** with `--ports`, every open port that may serve HTTP (ports where
  `--services` found e.g. SSH are skipped); otherwise 80 and 443.
- One row per site: an IP and port often serve several hosts.
- Redirects are not followed, so a `301` shows where it points.
- Turn it off with `--skip web`.

### Certificates, TLS versions, ciphers and post-quantum TLS (on by default)

Connects to each host's TLS ports (443, plus HTTPS ports from the web stage
and TLS ports found by `--services`) with
[tlsx](https://github.com/projectdiscovery/tlsx) and records the leaf
certificate, the TLS version and cipher suite negotiated, and every protocol
version the endpoint accepts (`tls_versions`: `ssl30`, `tls10`, `tls11`,
`tls12`, `tls13`; one handshake each).

With `--tls-ciphers` (opt-in), it also lists every cipher suite the endpoint
accepts for each of those versions (`cipher_suites`, IANA names), one
`[cipher]` line per suite in the txt report:

- **SSL 3.0 to TLS 1.2:** each of about 340 suites (ECDHE, DHE, RSA, 3DES,
  RC4, CBC, export, NULL...) is offered alone, with ztls.
- **TLS 1.3:** `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and
  `TLS_CHACHA20_POLY1305_SHA256` are each offered alone; the two rare CCM
  suites aren't checked.
- **Cost:** about a thousand handshakes per endpoint, which servers may log
  or rate-limit.

Each endpoint is also checked for post-quantum key exchange, the first step
of NSA's December 2026 advisory and CNSA 2.0: one TLS 1.3 handshake offering
only ML-KEM groups (`MLKEM1024`, `SecP384r1MLKEM1024`, `X25519MLKEM768`,
`SecP256r1MLKEM768`), then, if the server refuses, a classical one.

| Field | Means |
|-------|-------|
| `pq_key_exchange` | the ML-KEM group the server chose; `none` if it refused them all (no TLS 1.3, or no ML-KEM); empty if it couldn't be reached |
| `key_algorithm` | the certificate's key, e.g. `RSA-2048`, `ECDSA-P256`, `ML-DSA-87` |
| `signature_algorithm` | the certificate's signature, e.g. `SHA256-RSA`, `ML-DSA-87` |

All of this is reported, not graded: whether an endpoint meets a policy
(e.g. no TLS 1.0/1.1, no CBC or RSA key exchange, or CNSA 2.0's ML-KEM-1024
and ML-DSA-87) is left to whatever consumes it.
`asm.Compare` lists an endpoint whose `pq_key_exchange`, `tls_versions` or
`cipher_suites` changed between two scans that both recorded them.

- Only direct TLS is checked, not STARTTLS.
- Turn it off with `--skip certs`.

### Vulnerabilities (`--vulns`)

Lists the CVEs affecting each detected service's and web technology's
version, known-exploited first.

| Step | Source | Gives |
|------|--------|-------|
| Match | [NVD](https://nvd.nist.gov/developers/vulnerabilities) | CVEs whose affected version ranges include the service's versioned CPE; CVSS severity |
| Enrich | [vulnx](https://github.com/projectdiscovery/vulnx) | CISA KEV, EPSS, public PoCs, Nuclei template coverage |

- **Works from** `--services` and the web stage; either is enough, so
  `surface --vulns example.com` checks web technologies only. Products
  without a versioned CPE are skipped.
- **Keys (optional):** NVD allows 5 requests per 30s without a key, 50 with
  one ([request a key](https://nvd.nist.gov/developers/request-an-api-key));
  set `NVD_API_KEY`. vulnx takes a ProjectDiscovery Cloud key from
  `PDCP_API_KEY`.
- **Version-based:** distributions backport fixes without changing the
  upstream version (e.g. `OpenSSH 8.9p1 Ubuntu 3ubuntu0.10`), so check listed
  CVEs against your distribution's advisories.
- If vulnx fails for a CVE, it is still listed, without exploitation data.

## API keys

All optional; more keys mean more results or higher rate limits. Keys come
from environment variables only, never flags, which would show them in `ps`
and shell history.

| Service | Variable |
|---------|----------|
| Subdomain sources (VirusTotal, Shodan, SecurityTrails, Censys, GitHub...) | `<SOURCE>_API_KEY`, e.g. `VIRUSTOTAL_API_KEY`; or a subfinder `provider-config.yaml` via `--subfinder-config` |
| ipinfo.io | `IPINFO_TOKEN` |
| NVD (`--vulns`) | `NVD_API_KEY` |
| ProjectDiscovery Cloud (`--vulns`) | `PDCP_API_KEY` |

Subdomains are enumerated with every
[subfinder source](https://github.com/projectdiscovery/subfinder#post-installation-instructions);
a source that needs a key is skipped without one. subfinder reads
`<SOURCE>_API_KEY` itself, with the source's name in capitals.

## MCP

`surface mcp` speaks the Model Context Protocol over stdio (newline-delimited
JSON-RPC 2.0), exposing one tool, `scan`. Point an MCP client at it:

```json
{
  "mcpServers": {
    "surface": { "command": "/path/to/surface", "args": ["mcp"] }
  }
}
```

The `scan` tool takes `{ "domain": "example.com", "ports": true, "services": true, "vulns": true, ... }` (same
options as the CLI flags; API keys come from the server's environment,
never tool arguments: see [API keys](#api-keys)) and returns the full result as JSON text. Scans run
concurrently and stop on `notifications/cancelled`. Quick manual check:

```sh
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | ./bin/surface mcp
```

## API

```go
import "github.com/asyncawakestudio/surface/asm"

scanner := asm.New(asm.Options{PortScan: true, PortScanType: "connect", ServiceDetection: true})
res, err := scanner.Run(ctx, asm.Target{Domain: "example.com"}, nil)
// res.Subdomains, res.DNSRecords, res.IPInfo, res.PortScans, res.TLSCerts
// res.ZoneTransfers: nameservers that allow zone transfers
// res.Services(): every identified service with its IP, hosts and port
// res.CloudAssets, res.Identity: cloud services behind hosts; Entra ID, Google Workspace, Okta
// res.PublicBuckets: with CloudStorage, listable buckets named after the domain
// res.Web: what each host serves over HTTP(S), with detected technologies
// res.Vulnerabilities: with VulnLookup, the CVEs affecting each service and technology
```

To scan only hosts the domain's owner approved, set `Target.Hosts`: enumeration is
skipped and nothing outside that list is resolved or probed. Hosts outside the domain
fail with `asm.ErrHostOutOfScope` before any traffic is sent.

```go
res, err := scanner.Run(ctx, asm.Target{
    Domain: "example.com",
    Hosts:  []string{"www.example.com", "api.example.com"},
}, nil)
```

The engine's own defaults differ from the CLI: `PortScanType` defaults to
`"syn"`. `asm.Compare(prev, cur)` diffs two results (used by surface-cloud to show what
changed between scans): subdomains, DNS records, zone transfers, IP data, certificates,
open ports, service versions, web pages, cloud assets, Entra tenant domains, public
buckets and CVEs. Ports, web pages, cloud results, public buckets and CVEs are only
compared when both scans looked for them (`Result.Stages`).

## Building

| Target | Does |
|--------|------|
| `make build` | build `bin/surface` (CLI and MCP server) |
| `make install` | `go install` surface |
| `make test` | `go vet` + unit tests (race) |
| `make test-integration` | live tests (network): `go test -tags integration ./asm` |
| `make run DOMAIN=example.com` | build + scan a domain |

## Disclaimer

**For authorized use only**. This tool is provided for educational and
legitimate security testing purposes. You are solely responsible for obtaining
proper authorization before use. Unauthorized use may be illegal.

Provided "as is," with no warranties. The authors are not liable for any misuse
or damages.

_Use at your own risk._

## License

[MIT](LICENSE).
