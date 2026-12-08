# surface roadmap

surface's job is discovery: finding everything a domain exposes and
recording what is there, accurately and without judgement (see
[design.md](design.md)). This roadmap lists the discovery work ahead, most
valuable first. Items marked *opt-in* send noticeably more traffic or reach
beyond the target domain, so they stay off by default.

## Where surface is today (v0.5.0)

- **Hosts:** passive subdomain sources, optional wordlist brute-force, known
  hosts carried between scans, scoped host lists.
- **DNS:** host records, email security records, zone transfer attempts.
- **Infrastructure:** IP ownership, cloud and edge providers, identity
  providers, guessed cloud resources and public buckets.
- **Services:** port scan, service and version detection, web servers,
  technologies, CDN and WAF in front of each site, CVE lookups.
- **TLS:** certificates, accepted protocol versions and cipher suites,
  post-quantum key exchange, certificate algorithms.
- **Change tracking:** `Compare` diffs any two results.

## Next

### 1. Attribution: find what else belongs to the organization (*opt-in*)

Most of an organization's exposure lives outside the one domain it starts
from. Grow the inventory from what a scan already knows:

- **Netblocks:** the ASNs and IP ranges registered to the organization (from
  the IP ownership data), and reverse DNS (PTR) across them.
- **Related domains:** other registrable domains on the same certificates
  (SANs, subject organization), sharing analytics or tag manager IDs, a
  favicon hash, or the same WHOIS registrant where it is public.
- **Output:** each related asset records the evidence linking it, so a
  reader can tell a strong link (same certificate) from a weak one (same
  favicon).

Because this widens the scope, results are listed as candidates and are
never scanned further unless added to the target.

### 2. Subdomain permutations (*opt-in*)

Generate likely names from the ones found (`api` -> `api-dev`, `api2`,
`staging-api`), resolve them and keep those that answer, ignoring wildcard
DNS as brute-force already does.

### 3. Endpoints and URLs (*opt-in*)

- Crawl each site to a bounded depth and record its pages, forms and the
  API routes referenced in its JavaScript.
- Add historical URLs from public archives (Wayback Machine, Common Crawl).
- Record API description files where present (`openapi.json`,
  `swagger.json`, GraphQL endpoints).

### 4. Third-party dependencies

Record the external services each site and domain relies on: scripts and
other resources loaded from other origins, DNS hosting, CDN, email and
identity providers, and the domains SPF includes. Most of this is already
collected; this item gathers it into one dependency list per domain.

### 5. Screenshots (*opt-in*)

Capture each web page in a headless browser, with the final URL after
client-side redirects and the page's rendered title.

### 6. Lookalike domains (*opt-in*)

Generate typo, homoglyph and TLD variants of the domain (dnstwist-style) and
record those that are registered: their DNS records, whether they accept
mail (MX), and their web server's response.

## Later

- **IPv6:** scan AAAA addresses as well as A, and enumerate reverse DNS for
  IPv6 netblocks.
- **More passive sources:** certificate transparency monitoring for newly
  issued names between scans.
- **Mobile apps:** apps published under the organization's name and the
  hosts they talk to.

## Principles for new work

Each item follows the checklist in [design.md](design.md#extending): its own
file in `asm`, factual output, an `Options` flag and a recorded `Stage` when
it is opt-in, `Compare` support, CLI and MCP wiring, documentation in
[DOCS.md](DOCS.md), and tests that run offline.
