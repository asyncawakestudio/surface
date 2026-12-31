// Package asm implements the attack surface discovery pipeline.
//
// A scan runs a sequence of stages against a root domain:
//
//	subdomains (subfinder) -> dns (dnsx) -> ipdr (ipinfo.io) -> cloud -> ports (naabu) -> web (httpx) -> vulns (NVD, vulnx) -> certs (tlsx)
//
// ipdr, ports, web and certs work from the hosts the DNS stage resolved. ports
// is opt-in (Options.PortScan). With Options.ServiceDetection, the ports stage
// also identifies the service on each open port (see Service). The web stage
// records what each host serves over HTTP(S), including the technologies it
// runs (see WebPage), on the open ports or, without a port scan, on
// Options.WebPorts. With Options.VulnLookup the vulns stage finds the CVEs
// affecting the detected services' and technologies' versions (see
// Vulnerability). The cloud stage labels hosts with the cloud or edge
// service they run on (see CloudAsset) and finds the domain's identity
// providers (see IdentityProvider). The DNS stage also tries a zone transfer
// from each of the domain's nameservers (see ZoneTransfer).
//
// surface collects data; it doesn't judge it. Findings that can be worked out
// from a Result, such as weak SPF or DMARC records, subdomain takeover risks
// or weak TLS settings, are left to the caller.
package asm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Stage identifies a step of the scan pipeline.
type Stage string

const (
	StageSubdomains Stage = "subdomains"
	StageDNS        Stage = "dns"
	StageIPDR       Stage = "ipdr"
	StageCloud      Stage = "cloud"
	// StageCloudStorage is the public bucket check, part of the cloud stage.
	// It is recorded in Result.Stages but not reported to a ProgressFunc.
	StageCloudStorage Stage = "cloud_storage"
	StagePorts        Stage = "ports"
	StageWeb          Stage = "web"
	// StageServices is service detection, part of the ports stage. It is
	// recorded in Result.Stages but not reported to a ProgressFunc.
	StageServices Stage = "services"
	StageVulns    Stage = "vulns"
	StageCerts    Stage = "certs"
	// StageTLSCiphers is cipher suite enumeration, part of the certs stage.
	// It is recorded in Result.Stages but not reported to a ProgressFunc.
	StageTLSCiphers Stage = "tls_ciphers"
)

// ProgressFunc is called when the scan enters a new stage.
type ProgressFunc func(Stage)

// Subdomain is a hostname discovered by passive enumeration.
type Subdomain struct {
	Host    string   `json:"host"`
	Sources []string `json:"sources"`
	// CarriedOver is true when no source reported the host in this scan and
	// it was kept from an earlier one (subdomains are append-only).
	CarriedOver bool `json:"carried_over"`
}

// Target is what a scan runs against.
type Target struct {
	Domain string
	// KnownSubdomains are subdomains found by earlier scans of Domain. They
	// are kept in the result even if passive sources no longer report them,
	// and still go through DNS and TLS so their current state is captured.
	KnownSubdomains []Subdomain
	// Hosts, when set, is the scan's scope: subdomain enumeration (and
	// brute-force) is skipped, and only these hosts are resolved and probed.
	// Each must be Domain or one of its subdomains. KnownSubdomains then only
	// supplies the sources of hosts it lists; hosts outside Hosts are not
	// carried over. Use it to scan exactly what the domain's owner approved.
	Hosts []string
}

// ErrHostOutOfScope is returned when Target.Hosts names a host that is not
// the target domain or one of its subdomains.
var ErrHostOutOfScope = errors.New("host is not within the target domain")

// scopedSubdomains turns Target.Hosts into the scan's subdomains: normalized,
// de-duplicated and sorted, each with the sources KnownSubdomains recorded
// for it, or "scope" when it has none.
func scopedSubdomains(domain string, hosts []string, known []Subdomain) ([]Subdomain, error) {
	sources := make(map[string][]string, len(known))
	for _, sd := range known {
		sources[sd.Host] = sd.Sources
	}
	seen := map[string]bool{}
	var out []Subdomain
	for _, raw := range hosts {
		h := normalizeName(raw)
		if h != domain && !strings.HasSuffix(h, "."+domain) {
			return nil, fmt.Errorf("%w: %q", ErrHostOutOfScope, raw)
		}
		if h != domain && !domainRe.MatchString(h) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidDomain, raw)
		}
		if seen[h] {
			continue
		}
		seen[h] = true
		src := slices.Clone(sources[h])
		if len(src) == 0 {
			src = []string{"scope"}
		}
		out = append(out, Subdomain{Host: h, Sources: src})
	}
	slices.SortFunc(out, func(a, b Subdomain) int { return strings.Compare(a.Host, b.Host) })
	return out, nil
}

// DNSRecord is a single resolved record for a host.
type DNSRecord struct {
	Host  string `json:"host"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// TLSCert is the leaf certificate presented by a host.
type TLSCert struct {
	Host              string    `json:"host"`
	IP                string    `json:"ip"`
	Port              int       `json:"port"`
	TLSVersion        string    `json:"tls_version"`
	Cipher            string    `json:"cipher"`
	SubjectCN         string    `json:"subject_cn"`
	SubjectOrg        []string  `json:"subject_org"`
	SANs              []string  `json:"sans"`
	IssuerCN          string    `json:"issuer_cn"`
	IssuerOrg         []string  `json:"issuer_org"`
	Serial            string    `json:"serial"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	Expired           bool      `json:"expired"`
	SelfSigned        bool      `json:"self_signed"`
	Mismatched        bool      `json:"mismatched"`
	Wildcard          bool      `json:"wildcard"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	// PQKeyExchange is the post-quantum (ML-KEM) key exchange group the
	// endpoint chose when offered only those groups over TLS 1.3, e.g.
	// "X25519MLKEM768" or "MLKEM1024"; PQNone if it refused them all; empty
	// if it couldn't be checked.
	PQKeyExchange string `json:"pq_key_exchange,omitempty"`
	// ClassicalKeyExchange is the classical key exchange group the endpoint
	// negotiated on the fallback handshake, e.g. "X25519" or "P-256"; set only
	// when PQKeyExchange is PQNone, so a classical group can be named and tiered.
	ClassicalKeyExchange string `json:"classical_key_exchange,omitempty"`
	// KeyAlgorithm is the certificate's public key, e.g. "RSA-2048",
	// "ECDSA-P256" or "ML-DSA-87".
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
	// SignatureAlgorithm is the certificate's signature, e.g. "SHA256-RSA".
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
	// TLSVersions are the protocol versions the endpoint accepts, oldest
	// first: ssl30, tls10, tls11, tls12, tls13.
	TLSVersions []string `json:"tls_versions,omitempty"`
	// CipherSuites are the cipher suites the endpoint accepts per version,
	// found with Options.TLSCiphers.
	CipherSuites []TLSCipherSuites `json:"cipher_suites,omitempty"`
}

// Result is everything discovered for a domain.
type Result struct {
	Domain string `json:"domain"`
	// Stages lists the stages that ran, so an empty result (no open ports, no
	// CVEs) can be told apart from one that was never looked for. Results
	// saved before this field existed don't have it.
	Stages     []Stage     `json:"stages,omitempty"`
	Subdomains []Subdomain `json:"subdomains"`
	// DNSRecords are every live host's records, plus, for the root and hosts
	// with MX records, the records relevant to email security: SPF, DMARC,
	// MTA-STS, TLS-RPT, BIMI and DKIM (common selectors), their mail servers'
	// TLSA records (DANE), and the SPF records of domains their SPF includes,
	// which can be outside the scanned domain.
	DNSRecords []DNSRecord `json:"dns_records"`
	// ZoneTransfers lists the domain's nameservers that allow zone transfers.
	ZoneTransfers []ZoneTransfer `json:"zone_transfers,omitempty"`
	TLSCerts      []TLSCert      `json:"tls_certs"`
	IPInfo        []IPInfo       `json:"ip_info"`
	PortScans     []PortScan     `json:"port_scans"`
	// CloudAssets lists hosts on cloud and edge services and, with
	// Options.CloudServices, cloud resources named after the domain.
	CloudAssets []CloudAsset `json:"cloud_assets,omitempty"`
	// Identity lists the identity providers the domain uses (Entra ID,
	// Google Workspace, Okta).
	Identity []IdentityProvider `json:"identity,omitempty"`
	// PublicBuckets lists storage buckets named after the domain that anyone
	// can list, found with Options.CloudStorage.
	PublicBuckets []PublicBucket `json:"public_buckets,omitempty"`
	// Web lists what each host serves over HTTP(S).
	Web []WebPage `json:"web,omitempty"`
	// Vulnerabilities is set when the scan ran with Options.VulnLookup.
	Vulnerabilities []ServiceVulnerabilities `json:"vulnerabilities,omitempty"`
}

// Options tunes the scanner. Zero values fall back to defaults.
type Options struct {
	// SubfinderProviderConfig is the path to a subfinder provider-config.yaml
	// holding API keys for passive sources. Optional.
	SubfinderProviderConfig string
	// SubfinderMaxTime caps passive enumeration time.
	SubfinderMaxTime time.Duration
	// SubdomainBruteforce makes the subdomains stage, after subfinder, resolve
	// <label>.<domain> for each label of SubdomainWordlist it hasn't found yet
	// and keep those that resolve, ignoring wildcard DNS answers. Off by
	// default: it sends one DNS query per label.
	SubdomainBruteforce bool
	// SubdomainWordlist is a file of subdomain labels, one per line, for
	// SubdomainBruteforce. Defaults to SecLists' top 5,000 subdomains.
	SubdomainWordlist string
	// Resolvers overrides the DNS resolvers used by dnsx ("udp:1.1.1.1:53").
	// When empty, dnsx's public resolvers are used, falling back to the
	// system resolver if they are unreachable.
	Resolvers []string
	// DNSConcurrency is the number of hosts resolved in parallel.
	DNSConcurrency int
	// TLSConcurrency is the number of hosts probed for TLS in parallel.
	TLSConcurrency int
	// TLSPorts are the ports probed for certificates on every host. Ports
	// where the port scan or web stage saw TLS are probed too.
	TLSPorts []int
	// TLSTimeout is the per-connection timeout.
	TLSTimeout time.Duration
	// IPInfoToken authenticates ipinfo.io lookups. Optional: without it the
	// free tier's lower rate limits apply.
	IPInfoToken string
	// IPInfoBaseURL defaults to https://ipinfo.io.
	IPInfoBaseURL string
	// IPInfoConcurrency is the number of ipinfo lookups in flight.
	IPInfoConcurrency int
	// HTTPClient is used for ipinfo lookups.
	HTTPClient *http.Client
	// PortScan enables the naabu port-scanning stage. A full SYN scan of all
	// TCP ports is heavy and needs raw-socket privileges, so it is opt-in.
	PortScan bool
	// SkipIPDR disables the IPDR stage (IP data records via ipinfo.io).
	SkipIPDR bool
	// SkipCerts disables the certificate stage (TLS inspection via tlsx).
	SkipCerts bool
	// SkipCloud disables the cloud stage (cloud services and identity
	// providers).
	SkipCloud bool
	// CloudServices makes the cloud stage also guess cloud resources named
	// after the domain (Azure App Service, Key Vault, SQL, Google App
	// Engine, Firebase, SharePoint, Okta...) and keep those whose DNS name
	// exists. Off by default: it sends a few hundred DNS queries.
	CloudServices bool
	// CloudStorage adds a check to the cloud stage for AWS S3, Google
	// Cloud Storage and Azure Blob Storage buckets named after the domain
	// ("example-backups") that anyone can list. Off by default: it guesses
	// names, sending a few hundred requests to the providers.
	CloudStorage bool
	// TLSCiphers adds cipher suite enumeration to the certs stage: every
	// suite surface knows (about 340) is tried alone against each endpoint,
	// for each protocol version it accepts. Off by default: it is about a
	// thousand handshakes per endpoint.
	TLSCiphers bool
	// SkipWeb disables the web stage (HTTP probing via httpx).
	SkipWeb bool
	// WebPorts are the ports the web stage probes when there is no port scan.
	// With one, every open port that may serve HTTP is probed instead.
	WebPorts []int
	// WebConcurrency is the number of web requests in flight.
	WebConcurrency int
	// WebTimeout is the per-request timeout.
	WebTimeout time.Duration
	// PortScanType selects the naabu scan mode: "syn" (half-open, needs raw
	// sockets, libpcap and a routable interface) or "connect" (full TCP
	// connect, works through NAT such as a Docker bridge / WSL2). Defaults to
	// "syn".
	PortScanType string
	// PortScanPorts is the naabu port spec; "-" means all 65535 TCP ports.
	PortScanPorts string
	// PortScanRate is packets per second.
	PortScanRate int
	// PortScanRetries is the per-port retry count.
	PortScanRetries int
	// PortScanThreads is naabu's worker count.
	PortScanThreads int
	// PortScanTimeout is the per-port timeout.
	PortScanTimeout time.Duration
	// ServiceDetection identifies the service on each open port (product,
	// version, CPEs) by actively probing it with nmap's service probes. It
	// requires PortScan and an nmap-service-probes file (see
	// ServiceProbesFile). Off by default: probes send protocol payloads, not
	// just connection attempts.
	ServiceDetection bool
	// ServiceProbesFile is the path to an nmap-service-probes file. When
	// empty, a local nmap installation's copy is used.
	ServiceProbesFile string
	// ServiceTimeout is the per-probe timeout.
	ServiceTimeout time.Duration
	// ServiceWorkers is the number of ports probed in parallel.
	ServiceWorkers int
	// VulnLookup finds the CVEs affecting each detected service's version:
	// NVD matches its versioned CPE against affected version ranges, and
	// ProjectDiscovery's vulnerability API (vulnx) adds exploitation data.
	// It works from the services ServiceDetection identifies and the
	// technologies the web stage detects, so it needs at least one of them.
	VulnLookup bool
	// NVDAPIKey raises NVD's rate limit from 5 to 50 requests per 30s.
	// Optional.
	NVDAPIKey string
	// NVDBaseURL defaults to https://services.nvd.nist.gov.
	NVDBaseURL string
	// PDCPAPIKey is a ProjectDiscovery Cloud API key for vulnx lookups, which
	// raises their rate limit. Optional.
	PDCPAPIKey string
	// VulnxBaseURL defaults to https://api.projectdiscovery.io.
	VulnxBaseURL string
	// VulnConcurrency is the number of vulnx lookups in flight.
	VulnConcurrency int
	// Logger receives stage diagnostics. Defaults to slog.Default().
	Logger *slog.Logger
}

func (o Options) withDefaults() Options {
	if o.SubfinderMaxTime <= 0 {
		o.SubfinderMaxTime = 10 * time.Minute
	}
	if o.DNSConcurrency <= 0 {
		o.DNSConcurrency = 100
	}
	if o.TLSConcurrency <= 0 {
		o.TLSConcurrency = 25
	}
	if len(o.TLSPorts) == 0 {
		o.TLSPorts = []int{443}
	}
	if o.TLSTimeout <= 0 {
		o.TLSTimeout = 5 * time.Second
	}
	if o.IPInfoBaseURL == "" {
		o.IPInfoBaseURL = "https://ipinfo.io"
	}
	if o.IPInfoConcurrency <= 0 {
		o.IPInfoConcurrency = 8
	}
	if o.PortScanType == "" {
		o.PortScanType = "syn"
	}
	if o.PortScanPorts == "" {
		o.PortScanPorts = "-" // all 65535 TCP ports
	}
	if o.PortScanRate <= 0 {
		o.PortScanRate = 5000 // packets/sec; SYN scan is send-bound, so this sets the pace
	}
	if o.PortScanRetries <= 0 {
		o.PortScanRetries = 2 // each retry resends unanswered ports, i.e. another full pass
	}
	if o.PortScanThreads <= 0 {
		o.PortScanThreads = 25
	}
	if o.PortScanTimeout <= 0 {
		o.PortScanTimeout = time.Second
	}
	if o.ServiceTimeout <= 0 {
		o.ServiceTimeout = 5 * time.Second
	}
	if o.ServiceWorkers <= 0 {
		o.ServiceWorkers = 25
	}
	if len(o.WebPorts) == 0 {
		o.WebPorts = []int{80, 443}
	}
	if o.WebConcurrency <= 0 {
		o.WebConcurrency = 25
	}
	if o.WebTimeout <= 0 {
		o.WebTimeout = 10 * time.Second
	}
	if o.NVDBaseURL == "" {
		o.NVDBaseURL = "https://services.nvd.nist.gov"
	}
	if o.VulnxBaseURL == "" {
		o.VulnxBaseURL = "https://api.projectdiscovery.io"
	}
	if o.VulnConcurrency <= 0 {
		o.VulnConcurrency = 4
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return o
}

// Scanner runs the discovery pipeline. It is safe for concurrent use.
type Scanner struct {
	opts Options
}

// New returns a Scanner configured with opts.
func New(opts Options) *Scanner {
	return &Scanner{opts: opts.withDefaults()}
}

// Run executes every stage against the target and returns the combined
// result. progress may be nil.
func (s *Scanner) Run(ctx context.Context, target Target, progress ProgressFunc) (*Result, error) {
	domain, err := NormalizeDomain(target.Domain)
	if err != nil {
		return nil, err
	}
	if s.opts.PortScan && !PortScanSupported {
		return nil, ErrPortScanUnsupported
	}
	var scoped []Subdomain
	if len(target.Hosts) > 0 {
		if scoped, err = scopedSubdomains(domain, target.Hosts, target.KnownSubdomains); err != nil {
			return nil, err
		}
	}
	// Check service detection up front rather than after minutes of
	// enumeration: naabu itself only warns and skips it without probes.
	if s.opts.CloudServices && s.opts.SkipCloud {
		return nil, ErrCloudServicesNeedsCloud
	}
	if s.opts.CloudStorage && s.opts.SkipCloud {
		return nil, ErrCloudStorageNeedsCloud
	}
	if s.opts.TLSCiphers && s.opts.SkipCerts {
		return nil, ErrTLSCiphersNeedsCerts
	}
	if s.opts.VulnLookup && !s.opts.ServiceDetection && s.opts.SkipWeb {
		return nil, ErrVulnLookupNeedsServices
	}
	probesFile := ""
	if s.opts.ServiceDetection {
		if !s.opts.PortScan {
			return nil, ErrServiceDetectionNeedsPortScan
		}
		probesFile, err = s.serviceProbesFile()
		if err != nil {
			return nil, err
		}
	}
	if progress == nil {
		progress = func(Stage) {}
	}

	res := &Result{Domain: domain}

	progress(StageSubdomains)
	res.Stages = append(res.Stages, StageSubdomains)
	if scoped != nil {
		res.Subdomains = scoped
	} else if res.Subdomains, err = s.findSubdomains(ctx, domain, target); err != nil {
		return nil, err
	}

	hosts := make([]string, len(res.Subdomains))
	for i, sd := range res.Subdomains {
		hosts[i] = sd.Host
	}

	progress(StageDNS)
	res.Stages = append(res.Stages, StageDNS)
	records, resolved, err := s.resolve(ctx, domain, hosts)
	if err != nil {
		return nil, fmt.Errorf("dns resolution: %w", err)
	}
	extra, transfers, err := s.lookupDomainRecords(ctx, domain, records)
	if err != nil {
		return nil, fmt.Errorf("dns resolution: %w", err)
	}
	res.DNSRecords = append(records, extra...)
	res.ZoneTransfers = transfers

	if !s.opts.SkipIPDR {
		progress(StageIPDR)
		res.Stages = append(res.Stages, StageIPDR)
		res.IPInfo, err = s.lookupIPs(ctx, resolved)
		if err != nil {
			return nil, fmt.Errorf("ip lookup: %w", err)
		}
	}

	if !s.opts.SkipCloud {
		progress(StageCloud)
		res.Stages = append(res.Stages, StageCloud)
		res.CloudAssets, res.Identity, err = s.discoverCloud(ctx, domain, res.DNSRecords, resolved)
		if err != nil {
			return nil, fmt.Errorf("cloud discovery: %w", err)
		}
		if s.opts.CloudStorage {
			res.Stages = append(res.Stages, StageCloudStorage)
			res.PublicBuckets, err = s.findPublicBuckets(ctx, domain)
			if err != nil {
				return nil, fmt.Errorf("cloud storage check: %w", err)
			}
		}
	}

	if s.opts.PortScan {
		progress(StagePorts)
		res.Stages = append(res.Stages, StagePorts)
		if s.opts.ServiceDetection {
			res.Stages = append(res.Stages, StageServices)
		}
		res.PortScans, err = s.scanPorts(ctx, resolved, probesFile)
		if err != nil {
			return nil, fmt.Errorf("port scanning: %w", err)
		}
	}

	if !s.opts.SkipWeb {
		progress(StageWeb)
		res.Stages = append(res.Stages, StageWeb)
		targets := s.webTargets(resolved, res.PortScans, s.opts.PortScan)
		res.Web, err = s.probeWeb(ctx, targets)
		if err != nil {
			return nil, fmt.Errorf("web probing: %w", err)
		}
	}

	if s.opts.VulnLookup {
		progress(StageVulns)
		res.Stages = append(res.Stages, StageVulns)
		res.Vulnerabilities, err = s.lookupVulns(ctx, vulnTargets(res.Services(), res.Web))
		if err != nil {
			return nil, fmt.Errorf("vulnerability lookup: %w", err)
		}
	}

	if !s.opts.SkipCerts {
		progress(StageCerts)
		res.Stages = append(res.Stages, StageCerts)
		if s.opts.TLSCiphers {
			res.Stages = append(res.Stages, StageTLSCiphers)
		}
		res.TLSCerts, err = s.grabCerts(ctx, resolved, tlsPortsByHost(resolved, res.PortScans, res.Web))
		if err != nil {
			return nil, fmt.Errorf("tls probing: %w", err)
		}
	}

	return res, nil
}

// mergeSubdomains adds known subdomains that weren't found again, marked as
// carried over with the sources that reported them before. Known hosts
// outside domain are dropped. The result is sorted by host.
// findSubdomains enumerates the domain's subdomains from passive sources and,
// with SubdomainBruteforce, a wordlist, and merges in the known ones.
func (s *Scanner) findSubdomains(ctx context.Context, domain string, target Target) ([]Subdomain, error) {
	found, err := s.enumerateSubdomains(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("subdomain enumeration: %w", err)
	}
	if s.opts.SubdomainBruteforce {
		// After the passive sources, guess names from a wordlist.
		known := map[string]bool{}
		for _, sd := range append(slices.Clone(found), target.KnownSubdomains...) {
			known[sd.Host] = true
		}
		brute, err := s.bruteforceSubdomains(ctx, domain, known)
		if err != nil {
			return nil, fmt.Errorf("subdomain brute-force: %w", err)
		}
		for _, h := range brute {
			found = append(found, Subdomain{Host: h, Sources: []string{"bruteforce"}})
		}
	}
	return mergeSubdomains(domain, found, target.KnownSubdomains), nil
}

func mergeSubdomains(domain string, found, known []Subdomain) []Subdomain {
	out := slices.Clone(found)
	seen := make(map[string]bool, len(found))
	for _, sd := range found {
		seen[sd.Host] = true
	}
	for _, sd := range known {
		if seen[sd.Host] || (sd.Host != domain && !strings.HasSuffix(sd.Host, "."+domain)) {
			continue
		}
		seen[sd.Host] = true
		out = append(out, Subdomain{Host: sd.Host, Sources: slices.Clone(sd.Sources), CarriedOver: true})
	}
	slices.SortFunc(out, func(a, b Subdomain) int { return strings.Compare(a.Host, b.Host) })
	return out
}

var domainRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// ErrInvalidDomain is returned for input that is not a registrable hostname.
var ErrInvalidDomain = errors.New("invalid domain")

// NormalizeDomain accepts a bare domain or a URL and returns the lowercased
// hostname, e.g. "https://Example.com/path" -> "example.com".
func NormalizeDomain(input string) (string, error) {
	s := strings.TrimSpace(strings.ToLower(input))
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", ErrInvalidDomain
		}
		s = u.Hostname()
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	if len(s) > 253 || !domainRe.MatchString(s) {
		return "", ErrInvalidDomain
	}
	return s, nil
}
