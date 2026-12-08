package asm

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	utls "github.com/refraction-networking/utls"
)

// ErrTLSCiphersNeedsCerts is returned when cipher suite enumeration is
// requested with the certs stage, which reports it, turned off.
var ErrTLSCiphersNeedsCerts = errors.New("cipher suite enumeration is part of the certs stage, which is skipped")

// TLSCipherSuites lists the cipher suites an endpoint accepted for one
// protocol version, by IANA name, e.g. "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".
type TLSCipherSuites struct {
	Version string   `json:"version"`
	Suites  []string `json:"suites"`
}

// tls13Suites are the TLS 1.3 cipher suites tried one at a time. The two
// CCM suites aren't: no TLS library surface uses implements them.
var tls13Suites = []uint16{
	tls.TLS_AES_128_GCM_SHA256,
	tls.TLS_AES_256_GCM_SHA384,
	tls.TLS_CHACHA20_POLY1305_SHA256,
}

// newTLSEnum returns the tlsx service that lists an endpoint's protocol
// versions (SSL 3.0 to TLS 1.3) and, with Options.TLSCiphers, the cipher
// suites it accepts for SSL 3.0 to TLS 1.2. It uses ztls, which offers far
// more suites than Go's TLS stack (DHE, 3DES, RC4, export, NULL...), each
// under its IANA name.
func (s *Scanner) newTLSEnum() (*tlsx.Service, error) {
	return tlsx.New(&clients.Options{
		ScanMode:          "ztls",
		Timeout:           int(s.opts.TLSTimeout.Seconds()),
		Retries:           1,
		Concurrency:       s.opts.TLSConcurrency,
		CipherConcurrency: s.opts.TLSConcurrency,
		TlsVersionsEnum:   true,
		TlsCiphersEnum:    s.opts.TLSCiphers,
	})
}

// enumTLS lists the protocol versions an endpoint accepts, oldest first,
// e.g. [tls10 tls11 tls12 tls13], and with Options.TLSCiphers the cipher
// suites it accepts for each.
func (s *Scanner) enumTLS(ctx context.Context, svc *tlsx.Service, host, ip string, port int) ([]string, []TLSCipherSuites) {
	resp, err := svc.ConnectWithOptions(host, ip, strconv.Itoa(port), clients.ConnectOptions{SNI: host})
	if err != nil || resp == nil {
		return nil, nil
	}
	versions := slices.Clone(resp.VersionEnum)
	slices.Sort(versions) // ssl30 < tls10 < ... < tls13
	if !s.opts.TLSCiphers {
		return versions, nil
	}

	byVersion := map[string][]string{}
	for _, c := range resp.TlsCiphers {
		ct := c.Ciphers
		byVersion[c.Version] = slices.Concat(byVersion[c.Version], ct.Secure, ct.Weak, ct.Insecure, ct.Unknown)
	}
	if slices.Contains(versions, "tls13") {
		byVersion["tls13"] = enumTLS13(ctx, host, ip, port, s.opts.TLSTimeout)
	}
	var suites []TLSCipherSuites
	for _, v := range versions {
		if names := byVersion[v]; len(names) > 0 {
			slices.Sort(names)
			suites = append(suites, TLSCipherSuites{Version: v, Suites: slices.Compact(names)})
		}
	}
	return versions, suites
}

// enumTLS13 tries each TLS 1.3 cipher suite alone, in a Chrome-like
// ClientHello that offers only TLS 1.3, and lists those the server accepts.
func enumTLS13(ctx context.Context, host, ip string, port int, timeout time.Duration) []string {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	var out []string
	for _, suite := range tls13Suites {
		if tls13Accepts(ctx, addr, host, suite, timeout) {
			out = append(out, tls.CipherSuiteName(suite))
		}
	}
	return out
}

func tls13Accepts(ctx context.Context, addr, sni string, suite uint16, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()

	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return false
	}
	spec.CipherSuites = []uint16{suite}
	for _, ext := range spec.Extensions {
		if sv, ok := ext.(*utls.SupportedVersionsExtension); ok {
			sv.Versions = []uint16{utls.VersionTLS13}
		}
	}
	uc := utls.UClient(conn, &utls.Config{ServerName: sni, InsecureSkipVerify: true}, utls.HelloCustom) //nolint:gosec // inspecting, not trusting
	if err := uc.ApplyPreset(&spec); err != nil {
		return false
	}
	if err := uc.HandshakeContext(ctx); err != nil {
		return false
	}
	cs := uc.ConnectionState()
	return cs.Version == utls.VersionTLS13 && cs.CipherSuite == suite
}
