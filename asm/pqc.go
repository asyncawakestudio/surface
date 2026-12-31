package asm

import (
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strconv"
	"strings"
	"time"
)

// pqGroups are the post-quantum (ML-KEM) key exchange groups offered by the
// post-quantum probe, CNSA 2.0's ML-KEM-1024 first.
var pqGroups = []tls.CurveID{
	tls.MLKEM1024,
	tls.SecP384r1MLKEM1024,
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
}

// PQNone is TLSCert.PQKeyExchange for an endpoint that completed a classical
// TLS handshake but none offering only post-quantum key exchange groups.
const PQNone = "none"

// pqcInfo is what the post-quantum probe learnt about an endpoint.
type pqcInfo struct {
	keyExchange          string // negotiated ML-KEM group, PQNone, or "" if unknown
	classicalKeyExchange string // negotiated classical group when keyExchange is PQNone
	keyAlgorithm         string // leaf certificate's public key, e.g. "ECDSA-P256"
	signatureAlgorithm   string // leaf certificate's signature, e.g. "SHA256-RSA"
}

// probePQC connects to ip:port twice at most: first offering only TLS 1.3
// with post-quantum key exchange groups, then, if that fails, with Go's
// defaults, to tell a server without post-quantum support from one that
// can't be reached. Either handshake gives the leaf certificate's algorithms.
// No certificate is verified: this only looks at what the server offers.
func probePQC(ctx context.Context, host, ip string, port int, timeout time.Duration) pqcInfo {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	cs, err := handshake(ctx, addr, host, timeout, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: pqGroups,
	})
	var info pqcInfo
	if err == nil {
		info.keyExchange = cs.CurveID.String()
	} else {
		cs, err = handshake(ctx, addr, host, timeout, &tls.Config{})
		if err != nil {
			return info
		}
		info.keyExchange = PQNone
		// Record which classical group it chose so the finding can name and
		// tier it (CurveID is 0, hence "CurveID(0)", for a non-ECDHE handshake).
		if cs.CurveID != 0 {
			info.classicalKeyExchange = cs.CurveID.String()
		}
	}
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		info.keyAlgorithm = publicKeyName(leaf)
		info.signatureAlgorithm = leaf.SignatureAlgorithm.String()
	}
	return info
}

func handshake(ctx context.Context, addr, sni string, timeout time.Duration, cfg *tls.Config) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cfg.ServerName = sni
	cfg.InsecureSkipVerify = true //nolint:gosec // inspecting what the server offers, not trusting it
	d := tls.Dialer{Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}

// publicKeyName names a certificate's public key with its size or curve,
// e.g. "RSA-2048", "ECDSA-P256", "Ed25519" or "ML-DSA-87".
func publicKeyName(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA-" + strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + strings.ReplaceAll(k.Curve.Params().Name, "-", "")
	case *mldsa.PublicKey:
		return k.Parameters().String()
	}
	return c.PublicKeyAlgorithm.String()
}

// PostQuantumSignature reports whether the certificate's own signature uses
// a post-quantum algorithm (ML-DSA).
func (c TLSCert) PostQuantumSignature() bool {
	switch c.SignatureAlgorithm {
	case x509.MLDSA44.String(), x509.MLDSA65.String(), x509.MLDSA87.String():
		return true
	}
	return false
}

// CryptoMigrationFlags lists the endpoint's cryptography that the Dec 2026
// USG/NSA joint statement on post-quantum cryptography says to migrate off,
// one short flag per finding: "migrate-now:<algo>" for the immediate tier
// (DSA, pairing-based and deprecated Diffie-Hellman groups), "migrate-soon:<algo>"
// for the quick-transition tier (prime-field ECC other than P-384/P-521, and
// Ed25519), "classical-kex[:<group>]" for a classical key exchange exposed to
// harvest-now-decrypt-later, and "below-cnsa2:<group>" for ML-KEM below CNSA
// 2.0's ML-KEM-1024. Every endpoint Surface scans is internet-facing, so these
// are the statement's highest-priority exposures. It returns nil when nothing
// needs migrating. See https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/
func (c TLSCert) CryptoMigrationFlags() []string {
	var f []string
	// The leaf's own public key is the endpoint's most actionable algorithm.
	switch keyMigrationTier(c.KeyAlgorithm) {
	case tierNow:
		f = append(f, "migrate-now:"+c.KeyAlgorithm)
	case tierSoon:
		f = append(f, "migrate-soon:"+c.KeyAlgorithm)
	}
	// Flag only DSA signatures: they are immediate, and the signature string
	// does not carry a curve, so ECDSA/Ed25519 are left to the key check above.
	if isDSASignature(c.SignatureAlgorithm) {
		f = append(f, "migrate-now:"+c.SignatureAlgorithm)
	}
	// Key exchange: classical is quick-transition and record-now-decrypt-later;
	// ML-KEM-768 is post-quantum but below CNSA 2.0's ML-KEM-1024.
	switch {
	case c.PQKeyExchange == PQNone:
		if c.ClassicalKeyExchange != "" {
			f = append(f, "classical-kex:"+c.ClassicalKeyExchange)
		} else {
			f = append(f, "classical-kex")
		}
	case strings.Contains(c.PQKeyExchange, "MLKEM768"):
		f = append(f, "below-cnsa2:"+c.PQKeyExchange)
	}
	return f
}

// cryptoTier is a migration urgency from the Dec 2026 PQC joint statement.
type cryptoTier int

const (
	tierOK   cryptoTier = iota // approved for the interim, or already post-quantum
	tierSoon                   // quick transition: prime-field ECC other than P-384/P-521, Ed25519
	tierNow                    // immediate: DSA, pairing-based, deprecated DH groups
)

// keyMigrationTier classifies a certificate public key named by publicKeyName
// ("RSA-2048", "ECDSA-P256", "Ed25519", "ML-DSA-87", "DSA").
func keyMigrationTier(algo string) cryptoTier {
	switch {
	case algo == "DSA":
		return tierNow
	case algo == "Ed25519":
		return tierSoon
	case strings.HasPrefix(algo, "ECDSA-"):
		// P-384 and P-521 stay approved; every other prime-field curve goes.
		if curve := strings.TrimPrefix(algo, "ECDSA-"); curve == "P384" || curve == "P521" {
			return tierOK
		}
		return tierSoon
	default:
		// RSA is interim-approved; ML-DSA/ML-KEM are already post-quantum.
		return tierOK
	}
}

// isDSASignature reports whether a certificate signature algorithm is DSA
// (e.g. "DSA-SHA256"), without matching ECDSA.
func isDSASignature(sig string) bool {
	return strings.HasPrefix(sig, "DSA-") || sig == "DSA"
}
