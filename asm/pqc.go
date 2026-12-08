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
	keyExchange        string // negotiated ML-KEM group, PQNone, or "" if unknown
	keyAlgorithm       string // leaf certificate's public key, e.g. "ECDSA-P256"
	signatureAlgorithm string // leaf certificate's signature, e.g. "SHA256-RSA"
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
