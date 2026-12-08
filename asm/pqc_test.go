package asm

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func startTLS(t *testing.T, cfg *tls.Config) (ip string, port int) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	host, p, _ := net.SplitHostPort(u.Host)
	port, _ = strconv.Atoi(p)
	return host, port
}

func TestProbePQC(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		cfg  *tls.Config
		want string
	}{
		{"hybrid", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}, "X25519MLKEM768"},
		{"cnsa2", &tls.Config{CurvePreferences: []tls.CurveID{tls.MLKEM1024}}, "MLKEM1024"},
		{"classical", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}, PQNone},
		{"tls12", &tls.Config{MaxVersion: tls.VersionTLS12}, PQNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, port := startTLS(t, tc.cfg)
			got := probePQC(ctx, "example.com", ip, port, 5*time.Second)
			if got.keyExchange != tc.want {
				t.Errorf("key exchange: got %q, want %q", got.keyExchange, tc.want)
			}
			if got.keyAlgorithm != "RSA-2048" || got.signatureAlgorithm != "SHA256-RSA" {
				t.Errorf("certificate: got %q %q", got.keyAlgorithm, got.signatureAlgorithm)
			}
		})
	}

	t.Run("unreachable", func(t *testing.T) {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		if got := probePQC(ctx, "example.com", "127.0.0.1", port, time.Second); got != (pqcInfo{}) {
			t.Errorf("got %+v, want nothing", got)
		}
	})
}

func TestComparePQChange(t *testing.T) {
	c := TLSCert{Host: "a.example.com", Port: 443, FingerprintSHA256: "f", PQKeyExchange: PQNone}
	after := c
	after.PQKeyExchange = "X25519MLKEM768"
	unchecked := c
	unchecked.PQKeyExchange = ""
	if d := Compare(&Result{TLSCerts: []TLSCert{c}}, &Result{TLSCerts: []TLSCert{after}}); len(d.TLSCerts.Changed) != 1 {
		t.Errorf("gaining ML-KEM: got %d changes, want 1", len(d.TLSCerts.Changed))
	}
	if d := Compare(&Result{TLSCerts: []TLSCert{c}}, &Result{TLSCerts: []TLSCert{unchecked}}); len(d.TLSCerts.Changed) != 0 {
		t.Errorf("unchecked: got %d changes, want 0", len(d.TLSCerts.Changed))
	}
}
