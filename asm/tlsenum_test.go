package asm

import (
	"context"
	"crypto/tls"
	"fmt"
	"testing"
	"time"
)

func TestEnumTLS(t *testing.T) {
	ip, port := startTLS(t, &tls.Config{
		MinVersion: tls.VersionTLS11,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	})
	ctx := context.Background()

	t.Run("versions", func(t *testing.T) {
		s := New(Options{TLSTimeout: 5 * time.Second})
		svc, err := s.newTLSEnum()
		if err != nil {
			t.Fatal(err)
		}
		versions, suites := s.enumTLS(ctx, svc, "localhost", ip, port)
		if got := fmt.Sprint(versions); got != "[tls11 tls12 tls13]" {
			t.Errorf("versions: got %s", got)
		}
		if suites != nil {
			t.Errorf("suites without TLSCiphers: got %v", suites)
		}
	})

	t.Run("ciphers", func(t *testing.T) {
		s := New(Options{TLSTimeout: 5 * time.Second, TLSCiphers: true})
		svc, err := s.newTLSEnum()
		if err != nil {
			t.Fatal(err)
		}
		_, suites := s.enumTLS(ctx, svc, "localhost", ip, port)
		want := "[{tls11 [TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA]} " +
			"{tls12 [TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_RSA_WITH_AES_256_GCM_SHA384]} " +
			"{tls13 [TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256]}]"
		if got := fmt.Sprint(suites); got != want {
			t.Errorf("suites:\n got %s\nwant %s", got, want)
		}
	})
}

func TestCompareTLSVersionsChange(t *testing.T) {
	a := TLSCert{Host: "a.example.com", Port: 443, FingerprintSHA256: "f", TLSVersions: []string{"tls10", "tls12"}}
	b := a
	b.TLSVersions = []string{"tls12", "tls13"}
	if d := Compare(&Result{TLSCerts: []TLSCert{a}}, &Result{TLSCerts: []TLSCert{b}}); len(d.TLSCerts.Changed) != 1 {
		t.Errorf("got %d changes, want 1", len(d.TLSCerts.Changed))
	}
}
