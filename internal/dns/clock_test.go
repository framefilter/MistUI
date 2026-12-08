package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A CA and a leaf for host, each valid from notBefore for a year.
type testPKI struct {
	roots *x509.CertPool
	leaf  *x509.Certificate
	ca    *x509.Certificate
	tls   tls.Certificate
}

func newTestPKI(t *testing.T, host string, notBefore time.Time) testPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             notBefore.Add(-365 * 24 * time.Hour),
		NotAfter:              notBefore.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return testPKI{roots: roots, leaf: leaf, ca: ca,
		tls: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}
}

func TestVerifyClockBehind(t *testing.T) {
	issued := time.Date(2026, 7, 17, 0, 0, 0, 0, time.UTC)
	p := newTestPKI(t, "dns.example", issued)
	other := newTestPKI(t, "dns.example", issued)
	chain := []*x509.Certificate{p.leaf}

	for _, tc := range []struct {
		name  string
		host  string
		roots *x509.CertPool
		now   time.Time
		ok    bool
	}{
		{"clock right", "dns.example", p.roots, issued.Add(100 * 24 * time.Hour), true},
		// The router's boot clock after a factory reset: the build date.
		{"clock behind the certificate", "dns.example", p.roots, time.Date(2026, 6, 29, 13, 0, 0, 0, time.UTC), true},
		{"clock years behind", "dns.example", p.roots, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), true},
		{"certificate expired", "dns.example", p.roots, issued.Add(400 * 24 * time.Hour), false},
		{"clock behind, wrong name", "evil.example", p.roots, issued.Add(-24 * time.Hour), false},
		{"clock behind, unknown CA", "dns.example", other.roots, issued.Add(-24 * time.Hour), false},
		{"no server name", "", p.roots, issued.Add(24 * time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyClockBehind(chain, tc.host, tc.roots, tc.now)
			if (err == nil) != tc.ok {
				t.Fatalf("verify: %v, want ok=%v", err, tc.ok)
			}
		})
	}
	if err := verifyClockBehind(nil, "dns.example", p.roots, issued); err == nil {
		t.Fatal("an empty chain was accepted")
	}
}

// End to end through the forwarder's own TLS config: with the router's
// clock before the upstream certificate's start, queries still get
// answers (the bug: every one failed, so NTP never set the clock), and an
// upstream with an expired certificate is still refused.
func TestForwarderClockBehindUpstream(t *testing.T) {
	issued := time.Now().Add(30 * 24 * time.Hour) // valid from next month
	p := newTestPKI(t, "dns.example", issued)

	exchange := func(now time.Time) error {
		ts := httptest.NewUnstartedServer(dohEcho(t))
		ts.TLS = &tls.Config{Certificates: []tls.Certificate{p.tls}}
		ts.StartTLS()
		defer ts.Close()
		// Named like a real provider, dialled at the test server, as
		// dialPinned does with the pinned addresses.
		tr := newTransport(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
		})
		tr.TLSClientConfig = upstreamTLS(p.roots, func() time.Time { return now })
		f := NewForwarder("127.0.0.1:0")
		f.url = "https://dns.example/dns-query"
		f.client = &http.Client{Timeout: exchangeTTL, Transport: tr}
		_, err := f.exchange(t.Context(), sampleQuery)
		return err
	}
	if err := exchange(time.Now()); err != nil {
		t.Fatalf("clock behind the certificate: %v", err)
	}
	err := exchange(issued.Add(400 * 24 * time.Hour))
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired certificate: got %v, want refused as expired", err)
	}
}
