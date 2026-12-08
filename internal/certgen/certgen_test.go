package certgen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Two CAs — say, before and after a factory reset — must never share a
// name, or a browser still trusting the old one rejects the new leaf with
// "invalid signature" instead of offering to trust the new CA.
func TestEachCAHasItsOwnName(t *testing.T) {
	names := map[string]bool{}
	for i := 0; i < 2; i++ {
		dir := t.TempDir()
		m, err := EnsureMaterial(dir, "mist.lan")
		if err != nil {
			t.Fatal(err)
		}
		ca, err := readCert(m.CAPath)
		if err != nil {
			t.Fatal(err)
		}
		cn := ca.Subject.CommonName
		if !strings.HasPrefix(cn, "MistUI Device CA (mist.lan) ") {
			t.Fatalf("CA name %q", cn)
		}
		if names[cn] {
			t.Fatalf("two CAs share the name %q", cn)
		}
		names[cn] = true
		leaf, err := readCert(m.CertPath)
		if err != nil {
			t.Fatal(err)
		}
		if leaf.Issuer.CommonName != cn {
			t.Fatalf("leaf issuer %q, CA %q", leaf.Issuer.CommonName, cn)
		}
		pool := x509.NewCertPool()
		pool.AddCert(ca)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "mist.lan"}); err != nil {
			t.Fatalf("leaf does not verify: %v", err)
		}
	}
}

// plantCA writes a CA with tmpl's limits over the one in dir, as someone who
// can write the flash could, and returns its certificate.
func plantCA(t *testing.T, dir string, tmpl x509.Certificate) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl.SerialNumber = big.NewInt(7)
	tmpl.Subject = pkix.Name{CommonName: "MistUI Device CA (mist.lan) PLAN-TED0"}
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(caValidity)
	tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
	tmpl.KeyUsage = x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	if err := writePEM(filepath.Join(dir, "ca.pem"), "CERTIFICATE", der, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePEM(filepath.Join(dir, "ca-key.pem"), "EC PRIVATE KEY", keyDER, 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// The trust page serves whatever CA is stored as the one to install. A CA
// that could vouch for more than mist.lan must be replaced, not served.
func TestPlantedCAIsReplaced(t *testing.T) {
	for name, tmpl := range map[string]x509.Certificate{
		"no name constraint": {},
		"other domain": {PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"example.com"},
			ExcludedIPRanges: allIPs(), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, MaxPathLenZero: true},
		"IPs allowed": {PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"mist.lan"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, MaxPathLenZero: true},
		"any use": {PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"mist.lan"},
			ExcludedIPRanges: allIPs(), MaxPathLenZero: true},
		"can sign CAs": {PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"mist.lan"},
			ExcludedIPRanges: allIPs(), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			planted := plantCA(t, dir, tmpl)
			m, err := EnsureMaterial(dir, "mist.lan")
			if err != nil {
				t.Fatal(err)
			}
			ca, err := readCert(m.CAPath)
			if err != nil {
				t.Fatal(err)
			}
			if ca.Equal(planted) {
				t.Fatal("the planted CA is still the one served")
			}
			if err := checkCAProfile(ca, "mist.lan"); err != nil {
				t.Fatalf("its replacement: %v", err)
			}
		})
	}
}

// A CA made by this code survives a restart (no needless re-trust), and a
// key swapped in beside it does not.
func TestCAKeptOnlyWithItsOwnKey(t *testing.T) {
	dir := t.TempDir()
	m1, err := EnsureMaterial(dir, "mist.lan")
	if err != nil {
		t.Fatal(err)
	}
	m2, err := EnsureMaterial(dir, "mist.lan")
	if err != nil {
		t.Fatal(err)
	}
	if m1.CAName != m2.CAName {
		t.Fatalf("CA replaced on restart: %s -> %s", m1.CAName, m2.CAName)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(other)
	if err := writePEM(filepath.Join(dir, "ca-key.pem"), "EC PRIVATE KEY", der, 0o600); err != nil {
		t.Fatal(err)
	}
	m3, err := EnsureMaterial(dir, "mist.lan")
	if err != nil {
		t.Fatal(err)
	}
	if m3.CAName == m1.CAName {
		t.Fatal("kept a CA certificate whose key was swapped")
	}
}

// Even with its key, the CA cannot vouch for an IP address: name types
// without a constraint would otherwise be unconstrained.
func TestCACannotVouchForIPs(t *testing.T) {
	dir := t.TempDir()
	m, err := EnsureMaterial(dir, "mist.lan")
	if err != nil {
		t.Fatal(err)
	}
	ca, key, err := loadCA(m.CAPath, filepath.Join(dir, "ca-key.pem"), "mist.lan")
	if err != nil {
		t.Fatal(err)
	}
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(9),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("192.0.2.10")},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, ca, &lk.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err == nil {
		t.Fatal("a certificate for 192.0.2.10 verified under the device CA")
	}
}
