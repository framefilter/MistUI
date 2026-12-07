package certgen

import (
	"crypto/x509"
	"strings"
	"testing"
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
