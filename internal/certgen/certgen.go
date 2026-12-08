// Package certgen maintains the device's TLS material. A travel router has
// no public identity a CA could vouch for — and browsers refuse WebAuthn on
// sites with certificate errors, so "click through the warning" is not an
// option. The honest end state is a one-time trust install: the device
// mints its own CA, name-constrained to the UI hostname so trusting it
// grants nothing beyond this device, and serves the CA cert for the user to
// install. The TLS leaf is signed by that CA and renewed automatically.
package certgen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Leaf lifetime stays under Apple's 825-day ceiling for TLS certs; renewal
// happens at boot once less than renewBefore remains. A router that stays
// up past the leaf's expiry heals on its next reboot.
const (
	caValidity   = 10 * 365 * 24 * time.Hour
	leafValidity = 800 * 24 * time.Hour
	renewBefore  = 90 * 24 * time.Hour
)

// Material points at the PEM files EnsureMaterial maintains.
type Material struct {
	CertPath string // TLS leaf certificate
	KeyPath  string // TLS leaf private key
	CAPath   string // device CA certificate — the one users trust once
	CAName   string // the CA's name as browsers list it, e.g. "MistUI Device CA (mist.lan) DC7F-99FD"
}

// EnsureMaterial returns TLS material for host under dir, creating the
// device CA on first boot and (re)issuing the leaf when missing or near
// expiry. Factory reset just deletes dir.
func EnsureMaterial(dir, host string) (Material, error) {
	m := Material{
		CertPath: filepath.Join(dir, "cert.pem"),
		KeyPath:  filepath.Join(dir, "key.pem"),
		CAPath:   filepath.Join(dir, "ca.pem"),
	}
	caKeyPath := filepath.Join(dir, "ca-key.pem")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Material{}, err
	}
	// MkdirAll leaves an existing dir's mode alone, and a keep-settings
	// sysupgrade restores the files but recreates their dirs 0755.
	if err := os.Chmod(dir, 0o700); err != nil {
		return Material{}, err
	}

	caCert, caKey, err := loadCA(m.CAPath, caKeyPath, host)
	if err != nil {
		// Unusable or absent CA: mint a fresh one; the old leaf dies with it.
		caCert, caKey, err = createCA(m.CAPath, caKeyPath, host)
		if err != nil {
			return Material{}, err
		}
		_ = os.Remove(m.CertPath)
		_ = os.Remove(m.KeyPath)
	}

	if !leafUsable(m.CertPath, m.KeyPath, host) {
		if err := createLeaf(m.CertPath, m.KeyPath, host, caCert, caKey); err != nil {
			return Material{}, err
		}
	}
	m.CAName = caCert.Subject.CommonName
	return m, nil
}

// loadCA returns the stored CA only if it is one this code would have made
// for host. Anything else (a CA from older code, or one planted by someone
// who could write the flash, e.g. without the name constraint) is replaced
// by a fresh one: the trust page serves this CA as the one to install, so a
// broader CA here would be installed by the owner, and could then vouch for
// any site.
func loadCA(certPath, keyPath, host string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cert, err := readCert(certPath)
	if err != nil {
		return nil, nil, err
	}
	der, err := readPEM(keyPath, "EC PRIVATE KEY")
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, nil, err
	}
	if !cert.IsCA || time.Now().After(cert.NotAfter.Add(-renewBefore)) {
		return nil, nil, errors.New("certgen: CA unusable or expiring")
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, errors.New("certgen: CA key does not match the CA certificate")
	}
	if err := checkCAProfile(cert, host); err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func createCA(certPath, keyPath, host string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caName(host, &key.PublicKey)},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
		// The teeth: this CA can never vouch for anything but the UI
		// hostname, so installing it grants no MITM power elsewhere.
		// A name type without a constraint is unconstrained (RFC 5280
		// 4.2.1.10), so IP addresses are excluded outright, and the EKU
		// keeps it to TLS server certificates (no S/MIME, no code signing).
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{host},
		ExcludedIPRanges:            allIPs(),
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	if err := writePEM(certPath, "CERTIFICATE", der, 0o644); err != nil {
		return nil, nil, err
	}
	if err := writePEM(keyPath, "EC PRIVATE KEY", keyDER, 0o600); err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

// caName gives every CA its own name. Browsers find a certificate's issuer
// by name: if a browser still trusts an earlier CA of this name (a router
// that was factory-reset or reflashed mints a new one), it checks the new
// leaf against the old key and fails with "invalid signature", an error
// Firefox offers no way past. The code is derived from the CA's own public
// key, so it also lets the owner tell which entry in a certificate list is
// the current one.
func caName(host string, pub *ecdsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		// Cannot happen for a P-256 key; keep a usable name regardless.
		return "MistUI Device CA (" + host + ")"
	}
	sum := sha256.Sum256(der)
	return fmt.Sprintf("MistUI Device CA (%s) %X-%X", host, sum[0:2], sum[2:4])
}

func leafUsable(certPath, keyPath, host string) bool {
	if _, err := os.Stat(keyPath); err != nil {
		return false
	}
	cert, err := readCert(certPath)
	if err != nil {
		return false
	}
	return cert.VerifyHostname(host) == nil &&
		time.Now().Before(cert.NotAfter.Add(-renewBefore))
}

func createLeaf(certPath, keyPath, host string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randSerial()
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(leafValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := writePEM(certPath, "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	return writePEM(keyPath, "EC PRIVATE KEY", keyDER, 0o600)
}

// --- small PEM/file helpers ---

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func readPEM(path, typ string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != typ {
		return nil, errors.New("certgen: no " + typ + " block in " + path)
	}
	return block.Bytes, nil
}

func readCert(path string) (*x509.Certificate, error) {
	der, err := readPEM(path, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func allIPs() []*net.IPNet {
	return []*net.IPNet{
		{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	}
}

// checkCAProfile is the inverse of createCA's template: the limits that make
// it safe for an owner to install this CA.
func checkCAProfile(ca *x509.Certificate, host string) error {
	bad := func(what string) error { return fmt.Errorf("certgen: CA %s", what) }
	switch {
	case ca.MaxPathLen != 0 || !ca.MaxPathLenZero:
		return bad("may sign other CAs")
	case !ca.PermittedDNSDomainsCritical:
		return bad("name constraints are not critical")
	case len(ca.PermittedDNSDomains) != 1 || ca.PermittedDNSDomains[0] != host:
		return bad("is not limited to " + host)
	case len(ca.PermittedIPRanges) != 0 || !excludesAllIPs(ca.ExcludedIPRanges):
		return bad("is not barred from IP addresses")
	case len(ca.PermittedEmailAddresses) != 0 || len(ca.PermittedURIDomains) != 0:
		return bad("permits other name types")
	case len(ca.ExtKeyUsage) != 1 || ca.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(ca.UnknownExtKeyUsage) != 0:
		return bad("is not limited to TLS servers")
	}
	return nil
}

func excludesAllIPs(r []*net.IPNet) bool {
	var v4, v6 bool
	for _, n := range r {
		ones, bits := n.Mask.Size()
		if ones != 0 {
			continue
		}
		v4 = v4 || bits == 32
		v6 = v6 || bits == 128
	}
	return v4 && v6
}
