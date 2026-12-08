package dns

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"
)

// upstreamTLS verifies the DoH provider's certificate like any HTTPS
// client, except for a clock that is behind.
//
// The Mango has no battery-backed clock. It boots at the newest file date
// in /etc, which after a factory reset or a settings-wiped flash is the
// firmware's build date, and waits for NTP. NTP needs the pool's names
// resolved, which needs this forwarder, which needs the provider's
// certificate to be valid now. A certificate issued after the build date
// is "not valid yet" on that clock, and nothing breaks the loop: no DNS,
// no time, ever. OpenWRT 25.12.5 was built on 29 June 2026, and Quad9's
// certificate in December 2026 dates from 17 July 2026.
//
// So a certificate that is otherwise valid (it chains to a trusted root
// and names this host) is accepted when the only fault is that its
// validity starts after our clock. That says our clock is behind, not
// that the certificate is bad: a CA signed it for this host. Expired
// certificates are still refused, as are wrong names and unknown CAs.
// Once DNS works, NTP sets the clock and the ordinary check applies.
func upstreamTLS(roots *x509.CertPool, now func() time.Time) *tls.Config {
	return &tls.Config{
		// Verification is not skipped: VerifyConnection does all of it,
		// with the allowance above. Without this flag Go would refuse the
		// "not valid yet" certificate before VerifyConnection runs.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyClockBehind(cs.PeerCertificates, cs.ServerName, roots, now())
		},
	}
}

func verifyClockBehind(chain []*x509.Certificate, host string, roots *x509.CertPool, now time.Time) error {
	if len(chain) == 0 {
		return errors.New("upstream sent no certificate")
	}
	if host == "" {
		return errors.New("no server name to verify the upstream certificate against")
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: host, CurrentTime: now}
	_, err := chain[0].Verify(opts)
	var inv x509.CertificateInvalidError
	if err == nil || !errors.As(err, &inv) || inv.Reason != x509.Expired {
		return err
	}
	// Expired covers "not valid yet" too. Check again at the moment the
	// whole chain has become valid; moving the clock forward can never
	// make an expired certificate pass, so this lets through only the
	// clock-behind case.
	t := now
	for _, c := range chain {
		if c.NotBefore.After(t) {
			t = c.NotBefore
		}
	}
	if !t.After(now) {
		return err // genuinely expired
	}
	opts.CurrentTime = t
	if _, err2 := chain[0].Verify(opts); err2 != nil {
		return err
	}
	return nil
}
