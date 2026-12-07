// Command mistd is the MistUI daemon: one small static binary that serves
// the embedded SPA and a JSON API for WireGuard, login, and privacy
// controls. It is built CGO-free so it cross-compiles to every
// OpenWRT-supported architecture, including the small mipsle routers that
// the heavier stacks can't target.
//
// TLS is served natively from a self-signed cert generated on first boot —
// WebAuthn requires a secure context and a DNS-name RP ID, so the intended
// posture is: dnsmasq resolves the RP name (default mist.lan) to the router
// and mistd serves it over -tls-addr. The plain -addr listener exists for
// localhost development (localhost is itself a secure context; use
// -rp localhost there).
package main

import (
	"context"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/framefilter/mistui/internal/certgen"
	"github.com/framefilter/mistui/internal/dns"
	"github.com/framefilter/mistui/internal/httpapi"
	"github.com/framefilter/mistui/internal/maint"
	"github.com/framefilter/mistui/internal/netcfg"
	"github.com/framefilter/mistui/internal/store"
	"github.com/framefilter/mistui/internal/vpn"
	"github.com/framefilter/mistui/web"
)

func main() {
	addr := flag.String("addr", "", "plain-HTTP listen address (dev only, e.g. 127.0.0.1:8080)")
	tlsAddr := flag.String("tls-addr", ":443", "TLS listen address; empty disables TLS")
	trustAddr := flag.String("trust-addr", "", "plain-HTTP listen address for the trust-this-router page only, e.g. :80; needs -tls-addr")
	tlsDir := flag.String("tls-dir", "/etc/mistui/tls", "directory for the self-signed keypair")
	dbPath := flag.String("db", "/etc/mistui/state.json", "state file: passkeys and settings (sessions stay in memory)")
	rpID := flag.String("rp", "mist.lan", "WebAuthn RP ID: the DNS name users reach the UI at")
	origins := flag.String("origins", "", "comma-separated allowed origins (default https://<rp>[:port from -tls-addr])")
	dnsListen := flag.String("dns-listen", dns.ListenAddr, "DoH forwarder stub-DNS listen address (dnsmasq forwards here)")
	flag.Parse()

	st, err := store.Open(*dbPath)
	if err != nil {
		slog.Error("open store", "path", *dbPath, "err", err)
		os.Exit(1)
	}
	defer st.Close()

	var material certgen.Material
	if *tlsAddr != "" {
		var err error
		material, err = certgen.EnsureMaterial(*tlsDir, *rpID)
		if err != nil {
			slog.Error("tls material", "dir", *tlsDir, "err", err)
			os.Exit(1)
		}
	}
	// The DoH forwarder always runs (loopback only); "encrypted DNS on/off"
	// is whether dnsmasq and the firewall point at it. A bind failure is
	// not fatal — the daemon must stay reachable to show the problem — and
	// is retried until it succeeds (see Forwarder.Run).
	fwd := dns.NewForwarder(*dnsListen)
	dnsSvc := dns.NewService(fwd)
	srv := httpapi.New(st, vpn.NewUCIConnector(), netcfg.NewWiFi(), dnsSvc, maint.NewService(), *rpID, allowedOrigins(*origins, *rpID, *tlsAddr, *addr))
	handler := srv.Handler(web.FS(), material.CAPath)

	// Daily MAC rotation, when the user has chosen that mode.
	schedCtx, schedCancel := context.WithCancel(context.Background())
	defer schedCancel()
	go srv.RunMACSchedule(schedCtx)
	// The §5.1 portal state machine: scouts new uplinks, pauses and
	// restores protections around captive-portal sign-ins.
	go srv.RunPortalWatch(schedCtx)

	go fwd.Run(schedCtx, time.Second, func(attempt int, err error) {
		if attempt == 1 || attempt%60 == 0 {
			slog.Error("doh forwarder bind failed — retrying; encrypted DNS will not resolve until it binds",
				"addr", *dnsListen, "attempt", attempt, "err", err)
		}
	}, func() {
		slog.Info("doh forwarder listening", "addr", fwd.Addr(), "provider", fwd.ProviderKey())
	})

	errs := make(chan error, 3)
	n := 0
	if *tlsAddr != "" {
		n++
		go func() {
			slog.Info("mistd listening (tls)", "addr", *tlsAddr, "rp", *rpID, "db", *dbPath)
			errs <- http.ListenAndServeTLS(*tlsAddr, material.CertPath, material.KeyPath, handler)
		}()
	}
	if *trustAddr != "" && *tlsAddr != "" {
		trust, err := httpapi.TrustHandler(web.FS(), web.TrustFS(), material.CAPath, material.CAName, *rpID)
		if err != nil {
			slog.Error("trust page", "err", err)
			os.Exit(1)
		}
		n++
		go func() {
			slog.Info("mistd listening (trust page, plain http)", "addr", *trustAddr, "ca", material.CAName)
			errs <- http.ListenAndServe(*trustAddr, trust)
		}()
	}
	if *addr != "" {
		n++
		go func() {
			slog.Info("mistd listening (plain http, dev)", "addr", *addr)
			errs <- http.ListenAndServe(*addr, handler)
		}()
	}
	if n == 0 {
		slog.Error("nothing to serve: both -addr and -tls-addr are empty")
		os.Exit(1)
	}
	if err := <-errs; err != nil {
		slog.Error("serve", "err", err)
		os.Exit(1)
	}
}

// allowedOrigins derives the browser origins we accept ceremonies from.
// Explicit -origins wins; otherwise https://<rp> (plus the :port variant
// when TLS listens off 443) and, for a dev -addr, http://<rp>:<port>.
func allowedOrigins(explicit, rp, tlsAddr, devAddr string) []string {
	if explicit != "" {
		return strings.Split(explicit, ",")
	}
	var out []string
	if tlsAddr != "" {
		out = append(out, "https://"+rp)
		if _, port, err := net.SplitHostPort(tlsAddr); err == nil && port != "443" && port != "" {
			out = append(out, "https://"+rp+":"+port)
		}
	}
	if devAddr != "" {
		if _, port, err := net.SplitHostPort(devAddr); err == nil && port != "80" && port != "" {
			out = append(out, "http://"+rp+":"+port)
		} else {
			out = append(out, "http://"+rp)
		}
	}
	return out
}
