// Package httpapi is MistUI's single HTTP surface: a small JSON API under
// /api plus the embedded SPA on every other path. TLS termination is the
// caller's concern (mistd serves it natively from its self-signed cert).
package httpapi

import (
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/framefilter/mistui/internal/dns"
	"github.com/framefilter/mistui/internal/maint"
	"github.com/framefilter/mistui/internal/netcfg"
	"github.com/framefilter/mistui/internal/sshd"
	"github.com/framefilter/mistui/internal/store"
	"github.com/framefilter/mistui/internal/vpn"
)

const sessionCookie = "mistui_session"

// Server holds the daemon's dependencies and routes.
type Server struct {
	store   *store.Store
	vpn     vpn.Connector
	wifi    netcfg.WiFi
	dns     *dns.Service
	maint   *maint.Service
	ssh     *sshd.Service
	wgIface string
	rpID    string // WebAuthn RP ID — the hostname users reach us at
	origins []string
	chals   *ttlSet // outstanding ceremony challenges
	stepUps *ttlSet // one-shot step-up credits, keyed by session token
	// verified holds each session's "confirmed it's you" window (confirm.go).
	verified *verifiedSet
	regMu    sync.Mutex // serializes registrations
	pair     pairing    // the open "add a device" pairing, if any (pair.go)

	// Portal-mode machinery (§5.1): the watch goroutine, its wake-up
	// channel, an injectable prober, and the last human-readable outcome.
	portalKick chan struct{}
	probe      func(context.Context) netcfg.PortalStatus
	portalNote atomic.Pointer[string]

	api *http.ServeMux
}

// New builds a Server with sane defaults for the reference hardware. rpID
// is the WebAuthn relying-party ID (a DNS name, never an IP); origins are
// the exact browser origins allowed to run ceremonies.
func New(st *store.Store, conn vpn.Connector, wifi netcfg.WiFi, dnsSvc *dns.Service, maintSvc *maint.Service, rpID string, origins []string) *Server {
	s := &Server{
		store: st, vpn: conn, wifi: wifi, dns: dnsSvc, maint: maintSvc, ssh: sshd.NewService(), wgIface: vpn.Iface,
		rpID: rpID, origins: origins,
		chals:      newTTLSet(challengeTTL),
		stepUps:    newTTLSet(stepUpTTL),
		verified:   newVerifiedSet(),
		portalKick: make(chan struct{}, 1),
		probe:      defaultProbe,
	}
	// The forwarder starts on the built-in default; restore the user's pick.
	if v, _ := st.Config(dnsProviderKey); len(v) > 0 {
		_ = s.dns.Fwd.SetProvider(string(v))
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/health", s.health)
	m.HandleFunc("GET /api/session", s.session)
	m.HandleFunc("POST /api/register/begin", s.registerBegin)
	m.HandleFunc("POST /api/register/finish", s.registerFinish)
	m.HandleFunc("POST /api/login/begin", s.loginBegin)
	m.HandleFunc("POST /api/login/finish", s.loginFinish)
	m.HandleFunc("POST /api/login/recovery", s.loginRecovery)
	m.HandleFunc("POST /api/logout", s.logout)
	m.HandleFunc("POST /api/stepup/begin", s.requireSession(s.stepUpBegin))
	m.HandleFunc("POST /api/stepup/finish", s.requireSession(s.stepUpFinish))
	m.HandleFunc("POST /api/recovery/regenerate", s.requireSession(s.requireStepUp(s.recoveryRegenerate)))
	m.HandleFunc("GET /api/passkeys", s.requireSession(s.passkeyList))
	m.HandleFunc("POST /api/passkeys/remove", s.requireSession(s.requireVerified(s.passkeyRemove)))
	m.HandleFunc("POST /api/pair/start", s.requireSession(s.requireVerified(s.pairStart)))
	m.HandleFunc("GET /api/pair/status", s.requireSession(s.pairStatus))
	m.HandleFunc("POST /api/pair/cancel", s.requireSession(s.pairCancel))
	m.HandleFunc("POST /api/pair/begin", s.pairBegin)
	m.HandleFunc("POST /api/pair/finish", s.pairFinish)
	m.HandleFunc("GET /api/security/notice", s.requireSession(s.noticeGet))
	m.HandleFunc("POST /api/security/notice/ack", s.requireSession(s.noticeAck))
	m.HandleFunc("POST /api/security/notice/reject", s.requireSession(s.noticeReject))
	m.HandleFunc("POST /api/vpn/import", s.requireSession(s.vpnImport))
	m.HandleFunc("GET /api/vpn/config", s.requireSession(s.vpnConfig))
	m.HandleFunc("POST /api/vpn/up", s.requireSession(s.vpnUp))
	m.HandleFunc("POST /api/vpn/down", s.requireSession(s.vpnDown))
	m.HandleFunc("GET /api/vpn/status", s.requireSession(s.vpnStatus))
	m.HandleFunc("GET /api/vpn/killswitch", s.requireSession(s.killSwitchGet))
	m.HandleFunc("POST /api/vpn/killswitch", s.requireSession(s.killSwitchSet))
	m.HandleFunc("GET /api/wifi/status", s.requireSession(s.wifiStatus))
	m.HandleFunc("POST /api/wifi/scan", s.requireSession(s.wifiScan))
	m.HandleFunc("POST /api/wifi/ap", s.requireSession(s.wifiSetAP))
	m.HandleFunc("POST /api/wifi/uplink", s.requireSession(s.wifiJoinUplink))
	m.HandleFunc("GET /api/net/portal", s.requireSession(s.netPortal))
	m.HandleFunc("POST /api/net/portal-mode", s.requireSession(s.netPortalMode))
	m.HandleFunc("GET /api/dns", s.requireSession(s.dnsGet))
	m.HandleFunc("POST /api/dns", s.requireSession(s.dnsSet))
	m.HandleFunc("POST /api/dns/provider", s.requireSession(s.dnsProviderSet))
	m.HandleFunc("GET /api/privacy/mac-schedule", s.requireSession(s.macScheduleGet))
	m.HandleFunc("POST /api/privacy/mac-schedule", s.requireSession(s.macScheduleSet))
	m.HandleFunc("GET /api/privacy/mac-profile", s.requireSession(s.macProfileGet))
	m.HandleFunc("POST /api/privacy/mac-profile", s.requireSession(s.macProfileSet))
	m.HandleFunc("POST /api/privacy/roll-mac", s.requireSession(s.rollMAC))
	m.HandleFunc("GET /api/maintenance/board", s.requireSession(s.maintBoard))
	m.HandleFunc("POST /api/maintenance/firmware", s.requireSession(s.maintFirmwareUpload))
	m.HandleFunc("POST /api/maintenance/firmware/flash", s.requireSession(s.requireStepUp(s.maintFirmwareFlash)))
	m.HandleFunc("POST /api/maintenance/factory-reset", s.requireSession(s.requireStepUp(s.maintFactoryReset)))
	m.HandleFunc("GET /api/ssh", s.requireSession(s.sshGet))
	m.HandleFunc("POST /api/ssh/enable", s.requireSession(s.requireStepUp(s.sshEnable)))
	m.HandleFunc("POST /api/ssh/disable", s.requireSession(s.sshDisable))
	s.api = m
}

// Handler returns the root handler: API under /api, the device-CA download
// at /ca.pem (public key material; users install it to trust the device),
// and the SPA everywhere else. caPath may be empty when TLS is off.
func (s *Server) Handler(spa fs.FS, caPath string) http.Handler {
	root := http.NewServeMux()
	root.Handle("/api/", s.api)
	if caPath != "" {
		root.HandleFunc("GET /ca.pem", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			http.ServeFile(w, r, caPath)
		})
	}
	root.Handle("/", http.FileServer(http.FS(spa)))
	return root
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func sessionToken(r *http.Request) string {
	if c, err := r.Cookie(sessionCookie); err == nil {
		return c.Value
	}
	return ""
}

// backgroundHeader marks the UI's own status polling. Such reads do not
// slide the idle timeout, so an open dashboard tab still locks itself after
// sessionIdle of no real use. Only GETs qualify: a change is always use.
const backgroundHeader = "X-Mist-Background"

func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slide := !(r.Method == http.MethodGet && r.Header.Get(backgroundHeader) == "1")
		if !s.sessionValid(r, slide) { // a real request slides the idle timeout
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// --- handlers ---

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	n, _ := s.store.CredentialCount()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "provisioned": n > 0})
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	// Passive check — does not slide the idle timeout, so background polling
	// can't keep a session alive.
	ok := s.sessionValid(r, false)
	resp := map[string]any{"authenticated": ok}
	if ok {
		// Whether a recovery code exists: false after one was spent, until
		// a new passkey (or a step-up regenerate) mints the next.
		have, err := s.hasRecoveryCode()
		if err == nil {
			resp["recoveryCode"] = have
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

const vpnSummaryKey = "vpn_summary"

// vpnImport parses a pasted wg-quick config, applies it as UCI, and stores
// only the sanitized summary in the store — key material lives in UCI alone.
func (s *Server) vpnImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Config string `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Config == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	cfg, err := vpn.ParseConfig(req.Config)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	// Summary first (users should see the hostname they pasted), then pin
	// hostname endpoints to IPs so fail-closed DNS can't strand ifup.
	sum := cfg.Summary()
	s.pinEndpoints(ctx, cfg)
	if err := s.vpn.Import(ctx, cfg); err != nil {
		slog.Error("vpn import", "err", err)
		http.Error(w, "import failed", http.StatusBadGateway)
		return
	}
	summary, err := json.Marshal(sum)
	if err == nil {
		err = s.store.PutConfig(vpnSummaryKey, summary)
	}
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"imported": true, "summary": sum})
}

func (s *Server) vpnConfig(w http.ResponseWriter, r *http.Request) {
	raw, err := s.store.Config(vpnSummaryKey)
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	if raw == nil {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": true, "summary": json.RawMessage(raw)})
}

func (s *Server) vpnUp(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := s.vpn.Up(ctx, s.wgIface); err != nil {
		slog.Error("vpn up", "iface", s.wgIface, "err", err)
		http.Error(w, "vpn up failed", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": "up", "iface": s.wgIface})
}

func (s *Server) vpnDown(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := s.vpn.Down(ctx, s.wgIface); err != nil {
		slog.Error("vpn down", "iface", s.wgIface, "err", err)
		http.Error(w, "vpn down failed", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": "down", "iface": s.wgIface})
}

func (s *Server) vpnStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// up: the interface exists. connected: it has handshaked recently, so
	// it is carrying traffic. On a network that blocks WireGuard a tunnel
	// is up and never connected; the UI must not call that protected.
	t, err := s.vpn.Tunnel(ctx)
	if err != nil || !t.Up {
		writeJSON(w, http.StatusOK, map[string]any{"up": false, "connected": false})
		return
	}
	resp := map[string]any{"up": true, "connected": t.Connected(time.Now())}
	if !t.Handshake.IsZero() {
		resp["handshake"] = t.Handshake.UTC()
	}
	if out, err := s.vpn.Status(ctx); err == nil {
		resp["detail"] = out
	}
	writeJSON(w, http.StatusOK, resp)
}
