package httpapi

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/framefilter/mistui/internal/dns"
	"github.com/framefilter/mistui/internal/maint"
	"github.com/framefilter/mistui/internal/netcfg"
	"github.com/framefilter/mistui/internal/store"
	"github.com/framefilter/mistui/internal/vpn"
)

func newPairServer(t *testing.T) (*Server, *httptest.Server, *http.Client) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := New(st, vpn.NewUCIConnector(), netcfg.NewWiFi(), dns.NewService(dns.NewForwarder(dns.ListenAddr)), maint.NewService(), testRP, []string{testOrigin})
	ts := newTLSTestServer(t, srv.api)
	return srv, ts, jarClient(ts)
}

// pairDevice runs the new device's side: begin and finish with the token.
func pairDevice(t *testing.T, c *http.Client, base, token string, f *fakeAuthenticator, label string) (int, map[string]any) {
	t.Helper()
	code, begin := post(t, c, base+"/api/pair/begin", map[string]string{"token": token})
	if code != http.StatusOK {
		return code, begin
	}
	cd := f.clientData("webauthn.create", begin["challenge"].(string))
	return post(t, c, base+"/api/pair/finish", map[string]string{
		"token":             token,
		"clientDataJSON":    base64.StdEncoding.EncodeToString(cd),
		"attestationObject": base64.StdEncoding.EncodeToString(f.attestationObject()),
		"label":             label,
	})
}

func pairToken(t *testing.T, out map[string]any) string {
	t.Helper()
	u, _ := out["url"].(string)
	_, tok, ok := strings.Cut(u, "#pair=")
	if !ok || tok == "" || !strings.HasPrefix(u, "https://"+testRP+"/") {
		t.Fatalf("pairing url %q", u)
	}
	return tok
}

func TestPairAddsDevice(t *testing.T) {
	_, ts, laptop := newPairServer(t)
	base := ts.URL
	lk := newFakeAuthenticator(t)
	register(t, laptop, base, lk)

	if code, b := post(t, laptop, base+"/api/pair/start", nil); code != http.StatusPreconditionRequired || b["purpose"] != "manage" {
		t.Fatalf("pair/start without confirming: %d %v", code, b)
	}
	confirm(t, laptop, base, lk)
	code, out := post(t, laptop, base+"/api/pair/start", nil)
	if code != http.StatusOK || !strings.HasPrefix(out["qrSvg"].(string), "<svg") {
		t.Fatalf("pair/start: %d %v", code, out)
	}
	tok := pairToken(t, out)
	if _, st := get(t, laptop, base+"/api/pair/status"); st["state"] != "waiting" {
		t.Fatalf("status while open: %v", st)
	}

	// A wrong token gets nothing.
	phone := jarClient(ts)
	if code, _ := pairDevice(t, phone, base, tok+"x", secondAuthenticator(t, "fake-cred-phone"), "Phone"); code != http.StatusGone {
		t.Fatalf("wrong token: %d, want 410", code)
	}
	pk := secondAuthenticator(t, "fake-cred-phone")
	if code, b := pairDevice(t, phone, base, tok, pk, "Phone"); code != http.StatusOK {
		t.Fatalf("pairing: %d %v", code, b)
	}
	// The phone is signed in, and its passkey works on its own.
	if code, _ := get(t, phone, base+"/api/passkeys"); code != http.StatusOK {
		t.Fatalf("paired device not signed in: %d", code)
	}
	loginPasskey(t, jarClient(ts), base, pk)

	// The laptop learns it worked; the link is spent.
	if _, st := get(t, laptop, base+"/api/pair/status"); st["state"] != "added" || st["label"] != "Phone" {
		t.Fatalf("status after pairing: %v", st)
	}
	if code, _ := pairDevice(t, jarClient(ts), base, tok, secondAuthenticator(t, "fake-cred-3"), "Again"); code != http.StatusGone {
		t.Fatalf("reused token: %d, want 410", code)
	}
}

func TestPairExpiresAndCancels(t *testing.T) {
	srv, ts, laptop := newPairServer(t)
	base := ts.URL
	lk := newFakeAuthenticator(t)
	register(t, laptop, base, lk)
	confirm(t, laptop, base, lk)

	_, out := post(t, laptop, base+"/api/pair/start", nil)
	tok := pairToken(t, out)
	srv.pair.mu.Lock()
	srv.pair.until = time.Now().Add(-time.Second)
	srv.pair.mu.Unlock()
	if code, _ := pairDevice(t, jarClient(ts), base, tok, secondAuthenticator(t, "p"), "P"); code != http.StatusGone {
		t.Fatalf("expired token: %d, want 410", code)
	}
	if _, st := get(t, laptop, base+"/api/pair/status"); st["state"] != "none" {
		t.Fatalf("status after expiry: %v", st)
	}

	// A new pairing replaces the old; cancelling ends it.
	_, out = post(t, laptop, base+"/api/pair/start", nil)
	tok2 := pairToken(t, out)
	if tok2 == tok {
		t.Fatal("pairing token reused")
	}
	post(t, laptop, base+"/api/pair/cancel", nil)
	if code, _ := pairDevice(t, jarClient(ts), base, tok2, secondAuthenticator(t, "p"), "P"); code != http.StatusGone {
		t.Fatalf("cancelled token: %d, want 410", code)
	}
	// Another session cannot see or cancel the owner's pairing.
	_, out = post(t, laptop, base+"/api/pair/start", nil)
	tok3 := pairToken(t, out)
	other := jarClient(ts)
	loginPasskey(t, other, base, lk)
	if _, st := get(t, other, base+"/api/pair/status"); st["state"] != "none" {
		t.Fatalf("other session sees the pairing: %v", st)
	}
	post(t, other, base+"/api/pair/cancel", nil)
	if code, b := pairDevice(t, jarClient(ts), base, tok3, secondAuthenticator(t, "p"), "P"); code != http.StatusOK {
		t.Fatalf("pairing after another session's cancel: %d %v", code, b)
	}
}
