package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/framefilter/mistui/internal/certgen"
	"github.com/framefilter/mistui/internal/dns"
	"github.com/framefilter/mistui/internal/maint"
	"github.com/framefilter/mistui/internal/netcfg"
	"github.com/framefilter/mistui/internal/store"
	"github.com/framefilter/mistui/internal/vpn"
	"github.com/framefilter/mistui/web"
)

func trustServer(t *testing.T) (*httptest.Server, certgen.Material) {
	t.Helper()
	m, err := certgen.EnsureMaterial(t.TempDir(), "mist.lan")
	if err != nil {
		t.Fatal(err)
	}
	h, err := TrustHandler(web.FS(), web.TrustFS(), m.CAPath, m.CAName, "mist.lan")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts, m
}

// trustGet requests path from ts with the given Host header, not following
// redirects.
func trustGet(t *testing.T, ts *httptest.Server, host, path string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", ts.URL+path, nil)
	req.Host = host
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestTrustPageShowsThisRoutersCode(t *testing.T) {
	ts, m := trustServer(t)
	code := caCode(m.CAName, "mist.lan")
	if code == m.CAName || len(code) != len("XXXX-XXXX") {
		t.Fatalf("code %q from name %q", code, m.CAName)
	}
	for _, path := range []string{"/", "/anything", "/?help"} {
		resp, body := trustGet(t, ts, "mist.lan", path)
		if resp.StatusCode != 200 || !strings.Contains(body, code) {
			t.Fatalf("%s: status %d, code %q in page: %v", path, resp.StatusCode, code, strings.Contains(body, code))
		}
		if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src https://mist.lan") {
			t.Fatalf("%s: CSP %q", path, csp)
		}
	}
	if _, body := trustGet(t, ts, "mist.lan", "/?help"); !strings.Contains(body, `data-help="true"`) {
		t.Error("?help not passed to the page")
	}
}

// The trust listener is plain HTTP and must expose nothing but the guide
// and the CA: no API.
func TestTrustListenerHasNoAPI(t *testing.T) {
	ts, _ := trustServer(t)
	resp, body := trustGet(t, ts, "mist.lan", "/api/health")
	if strings.Contains(body, `"ok"`) || resp.Header.Get("Content-Type") == "application/json" {
		t.Fatalf("API answered on the trust listener: %d %q", resp.StatusCode, body)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/api/auth/login/begin", nil)
	req.Host = "mist.lan"
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST on the trust listener: %d", r2.StatusCode)
	}
}

func TestTrustPageServesTheCA(t *testing.T) {
	ts, m := trustServer(t)
	want, _ := os.ReadFile(m.CAPath)
	for _, path := range []string{"/mistui-ca.crt", "/ca.pem"} {
		resp, body := trustGet(t, ts, "mist.lan", path)
		if body != string(want) {
			t.Fatalf("%s: not the CA", path)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/x-x509-ca-cert" {
			t.Fatalf("%s: content type %q", path, ct)
		}
		if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, caCode(m.CAName, "mist.lan")) {
			t.Fatalf("%s: download name %q does not carry the code", path, cd)
		}
	}
}

// Typing the router's IP lands on the trust page under the UI's name.
func TestTrustPageRedirectsToRPName(t *testing.T) {
	ts, _ := trustServer(t)
	resp, _ := trustGet(t, ts, "192.168.1.1", "/x?help")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://mist.lan/x?help" {
		t.Fatalf("status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// HSTS must never be sent. After a factory reset the router has a new CA
// that browsers don't trust yet; with HSTS remembered for mist.lan they
// would refuse the click-through and the plain-HTTP trust page alike,
// leaving the owner no way back in from that browser.
func TestNoHSTSAnywhere(t *testing.T) {
	ts, m := trustServer(t)
	resp, _ := trustGet(t, ts, "mist.lan", "/")
	if v := resp.Header.Get("Strict-Transport-Security"); v != "" {
		t.Fatalf("trust page sent HSTS: %q", v)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := New(st, vpn.NewUCIConnector(), netcfg.NewWiFi(), dns.NewService(dns.NewForwarder(dns.ListenAddr)), maint.NewService(), "mist.lan", []string{"https://mist.lan"})
	app := httptest.NewTLSServer(srv.Handler(web.FS(), m.CAPath))
	t.Cleanup(app.Close)
	for _, path := range []string{"/", "/api/health", "/ca.pem"} {
		r, err := app.Client().Get(app.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if v := r.Header.Get("Strict-Transport-Security"); v != "" {
			t.Fatalf("app %s sent HSTS: %q", path, v)
		}
	}
}
