package httpapi

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/framefilter/mistui/internal/dns"
	"github.com/framefilter/mistui/internal/maint"
	"github.com/framefilter/mistui/internal/netcfg"
	"github.com/framefilter/mistui/internal/sshd"
	"github.com/framefilter/mistui/internal/store"
	"github.com/framefilter/mistui/internal/vpn"
)

const testSSHKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIISBV6JuaaatwVbkEb2o2twXpu9WoHTm0ll6EmQTFsx7 laptop"

// sshUCI fakes the uci/init calls: it remembers dropbear.main.enable.
type sshUCI struct {
	mu      sync.Mutex
	enabled string
	cmds    []string
}

func (u *sshUCI) Run(_ context.Context, name string, args ...string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	c := name + " " + strings.Join(args, " ")
	u.cmds = append(u.cmds, c)
	switch {
	case c == "uci -q get dropbear.main.enable":
		return u.enabled, nil
	case strings.HasPrefix(c, "uci set dropbear.main.enable="):
		u.enabled = strings.TrimPrefix(c, "uci set dropbear.main.enable=")
	}
	return "", nil
}

func newSSHTestServer(t *testing.T) (string, *http.Client, *fakeAuthenticator, *sshUCI, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := New(st, vpn.NewUCIConnector(), netcfg.NewWiFi(), dns.NewService(dns.NewForwarder(dns.ListenAddr)), maint.NewService(), testRP, []string{testOrigin})
	uci := &sshUCI{enabled: "0"}
	keys := filepath.Join(t.TempDir(), "dropbear", "authorized_keys")
	srv.ssh = sshd.NewServiceWithRunner(uci, keys, "")
	ts := newTLSTestServer(t, srv.api)
	c := jarClient(ts)
	f := newFakeAuthenticator(t)
	register(t, c, ts.URL, f)
	return ts.URL, c, f, uci, keys
}

func TestSSHOffByDefaultAndNeedsSignIn(t *testing.T) {
	url, c, _, _, _ := newSSHTestServer(t)
	code, body := get(t, c, url+"/api/ssh")
	if code != http.StatusOK || body["enabled"] != false {
		t.Fatalf("status: %d %v", code, body)
	}
	anon := &http.Client{Transport: c.Transport}
	if code, _ := get(t, anon, url+"/api/ssh"); code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", code)
	}
	if code, _ := post(t, anon, url+"/api/ssh/disable", nil); code != http.StatusUnauthorized {
		t.Fatalf("disable without a session: %d", code)
	}
}

// Turning SSH on is root access: a session alone is not enough, it takes
// a fresh passkey touch, and a bad key list spends nothing on the router.
func TestSSHEnableNeedsStepUp(t *testing.T) {
	url, c, f, uci, keys := newSSHTestServer(t)
	code, body := post(t, c, url+"/api/ssh/enable", map[string]string{"keys": testSSHKey})
	if code != http.StatusPreconditionRequired || body["stepUpRequired"] != true {
		t.Fatalf("without step-up: %d %v", code, body)
	}
	if uci.enabled != "0" {
		t.Fatal("SSH turned on without a step-up")
	}

	stepUp(t, c, url, f)
	code, body = post(t, c, url+"/api/ssh/enable", map[string]string{"keys": "-----BEGIN OPENSSH PRIVATE KEY-----"})
	if code != http.StatusUnprocessableEntity || !strings.Contains(body["error"].(string), "private key") {
		t.Fatalf("private key pasted: %d %v", code, body)
	}

	stepUp(t, c, url, f)
	code, body = post(t, c, url+"/api/ssh/enable", map[string]string{"keys": "\n# none\n"})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("no keys: %d %v", code, body)
	}
	if uci.enabled != "0" {
		t.Fatal("SSH turned on with bad keys")
	}

	stepUp(t, c, url, f)
	code, body = post(t, c, url+"/api/ssh/enable", map[string]string{"keys": testSSHKey})
	if code != http.StatusOK || body["enabled"] != true {
		t.Fatalf("enable: %d %v", code, body)
	}
	if ks, _ := body["keys"].([]any); len(ks) != 1 {
		t.Fatalf("keys in reply: %v", body["keys"])
	}
	if b, _ := os.ReadFile(keys); string(b) != testSSHKey+"\n" {
		t.Fatalf("authorized_keys = %q", b)
	}
	if !strings.Contains(strings.Join(uci.cmds, "\n"), "uci set dropbear.main.PasswordAuth=off") {
		t.Fatal("password logins not turned off")
	}

	// The credit was spent: a second change needs a second touch.
	if code, _ := post(t, c, url+"/api/ssh/enable", map[string]string{"keys": testSSHKey}); code != http.StatusPreconditionRequired {
		t.Fatalf("credit reused: %d", code)
	}

	// Off needs only the session, and keeps the keys for next time.
	code, body = post(t, c, url+"/api/ssh/disable", nil)
	if code != http.StatusOK || body["enabled"] != false {
		t.Fatalf("disable: %d %v", code, body)
	}
	if ks, _ := body["keys"].([]any); len(ks) != 1 {
		t.Fatalf("keys after disable: %v", body["keys"])
	}
}
