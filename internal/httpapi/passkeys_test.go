package httpapi

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/framefilter/mistui/internal/dns"
	"github.com/framefilter/mistui/internal/maint"
	"github.com/framefilter/mistui/internal/netcfg"
	"github.com/framefilter/mistui/internal/store"
	"github.com/framefilter/mistui/internal/vpn"
)

// secondAuthenticator is another device: its own key and credential ID.
func secondAuthenticator(t *testing.T, id string) *fakeAuthenticator {
	f := newFakeAuthenticator(t)
	f.credID = []byte(id)
	return f
}

func registerLabeled(t *testing.T, c *http.Client, base string, f *fakeAuthenticator, label string) map[string]any {
	t.Helper()
	code, begin := post(t, c, base+"/api/register/begin", nil)
	if code != http.StatusOK {
		t.Fatalf("register/begin: %d", code)
	}
	cd := f.clientData("webauthn.create", begin["challenge"].(string))
	code, finish := post(t, c, base+"/api/register/finish", map[string]string{
		"clientDataJSON":    base64.StdEncoding.EncodeToString(cd),
		"attestationObject": base64.StdEncoding.EncodeToString(f.attestationObject()),
		"label":             label,
	})
	if code != http.StatusOK {
		t.Fatalf("register/finish: %d %v", code, finish)
	}
	return finish
}

func get(t *testing.T, c *http.Client, url string) (int, map[string]any) {
	t.Helper()
	res, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	_ = jsonDecode(res, &out)
	return res.StatusCode, out
}

// A recovery login spends the code; the passkey the owner then registers
// must mint the next one, or the next lost passkey is a dead end.
func TestRecoveryLoginThenNewPasskeyMintsCode(t *testing.T) {
	ts, owner := newTestServer(t)
	first := register(t, owner, ts.URL, newFakeAuthenticator(t))
	code1 := first["recoveryCode"].(string)

	if _, s := get(t, owner, ts.URL+"/api/session"); s["recoveryCode"] != true {
		t.Fatalf("session after provisioning: %v, want recoveryCode true", s)
	}

	rec := jarClient(ts)
	if code, _ := post(t, rec, ts.URL+"/api/login/recovery", map[string]string{"code": code1}); code != http.StatusOK {
		t.Fatalf("recovery login: %d", code)
	}
	if _, s := get(t, rec, ts.URL+"/api/session"); s["recoveryCode"] != false {
		t.Fatalf("session after recovery login: %v, want recoveryCode false", s)
	}

	// The recovery session registers a new passkey and gets a new code.
	phone := secondAuthenticator(t, "fake-cred-phone")
	out := registerLabeled(t, rec, ts.URL, phone, "Phone")
	code2, _ := out["recoveryCode"].(string)
	if code2 == "" || code2 == code1 {
		t.Fatalf("new passkey after recovery: %v, want a fresh recovery code", out)
	}
	if _, s := get(t, rec, ts.URL+"/api/session"); s["recoveryCode"] != true {
		t.Fatalf("session after re-keying: %v, want recoveryCode true", s)
	}

	// The recovery code bought exactly one registration: the next needs a
	// confirmation, as from any passkey session.
	if code, _ := post(t, rec, ts.URL+"/api/register/begin", nil); code != http.StatusPreconditionRequired {
		t.Fatalf("second registration from a recovery session: %d, want 428", code)
	}
	confirm(t, rec, ts.URL, phone)

	// With a code in place, adding another passkey must not replace it.
	out = registerLabeled(t, rec, ts.URL, secondAuthenticator(t, "fake-cred-key"), "Key")
	if _, has := out["recoveryCode"]; has {
		t.Fatalf("registration replaced an existing recovery code: %v", out)
	}
	if code, _ := post(t, jarClient(ts), ts.URL+"/api/login/recovery", map[string]string{"code": code2}); code != http.StatusOK {
		t.Fatalf("minted recovery code does not work: %d", code)
	}
}

func TestPasskeyListAndRemove(t *testing.T) {
	ts, owner := newTestServer(t)
	laptop := newFakeAuthenticator(t)
	registerLabeled(t, owner, ts.URL, laptop, "  Laptop\x07 ")
	phone := secondAuthenticator(t, "fake-cred-phone")
	confirm(t, owner, ts.URL, laptop)
	registerLabeled(t, owner, ts.URL, phone, "Phone")

	code, body := get(t, owner, ts.URL+"/api/passkeys")
	list, _ := body["passkeys"].([]any)
	if code != http.StatusOK || len(list) != 2 {
		t.Fatalf("list: %d %v", code, body)
	}
	if l := list[0].(map[string]any)["label"]; l != "Laptop" {
		t.Fatalf("first label %q, want cleaned \"Laptop\"", l)
	}
	phoneID := base64.RawURLEncoding.EncodeToString(phone.credID)
	laptopID := base64.RawURLEncoding.EncodeToString(laptop.credID)

	// Someone holding the phone is logged in elsewhere.
	thief := jarClient(ts)
	loginPasskey(t, thief, ts.URL, phone)

	// The owner's confirmation from adding the phone still covers
	// removing it; a fresh session has none.
	other := jarClient(ts)
	loginPasskey(t, other, ts.URL, laptop)
	if code, b := post(t, other, ts.URL+"/api/passkeys/remove", map[string]string{"id": phoneID}); code != http.StatusPreconditionRequired || b["purpose"] != "manage" {
		t.Fatalf("remove without confirming: %d %v, want 428 manage", code, b)
	}
	if code, b := post(t, owner, ts.URL+"/api/passkeys/remove", map[string]string{"id": phoneID}); code != http.StatusOK {
		t.Fatalf("remove: %d %v", code, b)
	}
	// The removed passkey's session is gone; the owner's is not.
	if code, _ := get(t, thief, ts.URL+"/api/passkeys"); code != http.StatusUnauthorized {
		t.Fatalf("session of removed passkey still valid: %d", code)
	}
	if code, _ := get(t, owner, ts.URL+"/api/passkeys"); code != http.StatusOK {
		t.Fatalf("owner logged out by own removal: %d", code)
	}
	// And the removed passkey no longer logs in.
	c2 := jarClient(ts)
	_, begin := post(t, c2, ts.URL+"/api/login/begin", nil)
	cd := phone.clientData("webauthn.get", begin["challenge"].(string))
	ad := phone.authData(false)
	if code, _ := post(t, c2, ts.URL+"/api/login/finish", map[string]string{
		"credentialId":      phoneID,
		"authenticatorData": base64.StdEncoding.EncodeToString(ad),
		"clientDataJSON":    base64.StdEncoding.EncodeToString(cd),
		"signature":         base64.StdEncoding.EncodeToString(phone.sign(ad, cd)),
	}); code != http.StatusUnauthorized {
		t.Fatalf("removed passkey logged in: %d", code)
	}

	// The last passkey stays.
	if code, _ := post(t, owner, ts.URL+"/api/passkeys/remove", map[string]string{"id": laptopID}); code != http.StatusConflict {
		t.Fatalf("removing the last passkey: %d, want 409", code)
	}
}

// The dashboard polls status in the background; those reads must not keep
// an unattended session alive.
func TestBackgroundReadsDoNotSlideSession(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := New(st, vpn.NewUCIConnector(), netcfg.NewWiFi(), dns.NewService(dns.NewForwarder(dns.ListenAddr)), maint.NewService(), testRP, []string{testOrigin})
	ts := newTLSTestServer(t, srv.api)
	c := jarClient(ts)
	register(t, c, ts.URL, newFakeAuthenticator(t))

	var tok string
	for _, ck := range c.Jar.Cookies(mustURL(t, ts.URL)) {
		if ck.Name == sessionCookie {
			tok = ck.Value
		}
	}
	if tok == "" {
		t.Fatal("no session cookie")
	}
	issued, _, _, _ := st.Session(tok)
	old := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	if err := st.PutSession(tok, issued, old); err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/passkeys", nil)
	req.Header.Set(backgroundHeader, "1")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("background read: %d", res.StatusCode)
	}
	if _, seen, _, _ := st.Session(tok); !seen.Equal(old) {
		t.Fatalf("background read slid the session: seen %v, want %v", seen, old)
	}

	if code, _ := get(t, c, ts.URL+"/api/passkeys"); code != http.StatusOK {
		t.Fatalf("foreground read: %d", code)
	}
	if _, seen, _, _ := st.Session(tok); !seen.After(old) {
		t.Fatalf("foreground read did not slide the session (seen %v)", seen)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
