package httpapi

import (
	"encoding/base64"
	"net/http"
	"testing"
)

// A bare touch (user present, not verified) confirms nothing.
func TestConfirmNeedsUserVerification(t *testing.T) {
	ts, owner := newTestServer(t)
	f := newFakeAuthenticator(t)
	register(t, owner, ts.URL, f)

	touch := *f
	touch.noUV = true
	for _, purpose := range []string{"", "manage"} {
		code, body := stepUpFor(t, owner, ts.URL, &touch, purpose)
		if code != http.StatusUnauthorized || body["notVerified"] != true {
			t.Fatalf("purpose %q without UV: %d %v, want 401 notVerified", purpose, code, body)
		}
	}
	if code, _ := post(t, owner, ts.URL+"/api/register/begin", nil); code != http.StatusPreconditionRequired {
		t.Fatalf("unverified touch opened the window: %d", code)
	}
	if code, _ := post(t, owner, ts.URL+"/api/recovery/regenerate", nil); code != http.StatusPreconditionRequired {
		t.Fatalf("unverified touch granted a credit: %d", code)
	}
}

// The two kinds of confirmation do not stand in for each other: a factory
// reset's one-shot credit does not open passkey management, and the window
// does not pay for a destructive action.
func TestConfirmPurposesAreSeparate(t *testing.T) {
	ts, owner := newTestServer(t)
	f := newFakeAuthenticator(t)
	register(t, owner, ts.URL, f)

	stepUp(t, owner, ts.URL, f)
	if code, b := post(t, owner, ts.URL+"/api/register/begin", nil); code != http.StatusPreconditionRequired || b["purpose"] != "manage" {
		t.Fatalf("action credit opened the window: %d %v", code, b)
	}
	if code, _ := post(t, owner, ts.URL+"/api/recovery/regenerate", nil); code != http.StatusOK {
		t.Fatalf("action credit: %d", code)
	}

	confirm(t, owner, ts.URL, f)
	if code, b := post(t, owner, ts.URL+"/api/recovery/regenerate", nil); code != http.StatusPreconditionRequired || b["purpose"] != "action" {
		t.Fatalf("window paid for a destructive action: %d %v", code, b)
	}
	// The window is not one-shot: begin twice.
	for i := 0; i < 2; i++ {
		if code, _ := post(t, owner, ts.URL+"/api/register/begin", nil); code != http.StatusOK {
			t.Fatalf("register/begin %d in window: %d", i, code)
		}
	}
}

func noticeOf(t *testing.T, c *http.Client, base string) map[string]any {
	t.Helper()
	code, body := get(t, c, base+"/api/security/notice")
	if code != http.StatusOK {
		t.Fatalf("notice: %d", code)
	}
	n, _ := body["notice"].(map[string]any)
	return n
}

// Someone with the recovery code adds their own passkey. The owner, at the
// next unlock, is told, and "Not me" undoes it.
func TestRecoveryNoticeRejectUndoesIntruder(t *testing.T) {
	ts, owner := newTestServer(t)
	laptop := newFakeAuthenticator(t)
	code1 := registerLabeled(t, owner, ts.URL, laptop, "Laptop")["recoveryCode"].(string)
	if n := noticeOf(t, owner, ts.URL); n != nil {
		t.Fatalf("notice before any recovery: %v", n)
	}

	thief := jarClient(ts)
	if code, _ := post(t, thief, ts.URL+"/api/login/recovery", map[string]string{"code": code1}); code != http.StatusOK {
		t.Fatalf("recovery login: %d", code)
	}
	evil := secondAuthenticator(t, "fake-cred-evil")
	code2 := registerLabeled(t, thief, ts.URL, evil, "Evil")["recoveryCode"].(string)

	// The thief sees no "was this you?" (it was them), and cannot answer
	// for the owner: only a passkey from before the recovery can.
	if n := noticeOf(t, thief, ts.URL); n == nil || n["yours"] != true {
		t.Fatalf("notice in the session that used the code: %v", n)
	}
	confirm(t, thief, ts.URL, evil)
	if code, b := post(t, thief, ts.URL+"/api/security/notice/ack", nil); code != http.StatusPreconditionRequired || b["purpose"] != "notice" {
		t.Fatalf("ack by the new passkey: %d %v, want 428 notice", code, b)
	}
	_, begin := post(t, thief, ts.URL+"/api/stepup/begin", map[string]string{"purpose": "notice"})
	if ids, _ := begin["credentialIds"].([]any); len(ids) != 1 || ids[0] != base64.RawURLEncoding.EncodeToString(laptop.credID) {
		t.Fatalf("notice step-up offers %v, want only the laptop", begin["credentialIds"])
	}

	// The owner unlocks and is asked.
	loginPasskey(t, owner, ts.URL, laptop)
	n := noticeOf(t, owner, ts.URL)
	if n == nil || n["yours"] != false {
		t.Fatalf("owner's notice: %v", n)
	}
	if added, _ := n["added"].([]any); len(added) != 1 || added[0].(map[string]any)["label"] != "Evil" {
		t.Fatalf("notice lists %v, want Evil", n["added"])
	}
	if cw, _ := n["confirmWith"].([]any); len(cw) != 1 || cw[0] != "Laptop" {
		t.Fatalf("confirmWith %v", n["confirmWith"])
	}
	if code, _ := post(t, owner, ts.URL+"/api/security/notice/reject", nil); code != http.StatusPreconditionRequired {
		t.Fatalf("reject without confirming: %d", code)
	}
	if code, b := stepUpFor(t, owner, ts.URL, laptop, "notice"); code != http.StatusOK {
		t.Fatalf("notice step-up: %d %v", code, b)
	}
	code, out := post(t, owner, ts.URL+"/api/security/notice/reject", nil)
	if code != http.StatusOK || out["removed"] != float64(1) || out["recoveryCode"] == "" {
		t.Fatalf("reject: %d %v", code, out)
	}

	// The intruder is out: session, passkey and recovery code.
	if code, _ := get(t, thief, ts.URL+"/api/passkeys"); code != http.StatusUnauthorized {
		t.Fatalf("intruder session survived: %d", code)
	}
	if code, _ := post(t, jarClient(ts), ts.URL+"/api/login/recovery", map[string]string{"code": code2}); code != http.StatusUnauthorized {
		t.Fatalf("intruder's recovery code still works: %d", code)
	}
	if _, body := get(t, owner, ts.URL+"/api/passkeys"); len(body["passkeys"].([]any)) != 1 {
		t.Fatalf("passkeys after reject: %v", body)
	}
	if n := noticeOf(t, owner, ts.URL); n != nil {
		t.Fatalf("notice after reject: %v", n)
	}
	if code, _ := post(t, jarClient(ts), ts.URL+"/api/login/recovery", map[string]string{"code": out["recoveryCode"].(string)}); code != http.StatusOK {
		t.Fatalf("owner's new recovery code: %d", code)
	}
}

// The owner recovered themselves and still has an older passkey: it says
// "that was me".
func TestRecoveryNoticeAck(t *testing.T) {
	ts, owner := newTestServer(t)
	laptop := newFakeAuthenticator(t)
	code1 := registerLabeled(t, owner, ts.URL, laptop, "Laptop")["recoveryCode"].(string)

	rec := jarClient(ts)
	post(t, rec, ts.URL+"/api/login/recovery", map[string]string{"code": code1})
	registerLabeled(t, rec, ts.URL, secondAuthenticator(t, "fake-cred-phone"), "Phone")

	loginPasskey(t, owner, ts.URL, laptop)
	if code, b := stepUpFor(t, owner, ts.URL, laptop, "notice"); code != http.StatusOK {
		t.Fatalf("notice step-up: %d %v", code, b)
	}
	if code, _ := post(t, owner, ts.URL+"/api/security/notice/ack", nil); code != http.StatusOK {
		t.Fatalf("ack: %d", code)
	}
	if n := noticeOf(t, owner, ts.URL); n != nil {
		t.Fatalf("notice after ack: %v", n)
	}
	if _, body := get(t, owner, ts.URL+"/api/passkeys"); len(body["passkeys"].([]any)) != 2 {
		t.Fatalf("ack removed a passkey: %v", body)
	}
}

// The usual case: the owner lost their only passkey, recovered, and
// removes the lost one. Nobody is left to warn, so the notice goes.
func TestRecoveryNoticeSettlesWhenLostPasskeyRemoved(t *testing.T) {
	ts, owner := newTestServer(t)
	lost := newFakeAuthenticator(t)
	code1 := registerLabeled(t, owner, ts.URL, lost, "Old phone")["recoveryCode"].(string)

	rec := jarClient(ts)
	post(t, rec, ts.URL+"/api/login/recovery", map[string]string{"code": code1})
	phone := secondAuthenticator(t, "fake-cred-phone")
	registerLabeled(t, rec, ts.URL, phone, "New phone")

	confirm(t, rec, ts.URL, phone)
	if code, b := post(t, rec, ts.URL+"/api/passkeys/remove", map[string]string{"id": base64.RawURLEncoding.EncodeToString(lost.credID)}); code != http.StatusOK {
		t.Fatalf("remove lost passkey: %d %v", code, b)
	}
	if n := noticeOf(t, rec, ts.URL); n != nil {
		t.Fatalf("notice after removing the lost passkey: %v", n)
	}
	// And a later recovery starts a fresh notice.
	c := jarClient(ts)
	loginPasskey(t, c, ts.URL, phone)
	if n := noticeOf(t, c, ts.URL); n != nil {
		t.Fatalf("notice at the next unlock: %v", n)
	}
}
