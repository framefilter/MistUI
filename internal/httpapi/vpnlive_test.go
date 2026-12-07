package httpapi

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func recentHandshake() string {
	return "peerA=\t" + strconv.FormatInt(time.Now().Add(-20*time.Second).Unix(), 10)
}

// An interface that exists is not a working tunnel: status says
// "connected" only after a recent handshake.
func TestVPNStatusReportsLiveness(t *testing.T) {
	h := newPortalHarness(t, "on")
	for _, tc := range []struct {
		name, handshakes string
		connected        bool
	}{
		{"never handshaked", "peerA=\t0", false},
		{"stale", "peerA=\t" + strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10), false},
		{"recent", recentHandshake(), true},
	} {
		h.vpnRec.handshakes = tc.handshakes
		code, st := get(t, h.c, h.ts.URL+"/api/vpn/status")
		if code != http.StatusOK || st["up"] != true || st["connected"] != tc.connected {
			t.Errorf("%s: %d %v, want up and connected=%v", tc.name, code, st, tc.connected)
		}
		if _, has := st["handshake"]; has != (tc.name != "never handshaked") {
			t.Errorf("%s: handshake field %v", tc.name, st["handshake"])
		}
	}
}

// After a portal sign-in, the note must not say all is well when the VPN
// it brought back up never connects (the network blocks WireGuard).
func TestPortalRestoreSaysWhenVPNWontConnect(t *testing.T) {
	fastPortalTimers(t)
	for _, tc := range []struct {
		name, handshakes string
		warn             bool
	}{
		{"blocked", "peerA=\t0", true},
		{"connects", recentHandshake(), false},
	} {
		h := newPortalHarness(t, "on") // kill switch on
		if err := h.srv.store.PutConfig(vpnSummaryKey, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		h.vpnRec.handshakes = tc.handshakes
		if code, _ := post(t, h.c, h.ts.URL+"/api/net/portal-mode", map[string]bool{"active": true}); code != http.StatusOK {
			t.Fatalf("%s: pause failed", tc.name)
		}
		if code, _ := post(t, h.c, h.ts.URL+"/api/net/portal-mode", map[string]bool{"active": false}); code != http.StatusOK {
			t.Fatalf("%s: restore failed", tc.name)
		}
		note, _ := portalPause(t, h)["note"].(string)
		warned := strings.Contains(note, "isn't connecting") && strings.Contains(note, "disconnect the VPN and turn off the kill switch")
		if warned != tc.warn {
			t.Errorf("%s: note %q, warn=%v", tc.name, note, tc.warn)
		}
		if !strings.Contains(strings.Join(h.vpnRec.cmds, "\n"), "ifup wg0") {
			t.Errorf("%s: restore did not bring the VPN up", tc.name)
		}
	}
}
