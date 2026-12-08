package run

import (
	"context"
	"strings"
	"testing"
)

// A failed command's error is logged (and can reach the UI), so it must not
// carry the values handed to uci: that is how the WireGuard private key and
// the Wi-Fi passwords are written.
func TestExecErrorRedactsValues(t *testing.T) {
	const secret = "aGVsbG8gdGhpcyBpcyBhIHNlY3JldCBrZXkgISEhIQ="
	_, err := Exec{}.Run(context.Background(), "false", "set", "network.wg0.private_key="+secret, "wireless.ap.key=hunter22")
	if err == nil {
		t.Fatal("false succeeded")
	}
	msg := err.Error()
	for _, s := range []string{secret, "hunter22"} {
		if strings.Contains(msg, s) {
			t.Fatalf("error leaks a value: %s", msg)
		}
	}
	if !strings.Contains(msg, "network.wg0.private_key=…") {
		t.Fatalf("error lost the option name: %s", msg)
	}
}

func TestRedact(t *testing.T) {
	got := Redact([]string{"set", "a.b.c=x=y", "commit", "network"})
	if want := "set a.b.c=… commit network"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
