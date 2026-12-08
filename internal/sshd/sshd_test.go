package sshd

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Throwaway keys from ssh-keygen; fingerprints as `ssh-keygen -l` prints them.
const (
	edKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIISBV6JuaaatwVbkEb2o2twXpu9WoHTm0ll6EmQTFsx7 laptop"
	edFP   = "SHA256:dbfD3tI7nhjKUykC6hlpT71zKdShLGFQoKdKa9KK8Bs"
	ecKey  = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHlAY8q534g1Dx3BSqnguKb5zOTOggkns27zvrypEHdYaznPgU/dqG5DTTDy8B5PIWNCt/Gs7+0bL7g7J/r/l2M= phone key"
	ecFP   = "SHA256:EtUCsVWZoC6KP28XdEscqcEGGa9GA7igOOlcsCGN/qk"
	edBlob = "AAAAC3NzaC1lZDI1NTE5AAAAIISBV6JuaaatwVbkEb2o2twXpu9WoHTm0ll6EmQTFsx7"
)

type recorder struct {
	cmds  []string
	reply string
	err   error
}

func (r *recorder) Run(_ context.Context, name string, args ...string) (string, error) {
	r.cmds = append(r.cmds, name+" "+strings.Join(args, " "))
	return r.reply, r.err
}

func TestParseKeys(t *testing.T) {
	keys, err := ParseKeys("# my keys\n\n" + edKey + "\r\n  " + ecKey + "\n" + edKey + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("want 2 keys (duplicate dropped), got %d", len(keys))
	}
	if keys[0].Fingerprint != edFP || keys[0].Comment != "laptop" || keys[0].Type != "ssh-ed25519" {
		t.Errorf("ed25519 key = %+v", keys[0])
	}
	if keys[1].Fingerprint != ecFP || keys[1].Comment != "phone key" {
		t.Errorf("ecdsa key = %+v", keys[1])
	}
}

func TestParseKeysRefuses(t *testing.T) {
	for name, line := range map[string]string{
		"options":     `command="/bin/sh" ` + edKey,
		"from option": `from="10.0.0.1",no-pty ` + edKey,
		"private key": "-----BEGIN OPENSSH PRIVATE KEY-----",
		"dsa":         "ssh-dss AAAAB3NzaC1kc3MAAACBAP",
		"bad base64":  "ssh-ed25519 !!!notbase64!!! x",
		"type lie":    "ssh-rsa " + edBlob + " pretends to be rsa",
		"no key":      "ssh-ed25519",
		"garbage":     "hello world",
	} {
		if _, err := ParseKeys(line); err == nil {
			t.Errorf("%s: accepted %q", name, line)
		}
	}
	var many strings.Builder
	for i := 0; i <= MaxKeys; i++ {
		many.WriteString(fakeEd25519(byte(i)) + "\n")
	}
	if _, err := ParseKeys(many.String()); err == nil {
		t.Errorf("accepted %d keys", MaxKeys+1)
	}
}

// fakeEd25519 is a well-formed ed25519 public key line, distinct per seed.
func fakeEd25519(seed byte) string {
	blob := []byte{0, 0, 0, 11}
	blob = append(blob, "ssh-ed25519"...)
	blob = append(blob, 0, 0, 0, 32)
	for i := 0; i < 32; i++ {
		blob = append(blob, seed)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

func TestEnableWritesKeysAndGoesKeyOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dropbear")
	path := filepath.Join(dir, "authorized_keys")
	rec := &recorder{}
	s := NewServiceWithRunner(rec, path, "")
	keys, _ := ParseKeys(edKey + "\n" + ecKey)
	if err := s.Enable(context.Background(), keys); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != edKey+"\n"+ecKey+"\n" {
		t.Errorf("authorized_keys = %q", b)
	}
	for p, want := range map[string]os.FileMode{path: 0o600, dir: 0o700} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != want {
			t.Errorf("%s mode %v, want %v", p, fi.Mode().Perm(), want)
		}
	}
	all := strings.Join(rec.cmds, "\n")
	for _, want := range []string{
		"uci set dropbear.main.PasswordAuth=off",
		"uci set dropbear.main.RootPasswordAuth=off",
		"uci set dropbear.main.Interface=lan",
		"uci set dropbear.main.enable=1",
		"uci commit dropbear",
		"/etc/init.d/dropbear restart",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	// Password logins are off before dropbear is (re)started.
	if strings.Index(all, "PasswordAuth=off") > strings.Index(all, "restart") {
		t.Error("dropbear restarted before password logins were turned off")
	}
}

func TestEnableNeedsAKey(t *testing.T) {
	rec := &recorder{}
	s := NewServiceWithRunner(rec, filepath.Join(t.TempDir(), "authorized_keys"), "")
	if err := s.Enable(context.Background(), nil); err == nil {
		t.Fatal("enabled SSH with no key")
	}
	if len(rec.cmds) != 0 {
		t.Errorf("ran %v", rec.cmds)
	}
}

func TestDisableKeepsKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorized_keys")
	os.WriteFile(path, []byte(edKey+"\n"), 0o600)
	rec := &recorder{}
	s := NewServiceWithRunner(rec, path, "")
	if err := s.Disable(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rec.cmds, "\n"); !strings.Contains(got, "uci set dropbear.main.enable=0") ||
		!strings.Contains(got, "/etc/init.d/dropbear restart") {
		t.Errorf("commands:\n%s", got)
	}
	if b, _ := os.ReadFile(path); string(b) != edKey+"\n" {
		t.Error("keys changed on disable")
	}
}

func TestStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorized_keys")
	s := NewServiceWithRunner(&recorder{reply: "0"}, path, "")
	st, err := s.Status(context.Background())
	if err != nil || st.Enabled || len(st.Keys) != 0 || st.Keys == nil {
		t.Fatalf("off, no file: %+v %v", st, err)
	}
	os.WriteFile(path, []byte(edKey+"\n"), 0o600)
	s = NewServiceWithRunner(&recorder{reply: "1"}, path, "")
	if st, _ = s.Status(context.Background()); !st.Enabled || len(st.Keys) != 1 || st.Keys[0].Fingerprint != edFP {
		t.Fatalf("on, one key: %+v", st)
	}
}

const rsaKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDjQzGliOnwwu3zwCYp7fG/09DNazhigzrvmSxRKGuanZFBUt1aHs1NBLpJyDhCZxXEawOkY3naVcOm6PpafDdY2etRr1Eg1OXu3Lx6WLIERP7rY9/DzqoxAznhp5kEM81XBrSNZudysN7QsVl7LegX2idONUx6dsMaj1WeP/4XT6qIoSVh5eX2ckZaNB78pVPmkc4/nWQkT7gMLmADsCmn9ojpdPLsGr+n6V4Ja7K0vUhFRoGmc6gEXUDT8yECniAPL9M2Ivo/60Asg3OeQzcO5Wvvr1yFgta9H1jTkRUcgDDqjvbnhtKEDcuv1xvrVSegrOvB5rYl5A7iE6gP21aP rsa-laptop"

// The Mango's dropbear is built RSA-only. A key it can't use must be
// refused up front, with what to do instead, not saved and then silently
// rejected at login.
func TestOnlyKeyTypesThisDropbearTakes(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "dropbear")
	os.WriteFile(bin, []byte("\x7fELF...ssh-rsa\x00rsa-sha2-256\x00..."), 0o755)
	rec := &recorder{}
	s := NewServiceWithRunner(rec, filepath.Join(t.TempDir(), "authorized_keys"), bin)
	if got := s.KeyTypes(); len(got) != 1 || got[0] != "ssh-rsa" {
		t.Fatalf("key types = %v", got)
	}
	ed, _ := ParseKeys(edKey)
	err := s.Enable(context.Background(), ed)
	if err == nil || !strings.Contains(err.Error(), "only accepts RSA") || !strings.Contains(err.Error(), "ssh-keygen -t rsa") {
		t.Fatalf("ed25519 on an RSA-only dropbear: %v", err)
	}
	if len(rec.cmds) != 0 {
		t.Fatalf("ran %v for a refused key", rec.cmds)
	}
	rsa, err := ParseKeys(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Enable(context.Background(), rsa); err != nil {
		t.Fatalf("RSA refused: %v", err)
	}
	if st, _ := s.Status(context.Background()); len(st.KeyTypes) != 1 || st.Keys[0].Unusable {
		t.Errorf("status = %+v", st)
	}
	// A key it can't take that is already in the file (from before this
	// check, or added by hand) is flagged, not shown as if it worked.
	os.WriteFile(s.keysPath, []byte(edKey+"\n"+rsaKey+"\n"), 0o600)
	st, _ := s.Status(context.Background())
	if len(st.Keys) != 2 || !st.Keys[0].Unusable || st.Keys[1].Unusable {
		t.Errorf("flags = %+v", st.Keys)
	}
}
