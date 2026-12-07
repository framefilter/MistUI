package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDurableStateSurvivesReopenSessionsDoNot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	added := time.Now().Truncate(time.Second).UTC()
	must(t, st.PutCredential("cred1", []byte{1, 2, 3}))
	must(t, st.PutCredentialMeta("cred1", CredentialMeta{Label: "YubiKey", Added: added}))
	must(t, st.PutConfig("k", []byte("v")))
	must(t, st.PutSession("tok", added, added))
	must(t, st.Close())

	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if v, _ := st.Credential("cred1"); string(v) != "\x01\x02\x03" {
		t.Errorf("credential after reopen: %v", v)
	}
	if m, _ := st.CredentialMetas(); m["cred1"].Label != "YubiKey" || !m["cred1"].Added.Equal(added) {
		t.Errorf("meta after reopen: %+v", m)
	}
	if v, _ := st.Config("k"); string(v) != "v" {
		t.Errorf("config after reopen: %q", v)
	}
	if _, _, ok, _ := st.Session("tok"); ok {
		t.Error("session survived a restart; sessions must be memory-only")
	}
}

func TestMissingFileIsFreshDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if n, _ := st.CredentialCount(); n != 0 {
		t.Fatalf("fresh device has %d credentials", n)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Open wrote a file before any change: %v", err)
	}
}

// An unreadable state file read as "no passkeys" would let anyone nearby
// claim the router, so it must stop the daemon instead.
func TestCorruptFileRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	must(t, os.WriteFile(path, []byte(`{"version":1,"credentials":{`), 0o600))
	if st, err := Open(path); err == nil {
		st.Close()
		t.Fatal("corrupt state file opened as if fresh")
	}
	must(t, os.WriteFile(path, []byte(`{"version":99}`), 0o600))
	if st, err := Open(path); err == nil || !strings.Contains(err.Error(), "version") {
		if st != nil {
			st.Close()
		}
		t.Fatalf("unknown version: err=%v", err)
	}
}

func TestSecondOpenIsLockedOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if st2, err := Open(path); err == nil {
		st2.Close()
		t.Fatal("two stores opened the same state file")
	}
	must(t, st.Close())
	st3, err := Open(path)
	if err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	st3.Close()
}

func TestDeleteCredentialRules(t *testing.T) {
	st := testStore(t)
	if err := st.DeleteCredential("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	must(t, st.PutCredential("a", []byte("A")))
	if err := st.DeleteCredential("a"); !errors.Is(err, ErrLastCredential) {
		t.Fatalf("last: %v", err)
	}
	must(t, st.PutCredential("b", []byte("B")))
	must(t, st.PutCredentialMeta("a", CredentialMeta{Label: "x"}))
	must(t, st.DeleteCredential("a"))
	if n, _ := st.CredentialCount(); n != 1 {
		t.Fatalf("count %d after delete", n)
	}
	if m, _ := st.CredentialMetas(); len(m) != 0 {
		t.Fatalf("meta not removed with credential: %+v", m)
	}
}

// A failed write must leave the in-memory state unchanged, so memory never
// claims something the disk does not hold.
func TestFailedWriteLeavesStateUnchanged(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	must(t, st.PutConfig("k", []byte("old")))
	// Occupy the temp path with a directory so the write cannot open it.
	must(t, os.Mkdir(filepath.Join(dir, "state.json.tmp"), 0o700))
	if err := st.PutConfig("k", []byte("new")); err == nil {
		t.Fatal("write into a blocked temp path succeeded")
	}
	if v, _ := st.Config("k"); string(v) != "old" {
		t.Fatalf("memory moved ahead of disk: %q", v)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
