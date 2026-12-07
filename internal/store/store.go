// Package store holds MistUI's state: WebAuthn credentials, small config
// values, and sessions.
//
// Durable state (credentials, their labels, config) lives in memory and is
// written to one small JSON file only when it changes — rarely: a passkey
// added, a setting changed. Each write goes to a temporary file that is
// fsynced and renamed over the old one, so a power cut leaves either the
// previous file or the new one, never a torn mix.
//
// Sessions live in memory only. A reboot or daemon restart signs everyone
// out; in exchange the idle-timeout bump on every authenticated request
// never touches flash, and a router that was unplugged and carried off comes
// back with nobody signed in.
//
// Why not a database: the router's writable overlay is jffs2, which refuses
// the shared writable mmap that bbolt depends on (EINVAL at open), and the
// data is a few kilobytes at most.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// ErrLastCredential refuses removing the only passkey: with none left the
// device would read as unprovisioned and be claimable by whoever is
// nearby (trust-on-first-use).
var ErrLastCredential = errors.New("the last passkey cannot be removed")

// ErrNotFound reports a credential ID that is not registered.
var ErrNotFound = errors.New("not found")

// CredentialMeta is what the owner sees about a passkey.
type CredentialMeta struct {
	Label string    `json:"label"`
	Added time.Time `json:"added"`
}

// fileVersion is bumped when the on-disk shape changes incompatibly.
const fileVersion = 1

// durable is everything that survives a reboot, exactly as written to disk.
// []byte values are base64 in the JSON.
type durable struct {
	Version     int                       `json:"version"`
	Credentials map[string][]byte         `json:"credentials"`
	CredMeta    map[string]CredentialMeta `json:"credential_meta"`
	Config      map[string][]byte         `json:"config"`
}

func emptyDurable() durable {
	return durable{
		Version:     fileVersion,
		Credentials: map[string][]byte{},
		CredMeta:    map[string]CredentialMeta{},
		Config:      map[string][]byte{},
	}
}

// clone copies the maps so a mutation can be applied, persisted, and only
// then made visible. Values are never modified in place, so sharing them
// between the copies is safe.
func (d durable) clone() durable {
	return durable{
		Version:     d.Version,
		Credentials: maps.Clone(d.Credentials),
		CredMeta:    maps.Clone(d.CredMeta),
		Config:      maps.Clone(d.Config),
	}
}

type session struct {
	issued, seen time.Time
	kind         string
}

// Store is MistUI's state. Safe for concurrent use.
type Store struct {
	path string
	lock *os.File // held flock: one mistd per state file

	mu       sync.Mutex
	d        durable
	sessions map[string]session
}

// Open loads the state file at path, creating nothing until the first
// write. A missing file is a fresh, unprovisioned device. A file that exists
// but cannot be read or parsed is an error, never treated as empty: an
// unreadable file read as "no passkeys" would hand the router to whoever
// reaches it first.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	lock, err := acquireLock(path + ".lock")
	if err != nil {
		return nil, err
	}
	d := emptyDurable()
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		lock.Close()
		return nil, err
	default:
		if err := json.Unmarshal(raw, &d); err != nil {
			lock.Close()
			return nil, fmt.Errorf("state file %s is corrupt: %w", path, err)
		}
		if d.Version != fileVersion {
			lock.Close()
			return nil, fmt.Errorf("state file %s has version %d, want %d", path, d.Version, fileVersion)
		}
		// A file written before a map existed decodes it as nil.
		if d.Credentials == nil {
			d.Credentials = map[string][]byte{}
		}
		if d.CredMeta == nil {
			d.CredMeta = map[string]CredentialMeta{}
		}
		if d.Config == nil {
			d.Config = map[string][]byte{}
		}
	}
	// A temp file left by a write interrupted before its rename is garbage.
	_ = os.Remove(path + ".tmp")
	return &Store{path: path, lock: lock, d: d, sessions: map[string]session{}}, nil
}

// acquireLock takes an exclusive flock so two daemons can never interleave
// writes to one state file. It waits up to two seconds for a predecessor
// that is still shutting down.
func acquireLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Close releases the state file lock.
func (s *Store) Close() error { return s.lock.Close() }

// update applies fn to a copy of the durable state, writes the copy to disk,
// and only then makes it current — a failed write leaves memory and disk in
// agreement on the old state.
func (s *Store) update(fn func(d *durable) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.d.clone()
	if err := fn(&next); err != nil {
		return err
	}
	if err := writeAtomic(s.path, next); err != nil {
		return err
	}
	s.d = next
	return nil
}

// writeAtomic writes d to path via a fsynced temp file and a rename, then
// fsyncs the directory so the rename itself is durable.
func writeAtomic(path string, d durable) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// PutCredential stores a WebAuthn credential's COSE public key under its ID.
func (s *Store) PutCredential(id string, cose []byte) error {
	v := append([]byte{}, cose...)
	return s.update(func(d *durable) error {
		d.Credentials[id] = v
		return nil
	})
}

// Credential returns the stored COSE public key for id, or nil if absent.
func (s *Store) Credential(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.d.Credentials[id]; ok {
		return append([]byte{}, v...), nil
	}
	return nil, nil
}

// CredentialCount reports how many credentials are registered — zero means
// the device is unprovisioned and should run the first-boot wizard.
func (s *Store) CredentialCount() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.d.Credentials), nil
}

// ListCredentialIDs returns the IDs of every registered credential, for a
// login ceremony's allowCredentials list.
func (s *Store) ListCredentialIDs() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.d.Credentials))
	for id := range s.d.Credentials {
		out = append(out, id)
	}
	return out, nil
}

// PutCredentialMeta records a credential's label and registration time.
func (s *Store) PutCredentialMeta(id string, m CredentialMeta) error {
	return s.update(func(d *durable) error {
		d.CredMeta[id] = m
		return nil
	})
}

// CredentialMetas returns the stored metadata keyed by credential ID.
// Credentials registered before metadata existed are absent.
func (s *Store) CredentialMetas() (map[string]CredentialMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.d.CredMeta), nil
}

// DeleteCredential removes a credential and its metadata. The count check
// and the delete happen under one lock, so two concurrent removals cannot
// both pass the check and leave zero.
func (s *Store) DeleteCredential(id string) error {
	return s.update(func(d *durable) error {
		if _, ok := d.Credentials[id]; !ok {
			return ErrNotFound
		}
		if len(d.Credentials) <= 1 {
			return ErrLastCredential
		}
		delete(d.Credentials, id)
		delete(d.CredMeta, id)
		return nil
	})
}

// PutConfig stores a small config value, e.g. the recovery-code hash.
func (s *Store) PutConfig(key string, val []byte) error {
	v := append([]byte{}, val...)
	return s.update(func(d *durable) error {
		d.Config[key] = v
		return nil
	})
}

// Config returns the stored value for key, or nil if absent.
func (s *Store) Config(key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.d.Config[key]; ok {
		return append([]byte{}, v...), nil
	}
	return nil, nil
}

// DeleteConfig removes key — how single-use values (the recovery hash) are
// consumed.
func (s *Store) DeleteConfig(key string) error {
	s.mu.Lock()
	_, ok := s.d.Config[key]
	s.mu.Unlock()
	if !ok {
		return nil // nothing to remove; skip the flash write
	}
	return s.update(func(d *durable) error {
		delete(d.Config, key)
		return nil
	})
}

// Sessions record an issue time and a last-seen time, so the policy layer
// can enforce both an idle timeout (from seen) and an absolute cap (from
// issued), and tell how the session was opened. See internal/httpapi for
// the durations and kinds.

// SessionPasskey is the kind of a session opened with a passkey.
const SessionPasskey = "passkey"

// PutSession creates (or replaces) a passkey session with its issue and
// last-seen times.
func (s *Store) PutSession(token string, issued, seen time.Time) error {
	return s.PutSessionKind(token, SessionPasskey, issued, seen)
}

// PutSessionKind creates (or replaces) a session of the given kind.
func (s *Store) PutSessionKind(token, kind string, issued, seen time.Time) error {
	if kind == "" {
		kind = SessionPasskey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[token] = session{issued: issued, seen: seen, kind: kind}
	return nil
}

// Session returns a token's issue and last-seen times. ok is false if the
// token is absent.
func (s *Store) Session(token string) (issued, seen time.Time, ok bool, err error) {
	issued, seen, _, ok, err = s.SessionInfo(token)
	return issued, seen, ok, err
}

// SessionInfo is Session plus the session's kind.
func (s *Store) SessionInfo(token string) (issued, seen time.Time, kind string, ok bool, err error) {
	if token == "" {
		return time.Time{}, time.Time{}, "", false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.sessions[token]
	if !ok {
		return time.Time{}, time.Time{}, "", false, nil
	}
	return ss.issued, ss.seen, ss.kind, true, nil
}

// BumpSession advances a session's last-seen time (the idle-timeout slide),
// keeping its issue time and kind. Memory only: never touches flash.
func (s *Store) BumpSession(token string, seen time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ss, ok := s.sessions[token]; ok {
		ss.seen = seen
		s.sessions[token] = ss
	}
	return nil
}

// DeleteSession removes a token — logout and expiry cleanup.
func (s *Store) DeleteSession(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, token)
	return nil
}

// DeleteSessionsExcept removes every session but keep — removing a passkey
// ends whatever sessions it may have opened, without logging out the
// owner who removed it.
func (s *Store) DeleteSessionsExcept(keep string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tok := range s.sessions {
		if tok != keep {
			delete(s.sessions, tok)
		}
	}
	return nil
}
