// Package store is MistUI's embedded key/value store, backed by bbolt — a
// pure-Go, CGO-free B+tree that cross-compiles to mipsle (unlike SQLite).
// It holds WebAuthn credentials, active sessions, and small config values.
package store

import (
	"encoding/json"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bucketCreds    = []byte("credentials")
	bucketSessions = []byte("sessions")
	bucketConfig   = []byte("config")
	// Per-credential label and date, kept apart from the key material so
	// credentials registered before it existed simply have none.
	bucketCredMeta = []byte("credential_meta")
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

// Store wraps a bbolt database with MistUI's buckets.
type Store struct{ db *bolt.DB }

// Open opens (or creates) the database at path and ensures every bucket
// exists.
func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketCreds, bucketSessions, bucketConfig, bucketCredMeta} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close releases the database file lock.
func (s *Store) Close() error { return s.db.Close() }

// PutCredential stores a WebAuthn credential's COSE public key under its ID.
func (s *Store) PutCredential(id string, cose []byte) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketCreds).Put([]byte(id), cose)
	})
}

// Credential returns the stored COSE public key for id, or nil if absent.
func (s *Store) Credential(id string) ([]byte, error) {
	var out []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		if v := tx.Bucket(bucketCreds).Get([]byte(id)); v != nil {
			out = append([]byte{}, v...)
		}
		return nil
	})
	return out, err
}

// CredentialCount reports how many credentials are registered — zero means
// the device is unprovisioned and should run the first-boot wizard.
func (s *Store) CredentialCount() (int, error) {
	var n int
	err := s.db.View(func(tx *bolt.Tx) error {
		n = tx.Bucket(bucketCreds).Stats().KeyN
		return nil
	})
	return n, err
}

// ListCredentialIDs returns the IDs of every registered credential, for a
// login ceremony's allowCredentials list.
func (s *Store) ListCredentialIDs() ([]string, error) {
	var out []string
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketCreds).ForEach(func(k, _ []byte) error {
			out = append(out, string(k))
			return nil
		})
	})
	return out, err
}

// PutCredentialMeta records a credential's label and registration time.
func (s *Store) PutCredentialMeta(id string, m CredentialMeta) error {
	v, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketCredMeta).Put([]byte(id), v)
	})
}

// CredentialMetas returns the stored metadata keyed by credential ID.
// Credentials registered before metadata existed are absent.
func (s *Store) CredentialMetas() (map[string]CredentialMeta, error) {
	out := map[string]CredentialMeta{}
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketCredMeta).ForEach(func(k, v []byte) error {
			var m CredentialMeta
			if json.Unmarshal(v, &m) == nil {
				out[string(k)] = m
			}
			return nil
		})
	})
	return out, err
}

// DeleteCredential removes a credential and its metadata. The count check
// and the delete share one transaction, so two concurrent removals cannot
// both pass the check and leave zero.
func (s *Store) DeleteCredential(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketCreds)
		if b.Get([]byte(id)) == nil {
			return ErrNotFound
		}
		// A cursor, not Stats(): Stats reads pages and can miss what this
		// write transaction has not yet committed.
		c := b.Cursor()
		if k, _ := c.First(); k != nil {
			if k2, _ := c.Next(); k2 == nil {
				return ErrLastCredential
			}
		}
		if err := b.Delete([]byte(id)); err != nil {
			return err
		}
		return tx.Bucket(bucketCredMeta).Delete([]byte(id))
	})
}

// PutConfig stores a small config value, e.g. the recovery-code hash.
func (s *Store) PutConfig(key string, val []byte) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketConfig).Put([]byte(key), val)
	})
}

// Config returns the stored value for key, or nil if absent.
func (s *Store) Config(key string) ([]byte, error) {
	var out []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		if v := tx.Bucket(bucketConfig).Get([]byte(key)); v != nil {
			out = append([]byte{}, v...)
		}
		return nil
	})
	return out, err
}

// DeleteConfig removes key — how single-use values (the recovery hash) are
// consumed.
func (s *Store) DeleteConfig(key string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketConfig).Delete([]byte(key))
	})
}

// A session record is "<issued>|<lastSeen>[|<kind>]", so the policy layer
// can enforce both an idle timeout (from lastSeen) and an absolute cap
// (from issued), and tell how the session was opened. See internal/httpapi
// for the durations and kinds; a record without a kind is a passkey login.

// SessionPasskey is the kind of a session opened with a passkey.
const SessionPasskey = "passkey"

// PutSession creates (or replaces) a passkey session with its issue and
// last-seen times.
func (s *Store) PutSession(token string, issued, seen time.Time) error {
	return s.PutSessionKind(token, SessionPasskey, issued, seen)
}

// PutSessionKind creates (or replaces) a session of the given kind.
func (s *Store) PutSessionKind(token, kind string, issued, seen time.Time) error {
	val := issued.Format(time.RFC3339) + "|" + seen.Format(time.RFC3339)
	if kind != "" && kind != SessionPasskey {
		val += "|" + kind
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketSessions).Put([]byte(token), []byte(val))
	})
}

// Session returns a token's issue and last-seen times. ok is false if the
// token is absent or the record is unparseable (treated as invalid).
func (s *Store) Session(token string) (issued, seen time.Time, ok bool, err error) {
	issued, seen, _, ok, err = s.SessionInfo(token)
	return issued, seen, ok, err
}

// SessionInfo is Session plus the session's kind.
func (s *Store) SessionInfo(token string) (issued, seen time.Time, kind string, ok bool, err error) {
	if token == "" {
		return time.Time{}, time.Time{}, "", false, nil
	}
	err = s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketSessions).Get([]byte(token))
		if v == nil {
			return nil
		}
		i, rest, found := bytesCut(v, '|')
		if !found {
			return nil
		}
		sn, k, hasKind := bytesCut(rest, '|')
		it, e1 := time.Parse(time.RFC3339, string(i))
		st, e2 := time.Parse(time.RFC3339, string(sn))
		if e1 != nil || e2 != nil {
			return nil
		}
		kind = SessionPasskey
		if hasKind && len(k) > 0 {
			kind = string(k)
		}
		issued, seen, ok = it, st, true
		return nil
	})
	return issued, seen, kind, ok, err
}

// BumpSession advances a session's last-seen time (the idle-timeout slide),
// keeping its issue time and kind.
func (s *Store) BumpSession(token string, seen time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSessions)
		v := b.Get([]byte(token))
		if v == nil {
			return nil
		}
		issued, rest, found := bytesCut(v, '|')
		if !found {
			return nil
		}
		// v (and its slices) is bbolt-owned; build a fresh value to store.
		val := string(issued) + "|" + seen.Format(time.RFC3339)
		if _, kind, hasKind := bytesCut(rest, '|'); hasKind {
			val += "|" + string(kind)
		}
		return b.Put([]byte(token), []byte(val))
	})
}

// DeleteSession removes a token — logout and expiry cleanup.
func (s *Store) DeleteSession(token string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketSessions).Delete([]byte(token))
	})
}

// DeleteSessionsExcept removes every session but keep — removing a passkey
// ends whatever sessions it may have opened, without logging out the
// owner who removed it.
func (s *Store) DeleteSessionsExcept(keep string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSessions)
		var drop [][]byte
		if err := b.ForEach(func(k, _ []byte) error {
			if string(k) != keep {
				drop = append(drop, append([]byte{}, k...))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range drop {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		return nil
	})
}

func bytesCut(b []byte, sep byte) (before, after []byte, found bool) {
	for i, c := range b {
		if c == sep {
			return b[:i], b[i+1:], true
		}
	}
	return b, nil, false
}
