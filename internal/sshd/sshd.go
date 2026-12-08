// Package sshd is the §4.1 SSH option: off by default, turned on only from
// MistUI by a signed-in owner, and then key-only — dropbear with password
// logins refused (root's password is empty on OpenWRT, so a password login
// would be no login at all), bound to the LAN only.
//
// State lives where dropbear reads it: uci dropbear.main and
// /etc/dropbear/authorized_keys. Turning SSH off keeps the keys (inert
// while dropbear is not running) so turning it back on is one step.
package sshd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/framefilter/mistui/internal/run"
)

// KeysPath is dropbear's authorized_keys for root.
const KeysPath = "/etc/dropbear/authorized_keys"

// BinPath is the dropbear binary, read to learn which key types it takes.
const BinPath = "/usr/sbin/dropbear"

// MaxKeys bounds the list: a router has a handful of owners' machines.
const MaxKeys = 16

// keyTypes are the public key types dropbear 2025 accepts. No DSA.
var keyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"sk-ssh-ed25519@openssh.com":         true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
	"ssh-rsa":                            true,
}

// Key is one authorized key as the UI shows it.
type Key struct {
	Type        string `json:"type"`
	Comment     string `json:"comment"`
	Fingerprint string `json:"fingerprint"` // "SHA256:…", as ssh-keygen -l prints it
	Line        string `json:"line"`        // the authorized_keys line (public)
	// Unusable: this router's dropbear can't take this key type, so it
	// will never let it in (a key from before the check, or hand-added).
	Unusable bool `json:"unusable,omitempty"`
}

// Status is whether SSH is on, which keys it would accept, and which key
// types this router's dropbear understands.
type Status struct {
	Enabled  bool     `json:"enabled"`
	Keys     []Key    `json:"keys"`
	KeyTypes []string `json:"keyTypes"`
}

// Service reads and changes the SSH setting.
type Service struct {
	run      run.Runner
	keysPath string
	binPath  string

	typesOnce sync.Once
	types     []string
}

// NewService returns the production implementation.
func NewService() *Service { return &Service{run: run.Exec{}, keysPath: KeysPath, binPath: BinPath} }

// NewServiceWithRunner is the test seam. binPath is a stand-in dropbear
// binary to read key types from; empty means all types are supported.
func NewServiceWithRunner(r run.Runner, keysPath, binPath string) *Service {
	return &Service{run: r, keysPath: keysPath, binPath: binPath}
}

// KeyTypes lists the public key types this router's dropbear accepts.
// Builds differ: small targets compile out ed25519 and ECDSA (the Mango's
// takes RSA only), and a key it cannot use would be saved, shown, and then
// silently refused at login. A type it supports has its name in the
// binary; if the binary can't be read, assume all of them.
func (s *Service) KeyTypes() []string {
	s.typesOnce.Do(func() {
		var bin []byte
		if s.binPath != "" {
			bin, _ = os.ReadFile(s.binPath)
		}
		for t := range keyTypes {
			if bin == nil || bytes.Contains(bin, []byte(t)) {
				s.types = append(s.types, t)
			}
		}
		sort.Strings(s.types)
	})
	return s.types
}

// Supported refuses keys this router's dropbear cannot use, saying what
// it can.
func (s *Service) Supported(keys []Key) error {
	ok := map[string]bool{}
	for _, t := range s.KeyTypes() {
		ok[t] = true
	}
	for _, k := range keys {
		if ok[k.Type] {
			continue
		}
		name := k.Comment
		if name == "" {
			name = k.Fingerprint
		}
		if len(ok) == 1 && ok["ssh-rsa"] {
			return fmt.Errorf("this router's SSH server only accepts RSA keys, and %q is %s; "+
				"make one with: ssh-keygen -t rsa -b 3072", name, k.Type)
		}
		return fmt.Errorf("this router's SSH server does not accept %s keys (%q); it accepts: %s",
			k.Type, name, strings.Join(s.KeyTypes(), ", "))
	}
	return nil
}

// ParseKeys reads an authorized_keys text: one OpenSSH public key per line,
// blank lines and #-comments ignored. Lines with options (from=, command=,
// …) are refused rather than half-understood. Duplicates are dropped.
func ParseKeys(text string) ([]Key, error) {
	var keys []Key
	seen := map[string]bool{}
	for i, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := parseKey(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if seen[k.Fingerprint] {
			continue
		}
		seen[k.Fingerprint] = true
		keys = append(keys, k)
	}
	if len(keys) > MaxKeys {
		return nil, fmt.Errorf("too many keys (%d; at most %d)", len(keys), MaxKeys)
	}
	return keys, nil
}

func parseKey(line string) (Key, error) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return Key{}, errors.New("not an SSH public key (expected: type, key, optional comment)")
	}
	if !keyTypes[f[0]] {
		if strings.Contains(f[0], "=") || strings.Contains(f[0], ",") {
			return Key{}, errors.New("key options (from=, command=, …) are not supported")
		}
		if strings.HasPrefix(f[0], "-----BEGIN") || f[0] == "PuTTY-User-Key-File-3:" || f[0] == "PuTTY-User-Key-File-2:" {
			return Key{}, errors.New("that looks like a private key — paste the public key (the .pub file) only")
		}
		return Key{}, fmt.Errorf("unsupported key type %q", f[0])
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return Key{}, errors.New("the key is not valid base64")
	}
	// The blob starts with its own type as an SSH string; it must agree.
	if len(blob) < 4 {
		return Key{}, errors.New("the key is truncated")
	}
	n := binary.BigEndian.Uint32(blob)
	if uint64(n) > uint64(len(blob)-4) || string(blob[4:4+n]) != f[0] {
		return Key{}, errors.New("the key does not match its type")
	}
	sum := sha256.Sum256(blob)
	comment := strings.Join(f[2:], " ")
	k := Key{
		Type:        f[0],
		Comment:     comment,
		Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
		Line:        f[0] + " " + f[1],
	}
	if comment != "" {
		k.Line += " " + comment
	}
	return k, nil
}

// Status reports the current setting. A missing keys file is no keys.
func (s *Service) Status(ctx context.Context) (Status, error) {
	out, err := s.run.Run(ctx, "uci", "-q", "get", "dropbear.main.enable")
	// uci -q get exits non-zero for an unset option: dropbear's default is on.
	on := err != nil || out != "0"
	text, rerr := os.ReadFile(s.keysPath)
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return Status{}, rerr
	}
	keys, perr := ParseKeys(string(text))
	if perr != nil {
		// Someone edited the file by hand; report it as it is unusable
		// rather than fail the whole status.
		keys = nil
	}
	if keys == nil {
		keys = []Key{}
	}
	for i := range keys {
		keys[i].Unusable = s.Supported(keys[i:i+1]) != nil
	}
	return Status{Enabled: on, Keys: keys, KeyTypes: s.KeyTypes()}, nil
}

// Enable writes the keys and starts dropbear, key-only and on the LAN only.
// At least one key is required: SSH with no key is a locked door that
// still listens.
func (s *Service) Enable(ctx context.Context, keys []Key) error {
	if len(keys) == 0 {
		return errors.New("add at least one public key")
	}
	if err := s.Supported(keys); err != nil {
		return err
	}
	if err := s.writeKeys(keys); err != nil {
		return err
	}
	for _, c := range [][]string{
		{"uci", "set", "dropbear.main.PasswordAuth=off"},
		{"uci", "set", "dropbear.main.RootPasswordAuth=off"},
		{"uci", "set", "dropbear.main.RootLogin=on"}, // with a key only
		{"uci", "set", "dropbear.main.Interface=lan"},
		{"uci", "set", "dropbear.main.enable=1"},
		{"uci", "commit", "dropbear"},
		{"/etc/init.d/dropbear", "restart"},
	} {
		if _, err := s.run.Run(ctx, c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// Disable stops dropbear and keeps it off across reboots. Keys stay.
func (s *Service) Disable(ctx context.Context) error {
	for _, c := range [][]string{
		{"uci", "set", "dropbear.main.enable=0"},
		{"uci", "commit", "dropbear"},
		// restart, not stop: with enable=0 the init script starts no
		// instance, and the service stays enabled for a later Enable.
		{"/etc/init.d/dropbear", "restart"},
	} {
		if _, err := s.run.Run(ctx, c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// writeKeys replaces authorized_keys atomically, root-only (dropbear
// refuses group- or world-writable key files and directories).
func (s *Service) writeKeys(keys []Key) error {
	var b bytes.Buffer
	for _, k := range keys {
		b.WriteString(k.Line)
		b.WriteByte('\n')
	}
	dir := filepath.Dir(s.keysPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp := s.keysPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b.Bytes()); err != nil {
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
	return os.Rename(tmp, s.keysPath)
}
