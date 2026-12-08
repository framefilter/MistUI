// Handlers for the §4.1 SSH option. Reading it needs a session; turning it
// on — root access to the router — also spends a step-up credit, a fresh
// passkey touch. Turning it off only makes the router safer, so a session
// is enough.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/framefilter/mistui/internal/sshd"
)

func (s *Server) sshGet(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	st, err := s.ssh.Status(ctx)
	if err != nil {
		slog.Error("ssh status", "err", err)
		http.Error(w, "ssh status failed", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) sshEnable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Keys string `json:"keys"` // authorized_keys text: one public key per line
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	keys, err := sshd.ParseKeys(req.Keys)
	if err == nil && len(keys) == 0 {
		err = errNoKeys
	}
	if err == nil {
		err = s.ssh.Supported(keys)
	}
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.ssh.Enable(ctx, keys); err != nil {
		slog.Error("ssh enable", "err", err)
		http.Error(w, "turning SSH on failed", http.StatusBadGateway)
		return
	}
	slog.Warn("ssh enabled (key-only, LAN)", "keys", len(keys))
	s.sshGet(w, r)
}

func (s *Server) sshDisable(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.ssh.Disable(ctx); err != nil {
		slog.Error("ssh disable", "err", err)
		http.Error(w, "turning SSH off failed", http.StatusBadGateway)
		return
	}
	slog.Info("ssh disabled")
	s.sshGet(w, r)
}

var errNoKeys = errors.New("add at least one public key")
