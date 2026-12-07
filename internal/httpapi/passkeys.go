// Passkey management: list what is registered and remove a lost one.
// Adding one is the ordinary registration ceremony from a live session
// (authflow.go); the confirmation rules are in confirm.go.
package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/framefilter/mistui/internal/store"
)

type passkeyInfo struct {
	ID    string     `json:"id"`
	Label string     `json:"label,omitempty"`
	Added *time.Time `json:"added,omitempty"`
}

func (s *Server) passkeyList(w http.ResponseWriter, _ *http.Request) {
	out, err := s.passkeys()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": out})
}

// passkeyRemove deletes one passkey (confirmation required) and ends every
// other session: whoever holds a lost passkey may be logged in with it
// right now.
func (s *Server) passkeyRemove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	switch err := s.store.DeleteCredential(req.ID); {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such passkey"})
		return
	case errors.Is(err, store.ErrLastCredential):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	case err != nil:
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	if err := s.store.DeleteSessionsExcept(sessionToken(r)); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	// Removing the last passkey from before a recovery settles its notice.
	if _, err := s.notice(); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": req.ID})
}
