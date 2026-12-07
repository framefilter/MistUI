// Passkey management: list what is registered and remove a lost one.
// Adding one is the ordinary registration ceremony from a live session
// (authflow.go).
package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/framefilter/mistui/internal/store"
)

type passkeyInfo struct {
	ID    string     `json:"id"`
	Label string     `json:"label,omitempty"`
	Added *time.Time `json:"added,omitempty"`
}

func (s *Server) passkeyList(w http.ResponseWriter, _ *http.Request) {
	ids, err := s.store.ListCredentialIDs()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	metas, err := s.store.CredentialMetas()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	out := make([]passkeyInfo, 0, len(ids))
	for _, id := range ids {
		p := passkeyInfo{ID: id}
		if m, ok := metas[id]; ok {
			p.Label = m.Label
			added := m.Added
			p.Added = &added
		}
		out = append(out, p)
	}
	// Oldest first; ones from before labels existed lead.
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Added, out[j].Added
		if a == nil || b == nil {
			return a == nil && b != nil
		}
		return a.Before(*b)
	})
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": out})
}

// passkeyRemove deletes one passkey (step-up required) and ends every other
// session: whoever holds a lost passkey may be logged in with it right now.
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
	writeJSON(w, http.StatusOK, map[string]any{"removed": req.ID})
}
