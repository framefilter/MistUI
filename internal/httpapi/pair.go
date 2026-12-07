// Pairing: "Add a phone or another device". The owner, signed in on one
// device and having confirmed it's them, starts a pairing; the router
// answers with a one-time link, shown as a QR code. The other device opens
// it (it must be on the travel network and trust the router's
// certificate), creates a passkey, and is signed in.
//
// The token rides in the URL fragment (https://mist.lan/#pair=…), which
// browsers never send to the server, so it stays out of request lines and
// any log. It is 128 random bits, lives 5 minutes, works once, and only
// one pairing is open at a time. In memory: a daemon restart cancels it.
package httpapi

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/framefilter/mistui/internal/auth"
	"github.com/framefilter/mistui/internal/qr"
	"github.com/framefilter/mistui/internal/store"
)

const pairTTL = 5 * time.Minute

type pairing struct {
	mu      sync.Mutex
	token   string    // "" when none is open
	until   time.Time // when the open one expires
	session string    // the session that opened it (sees its status)
	// The outcome, for the opener's status poll.
	doneFor   string // session that opened the pairing that completed
	doneLabel string
}

// open reports whether tok is the open, unexpired pairing token.
func (p *pairing) open(tok string) bool {
	return p.token != "" && time.Now().Before(p.until) &&
		subtle.ConstantTimeCompare([]byte(tok), []byte(p.token)) == 1
}

func (s *Server) pairStart(w http.ResponseWriter, r *http.Request) {
	tok, err := auth.NewToken()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	link := "https://" + s.rpID + "/#pair=" + tok
	code, err := qr.Encode([]byte(link))
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	p := &s.pair
	p.mu.Lock()
	p.token, p.until, p.session = tok, time.Now().Add(pairTTL), sessionToken(r)
	p.doneFor, p.doneLabel = "", ""
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"url":       link,
		"qrSvg":     code.SVG(),
		"expiresIn": int(pairTTL.Seconds()),
	})
}

// pairStatus answers the opener's poll: waiting (with seconds left),
// added (with the new passkey's label), or nothing open.
func (s *Server) pairStatus(w http.ResponseWriter, r *http.Request) {
	tok := sessionToken(r)
	p := &s.pair
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.doneFor != "" && p.doneFor == tok:
		writeJSON(w, http.StatusOK, map[string]any{"state": "added", "label": p.doneLabel})
	case p.token != "" && p.session == tok && time.Now().Before(p.until):
		writeJSON(w, http.StatusOK, map[string]any{
			"state": "waiting", "expiresIn": int(time.Until(p.until).Seconds()),
		})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"state": "none"})
	}
}

func (s *Server) pairCancel(w http.ResponseWriter, r *http.Request) {
	p := &s.pair
	p.mu.Lock()
	if p.session == sessionToken(r) {
		p.token = ""
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type pairReq struct {
	Token string `json:"token"`
}

// pairBegin is the new device's registration/begin, authorized by the
// token instead of a session.
func (s *Server) pairBegin(w http.ResponseWriter, r *http.Request) {
	var req pairReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.pair.mu.Lock()
	ok := s.pair.open(req.Token)
	s.pair.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusGone, map[string]any{"error": "this pairing link has expired or was already used"})
		return
	}
	s.registrationOptions(w)
}

// registrationOptions answers a register/begin: a fresh challenge, a
// random user handle, and the existing credentials to exclude.
func (s *Server) registrationOptions(w http.ResponseWriter) {
	ch, err := s.chals.issue()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	uid, err := auth.NewToken()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	resp := map[string]any{
		"rpId":      s.rpID,
		"challenge": ch,
		"user":      map[string]string{"id": uid, "name": "MistUI Owner"},
	}
	// The browser refuses a duplicate on an authenticator that already
	// holds one (excludeCredentials). Only a live session or a pairing
	// token gets this far once provisioned, so the IDs go to no one new.
	if ids, err := s.store.ListCredentialIDs(); err == nil && len(ids) > 0 {
		resp["excludeCredentialIds"] = ids
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) pairFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		pairReq
		registerReq
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.regMu.Lock()
	defer s.regMu.Unlock()
	p := &s.pair
	p.mu.Lock()
	ok := p.open(req.Token)
	p.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusGone, map[string]any{"error": "this pairing link has expired or was already used"})
		return
	}
	if !s.verifyCeremony(w, req.ClientDataJSON, auth.CeremonyCreate) {
		return
	}
	credID, cose, err := auth.ParseRegistration(req.AttestationObject, s.rpID)
	if err != nil {
		http.Error(w, "registration rejected", http.StatusBadRequest)
		return
	}
	id := base64.RawURLEncoding.EncodeToString(credID)

	// Spend the token before storing, so it cannot pair twice.
	p.mu.Lock()
	if !p.open(req.Token) {
		p.mu.Unlock()
		writeJSON(w, http.StatusGone, map[string]any{"error": "this pairing link has expired or was already used"})
		return
	}
	label := cleanLabel(req.Label)
	p.token, p.doneFor, p.doneLabel = "", p.session, label
	p.mu.Unlock()

	if err := s.store.PutCredential(id, cose); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	_ = s.store.PutCredentialMeta(id, store.CredentialMeta{Label: label, Added: time.Now().UTC()})
	if err := s.issueSession(w); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"registered": true, "credentialId": id})
}
