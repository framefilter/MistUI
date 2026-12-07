// The WebAuthn ceremonies and recovery-code flow. Registration is
// trust-on-first-use and only reachable while the device is unprovisioned
// or from an authenticated session (adding another passkey: see
// confirm.go for what that session must show first).
package httpapi

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/framefilter/mistui/internal/auth"
	"github.com/framefilter/mistui/internal/store"
)

const (
	challengeTTL = 2 * time.Minute
	// A step-up credit must be spent quickly: the UI performs the
	// destructive call in the same interaction as the touch.
	stepUpTTL = 2 * time.Minute
	// Sessions expire after sessionIdle of inactivity (slid forward on each
	// authenticated request) and, regardless of activity, sessionAbsolute
	// after login. Re-auth is a single WebAuthn touch, so these are short
	// on purpose — the passkey is what makes frequent re-auth cheap.
	sessionIdle     = 15 * time.Minute
	sessionAbsolute = 12 * time.Hour
	sessionBumpMin  = 30 * time.Second // throttle the slide's writes
	recoveryHashKey = "recovery_hash"
)

// ttlSet is a mutex-guarded set of single-use, expiring keys. It backs both
// ceremony challenges and step-up credits. In-memory on purpose: an entry
// that doesn't survive a daemon restart is a feature.
type ttlSet struct {
	mu  sync.Mutex
	m   map[string]time.Time
	ttl time.Duration
}

func newTTLSet(ttl time.Duration) *ttlSet {
	return &ttlSet{m: make(map[string]time.Time), ttl: ttl}
}

// grant adds (or refreshes) key with the set's TTL.
func (c *ttlSet) grant(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, exp := range c.m { // opportunistic GC; the map stays tiny
		if now.After(exp) {
			delete(c.m, k)
		}
	}
	c.m[key] = now.Add(c.ttl)
}

// issue mints a fresh random key and grants it — ceremony challenges.
func (c *ttlSet) issue() (string, error) {
	key, err := auth.NewToken()
	if err != nil {
		return "", err
	}
	c.grant(key)
	return key, nil
}

// consume removes key and reports whether it was present and unexpired —
// each entry answers exactly once.
func (c *ttlSet) consume(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.m[key]
	delete(c.m, key)
	return ok && time.Now().Before(exp)
}

func (s *Server) provisioned() bool {
	n, _ := s.store.CredentialCount()
	return n > 0
}

func (s *Server) issueSession(w http.ResponseWriter) error {
	return s.issueSessionKind(w, sessionPasskey)
}

func (s *Server) issueSessionKind(w http.ResponseWriter, kind string) error {
	tok, err := auth.NewToken()
	if err != nil {
		return err
	}
	now := time.Now()
	if err := s.store.PutSessionKind(tok, kind, now, now); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Expires:  now.Add(sessionAbsolute), // the hard cap; idle is enforced server-side
	})
	return nil
}

// sessionValid reports whether the request carries a live session. When
// slide is true it advances the idle timeout (throttled) — real actions
// slide, passive checks like /api/session do not, so polling can't keep a
// session alive forever. Expired tokens are deleted as they're seen.
func (s *Server) sessionValid(r *http.Request, slide bool) bool {
	tok := sessionToken(r)
	issued, seen, ok, err := s.store.Session(tok)
	if err != nil || !ok {
		return false
	}
	now := time.Now()
	if now.After(seen.Add(sessionIdle)) || now.After(issued.Add(sessionAbsolute)) {
		_ = s.store.DeleteSession(tok)
		return false
	}
	if slide && now.Sub(seen) > sessionBumpMin {
		_ = s.store.BumpSession(tok, now)
	}
	return true
}

// logout revokes the current session server-side and clears the cookie. It
// is intentionally not session-gated: an already-expired session should
// still be able to clear its stale cookie.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if tok := sessionToken(r); tok != "" {
		_ = s.store.DeleteSession(tok)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- registration (TOFU) ---

// mayRegister decides whether this request may add a passkey, answering
// for it when not. Unprovisioned: anyone (TOFU). Otherwise a live session
// that either holds the recovery code's one registration or has confirmed
// with a verified passkey in the last few minutes (confirm.go).
func (s *Server) mayRegister(w http.ResponseWriter, r *http.Request) (kind string, ok bool) {
	if !s.provisioned() {
		return "", true
	}
	if !s.sessionValid(r, false) {
		http.Error(w, "already provisioned", http.StatusForbidden)
		return "", false
	}
	kind = s.sessionKind(r)
	if kind == sessionRecovery {
		return kind, true
	}
	if _, ok := s.verified.get(sessionToken(r)); !ok {
		needConfirm(w, purposeManage)
		return "", false
	}
	return kind, true
}

func (s *Server) registerBegin(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.mayRegister(w, r); !ok {
		return
	}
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
	// Adding a passkey: name the existing ones so the browser can refuse a
	// duplicate on an authenticator that already holds one
	// (excludeCredentials). Only a live session gets this far once
	// provisioned, so the IDs go to no one new.
	if ids, err := s.store.ListCredentialIDs(); err == nil && len(ids) > 0 {
		resp["excludeCredentialIds"] = ids
	}
	writeJSON(w, http.StatusOK, resp)
}

type registerReq struct {
	ClientDataJSON    []byte `json:"clientDataJSON"`
	AttestationObject []byte `json:"attestationObject"`
	Label             string `json:"label"` // optional, e.g. "iPhone"
}

func (s *Server) registerFinish(w http.ResponseWriter, r *http.Request) {
	// One registration at a time: the checks below (first passkey, the
	// recovery session's single registration) must not race each other.
	s.regMu.Lock()
	defer s.regMu.Unlock()
	first := !s.provisioned()
	kind, ok := s.mayRegister(w, r)
	if !ok {
		return
	}
	var req registerReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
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
	if err := s.store.PutCredential(id, cose); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	// Best effort: a passkey without a label still works.
	// Full precision: the recovery notice compares this with the moment
	// the code was used, which can be the same second.
	_ = s.store.PutCredentialMeta(id, store.CredentialMeta{
		Label: cleanLabel(req.Label), Added: time.Now().UTC(),
	})

	resp := map[string]any{"registered": true, "credentialId": id}
	// Mint a single-use recovery code when none exists: at provisioning,
	// and after the old one was spent on a recovery login — so the passkey
	// the recovery flow demands also restores the way back in. An existing
	// code is never replaced here; that needs step-up (recoveryRegenerate).
	// The plaintext appears exactly once, in this response; only its hash
	// is stored.
	if have, err := s.hasRecoveryCode(); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	} else if !have {
		code, err := s.mintRecoveryCode()
		if err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		resp["recoveryCode"] = code
	}
	switch {
	case first:
		err = s.issueSession(w)
	case kind == sessionRecovery:
		// The recovery code's one registration is spent: the session
		// becomes an ordinary one (that registered nothing else).
		_ = s.store.DeleteSession(sessionToken(r))
		err = s.issueSessionKind(w, sessionRecovered)
	default:
		// Adding from a confirmed session keeps it, and with it the open
		// confirmation (so "remove the lost one" needs no second prompt).
	}
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// mintRecoveryCode replaces the recovery code. The plaintext is returned
// once, for the owner to write down; only its hash is stored.
func (s *Server) mintRecoveryCode() (string, error) {
	code, err := auth.NewToken()
	if err != nil {
		return "", err
	}
	if err := s.store.PutConfig(recoveryHashKey, auth.HashToken(code)); err != nil {
		return "", err
	}
	return code, nil
}

func (s *Server) hasRecoveryCode() (bool, error) {
	v, err := s.store.Config(recoveryHashKey)
	return v != nil, err
}

// cleanLabel keeps a passkey label printable and short. It is the owner's
// own text, shown back only to the owner, but still never trusted as
// markup (the UI sets it with textContent).
func cleanLabel(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(s) {
		if !unicode.IsPrint(r) {
			continue
		}
		if n == 40 {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// --- login ---

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.provisioned() {
		http.Error(w, "unprovisioned", http.StatusConflict)
		return
	}
	ids, err := s.store.ListCredentialIDs()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	ch, err := s.chals.issue()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rpId": s.rpID, "challenge": ch, "credentialIds": ids,
	})
}

type loginReq struct {
	CredentialID      string `json:"credentialId"`
	AuthenticatorData []byte `json:"authenticatorData"`
	ClientDataJSON    []byte `json:"clientDataJSON"`
	Signature         []byte `json:"signature"`
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !s.verifyCeremony(w, req.ClientDataJSON, auth.CeremonyGet) {
		return
	}
	if err := auth.VerifyAuthData(req.AuthenticatorData, s.rpID); err != nil {
		http.Error(w, "denied", http.StatusUnauthorized)
		return
	}
	cose, err := s.store.Credential(req.CredentialID)
	if err != nil || cose == nil {
		http.Error(w, "denied", http.StatusUnauthorized)
		return
	}
	pub, err := auth.ParseCOSE(cose)
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	if !auth.VerifyAssertion(pub, req.AuthenticatorData, req.ClientDataJSON, req.Signature) {
		http.Error(w, "denied", http.StatusUnauthorized)
		return
	}
	if err := s.issueSession(w); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true})
}

// verifyCeremony extracts + consumes the challenge and runs the shared
// clientDataJSON checks, writing the error response on failure.
func (s *Server) verifyCeremony(w http.ResponseWriter, clientDataJSON []byte, ceremony string) bool {
	var cd struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil || !s.chals.consume(cd.Challenge) {
		http.Error(w, "stale or unknown challenge", http.StatusBadRequest)
		return false
	}
	if err := auth.VerifyClientData(clientDataJSON, ceremony, cd.Challenge, s.origins); err != nil {
		http.Error(w, "denied", http.StatusUnauthorized)
		return false
	}
	return true
}

// --- recovery ---

func (s *Server) loginRecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Code == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	stored, err := s.store.Config(recoveryHashKey)
	if err != nil || stored == nil {
		http.Error(w, "denied", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare(stored, auth.HashToken(req.Code)) != 1 {
		http.Error(w, "denied", http.StatusUnauthorized)
		return
	}
	// Single-use: burn it before the session exists.
	if err := s.store.DeleteConfig(recoveryHashKey); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	// Remember when, for the notice at the owner's next unlock. An earlier
	// unanswered use stays the reference point.
	if v, err := s.store.Config(recoveryUsedKey); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	} else if v == nil {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if err := s.store.PutConfig(recoveryUsedKey, []byte(now)); err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
	}
	if err := s.issueSessionKind(w, sessionRecovery); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "recoveryUsed": true})
}

// --- step-up re-auth (§4.2) ---
//
// Destructive actions require a FRESH WebAuthn assertion, not merely a live
// session, and the authenticator must have verified the person (UV:
// fingerprint, face or PIN), not just seen a touch. What a step-up grants
// depends on its purpose: for a destructive action, exactly one credit
// (stepUpTTL to spend it), consumed by the gated endpoint; for managing
// sign-in, a short window (confirm.go). Gated endpoints answer 428 with
// the purpose they need, and the UI treats that as "run the ceremony,
// then retry" — so an expiry or a daemon restart degrades to one extra
// prompt, never a dead end.

type stepUpReq struct {
	loginReq
	Purpose string `json:"purpose"`
}

func (s *Server) stepUpBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Purpose string `json:"purpose"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req) // an empty body is a plain step-up
	var ids []string
	if req.Purpose == purposeNotice {
		// Only a passkey from before the recovery can answer its notice;
		// offering the others would just fail after the prompt.
		n, err := s.notice()
		if err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		if n == nil {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "nothing to answer"})
			return
		}
		for _, k := range n.older {
			ids = append(ids, k.ID)
		}
	} else {
		var err error
		if ids, err = s.store.ListCredentialIDs(); err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
	}
	ch, err := s.chals.issue()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rpId": s.rpID, "challenge": ch, "credentialIds": ids,
	})
}

func (s *Server) stepUpFinish(w http.ResponseWriter, r *http.Request) {
	var req stepUpReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !s.verifyCeremony(w, req.ClientDataJSON, auth.CeremonyGet) {
		return
	}
	if err := auth.VerifyAuthData(req.AuthenticatorData, s.rpID); err != nil {
		http.Error(w, "denied", http.StatusUnauthorized)
		return
	}
	cose, err := s.store.Credential(req.CredentialID)
	if err != nil || cose == nil {
		http.Error(w, "denied", http.StatusUnauthorized)
		return
	}
	pub, err := auth.ParseCOSE(cose)
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	if !auth.VerifyAssertion(pub, req.AuthenticatorData, req.ClientDataJSON, req.Signature) {
		http.Error(w, "denied", http.StatusUnauthorized)
		return
	}
	// Checked after the signature, so the answer says nothing to a forger.
	if !auth.UserVerified(req.AuthenticatorData) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":       "not verified",
			"notVerified": true,
		})
		return
	}
	switch req.Purpose {
	case purposeManage, purposeNotice:
		s.verified.grant(sessionToken(r), req.CredentialID)
	default:
		s.stepUps.grant(sessionToken(r))
	}
	writeJSON(w, http.StatusOK, map[string]any{"steppedUp": true})
}

// requireStepUp gates a destructive handler behind one step-up credit.
// Callers wrap it inside requireSession.
func (s *Server) requireStepUp(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.stepUps.consume(sessionToken(r)) {
			// 428: the UI runs the step-up ceremony and retries.
			needConfirm(w, purposeAction)
			return
		}
		next(w, r)
	}
}

func (s *Server) recoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	code, err := s.mintRecoveryCode()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCode": code})
}
