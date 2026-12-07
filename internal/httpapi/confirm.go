// "Confirm it's you" for managing sign-in, and the notice the owner gets
// after the recovery code was used.
//
// Adding or removing a passkey (and starting a pairing) needs a step-up
// whose authenticator VERIFIED the person (fingerprint, face or PIN, the
// UV flag), not just that someone touched it. One such confirmation opens
// a short window for the session, so "add the new phone, then remove the
// lost one" is one prompt, not two. Destructive device actions (factory
// reset, flashing, a new recovery code) keep their one-shot credit.
//
// A recovery-code session holds no passkey, so it gets one exception: it
// may register exactly one passkey without confirming, and becomes a
// passkey session by doing so. Because the recovery code is a master key,
// the owner is told about its use at the next unlock, and only a passkey
// they had BEFORE it was used can say "that was me". Passkeys added since
// are listed, and "Not me" removes them and replaces the recovery code.
package httpapi

import (
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	// verifyWindow is how long one confirmation covers passkey management.
	verifyWindow = 5 * time.Minute

	// recoveryUsedKey holds when the recovery code was (first) used and the
	// owner has not yet answered the notice about it. RFC3339Nano.
	recoveryUsedKey = "recovery_used_at"
)

// Session kinds (store.SessionInfo).
const (
	sessionPasskey = "passkey"
	// sessionRecovery: opened with the recovery code; no passkey yet.
	sessionRecovery = "recovery"
	// sessionRecovered: a recovery session that registered its passkey.
	// It manages sign-in like a passkey session; the notice about the
	// recovery is for the owner's NEXT unlock, not this one.
	sessionRecovered = "recovered"
)

// Step-up purposes: what the client asks the confirmation for. The 428
// answer names the purpose the endpoint wants, so the UI asks for the
// right thing without knowing the policy.
const (
	purposeAction = "action" // one-shot credit for a destructive action
	purposeManage = "manage" // verified window for managing sign-in
	purposeNotice = "notice" // verified window, from a passkey older than the notice
)

type verification struct {
	until time.Time
	cred  string // the credential that verified
}

// verifiedSet holds each session's open confirmation window. In memory,
// like step-up credits: a daemon restart just means confirming again.
type verifiedSet struct {
	mu sync.Mutex
	m  map[string]verification
}

func newVerifiedSet() *verifiedSet { return &verifiedSet{m: map[string]verification{}} }

func (v *verifiedSet) grant(tok, cred string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := time.Now()
	for k, e := range v.m {
		if now.After(e.until) {
			delete(v.m, k)
		}
	}
	v.m[tok] = verification{until: now.Add(verifyWindow), cred: cred}
}

// get returns the credential that opened tok's window, if it is open.
func (v *verifiedSet) get(tok string) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	e, ok := v.m[tok]
	if !ok || time.Now().After(e.until) {
		return "", false
	}
	return e.cred, true
}

func needConfirm(w http.ResponseWriter, purpose string) {
	writeJSON(w, http.StatusPreconditionRequired,
		map[string]any{"stepUpRequired": true, "purpose": purpose})
}

// requireVerified gates passkey management behind an open window.
func (s *Server) requireVerified(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.verified.get(sessionToken(r)); !ok {
			needConfirm(w, purposeManage)
			return
		}
		next(w, r)
	}
}

// sessionKind is the kind of the request's session ("" if none).
func (s *Server) sessionKind(r *http.Request) string {
	_, _, kind, ok, err := s.store.SessionInfo(sessionToken(r))
	if err != nil || !ok {
		return ""
	}
	return kind
}

// --- the recovery notice ---

type noticeState struct {
	usedAt time.Time
	// older are the passkeys registered before the recovery code was used:
	// only they can answer the notice.
	older []passkeyInfo
	// since are the passkeys registered after it.
	since []passkeyInfo
}

// notice reports the outstanding recovery notice, or nil. It also settles
// a notice nobody can answer any more: once no passkey from before the
// recovery remains (the owner removed the one they lost), there is no one
// left to warn, so it is cleared rather than shown forever.
func (s *Server) notice() (*noticeState, error) {
	raw, err := s.store.Config(recoveryUsedKey)
	if err != nil || raw == nil {
		return nil, err
	}
	usedAt, err := time.Parse(time.RFC3339Nano, string(raw))
	if err != nil {
		return nil, s.store.DeleteConfig(recoveryUsedKey)
	}
	keys, err := s.passkeys()
	if err != nil {
		return nil, err
	}
	n := &noticeState{usedAt: usedAt}
	for _, k := range keys {
		// A passkey with no date predates labels, so predates this.
		if k.Added == nil || k.Added.Before(usedAt) {
			n.older = append(n.older, k)
		} else {
			n.since = append(n.since, k)
		}
	}
	if len(n.older) == 0 {
		return nil, s.store.DeleteConfig(recoveryUsedKey)
	}
	return n, nil
}

func (n *noticeState) isOlder(id string) bool {
	for _, k := range n.older {
		if k.ID == id {
			return true
		}
	}
	return false
}

func (s *Server) noticeGet(w http.ResponseWriter, r *http.Request) {
	n, err := s.notice()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	if n == nil {
		writeJSON(w, http.StatusOK, map[string]any{"notice": nil})
		return
	}
	kind := s.sessionKind(r)
	older := make([]string, 0, len(n.older))
	for i, k := range n.older {
		older = append(older, labelOr(k, i))
	}
	writeJSON(w, http.StatusOK, map[string]any{"notice": map[string]any{
		"recoveryUsedAt": n.usedAt,
		"added":          n.since,
		"confirmWith":    older,
		// The session that used the code is the owner mid-recovery: it
		// gets guidance (remove the lost passkey), not "was this you?".
		"yours": kind == sessionRecovery || kind == sessionRecovered,
	}})
}

func labelOr(k passkeyInfo, i int) string {
	if k.Label != "" {
		return k.Label
	}
	return "Passkey " + strconv.Itoa(i+1) // as the passkey list numbers it
}

// noticeGate checks that the session's open window was opened by a passkey
// from before the recovery; otherwise it answers 428 (purpose notice).
func (s *Server) noticeGate(w http.ResponseWriter, r *http.Request) (*noticeState, bool) {
	n, err := s.notice()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return nil, false
	}
	if n == nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "nothing to answer"})
		return nil, false
	}
	cred, ok := s.verified.get(sessionToken(r))
	if !ok || !n.isOlder(cred) {
		needConfirm(w, purposeNotice)
		return nil, false
	}
	return n, true
}

// noticeAck: "That was me."
func (s *Server) noticeAck(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.noticeGate(w, r); !ok {
		return
	}
	if err := s.store.DeleteConfig(recoveryUsedKey); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// noticeReject: "Not me." Removes every passkey added since the recovery
// code was used, signs out every other session, and replaces the recovery
// code (whoever used it was shown a fresh one when they added a passkey).
func (s *Server) noticeReject(w http.ResponseWriter, r *http.Request) {
	n, ok := s.noticeGate(w, r)
	if !ok {
		return
	}
	removed := 0
	for _, k := range n.since {
		// Older passkeys remain, so this is never the last one.
		if err := s.store.DeleteCredential(k.ID); err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		removed++
	}
	if err := s.store.DeleteSessionsExcept(sessionToken(r)); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	code, err := s.mintRecoveryCode()
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	if err := s.store.DeleteConfig(recoveryUsedKey); err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": removed, "recoveryCode": code})
}

// passkeys lists the registered passkeys, oldest first.
func (s *Server) passkeys() ([]passkeyInfo, error) {
	ids, err := s.store.ListCredentialIDs()
	if err != nil {
		return nil, err
	}
	metas, err := s.store.CredentialMetas()
	if err != nil {
		return nil, err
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
	return out, nil
}
