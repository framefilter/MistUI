package httpapi

// The trust listener: plain HTTP on the LAN, serving only a page that walks
// a browser through trusting the device CA, and the CA itself. Its reason
// to exist is the factory reset and the fresh install: both mint a new CA,
// every browser stops trusting the router, and without this the owner meets
// only the browser's own certificate warning. Browsers that try HTTPS first
// (Chrome's HTTPS-Upgrades, Firefox's HTTPS-First) fall back here when the
// certificate fails.
//
// It carries no API, no session and no app: nothing on it is secret or
// changes state. Someone on the LAN could serve a fake one, but they could
// equally serve a fake /ca.pem today — the same trust-on-first-use the CA
// download always had.

import (
	"bytes"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"strings"
)

type trustPage struct {
	RP   string
	Code string // the CA's distinguishing code, e.g. "DC7F-99FD"
	File string // download name, so the file says which CA it is
	Help bool   // opened from the app's help link: don't auto-redirect
}

// caCode is the code certgen appends to the CA's name, or the whole name
// for a CA minted before names carried one.
func caCode(caName, rpID string) string {
	prefix := "MistUI Device CA (" + rpID + ") "
	if strings.HasPrefix(caName, prefix) {
		return strings.TrimPrefix(caName, prefix)
	}
	return caName
}

// TrustHandler serves the trust page for rpID. spa supplies the shared
// stylesheet; page is web.TrustFS().
func TrustHandler(spa, page fs.FS, caPath, caName, rpID string) (http.Handler, error) {
	tmpl, err := template.ParseFS(page, "index.html")
	if err != nil {
		return nil, err
	}
	code := caCode(caName, rpID)
	file := "MistUI-CA-" + strings.NewReplacer(" ", "-", "(", "", ")", "").Replace(code) + ".crt"

	serveCA := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
		http.ServeFile(w, r, caPath)
	}
	static := http.FileServer(http.FS(spa))
	trustJS := http.FileServer(http.FS(page))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /ca.pem", serveCA)
	mux.HandleFunc("GET /mistui-ca.crt", serveCA)
	mux.Handle("GET /app.css", static)
	mux.Handle("GET /trust.js", trustJS)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, trustPage{RP: rpID, Code: code, File: file, Help: r.URL.Query().Has("help")}); err != nil {
			http.Error(w, "page error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(buf.Bytes())
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reached by IP (or any other name): move to the UI's name, so the
		// trust check and the onward link use the origin passkeys need.
		if host := hostOnly(r.Host); host != rpID {
			target := "http://" + rpID + r.URL.Path
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; "+
			"img-src 'self'; connect-src https://"+rpID+"; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		mux.ServeHTTP(w, r)
	}), nil
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
