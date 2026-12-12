// Package web serves cowguard's page and JSON API to the LAN.
package web

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"cowguard/engine"
	"cowguard/geo"
	"cowguard/mailcow"
	"cowguard/store"
)

//go:embed static
var static embed.FS

// Info is shown on the page.
type Info struct {
	Version  string
	MailHost string
}

type Server struct {
	info  Info
	x     Extras
	st    *store.Store
	eng   *engine.Engine
	mc    *mailcow.Client
	geo   *geo.DB
	allow []netip.Prefix
	hosts map[string]bool
}

// allowNets are the client networks that may use the page; hosts are the Host
// header values it may be opened with (DNS rebinding guard).
func NewServer(info Info, x Extras, st *store.Store, eng *engine.Engine, mc *mailcow.Client, g *geo.DB, allowNets []netip.Prefix, hosts []string) http.Handler {
	s := &Server{info: info, x: x, st: st, eng: eng, mc: mc, geo: g, allow: allowNets, hosts: map[string]bool{}}
	for _, h := range hosts {
		s.hosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	mux := http.NewServeMux()
	sub, _ := fs.Sub(static, "static")
	mux.Handle("GET /", http.FileServerFS(sub))
	mux.HandleFunc("GET /api/summary", s.summary)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/bans", s.listBans)
	mux.HandleFunc("GET /api/bans/detail", s.banDetail)
	mux.HandleFunc("POST /api/bans", s.addBan)
	mux.HandleFunc("PUT /api/bans", s.editBan)
	mux.HandleFunc("DELETE /api/bans", s.unban)
	mux.HandleFunc("GET /api/allow", s.listAllow)
	mux.HandleFunc("POST /api/allow", s.addAllow)
	mux.HandleFunc("DELETE /api/allow", s.delAllow)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	mux.HandleFunc("GET /api/activity", s.activity)
	mux.HandleFunc("GET /api/pending", s.pending)
	mux.HandleFunc("GET /api/blocklists", s.listBlocklists)
	mux.HandleFunc("POST /api/blocklists", s.addBlocklist)
	mux.HandleFunc("PUT /api/blocklists", s.switchBlocklist)
	mux.HandleFunc("DELETE /api/blocklists", s.delBlocklist)
	mux.HandleFunc("POST /api/blocklists/refresh", s.refreshBlocklists)
	mux.HandleFunc("GET /api/notify", s.getNotify)
	mux.HandleFunc("PUT /api/notify", s.putNotify)
	mux.HandleFunc("POST /api/notify/test", s.testNotify)
	return s.guard(mux)
}

func (s *Server) allowed(a netip.Addr) bool {
	for _, p := range s.allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// guard admits only clients inside the allowed subnets, judged by the TCP peer
// address, and refuses state changes that do not come from this page.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !s.allowed(ap.Addr().Unmap()) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !s.hostAllowed(r.Host) {
			http.Error(w, "unknown host name; add it to ALLOWED_HOSTS", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			writeErr(w, http.StatusForbidden, "request did not come from the cowguard page")
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func sameOrigin(r *http.Request) bool {
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		return false
	}
	u, err := url.Parse(src)
	return err == nil && u.Host == r.Host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// hostAllowed accepts the configured names and any IP literal: DNS rebinding
// needs a host name, so an address typed as an IP is safe.
func (s *Server) hostAllowed(host string) bool {
	host = strings.ToLower(host)
	if s.hosts[host] {
		return true
	}
	if ap, err := netip.ParseAddrPort(host); err == nil && ap.Addr().IsValid() {
		return true
	}
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}
