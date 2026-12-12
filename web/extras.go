package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"cowguard/blocklist"
	"cowguard/notify"
	"cowguard/updates"
)

// Extras are the optional parts: the mailcow version watch and the blocklists.
type Extras struct {
	Watcher    *updates.Watcher
	Blocklists *blocklist.Manager
	Client     *http.Client // for test alerts
	Sync       bool         // run background work before answering (tests)
}

// background runs work that may take a while (fetching lists) after the answer.
func (s *Server) background(f func(ctx context.Context)) {
	if s.x.Sync {
		f(context.Background())
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		f(ctx)
	}()
}

// rebuildBlocklists rewrites the firewall table, e.g. after the allowlist changed.
func (s *Server) rebuildBlocklists() {
	if s.x.Blocklists == nil {
		return
	}
	s.background(func(ctx context.Context) {
		if err := s.x.Blocklists.Rebuild(ctx); err != nil {
			s.x.Blocklists.Log.Warn("blocklists after an allowlist change", "err", err)
		}
	})
}

func (s *Server) listBlocklists(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	ls, err := s.st.Blocklists()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	live := s.x.Blocklists.Live()
	for i := range ls {
		ls[i].Dropped += live[ls[i].ID]
	}
	writeJSON(w, 200, map[string]any{"lists": ls, "firewall": s.x.Blocklists.Status()})
}

func (s *Server) addBlocklist(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	var req struct{ Name, URL string }
	if !decode(w, r, &req) {
		return
	}
	req.Name, req.URL = strings.TrimSpace(req.Name), strings.TrimSpace(req.URL)
	u, err := url.Parse(req.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		writeErr(w, 400, "the list address must be an http or https URL")
		return
	}
	if req.Name == "" {
		req.Name = u.Host
	}
	if len(req.Name) > 80 {
		writeErr(w, 400, "the name is too long")
		return
	}
	id, err := s.st.AddBlocklist(req.Name, req.URL)
	if err != nil {
		writeErr(w, 409, "that list is already added")
		return
	}
	s.background(func(ctx context.Context) { s.x.Blocklists.Refresh(ctx, false) })
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) switchBlocklist(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	var req struct {
		ID int64
		On bool
	}
	if !decode(w, r, &req) {
		return
	}
	if b, _ := s.st.Blocklist(req.ID); b == nil {
		writeErr(w, 404, "no such list")
		return
	}
	if err := s.st.SetBlocklistOn(req.ID, req.On); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// a list switched on for the first time is fetched; otherwise the stored copy is used
	s.background(func(ctx context.Context) { s.x.Blocklists.Refresh(ctx, false) })
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) delBlocklist(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	b, _ := s.st.Blocklist(id)
	if b == nil {
		writeErr(w, 404, "no such list")
		return
	}
	if b.Builtin {
		writeErr(w, 400, "built-in lists can be switched off, not removed")
		return
	}
	if err := s.st.DeleteBlocklist(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.rebuildBlocklists()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) refreshBlocklists(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	s.background(func(ctx context.Context) { s.x.Blocklists.Refresh(ctx, true) })
	writeJSON(w, 200, map[string]any{"ok": true})
}

// The alert channels are write-only: the page learns whether each is set, never
// the URL or token (an ntfy topic or a Discord webhook URL is itself a secret).
func (s *Server) getNotify(w http.ResponseWriter, r *http.Request) {
	c := updates.NotifyConfig(s.st)
	host := ""
	if u, err := url.Parse(c.NtfyURL); err == nil {
		host = u.Host
	}
	writeJSON(w, 200, map[string]any{"ntfy": c.NtfyURL != "", "ntfyHost": host, "ntfyToken": c.NtfyToken != "", "discord": c.DiscordURL != ""})
}

func (s *Server) putNotify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NtfyURL    *string `json:"ntfyURL"`
		NtfyToken  *string `json:"ntfyToken"`
		DiscordURL *string `json:"discordURL"`
	}
	if !decode(w, r, &req) {
		return
	}
	c := updates.NotifyConfig(s.st)
	for _, f := range []struct {
		in  *string
		out *string
	}{{req.NtfyURL, &c.NtfyURL}, {req.NtfyToken, &c.NtfyToken}, {req.DiscordURL, &c.DiscordURL}} {
		if f.in != nil {
			*f.out = strings.TrimSpace(*f.in)
		}
	}
	if c.NtfyURL == "" {
		c.NtfyToken = ""
	}
	if err := c.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	b, _ := json.Marshal(c)
	if err := s.st.Put("notify", string(b)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.getNotify(w, r)
}

func (s *Server) testNotify(w http.ResponseWriter, r *http.Request) {
	var req struct{ Channel string }
	if !decode(w, r, &req) {
		return
	}
	c := updates.NotifyConfig(s.st)
	one := notify.Config{}
	switch req.Channel {
	case "ntfy":
		one.NtfyURL, one.NtfyToken = c.NtfyURL, c.NtfyToken
	case "discord":
		one.DiscordURL = c.DiscordURL
	}
	if !one.Configured() {
		writeErr(w, 400, "save an address for "+req.Channel+" first")
		return
	}
	cl := s.x.Client
	if cl == nil {
		cl = &http.Client{Timeout: 20 * time.Second}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	err := notify.Send(ctx, cl, one, notify.Message{Title: "cowguard test alert", Text: "Alerts from cowguard on " + s.info.MailHost + " arrive here."})
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
