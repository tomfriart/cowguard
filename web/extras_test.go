package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cowguard/blocklist"
	"cowguard/engine"
	"cowguard/notify"
	"cowguard/store"
	"cowguard/updates"
)

type fakeFW struct{ scripts []string }

func (f *fakeFW) Apply(s string) error                { f.scripts = append(f.scripts, s); return nil }
func (f *fakeFW) Counters() (map[int64]uint64, error) { return map[int64]uint64{}, nil }

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// remote serves a blocklist, GitHub's API and an ntfy topic.
func remote(t *testing.T, pushes *[]string) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/list.txt":
			w.Write([]byte("203.0.113.0/24\n"))
		case strings.HasSuffix(r.URL.Path, "/releases"):
			w.Write([]byte(`[{"tag_name":"2026-12","published_at":"2026-12-01T10:00:00Z"}]`))
		case strings.HasSuffix(r.URL.Path, "/security-advisories"):
			w.Write([]byte(`[{"ghsa_id":"GHSA-x","severity":"critical","summary":"RCE","vulnerabilities":[{"patched_versions":">= 2026-12"}]}]`))
		case r.URL.Path == "/topic":
			*pushes = append(*pushes, r.Header.Get("Title")+": "+string(b))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func extras(t *testing.T, srv *httptest.Server, fw *fakeFW) func(*store.Store, *engine.Engine) Extras {
	return func(st *store.Store, eng *engine.Engine) Extras {
		for _, b := range mustLists(st) {
			st.SetBlocklistOn(b.ID, false)
		}
		info := filepath.Join(t.TempDir(), "app_info.inc.php")
		os.WriteFile(info, []byte(`$MAILCOW_GIT_VERSION="2026-11b";`), 0o644)
		return Extras{
			Sync:   true,
			Client: srv.Client(),
			Blocklists: &blocklist.Manager{St: st, FW: fw, Client: srv.Client(), Iface: "wg0", Allow: eng.Allowlist,
				Now: func() int64 { return 1000 }, Log: quiet},
			Watcher: &updates.Watcher{St: st, Checker: &updates.Checker{API: srv.URL, Client: srv.Client()}, InfoPath: info,
				Client: srv.Client(), Now: now, Log: quiet},
		}
	}
}

func mustLists(st *store.Store) []store.Blocklist {
	ls, _ := st.Blocklists()
	return ls
}

func TestBlocklistsAPI(t *testing.T) {
	var pushes []string
	srv := remote(t, &pushes)
	fw := &fakeFW{}
	v := setupX(t, extras(t, srv, fw))
	if w := v.do("POST", "/api/blocklists", `{"name":"mine","url":"ftp://x/y"}`, lan, nil); w.Code != 400 {
		t.Fatalf("ftp got %d", w.Code)
	}
	w := v.do("POST", "/api/blocklists", `{"name":"mine","url":"`+srv.URL+`/list.txt"}`, lan, nil)
	if w.Code != 201 {
		t.Fatalf("add got %d %s", w.Code, w.Body)
	}
	if len(fw.scripts) == 0 || !strings.Contains(fw.scripts[len(fw.scripts)-1], "203.0.113.0/24") {
		t.Fatalf("not applied: %v", fw.scripts)
	}
	var got struct {
		Lists    []store.Blocklist `json:"lists"`
		Firewall blocklist.Status  `json:"firewall"`
	}
	json.Unmarshal(v.do("GET", "/api/blocklists", "", lan, nil).Body.Bytes(), &got)
	if len(got.Lists) != 4 || got.Lists[3].Entries != 1 || got.Firewall.Iface != "wg0" || got.Firewall.Entries != 1 {
		t.Fatalf("got %+v", got)
	}
	id := got.Lists[3].ID
	if w := v.do("PUT", "/api/blocklists", `{"id":`+itoa(id)+`,"on":false}`, lan, nil); w.Code != 200 {
		t.Fatalf("switch got %d %s", w.Code, w.Body)
	}
	if strings.Contains(fw.scripts[len(fw.scripts)-1], "203.0.113.0/24") {
		t.Fatal("switched-off list still applied")
	}
	if w := v.do("DELETE", "/api/blocklists?id="+itoa(got.Lists[0].ID), "", lan, nil); w.Code != 400 {
		t.Fatalf("deleting a built-in list got %d", w.Code)
	}
	if w := v.do("DELETE", "/api/blocklists?id="+itoa(id), "", lan, nil); w.Code != 200 {
		t.Fatalf("delete got %d %s", w.Code, w.Body)
	}
	if w := v.do("POST", "/api/blocklists/refresh", "", lan, nil); w.Code != 200 {
		t.Fatalf("refresh got %d", w.Code)
	}
}

func TestNotifyAPI(t *testing.T) {
	var pushes []string
	srv := remote(t, &pushes)
	v := setupX(t, extras(t, srv, &fakeFW{}))
	if w := v.do("PUT", "/api/notify", `{"discordURL":"https://evil.example/hook"}`, lan, nil); w.Code != 400 {
		t.Fatalf("bad discord got %d", w.Code)
	}
	if w := v.do("PUT", "/api/notify", `{"ntfyURL":"`+srv.URL+`/topic","ntfyToken":"tk_secret"}`, lan, nil); w.Code != 200 {
		t.Fatalf("save got %d %s", w.Code, w.Body)
	}
	body := v.do("GET", "/api/notify", "", lan, nil).Body.String()
	if strings.Contains(body, "tk_secret") || strings.Contains(body, "/topic") || !strings.Contains(body, `"ntfy":true`) {
		t.Fatalf("GET shows %s", body)
	}
	if w := v.do("POST", "/api/notify/test", `{"channel":"ntfy"}`, lan, nil); w.Code != 200 || len(pushes) != 1 {
		t.Fatalf("test got %d %s, pushes %v", w.Code, w.Body, pushes)
	}
	if w := v.do("POST", "/api/notify/test", `{"channel":"discord"}`, lan, nil); w.Code != 400 {
		t.Fatalf("unset discord got %d", w.Code)
	}
	// the token stays when only the URL field is left out
	v.do("PUT", "/api/notify", `{"discordURL":""}`, lan, nil)
	if c := updates.NotifyConfig(v.st); c.NtfyToken != "tk_secret" {
		t.Fatalf("config %+v", c)
	}
	v.do("PUT", "/api/notify", `{"ntfyURL":"","ntfyToken":""}`, lan, nil)
	if c := updates.NotifyConfig(v.st); c != (notify.Config{}) {
		t.Fatalf("not cleared %+v", c)
	}
}

func TestSummaryShowsMailcowStatus(t *testing.T) {
	var pushes []string
	srv := remote(t, &pushes)
	var x Extras
	v := setupX(t, func(st *store.Store, eng *engine.Engine) Extras { x = extras(t, srv, &fakeFW{})(st, eng); return x })
	x.Watcher.Check(context.Background())
	var s struct {
		Mailcow updates.Status `json:"mailcow"`
	}
	json.Unmarshal(v.do("GET", "/api/summary", "", lan, nil).Body.Bytes(), &s)
	if s.Mailcow.Level != "urgent" || s.Mailcow.Installed != "2026-11b" {
		t.Fatalf("got %+v", s.Mailcow)
	}
}

func TestSettingsRemindDays(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/settings", `{"dryRun":true,"r1Bans":2,"r2IPs":3,"r2Days":30,"r3Attempts":10,"r3Minutes":60,"escalate":true,"firstDays":90,"secondDays":365,"remindDays":0}`, lan, nil); w.Code != 400 {
		t.Fatalf("got %d", w.Code)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
