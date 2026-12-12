package updates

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

	"cowguard/notify"
	"cowguard/store"
)

func watcher(t *testing.T, installed string) (*Watcher, *int, *store.Store) {
	t.Helper()
	pushes := 0
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases"):
			w.Write([]byte(`[{"tag_name":"2026-12","published_at":"2026-12-01T10:00:00Z","html_url":"https://x/r"}]`))
		case strings.HasSuffix(r.URL.Path, "/security-advisories"):
			w.Write([]byte(`[{"ghsa_id":"GHSA-x","summary":"RCE","severity":"critical","html_url":"https://x/a","vulnerabilities":[{"patched_versions":">= 2026-12"}]}]`))
		case r.URL.Path == "/topic":
			pushes++
		}
	}))
	t.Cleanup(gh.Close)
	dir := t.TempDir()
	info := filepath.Join(dir, "app_info.inc.php")
	os.WriteFile(info, []byte(`$MAILCOW_GIT_VERSION="`+installed+`";`), 0o644)
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg, _ := json.Marshal(notify.Config{NtfyURL: gh.URL + "/topic"})
	st.Put("notify", string(cfg))
	w := &Watcher{St: st, Checker: &Checker{API: gh.URL, Client: gh.Client()}, InfoPath: info, Client: gh.Client(),
		Now: func() int64 { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return w, &pushes, st
}

func TestWatcherAlertsOnce(t *testing.T) {
	w, pushes, _ := watcher(t, "2026-11b")
	s := w.Check(context.Background())
	if s.Level != "urgent" || s.Installed != "2026-11b" || s.Latest != "2026-12" {
		t.Fatalf("status %+v", s)
	}
	w.Check(context.Background())
	if *pushes != 1 {
		t.Fatalf("pushed %d times", *pushes)
	}
	if got := w.Status(); got.Level != "urgent" {
		t.Fatalf("stored status %+v", got)
	}
}

func TestWatcherQuietWhenUpToDate(t *testing.T) {
	w, pushes, _ := watcher(t, "2026-12")
	if s := w.Check(context.Background()); s.Level != "ok" || *pushes != 0 {
		t.Fatalf("status %+v, %d pushes", s, *pushes)
	}
}

func TestWatcherGitHubDown(t *testing.T) {
	w, _, _ := watcher(t, "2026-11b")
	w.Checker.API = "http://127.0.0.1:1"
	s := w.Check(context.Background())
	if s.Error == "" || s.Installed != "2026-11b" || s.Level != "unknown" {
		t.Fatalf("status %+v", s)
	}
}

// One broken channel must not make the working one repeat the alert.
func TestWatcherBrokenChannelDoesNotRepeat(t *testing.T) {
	w, pushes, st := watcher(t, "2026-11b")
	c := NotifyConfig(st)
	c.DiscordURL = "http://127.0.0.1:1/api/webhooks/1/a"
	b, _ := json.Marshal(c)
	st.Put("notify", string(b))
	w.Check(context.Background())
	w.Check(context.Background())
	if *pushes != 1 {
		t.Fatalf("ntfy got %d pushes", *pushes)
	}
}

// When the advisories can't be read, releases still give reminders.
func TestWatcherAdvisoriesDown(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/releases") {
			w.Write([]byte(`[{"tag_name":"2026-12","published_at":"2026-12-01T10:00:00Z"}]`))
			return
		}
		http.Error(w, "rate limited", 403)
	}))
	defer gh.Close()
	w, _, _ := watcher(t, "2026-11b")
	w.Checker = &Checker{API: gh.URL, Client: gh.Client()}
	s := w.Check(context.Background())
	if s.Level != "reminder" || s.Error == "" {
		t.Fatalf("status %+v", s)
	}
}
