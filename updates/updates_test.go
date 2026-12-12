package updates

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const day = 86400
const now = int64(1_800_000_000)

func TestInstalled(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app_info.inc.php")
	os.WriteFile(p, []byte("<?php\n  $MAILCOW_GIT_VERSION=\"2026-11b\";\n  $MAILCOW_LAST_GIT_VERSION=\"\";\n"), 0o644)
	if v, err := Installed(p); err != nil || v != "2026-11b" {
		t.Fatalf("got %q %v", v, err)
	}
	if _, err := Installed(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("want error")
	}
}

func TestUpToDate(t *testing.T) {
	rel := []Release{{Tag: "2026-11b", Published: now - 20*day}, {Tag: "2026-11a", Published: now - 21*day}}
	adv := []Advisory{{ID: "GHSA-1", Severity: "critical", Fixed: "2026-11"}}
	s := Assess("2026-11b", rel, adv, now, 14)
	if s.Level != "ok" || s.Latest != "2026-11b" || len(s.Behind) != 0 || len(s.Advisories) != 0 {
		t.Fatalf("got %+v", s)
	}
}

func TestReminderAfterDays(t *testing.T) {
	rel := []Release{{Tag: "2026-12", Published: now - 5*day}, {Tag: "2026-11b", Published: now - 30*day}}
	if s := Assess("2026-11b", rel, nil, now, 14); s.Level != "ok" || len(s.Behind) != 1 {
		t.Fatalf("too early: %+v", s)
	}
	rel[0].Published = now - 20*day
	s := Assess("2026-11b", rel, nil, now, 14)
	if s.Level != "reminder" || s.Key != "reminder:2026-12" || !strings.Contains(s.Message, "2026-12") {
		t.Fatalf("got %+v", s)
	}
}

func TestSecurityLevels(t *testing.T) {
	rel := []Release{{Tag: "2026-12", Published: now - day}}
	s := Assess("2026-11b", rel, []Advisory{{ID: "GHSA-a", Severity: "medium", Fixed: "2026-12"}}, now, 14)
	if s.Level != "security" || len(s.Advisories) != 1 {
		t.Fatalf("medium: %+v", s)
	}
	s = Assess("2026-11b", rel, []Advisory{{ID: "GHSA-a", Severity: "medium", Fixed: "2026-12"}, {ID: "GHSA-b", Severity: "critical", Fixed: "2026-12", Summary: "XSS in admin"}}, now, 14)
	if s.Level != "urgent" || s.Key != "urgent:GHSA-a,GHSA-b" || !strings.Contains(s.Message, "critical") || !strings.Contains(s.Message, "2026-12") {
		t.Fatalf("critical: %+v", s)
	}
	// release notes that mention a security fix count as a security release
	rel[0].Security = true
	if s := Assess("2026-11b", rel, nil, now, 14); s.Level != "security" {
		t.Fatalf("notes: %+v", s)
	}
}

func TestUnknownInstalled(t *testing.T) {
	if s := Assess("", []Release{{Tag: "2026-12", Published: now - 90*day}}, nil, now, 14); s.Level != "unknown" {
		t.Fatalf("got %+v", s)
	}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases"):
			w.Write([]byte(`[{"tag_name":"2026-12","published_at":"2026-12-01T10:00:00Z","html_url":"https://x/r","body":"Fixes CVE-2026-1234","draft":false,"prerelease":false},
			  {"tag_name":"2027-01-rc","published_at":"2026-12-10T10:00:00Z","prerelease":true},
			  {"tag_name":"2026-11b","published_at":"2026-11-19T16:47:32Z","body":"Bugfixes"}]`))
		case strings.HasSuffix(r.URL.Path, "/security-advisories"):
			w.Write([]byte(`[{"ghsa_id":"GHSA-x","cve_id":"CVE-2026-1234","summary":"RCE","severity":"critical","html_url":"https://x/a","published_at":"2026-12-01T10:00:00Z",
			  "vulnerabilities":[{"patched_versions":">= 2026-12","vulnerable_version_range":"< 2026-12"}]}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Checker{API: srv.URL, Client: srv.Client()}
	rel, adv, err := c.Fetch(context.Background())
	if err != nil || len(rel) != 2 || rel[0].Tag != "2026-12" || !rel[0].Security || rel[1].Security {
		t.Fatalf("releases %+v %v", rel, err)
	}
	if len(adv) != 1 || adv[0].Fixed != "2026-12" || adv[0].CVE != "CVE-2026-1234" || adv[0].Severity != "critical" {
		t.Fatalf("advisories %+v", adv)
	}
}
