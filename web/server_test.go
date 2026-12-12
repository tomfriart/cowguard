package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"cowguard/engine"
	"cowguard/mailcow"
	"cowguard/rules"
	"cowguard/store"

	"github.com/alicebob/miniredis/v2"
)

type env struct {
	h   http.Handler
	st  *store.Store
	mr  *miniredis.Miniredis
	eng *engine.Engine
}

func setup(t *testing.T) *env { return setupX(t, nil) }

// setupX builds the server; extras, when given, receives the store and engine to add parts.
func setupX(t *testing.T, extras func(*store.Store, *engine.Engine) Extras) *env {
	t.Helper()
	mr := miniredis.RunT(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mc := mailcow.New(mr.Addr(), "")
	eng := engine.New(st, mc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	x := Extras{}
	if extras != nil {
		x = extras(st, eng)
	}
	return &env{NewServer(Info{Version: "1.2.3", MailHost: "mail.example.com"}, x, st, eng, mc, nil, []netip.Prefix{netip.MustParsePrefix("10.20.30.0/24"), netip.MustParsePrefix("10.40.50.0/24")}, []string{"10.20.30.11:41024"}), st, mr, eng}
}

func (v *env) do(method, path, body, from string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://10.20.30.11:41024"+path, strings.NewReader(body))
	r.RemoteAddr = from
	if method != "GET" {
		r.Header.Set("Origin", "http://10.20.30.11:41024")
	}
	for k, val := range hdr {
		if k == "Host" {
			r.Host = val
			continue
		}
		if val == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, val)
		}
	}
	w := httptest.NewRecorder()
	v.h.ServeHTTP(w, r)
	return w
}

const lan = "10.20.30.20:5555"

func TestForbiddenOutsideSubnet(t *testing.T) {
	v := setup(t)
	if w := v.do("GET", "/api/summary", "", "10.70.0.5:1234", nil); w.Code != 403 {
		t.Fatalf("outside got %d", w.Code)
	}
	if w := v.do("GET", "/api/summary", "", lan, nil); w.Code != 200 {
		t.Fatalf("inside got %d %s", w.Code, w.Body)
	}
	if w := v.do("GET", "/", "", "172.31.99.1:1", map[string]string{"X-Forwarded-For": "10.20.30.20"}); w.Code != 403 {
		t.Fatalf("xff got %d", w.Code)
	}
	if w := v.do("GET", "/", "", lan, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "cowguard") {
		t.Fatalf("page got %d", w.Code)
	}
}

func TestCSRFGuard(t *testing.T) {
	v := setup(t)
	body := `{"network":"203.0.113.7"}`
	if w := v.do("POST", "/api/bans", body, lan, map[string]string{"Origin": ""}); w.Code != 403 {
		t.Fatalf("no origin got %d", w.Code)
	}
	if w := v.do("POST", "/api/bans", body, lan, map[string]string{"Origin": "http://evil.example"}); w.Code != 403 {
		t.Fatalf("other origin got %d", w.Code)
	}
	if w := v.do("POST", "/api/bans", body, lan, nil); w.Code != 201 {
		t.Fatalf("same origin got %d %s", w.Code, w.Body)
	}
}

func errMsg(w *httptest.ResponseRecorder) string {
	var m map[string]string
	json.Unmarshal(w.Body.Bytes(), &m)
	return m["error"]
}

func TestAddBanValidation(t *testing.T) {
	v := setup(t)
	rules.SetProtected([]string{"198.18.200.1"})
	t.Cleanup(func() { rules.SetProtected(nil) })
	v.st.SetAllow("198.51.100.0/24", "", true)
	for _, bad := range []string{"1.2.3.4/33", "mail.example.com", "", "10.20.30.50", "198.18.200.1", "198.51.100.9"} {
		w := v.do("POST", "/api/bans", `{"network":"`+bad+`"}`, lan, nil)
		if w.Code != 400 || errMsg(w) == "" {
			t.Errorf("%q got %d %s", bad, w.Code, w.Body)
		}
	}
	w := v.do("POST", "/api/bans", `{"network":"203.0.113.7","note":"spam"}`, lan, nil)
	if w.Code != 201 {
		t.Fatalf("good got %d %s", w.Code, w.Body)
	}
	b, _ := v.st.BanByNetwork("203.0.113.7/32")
	if b == nil || b.Source != "manual" || !b.Active || b.Note != "spam" {
		t.Fatalf("ban %+v", b)
	}
	if v.mr.HGet("F2B_BLACKLIST", "203.0.113.7/32") != "1" {
		t.Fatal("not written to mailcow")
	}
	if w := v.do("POST", "/api/bans", `{"network":"203.0.113.7"}`, lan, nil); w.Code != 409 {
		t.Fatalf("duplicate got %d", w.Code)
	}
}

func TestEditBan(t *testing.T) {
	v := setup(t)
	v.do("POST", "/api/bans", `{"network":"203.0.113.7"}`, lan, nil)
	w := v.do("PUT", "/api/bans", `{"network":"203.0.113.7/32","expires":1900000000,"note":"later"}`, lan, nil)
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	b, _ := v.st.BanByNetwork("203.0.113.7/32")
	if b.Expires == nil || *b.Expires != 1900000000 || b.Note != "later" {
		t.Fatalf("ban %+v", b)
	}
	if w := v.do("PUT", "/api/bans", `{"network":"9.9.9.9/32"}`, lan, nil); w.Code != 404 {
		t.Fatalf("missing got %d", w.Code)
	}
}

func TestWiden(t *testing.T) {
	v := setup(t)
	v.do("POST", "/api/bans", `{"network":"203.0.113.7"}`, lan, nil)
	w := v.do("PUT", "/api/bans", `{"network":"203.0.113.7/32","widen":true}`, lan, nil)
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	act, _ := v.st.ActiveBans()
	if len(act) != 1 || act[0].Network != "203.0.113.0/24" {
		t.Fatalf("active %+v", act)
	}
	if v.mr.HGet("F2B_BLACKLIST", "203.0.113.0/24") != "1" || v.mr.HGet("F2B_BLACKLIST", "203.0.113.7/32") != "" {
		t.Fatal("redis not updated")
	}
}

func TestUnban(t *testing.T) {
	v := setup(t)
	v.do("POST", "/api/bans", `{"network":"203.0.113.7"}`, lan, nil)
	if w := v.do("DELETE", "/api/bans?network=203.0.113.7/32", "", lan, nil); w.Code != 200 {
		t.Fatalf("got %d", w.Code)
	}
	if v.mr.Exists("F2B_BLACKLIST") {
		t.Fatal("still in mailcow")
	}
	if w := v.do("DELETE", "/api/bans?network=9.9.9.9/32", "", lan, nil); w.Code != 404 {
		t.Fatalf("missing got %d", w.Code)
	}
}

func TestDeleteTempBan(t *testing.T) {
	v := setup(t)
	v.mr.HSet("F2B_ACTIVE_BANS", "203.0.113.149/32", "1900000000")
	if w := v.do("DELETE", "/api/bans?network=203.0.113.149/32", "", lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if v.mr.HGet("F2B_QUEUE_UNBAN", "203.0.113.149/32") != "1" {
		t.Fatal("not queued")
	}
}

func TestBansListIncludesTemp(t *testing.T) {
	v := setup(t)
	v.mr.HSet("F2B_ACTIVE_BANS", "203.0.113.149/32", "1900000000")
	v.do("POST", "/api/bans", `{"network":"203.0.113.7"}`, lan, nil)
	w := v.do("GET", "/api/bans", "", lan, nil)
	var rows []map[string]any
	json.Unmarshal(w.Body.Bytes(), &rows)
	kinds := map[string]string{}
	for _, r := range rows {
		kinds[r["network"].(string)] = r["kind"].(string)
	}
	if kinds["203.0.113.149/32"] != "temporary" || kinds["203.0.113.7/32"] != "permanent" {
		t.Fatalf("rows %v", w.Body)
	}
}

func TestAllowUnbansOverlap(t *testing.T) {
	v := setup(t)
	v.do("POST", "/api/bans", `{"network":"203.0.113.7"}`, lan, nil)
	if w := v.do("POST", "/api/allow", `{"network":"203.0.113.0/24","note":"partner"}`, lan, nil); w.Code != 201 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if act, _ := v.st.ActiveBans(); len(act) != 0 {
		t.Fatalf("still banned %+v", act)
	}
	if v.mr.HGet("F2B_WHITELIST", "203.0.113.0/24") != "1" {
		t.Fatal("not mirrored")
	}
}

func TestSettingsValidation(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/settings", `{"dryRun":false,"r1Bans":-1,"r2IPs":3,"r2Days":30,"r3Attempts":10,"r3Minutes":60}`, lan, nil); w.Code != 400 {
		t.Fatalf("negative got %d", w.Code)
	}
	if w := v.do("PUT", "/api/settings", `{"dryRun":false,"r1Bans":3,"r2IPs":3,"r2Days":30,"r3Attempts":10,"r3Minutes":60}`, lan, nil); w.Code != 200 {
		t.Fatalf("good got %d %s", w.Code, w.Body)
	}
	if s, _ := v.st.Settings(); s.DryRun || s.R1Bans != 3 {
		t.Fatalf("settings %+v", s)
	}
}

func TestStatsEmpty(t *testing.T) {
	v := setup(t)
	for _, p := range []string{"/api/stats?days=90", "/api/activity?limit=10", "/api/allow", "/api/settings", "/api/bans/detail?network=1.2.3.4"} {
		if w := v.do("GET", p, "", lan, nil); w.Code != 200 {
			t.Errorf("%s got %d %s", p, w.Code, w.Body)
		}
	}
}

func TestSummaryNewBansIgnoresImports(t *testing.T) {
	v := setup(t)
	v.mr.HSet("F2B_BLACKLIST", "198.18.10.0/24", "1")
	v.st.PutBan(&store.Ban{Network: "198.18.10.0/24", Source: "mailcow", Created: now(), Active: true})
	v.do("POST", "/api/bans", `{"network":"203.0.113.7"}`, lan, nil)
	var s map[string]any
	json.Unmarshal(v.do("GET", "/api/summary", "", lan, nil).Body.Bytes(), &s)
	if s["newBans24h"] != 1.0 || s["permanent"] != 2.0 {
		t.Fatalf("summary %v", s)
	}
}

func TestRefusesMailcowAllowlisted(t *testing.T) {
	v := setup(t)
	v.mr.HSet("F2B_WHITELIST", "198.18.0.0/24", "1")
	if w := v.do("POST", "/api/bans", `{"network":"198.18.0.9"}`, lan, nil); w.Code != 400 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
}

func TestUnknownHostRefused(t *testing.T) {
	v := setup(t)
	if w := v.do("GET", "/api/summary", "", lan, map[string]string{"Host": "evil.example:41024"}); w.Code != 403 {
		t.Fatalf("rebinding host got %d", w.Code)
	}
}

func TestWidenMailcowEntryStays(t *testing.T) {
	v := setup(t)
	v.mr.HSet("F2B_BLACKLIST", "203.0.113.7/32", "1")
	v.do("GET", "/api/bans", "", lan, nil)
	v.st.PutBan(&store.Ban{Network: "203.0.113.7/32", Source: "mailcow", Reason: "added in mailcow", Created: 1, Active: true})
	if w := v.do("PUT", "/api/bans", `{"network":"203.0.113.7/32","widen":true}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if v.mr.HGet("F2B_BLACKLIST", "203.0.113.0/24") != "1" {
		t.Fatal("widened mailcow entry was dropped")
	}
}

func TestPendingIgnoresCoveredDecisions(t *testing.T) {
	v := setup(t)
	logLine := func(ts int64, msg string) {
		b, _ := json.Marshal(map[string]any{"time": ts, "message": msg})
		v.mr.Lpush("NETFILTER_LOG", string(b))
	}
	for _, ip := range []string{"192.0.2.83", "198.51.100.7"} {
		logLine(100, "Banning "+ip+"/32 for 720 minutes")
		logLine(200, "Banning "+ip+"/32 for 1366 minutes")
	}
	v.mr.HSet("F2B_BLACKLIST", "192.0.2.0/24", "1")
	v.st.AddDecision(store.Decision{Time: 1, Network: "192.0.2.83/32", Rule: "R1", Reason: "old"}) // stale row from an earlier run
	eng := v.eng
	eng.Collect(context.Background())
	eng.Reconcile(context.Background())
	eng.Evaluate(context.Background())
	var s map[string]any
	json.Unmarshal(v.do("GET", "/api/summary", "", lan, nil).Body.Bytes(), &s)
	if s["pending"] != 1.0 {
		t.Fatalf("pending %v", s["pending"])
	}
	var p []store.Decision
	json.Unmarshal(v.do("GET", "/api/pending", "", lan, nil).Body.Bytes(), &p)
	if len(p) != 1 || p[0].Network != "198.51.100.7/32" {
		t.Fatalf("pending list %+v", p)
	}
}

func TestSecondAllowedNetwork(t *testing.T) {
	v := setup(t)
	if w := v.do("GET", "/api/summary", "", "10.40.50.248:4000", nil); w.Code != 200 {
		t.Fatalf("10.40.50.x got %d", w.Code)
	}
	if w := v.do("GET", "/api/summary", "", "10.70.0.5:4000", nil); w.Code != 403 {
		t.Fatalf("10.70.0.x got %d", w.Code)
	}
}

func TestEnforceAppliesImmediately(t *testing.T) {
	v := setup(t)
	for _, ts := range []int64{100, 200} {
		b, _ := json.Marshal(map[string]any{"time": ts, "message": "Banning 198.51.100.7/32 for 720 minutes"})
		v.mr.Lpush("NETFILTER_LOG", string(b))
	}
	v.eng.Collect(context.Background())
	w := v.do("PUT", "/api/settings", `{"dryRun":false,"r1Bans":2,"r2IPs":3,"r2Days":30,"r3Attempts":10,"r3Minutes":60}`, lan, nil)
	var res map[string]any
	json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 200 || res["banned"] != 1.0 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if v.mr.HGet("F2B_BLACKLIST", "198.51.100.7/32") != "1" {
		t.Fatal("not in mailcow right away")
	}
	var s map[string]any
	json.Unmarshal(v.do("GET", "/api/summary", "", lan, nil).Body.Bytes(), &s)
	if s["lastCheck"] == nil || s["lastCheck"].(float64) == 0 || s["lastNewBans"] != 1.0 {
		t.Fatalf("summary %v", s)
	}
}

func TestIPLiteralHostAllowed(t *testing.T) {
	v := setup(t)
	for _, h := range []string{"10.20.30.11", "10.20.30.11:41024", "[fd00::1]:41024"} {
		if w := v.do("GET", "/api/summary", "", lan, map[string]string{"Host": h}); w.Code != 200 {
			t.Errorf("%s got %d", h, w.Code)
		}
	}
}

func TestSummaryInfo(t *testing.T) {
	v := setup(t)
	var s map[string]any
	json.Unmarshal(v.do("GET", "/api/summary", "", lan, nil).Body.Bytes(), &s)
	if s["version"] != "1.2.3" || s["mailHost"] != "mail.example.com" {
		t.Fatalf("summary %v", s)
	}
}

func TestIconServed(t *testing.T) {
	v := setup(t)
	for path, typ := range map[string]string{"/icon.svg": "image/svg+xml", "/icon-32.png": "image/png", "/apple-touch-icon.png": "image/png"} {
		w := v.do("GET", path, "", lan, nil)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), typ) {
			t.Errorf("%s got %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	page := v.do("GET", "/", "", lan, nil).Body.String()
	for _, want := range []string{`rel="icon" href="icon.svg"`, `src="icon.svg"`, `rel="apple-touch-icon"`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
}

// Widening into a network that is already banned must not replace that ban.
func TestWidenKeepsExistingRangeBan(t *testing.T) {
	v := setup(t)
	v.st.PutBan(&store.Ban{Network: "203.0.113.0/24", Source: "rule", Rule: "R2", Reason: "3 banned addresses", Created: now(), Active: true, Strikes: 3})
	exp := now() + 7*86400
	v.st.PutBan(&store.Ban{Network: "203.0.113.7/32", Source: "manual", Reason: "manual", Created: 1, Expires: &exp, Active: true})
	w := v.do("PUT", "/api/bans", fmt.Sprintf(`{"network":"203.0.113.7/32","widen":true,"expires":%d}`, exp), lan, nil)
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	b, _ := v.st.BanByNetwork("203.0.113.0/24")
	if !b.Active || b.Expires != nil || b.Source != "rule" || b.Reason != "3 banned addresses" {
		t.Fatalf("range ban changed: %+v", b)
	}
	if n, _ := v.st.BanByNetwork("203.0.113.7/32"); n.Active {
		t.Fatal("narrow ban still active")
	}
}

// Networks mailcow holds that are wider than cowguard accepts can still be shown and unbanned.
func TestUnbanWideMailcowEntry(t *testing.T) {
	v := setup(t)
	v.mr.HSet("F2B_BLACKLIST", "45.0.0.0/8", "1")
	v.eng.Reconcile(context.Background())
	if w := v.do("GET", "/api/bans/detail?network=45.0.0.0/8", "", lan, nil); w.Code != 200 {
		t.Fatalf("detail %d %s", w.Code, w.Body)
	}
	if w := v.do("DELETE", "/api/bans?network=45.0.0.0/8", "", lan, nil); w.Code != 200 {
		t.Fatalf("unban %d %s", w.Code, w.Body)
	}
	if k, _ := v.mr.HKeys("F2B_BLACKLIST"); len(k) != 0 {
		t.Fatalf("still in denylist %v", k)
	}
}

func TestSettingsRefuseR2One(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/settings", `{"dryRun":false,"r1Bans":2,"r2IPs":1,"r2Days":30,"r3Attempts":10,"r3Minutes":60}`, lan, nil); w.Code != 400 {
		t.Fatalf("got %d", w.Code)
	}
}

// An unban by the owner was a mistake, not a served ban: the steps start over.
func TestUnbanResetsSteps(t *testing.T) {
	v := setup(t)
	v.st.PutBan(&store.Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "R1", Created: 1, Active: true, Strikes: 2})
	if w := v.do("DELETE", "/api/bans?network=203.0.113.42/32", "", lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Strikes != 0 {
		t.Fatalf("ban %+v", b)
	}
}

func TestBanLengthSettings(t *testing.T) {
	v := setup(t)
	created := now()
	v.st.PutBan(&store.Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "R1", Created: created, Active: true, Strikes: 1})
	body := `{"dryRun":true,"r1Bans":2,"r2IPs":3,"r2Days":30,"r3Attempts":10,"r3Minutes":60,"escalate":true,"firstDays":30,"secondDays":180}`
	if w := v.do("PUT", "/api/settings", body, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Expires == nil || *b.Expires != created+30*86400 {
		t.Fatalf("end date not moved: %+v", b)
	}
	off := strings.Replace(body, `"escalate":true`, `"escalate":false`, 1)
	if w := v.do("PUT", "/api/settings", off, lan, nil); w.Code != 200 {
		t.Fatalf("off got %d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Expires != nil {
		t.Fatalf("still ends: %+v", b)
	}
	for _, bad := range []string{`"firstDays":0`, `"secondDays":10`, `"secondDays":4000`} {
		key := strings.SplitN(bad, ":", 2)[0]
		b := body
		for _, kv := range []string{`"firstDays":30`, `"secondDays":180`} {
			if strings.HasPrefix(kv, key) {
				b = strings.Replace(b, kv, bad, 1)
			}
		}
		if w := v.do("PUT", "/api/settings", b, lan, nil); w.Code != 400 {
			t.Fatalf("%s got %d", bad, w.Code)
		}
	}
}

// An end date the owner set by hand stays when the ban lengths change.
func TestBanLengthsKeepHandSetEndDates(t *testing.T) {
	v := setup(t)
	exp := now() + 10*86400
	v.st.PutBan(&store.Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "R1", Created: now(), Started: now(), Expires: &exp, Active: true, Strikes: 1})
	if w := v.do("PUT", "/api/bans", `{"network":"203.0.113.42/32","expires":null}`, lan, nil); w.Code != 200 {
		t.Fatalf("edit got %d %s", w.Code, w.Body)
	}
	v.do("PUT", "/api/settings", `{"firstDays":30}`, lan, nil)
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Expires != nil {
		t.Fatalf("hand-set 'for good' overwritten: %+v", b)
	}
}
