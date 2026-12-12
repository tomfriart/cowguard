package engine

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"cowguard/mailcow"
	"cowguard/store"

	"github.com/alicebob/miniredis/v2"
)

type env struct {
	mr  *miniredis.Miniredis
	st  *store.Store
	e   *Engine
	ctx context.Context
}

func setup(t *testing.T, dry bool) *env {
	t.Helper()
	mr := miniredis.RunT(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := store.DefaultSettings
	s.DryRun = dry
	st.SaveSettings(s)
	e := New(st, mailcow.New(mr.Addr(), ""), slog.New(slog.NewTextHandler(io.Discard, nil)))
	return &env{mr, st, e, context.Background()}
}

func (v *env) log(ts int64, msg string) {
	b, _ := json.Marshal(map[string]any{"time": ts, "priority": "crit", "message": msg})
	v.mr.Lpush("NETFILTER_LOG", string(b))
}

func (v *env) repeatOffender(ip string) {
	v.log(100, ip+" matched rule id 3 (MAILCOWAUTH: Login failed for user a with service smtp from IP "+ip+")")
	v.log(101, "Banning "+ip+"/32 for 720 minutes")
	v.log(90000, "Banning "+ip+"/32 for 1366 minutes")
}

func TestReconcileWritesBans(t *testing.T) {
	v := setup(t, false)
	v.repeatOffender("203.0.113.42")
	if _, err := v.e.Collect(v.ctx); err != nil {
		t.Fatal(err)
	}
	ds, err := v.e.Evaluate(v.ctx)
	if err != nil || len(ds) != 1 || !ds[0].Applied {
		t.Fatalf("decisions %+v %v", ds, err)
	}
	if err := v.e.Reconcile(v.ctx); err != nil {
		t.Fatal(err)
	}
	if v.mr.HGet("F2B_BLACKLIST", "203.0.113.42/32") != "1" {
		t.Fatal("not in denylist")
	}
	b, _ := v.st.BanByNetwork("203.0.113.42/32")
	if b == nil || b.Source != "rule" || b.Rule != "R1" || !b.Active {
		t.Fatalf("ban %+v", b)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	v := setup(t, true)
	v.repeatOffender("203.0.113.42")
	v.e.Collect(v.ctx)
	ds, _ := v.e.Evaluate(v.ctx)
	if len(ds) != 1 || ds[0].Applied {
		t.Fatalf("decisions %+v", ds)
	}
	v.e.Evaluate(v.ctx)
	if all, _ := v.st.Decisions(10); len(all) != 1 {
		t.Fatalf("decision repeated: %d", len(all))
	}
	v.e.Reconcile(v.ctx)
	if v.mr.Exists("F2B_BLACKLIST") {
		t.Fatal("dry run wrote to redis")
	}
	if act, _ := v.st.ActiveBans(); len(act) != 0 {
		t.Fatalf("dry run stored bans %v", act)
	}
}

func TestManualDeleteComesBack(t *testing.T) {
	v := setup(t, false)
	v.st.PutBan(&store.Ban{Network: "203.0.113.7/32", Source: "manual", Created: 1, Active: true})
	v.e.Reconcile(v.ctx)
	v.mr.HDel("F2B_BLACKLIST", "203.0.113.7/32")
	v.e.Reconcile(v.ctx)
	if v.mr.HGet("F2B_BLACKLIST", "203.0.113.7/32") != "1" {
		t.Fatal("not restored")
	}
}

func TestImportMailcowEntries(t *testing.T) {
	v := setup(t, true)
	v.mr.HSet("F2B_BLACKLIST", "198.18.10.0/24", "1")
	v.mr.HSet("F2B_BLACKLIST", "203.0.113.91", "1")
	v.mr.HSet("F2B_PERM_BANS", "198.18.10.0/24", "1785106954")
	v.e.Reconcile(v.ctx)
	b, _ := v.st.BanByNetwork("198.18.10.0/24")
	if b == nil || b.Source != "mailcow" || b.Reason != "added in mailcow" || !b.Active || b.Created != 1785106954 {
		t.Fatalf("ban %+v", b)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.91/32"); b == nil {
		t.Fatal("bare IP not imported as /32")
	}
	v.st.Unban("198.18.10.0/24", 5)
	v.st.Unban("203.0.113.91/32", 5)
	v.e.Reconcile(v.ctx)
	if v.mr.Exists("F2B_BLACKLIST") {
		t.Fatalf("not removed: %v", v.mr.Keys())
	}
	v.e.Reconcile(v.ctx)
	if b, _ := v.st.BanByNetwork("198.18.10.0/24"); b.Active {
		t.Fatal("re-imported")
	}
}

func TestExpiry(t *testing.T) {
	v := setup(t, false)
	past := int64(10)
	v.st.PutBan(&store.Ban{Network: "203.0.113.7/32", Source: "manual", Created: 1, Active: true})
	v.e.Reconcile(v.ctx)
	b, _ := v.st.BanByNetwork("203.0.113.7/32")
	b.Expires = &past
	v.st.PutBan(b)
	v.e.Reconcile(v.ctx)
	if v.mr.Exists("F2B_BLACKLIST") {
		t.Fatal("expired ban still in redis")
	}
	if b, _ := v.st.BanByNetwork("203.0.113.7/32"); b.Active {
		t.Fatal("expired ban still active")
	}
}

func TestCollectNoDuplicates(t *testing.T) {
	v := setup(t, true)
	v.repeatOffender("203.0.113.42")
	n, err := v.e.Collect(v.ctx)
	if err != nil || n != 3 {
		t.Fatalf("first %d %v", n, err)
	}
	if n, _ := v.e.Collect(v.ctx); n != 0 {
		t.Fatalf("second %d", n)
	}
}

func TestAllowlistMirrored(t *testing.T) {
	v := setup(t, true)
	v.mr.HSet("F2B_WHITELIST", "8.8.8.8", "1") // added in mailcow, not ours
	v.st.SetAllow("9.9.9.0/24", "", true)
	v.e.Reconcile(v.ctx)
	if v.mr.HGet("F2B_WHITELIST", "9.9.9.0/24") != "1" {
		t.Fatal("not mirrored")
	}
	v.st.SetAllow("9.9.9.0/24", "", false)
	v.e.Reconcile(v.ctx)
	if v.mr.HGet("F2B_WHITELIST", "9.9.9.0/24") != "" || v.mr.HGet("F2B_WHITELIST", "8.8.8.8") != "1" {
		t.Fatalf("whitelist %v", v.mr.Keys())
	}
	if e, _ := v.st.AllowEntries(); len(e) != 0 {
		t.Fatalf("row kept %v", e)
	}
}

func TestRedisDownDoesNotPanic(t *testing.T) {
	v := setup(t, false)
	v.mr.Close()
	if _, err := v.e.Collect(v.ctx); err == nil {
		t.Fatal("want error")
	}
	if err := v.e.Reconcile(v.ctx); err == nil {
		t.Fatal("want error")
	}
}

func TestMailcowAllowlistRespected(t *testing.T) {
	v := setup(t, false)
	v.mr.HSet("F2B_WHITELIST", "203.0.113.42", "1")
	v.repeatOffender("203.0.113.42")
	v.e.Collect(v.ctx)
	if ds, err := v.e.Evaluate(v.ctx); err != nil || len(ds) != 0 {
		t.Fatalf("banned an address on mailcow's allowlist: %+v %v", ds, err)
	}
}

func TestReaddInMailcowAfterUnban(t *testing.T) {
	v := setup(t, false)
	v.st.PutBan(&store.Ban{Network: "203.0.113.7/32", Source: "manual", Created: 1, Active: true})
	v.e.Reconcile(v.ctx)
	v.st.Unban("203.0.113.7/32", 5)
	v.e.Reconcile(v.ctx)
	v.mr.HSet("F2B_BLACKLIST", "203.0.113.7/32", "1") // owner adds it again in mailcow
	v.e.Reconcile(v.ctx)
	v.e.Reconcile(v.ctx)
	if v.mr.HGet("F2B_BLACKLIST", "203.0.113.7/32") != "1" {
		t.Fatal("re-added entry was removed")
	}
	if b, _ := v.st.BanByNetwork("203.0.113.7/32"); !b.Active || b.Source != "mailcow" {
		t.Fatalf("ban %+v", b)
	}
}

func TestDeletedInMailcowIsUnbanned(t *testing.T) {
	v := setup(t, false)
	v.mr.HSet("F2B_BLACKLIST", "198.18.10.0/24", "1")
	v.e.Reconcile(v.ctx)
	v.mr.HDel("F2B_BLACKLIST", "198.18.10.0/24")
	v.e.Reconcile(v.ctx)
	if k, _ := v.mr.HKeys("F2B_BLACKLIST"); len(k) != 0 {
		t.Fatalf("mailcow entry deleted in mailcow came back: %v", k)
	}
	if b, _ := v.st.BanByNetwork("198.18.10.0/24"); b.Active || b.Unbanned == nil {
		t.Fatalf("ban %+v", b)
	}
}
