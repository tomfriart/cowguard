package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"cowguard/nflog"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func att(ts int64, ip string) nflog.Event {
	return nflog.Event{Time: ts, Kind: nflog.Attempt, IP: ip, Rule: 3, Message: ip + " matched rule id 3 (x)"}
}

func TestAddEventsIdempotent(t *testing.T) {
	s := open(t)
	evs := []nflog.Event{att(1, "1.1.1.1"), att(2, "1.1.1.1"), att(2, "2.2.2.2")}
	n, err := s.AddEvents(evs)
	if err != nil || n != 3 {
		t.Fatalf("first add %d %v", n, err)
	}
	n, err = s.AddEvents(append(evs, att(3, "3.3.3.3")))
	if err != nil || n != 1 {
		t.Fatalf("second add %d %v", n, err)
	}
	all, _ := s.Events(EventQuery{Limit: 100})
	if len(all) != 4 {
		t.Fatalf("total %d", len(all))
	}
}

func TestBanRoundTrip(t *testing.T) {
	s := open(t)
	b := &Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "R1", Reason: "r", Created: 10, Active: true}
	if err := s.PutBan(b); err != nil {
		t.Fatal(err)
	}
	act, _ := s.ActiveBans()
	if len(act) != 1 || act[0].Network != "203.0.113.42/32" || act[0].ID == 0 {
		t.Fatalf("active %+v", act)
	}
	if err := s.Unban("203.0.113.42/32", 20); err != nil {
		t.Fatal(err)
	}
	act, _ = s.ActiveBans()
	got, _ := s.BanByNetwork("203.0.113.42/32")
	if len(act) != 0 || got == nil || got.Active || got.Unbanned == nil || *got.Unbanned != 20 {
		t.Fatalf("after unban %+v %+v", act, got)
	}
}

func TestSettingsDefaults(t *testing.T) {
	st, err := open(t).Settings()
	want := Settings{DryRun: true, R1Bans: 2, R2IPs: 3, R2Days: 30, R3Attempts: 10, R3Minutes: 60, Escalate: true, FirstDays: 90, SecondDays: 365, RemindDays: 14}
	if err != nil || st != want {
		t.Fatalf("got %+v %v", st, err)
	}
}

func TestSettingsSave(t *testing.T) {
	s := open(t)
	want := Settings{DryRun: false, R1Bans: 3, R2IPs: 4, R2Days: 10, R3Attempts: 20, R3Minutes: 30}
	if err := s.SaveSettings(want); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Settings(); got != want {
		t.Fatalf("got %+v", got)
	}
}

func TestEventsByNetwork(t *testing.T) {
	s := open(t)
	s.AddEvents([]nflog.Event{att(1, "192.0.2.83"), att(2, "192.0.2.72"), att(3, "9.9.9.9"),
		{Time: 4, Kind: nflog.Ban, IP: "192.0.2.83/32", Message: "Banning 192.0.2.83/32 for 1 minutes"}})
	got, err := s.Events(EventQuery{Network: "192.0.2.0/24", Limit: 10})
	if err != nil || len(got) != 3 {
		t.Fatalf("got %d %v", len(got), err)
	}
	got, _ = s.Events(EventQuery{Network: "192.0.2.83/32", Kind: nflog.Attempt, Limit: 10})
	if len(got) != 1 {
		t.Fatalf("kind filter %d", len(got))
	}
}

func TestAllowlist(t *testing.T) {
	s := open(t)
	s.SetAllow("1.2.3.0/24", "office", true)
	s.SetAllow("5.6.7.8/32", "", true)
	s.SetAllow("5.6.7.8/32", "", false)
	got, _ := s.Allowlist()
	if len(got) != 1 || got[0] != "1.2.3.0/24" {
		t.Fatalf("got %v", got)
	}
}

func TestDecisions(t *testing.T) {
	s := open(t)
	s.AddDecision(Decision{Time: 5, Network: "1.1.1.1/32", Rule: "R1", Reason: "x", EvidenceIDs: []int64{1, 2}})
	d, err := s.Decisions(10)
	if err != nil || len(d) != 1 || len(d[0].EvidenceIDs) != 2 {
		t.Fatalf("got %+v %v", d, err)
	}
}

func TestHasDecision(t *testing.T) {
	s := open(t)
	s.AddDecision(Decision{Time: 5, Network: "1.1.1.1/32", Rule: "R1", Reason: "x"})
	if ok, _ := s.HasDecision("1.1.1.1/32", "x", false); !ok {
		t.Fatal("dry decision not found")
	}
	if ok, _ := s.HasDecision("1.1.1.1/32", "x", true); ok {
		t.Fatal("applied found")
	}
	if ok, _ := s.HasDecision("1.1.1.1/32", "other reason", false); ok {
		t.Fatal("applied found")
	}
}

// Identical lines within one second are separate events when their Seq differs.
func TestAddEventsKeepsRepeats(t *testing.T) {
	s := open(t)
	a, b := att(5, "1.1.1.1"), att(5, "1.1.1.1")
	b.Seq = 1
	if n, err := s.AddEvents([]nflog.Event{a, b}); err != nil || n != 2 {
		t.Fatalf("got %d %v", n, err)
	}
	if n, _ := s.AddEvents([]nflog.Event{a, b}); n != 0 {
		t.Fatalf("again %d", n)
	}
}

// A database from 1.0 (events unique on time and message) is upgraded in place.
func TestMigratesOldEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE events(id INTEGER PRIMARY KEY, time INTEGER, kind TEXT, ip TEXT, addr TEXT, ipnum INTEGER,
  rule INTEGER, service TEXT, user TEXT, raw TEXT, message TEXT, minutes INTEGER, UNIQUE(time, message));
  CREATE INDEX events_time ON events(time);
  INSERT INTO events(id,time,kind,ip,addr,ipnum,rule,service,user,raw,message,minutes) VALUES(7,5,'attempt','1.1.1.1','1.1.1.1',16843009,3,'','','','1.1.1.1 matched rule id 3 (x)',0);`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, b := att(5, "1.1.1.1"), att(5, "1.1.1.1")
	b.Seq = 1
	if n, err := s.AddEvents([]nflog.Event{a, b}); err != nil || n != 1 {
		t.Fatalf("got %d %v", n, err)
	}
	if all, err := s.Events(EventQuery{}); err != nil || len(all) != 2 || all[1].ID != 7 {
		t.Fatalf("events %+v", all)
	}
}

func TestBanStrikes(t *testing.T) {
	s := open(t)
	s.PutBan(&Ban{Network: "1.2.3.4/32", Source: "rule", Created: 1, Active: true, Strikes: 2})
	if b, _ := s.BanByNetwork("1.2.3.4/32"); b.Strikes != 2 {
		t.Fatalf("got %+v", b)
	}
	s.ResetStrikes("1.2.3.4/32")
	if b, _ := s.BanByNetwork("1.2.3.4/32"); b.Strikes != 0 {
		t.Fatalf("not reset %+v", b)
	}
}

func TestBlocklists(t *testing.T) {
	s := open(t)
	ls, err := s.Blocklists()
	if err != nil || len(ls) != 3 || !ls[0].Builtin || !ls[0].On || ls[0].URL != "https://www.spamhaus.org/drop/drop_v4.json" {
		t.Fatalf("defaults %+v %v", ls, err)
	}
	id, err := s.AddBlocklist("mine", "https://example.com/bad.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddBlocklist("again", "https://example.com/bad.txt"); err == nil {
		t.Fatal("duplicate URL accepted")
	}
	if err := s.SaveBlocklistData(id, "192.0.2.0/24\n", 1, 50); err != nil {
		t.Fatal(err)
	}
	s.SaveBlocklistError(id, 60, "timeout")
	s.AddDropped(map[int64]uint64{id: 7})
	s.AddDropped(map[int64]uint64{id: 5})
	b, _ := s.Blocklist(id)
	if b.Entries != 1 || b.Updated != 50 || b.Tried != 60 || b.Error != "timeout" || b.Dropped != 12 || !b.On {
		t.Fatalf("list %+v", b)
	}
	if d, _ := s.BlocklistData(id); d != "192.0.2.0/24\n" {
		t.Fatalf("data %q", d)
	}
	s.SetBlocklistOn(id, false)
	if b, _ := s.Blocklist(id); b.On {
		t.Fatal("still on")
	}
	if err := s.DeleteBlocklist(ls[0].ID); err == nil {
		t.Fatal("built-in list deleted")
	}
	if err := s.DeleteBlocklist(id); err != nil {
		t.Fatal(err)
	}
	if ls, _ := s.Blocklists(); len(ls) != 3 {
		t.Fatalf("after delete %d", len(ls))
	}
}

func TestKV(t *testing.T) {
	s := open(t)
	if v, err := s.Get("x"); err != nil || v != "" {
		t.Fatalf("empty %q %v", v, err)
	}
	s.Put("x", "1")
	s.Put("x", "2")
	if v, _ := s.Get("x"); v != "2" {
		t.Fatalf("got %q", v)
	}
}
