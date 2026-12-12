package blocklist

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cowguard/store"
)

func strs(ps []netip.Prefix) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, " ")
}

func TestParse(t *testing.T) {
	in := `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}
{"type":"metadata","timestamp":1796916404,"size":107180,"records":1757}
# a comment 9.9.9.9
; another
203.0.113.7
198.51.100.0/24 ; SBL123
not an address
2001:db8::1
`
	got, err := Parse(strings.NewReader(in), 100)
	if err != nil || strs(got) != "1.10.16.0/20 2001:678:254::/48 203.0.113.7/32 198.51.100.0/24 2001:db8::1/128" {
		t.Fatalf("got %s %v", strs(got), err)
	}
	if _, err := Parse(strings.NewReader("1.1.1.1\n2.2.2.2\n3.3.3.3\n"), 2); err == nil {
		t.Fatal("no error past the limit")
	}
}

func TestCompact(t *testing.T) {
	ps := []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.1/32"), netip.MustParsePrefix("198.51.100.1/32")}
	if got := strs(Compact(ps)); got != "192.0.2.0/24 198.51.100.1/32" {
		t.Fatalf("got %s", got)
	}
}

func TestScript(t *testing.T) {
	s := Script("wg0", []Set{{ID: 3, V4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.1/32")}}, {ID: 4, V6: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}}})
	for _, want := range []string{
		"table inet cowguard\ndelete table inet cowguard\n",
		"set l3v4 { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.0/24, 198.51.100.1/32 } }",
		"set l3v6 { type ipv6_addr; flags interval; auto-merge; }",
		"set l4v6 { type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8::/32 } }",
		"type filter hook prerouting priority mangle; policy accept;",
		`iifname "wg0" ct state new ip saddr @l3v4 counter drop comment "l3"`,
		`iifname "wg0" ct state new ip6 saddr @l4v6 counter drop comment "l4"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if s := Script("", []Set{{ID: 1, V4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}}); strings.Contains(s, "iifname") {
		t.Errorf("all interfaces still names one:\n%s", s)
	}
	if s := Script("wg0", nil); s != "table inet cowguard\ndelete table inet cowguard\n" {
		t.Errorf("no lists gave\n%s", s)
	}
}

func TestCounters(t *testing.T) {
	js := `{"nftables":[{"metainfo":{}},{"rule":{"family":"inet","table":"cowguard","chain":"pre","comment":"l3","expr":[{"match":{}},{"counter":{"packets":5,"bytes":300}},{"drop":null}]}},
{"rule":{"family":"inet","table":"cowguard","chain":"pre","comment":"l3","expr":[{"counter":{"packets":2,"bytes":100}},{"drop":null}]}},
{"rule":{"family":"inet","table":"cowguard","chain":"pre","comment":"l9","expr":[{"counter":{"packets":0,"bytes":0}}]}}]}`
	got, err := parseCounters([]byte(js))
	if err != nil || got[3] != 7 || got[9] != 0 || len(got) != 2 {
		t.Fatalf("got %v %v", got, err)
	}
}

type fakeFW struct {
	scripts  []string
	counters map[int64]uint64
	err      error
}

func (f *fakeFW) Apply(script string) error {
	if f.err != nil {
		return f.err
	}
	f.scripts = append(f.scripts, script)
	f.counters = map[int64]uint64{}
	return nil
}
func (f *fakeFW) Counters() (map[int64]uint64, error) { return f.counters, nil }

func setup(t *testing.T, body *string) (*Manager, *store.Store, *fakeFW) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *body == "" {
			http.Error(w, "down", 503)
			return
		}
		w.Write([]byte(*body))
	}))
	t.Cleanup(srv.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for _, b := range mustLists(st) {
		st.SetBlocklistOn(b.ID, false) // the built-in lists would fetch the internet
	}
	st.AddBlocklist("test", srv.URL+"/list.txt")
	fw := &fakeFW{}
	m := &Manager{St: st, FW: fw, Client: srv.Client(), Iface: "wg0", Now: func() int64 { return 1000 },
		Allow: func(context.Context) ([]string, error) { return []string{"198.51.100.0/24"}, nil },
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil))}
	return m, st, fw
}

func mustLists(st *store.Store) []store.Blocklist {
	ls, _ := st.Blocklists()
	return ls
}

func TestRefreshAppliesAndProtects(t *testing.T) {
	body := "203.0.113.0/24\n10.0.0.0/8\n0.0.0.0/0\n198.51.100.7\n192.0.2.9\n"
	m, st, fw := setup(t, &body)
	if err := m.Refresh(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if len(fw.scripts) != 1 {
		t.Fatalf("applied %d times", len(fw.scripts))
	}
	s := fw.scripts[0]
	if !strings.Contains(s, "elements = { 192.0.2.9/32, 203.0.113.0/24 }") {
		t.Fatalf("script\n%s", s)
	}
	for _, never := range []string{"10.0.0.0/8", "0.0.0.0/0", "198.51.100.7"} {
		if strings.Contains(s, never) {
			t.Fatalf("%s is protected but in\n%s", never, s)
		}
	}
	l := mustLists(st)[3]
	if l.Entries != 5 || l.Updated != 1000 || l.Error != "" || m.Status().Entries != 2 {
		t.Fatalf("list %+v", l)
	}
}

func TestFailedFetchKeepsLastCopy(t *testing.T) {
	body := "203.0.113.0/24\n"
	m, st, fw := setup(t, &body)
	m.Refresh(context.Background(), true)
	fw.counters = map[int64]uint64{mustLists(st)[3].ID: 9}
	body = ""
	m.Now = func() int64 { return 2000 }
	m.Refresh(context.Background(), true)
	l := mustLists(st)[3]
	if l.Error == "" || l.Updated != 1000 || l.Tried != 2000 || l.Entries != 1 || l.Dropped != 9 {
		t.Fatalf("list %+v", l)
	}
	if last := fw.scripts[len(fw.scripts)-1]; !strings.Contains(last, "203.0.113.0/24") {
		t.Fatalf("last good copy not applied:\n%s", last)
	}
}

func TestRefreshSkipsFreshLists(t *testing.T) {
	body := "203.0.113.0/24\n"
	m, st, _ := setup(t, &body)
	m.Refresh(context.Background(), false)
	body = "192.0.2.0/24\n"
	m.Now = func() int64 { return 1000 + 3600 }
	m.Refresh(context.Background(), false)
	if d, _ := st.BlocklistData(mustLists(st)[3].ID); !strings.Contains(d, "203.0.113.0/24") {
		t.Fatalf("fetched again within a day: %q", d)
	}
}

func TestFirewallErrorReported(t *testing.T) {
	body := "203.0.113.0/24\n"
	m, _, fw := setup(t, &body)
	fw.err = io.ErrUnexpectedEOF
	m.Refresh(context.Background(), true)
	if st := m.Status(); st.Error == "" || st.Applied != 0 {
		t.Fatalf("status %+v", st)
	}
}

// Only new connections from listed networks are dropped: replies to connections
// the server opened itself (outgoing mail) must pass.
func TestScriptDropsOnlyNewConnections(t *testing.T) {
	s := Script("wg0", []Set{{ID: 3, V4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}})
	if !strings.Contains(s, "priority mangle;") || strings.Contains(s, "priority raw") ||
		!strings.Contains(s, `iifname "wg0" ct state new ip saddr @l3v4 counter drop comment "l3"`) {
		t.Fatalf("script\n%s", s)
	}
}

func TestCountersNotDoubledWhenApplyFails(t *testing.T) {
	body := "203.0.113.0/24\n"
	m, st, fw := setup(t, &body)
	m.Refresh(context.Background(), true)
	id := mustLists(st)[3].ID
	fw.err = io.ErrUnexpectedEOF
	fw.counters = map[int64]uint64{id: 5}
	m.Rebuild(context.Background())
	m.Rebuild(context.Background())
	if l := mustLists(st)[3]; l.Dropped != 0 {
		t.Fatalf("counted while the table stayed: %d", l.Dropped)
	}
	fw.err = nil
	m.Rebuild(context.Background())
	if l := mustLists(st)[3]; l.Dropped != 5 {
		t.Fatalf("dropped %d", l.Dropped)
	}
}

func TestOversizedListRefused(t *testing.T) {
	body := "203.0.113.0/24\n32.0.0.0/30\n"
	m, st, _ := setup(t, &body)
	m.MaxBytes = 20
	m.Refresh(context.Background(), true)
	l := mustLists(st)[3]
	if l.Error == "" || l.Entries != 0 {
		t.Fatalf("list %+v", l)
	}
}

// A rebuild (after an allowlist change) does not wait for slow list fetches.
func TestRebuildNotBlockedByFetch(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Write([]byte("203.0.113.0/24\n"))
	}))
	defer srv.Close()
	defer close(release)
	body := "192.0.2.0/24\n"
	m, st, _ := setup(t, &body)
	st.AddBlocklist("slow", srv.URL+"/slow.txt")
	go m.Refresh(context.Background(), true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for i := 0; i < 50 && m.fetching.Load() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if err := m.Rebuild(ctx); err != nil {
		t.Fatalf("rebuild waited for the fetch: %v", err)
	}
}
