package rules

import (
	"reflect"
	"strings"
	"testing"

	"cowguard/nflog"
	"cowguard/store"
)

const day = 86400
const now = int64(1_800_000_000)

var id int64

func ban(ts int64, net string) store.StoredEvent {
	id++
	return store.StoredEvent{ID: id, Event: nflog.Event{Time: ts, Kind: nflog.Ban, IP: net, Minutes: 60}}
}

func att(ts int64, ip string, rule int) store.StoredEvent {
	id++
	return store.StoredEvent{ID: id, Event: nflog.Event{Time: ts, Kind: nflog.Attempt, IP: ip, Rule: rule}}
}

func in(evs ...store.StoredEvent) Input {
	return Input{Now: now, Events: evs, Settings: store.DefaultSettings}
}

func nets(ds []store.Decision) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Rule+" "+d.Network)
	}
	return out
}

func TestR1RepeatOffender(t *testing.T) {
	a := att(now-3*day, "203.0.113.42", 3)
	b1, b2 := ban(now-3*day, "203.0.113.42/32"), ban(now-day, "203.0.113.42/32")
	ds := Evaluate(in(a, b1, b2))
	if len(ds) != 1 || ds[0].Rule != "R1" || ds[0].Network != "203.0.113.42/32" {
		t.Fatalf("got %v", nets(ds))
	}
	if !reflect.DeepEqual(ds[0].EvidenceIDs, []int64{b1.ID, b2.ID}) {
		t.Fatalf("evidence %v", ds[0].EvidenceIDs)
	}
	if ds[0].Reason != "banned 2 times by netfilter (rule 3)" {
		t.Fatalf("reason %q", ds[0].Reason)
	}
	if ds := Evaluate(in(b1)); len(ds) != 0 {
		t.Fatalf("one ban gave %v", nets(ds))
	}
}

func TestR1PardonIgnoresOld(t *testing.T) {
	b1, b2 := ban(now-10*day, "203.0.113.42/32"), ban(now-9*day, "203.0.113.42/32")
	unb := now - 8*day
	pardon := store.Ban{Network: "203.0.113.42/32", Active: false, Unbanned: &unb}
	i := in(b1, b2)
	i.Bans = []store.Ban{pardon}
	if ds := Evaluate(i); len(ds) != 0 {
		t.Fatalf("pardoned gave %v", nets(ds))
	}
	i.Events = append(i.Events, ban(now-2*day, "203.0.113.42/32"))
	if ds := Evaluate(i); len(ds) != 0 {
		t.Fatalf("one ban after pardon gave %v", nets(ds))
	}
	i.Events = append(i.Events, ban(now-day, "203.0.113.42/32"))
	if ds := Evaluate(i); len(ds) != 1 || ds[0].Rule != "R1" {
		t.Fatalf("two after pardon gave %v", nets(ds))
	}
}

func TestR2Range(t *testing.T) {
	i := in(ban(now-day, "192.0.2.83/32"), ban(now-2*day, "192.0.2.72/32"), ban(now-3*day, "192.0.2.64/32"))
	ds := Evaluate(i)
	if len(ds) != 1 || ds[0].Rule != "R2" || ds[0].Network != "192.0.2.0/24" || ds[0].Reason != "3 banned addresses in this /24 within 30 days" {
		t.Fatalf("got %+v", ds)
	}
	i = in(ban(now-day, "192.0.2.83/32"), ban(now-2*day, "192.0.2.72/32"), ban(now-40*day, "192.0.2.64/32"))
	if ds := Evaluate(i); len(ds) != 0 {
		t.Fatalf("old one counted: %v", nets(ds))
	}
}

func TestR2CoversR1(t *testing.T) {
	i := in(ban(now-day, "192.0.2.83/32"), ban(now-2*day, "192.0.2.83/32"), ban(now-2*day, "192.0.2.72/32"), ban(now-3*day, "192.0.2.64/32"))
	if got := nets(Evaluate(i)); !reflect.DeepEqual(got, []string{"R2 192.0.2.0/24"}) {
		t.Fatalf("got %v", got)
	}
}

func TestR3Burst(t *testing.T) {
	var evs []store.StoredEvent
	for k := 0; k < 10; k++ {
		evs = append(evs, att(now-3600+int64(k)*350, "5.6.7.8", 3))
	}
	ds := Evaluate(in(evs...))
	if len(ds) != 1 || ds[0].Rule != "R3" || ds[0].Network != "5.6.7.8/32" || ds[0].Reason != "10 failed attempts within 60 minutes" || len(ds[0].EvidenceIDs) != 10 {
		t.Fatalf("got %+v", ds)
	}
	evs = nil
	for k := 0; k < 10; k++ {
		evs = append(evs, att(now-7200+int64(k)*800, "5.6.7.8", 3))
	}
	if ds := Evaluate(in(evs...)); len(ds) != 0 {
		t.Fatalf("spread gave %v", nets(ds))
	}
}

func TestProtectedNeverBanned(t *testing.T) {
	SetProtected([]string{"198.18.200.1"})
	t.Cleanup(func() { SetProtected(nil) })
	for _, ip := range []string{"198.18.200.1", "10.20.30.50", "1.2.3.9"} {
		i := in(ban(now-2*day, ip+"/32"), ban(now-day, ip+"/32"))
		i.Allow = []string{"1.2.3.0/24"}
		if ds := Evaluate(i); len(ds) != 0 {
			t.Fatalf("%s gave %v", ip, nets(ds))
		}
	}
}

func TestIPv6(t *testing.T) {
	ds := Evaluate(in(ban(now-2*day, "2001:db8::1/128"), ban(now-day, "2001:db8::1/128"), ban(now-day, "2001:db8::2/128"), ban(now-day, "2001:db8::3/128")))
	if got := nets(ds); !reflect.DeepEqual(got, []string{"R1 2001:db8::1/128"}) {
		t.Fatalf("got %v", got)
	}
	var evs []store.StoredEvent
	for k := 0; k < 10; k++ {
		evs = append(evs, att(now-100+int64(k), "2001:db8::9", 3))
	}
	if got := nets(Evaluate(in(evs...))); !reflect.DeepEqual(got, []string{"R3 2001:db8::9/128"}) {
		t.Fatalf("got %v", got)
	}
}

func TestCoveredSkipped(t *testing.T) {
	i := in(ban(now-2*day, "192.0.2.83/32"), ban(now-day, "192.0.2.83/32"))
	i.Bans = []store.Ban{{Network: "192.0.2.0/24", Active: true}}
	if ds := Evaluate(i); len(ds) != 0 {
		t.Fatalf("got %v", nets(ds))
	}
}

func TestNormalize(t *testing.T) {
	ok := map[string]string{
		"1.2.3.4": "1.2.3.4/32", " 1.2.3.4 ": "1.2.3.4/32", "1.2.3.4/24": "1.2.3.0/24", "1.2.0.0/16": "1.2.0.0/16",
		"2001:db8::1": "2001:db8::1/128", "2001:db8::/48": "2001:db8::/48",
	}
	for in, want := range ok {
		if got, err := Normalize(in); err != nil || got != want {
			t.Errorf("%q → %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"1.2.3.4/33", "mail.example.com", "", "1.0.0.0/8", "2001:db8::/32"} {
		if got, err := Normalize(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestProtected(t *testing.T) {
	SetProtected([]string{"198.18.200.1"})
	t.Cleanup(func() { SetProtected(nil) })
	if _, p := Protected("8.8.8.8/32", nil); p {
		t.Fatal("8.8.8.8 protected")
	}
	for _, n := range []string{"10.20.30.0/24", "10.1.2.3/32", "198.18.200.0/24", "127.0.0.1/32", "fe80::1/128"} {
		if why, p := Protected(n, nil); !p || why == "" {
			t.Errorf("%s not protected", n)
		}
	}
	if _, p := Protected("9.9.9.9/32", []string{"9.9.0.0/16"}); !p {
		t.Fatal("allowlist ignored")
	}
}

func TestR1ReasonUsesRuleHistory(t *testing.T) {
	i := in(ban(now-3*day, "203.0.113.42/32"), ban(now-day, "203.0.113.42/32"))
	i.RulesSeen = map[string][]int{"203.0.113.42": {3, 4}}
	ds := Evaluate(i)
	if len(ds) != 1 || ds[0].Reason != "banned 2 times by netfilter (rule 3, 4)" {
		t.Fatalf("got %+v", ds)
	}
}

func TestR1ReasonWithoutRules(t *testing.T) {
	ds := Evaluate(in(ban(now-3*day, "203.0.113.42/32"), ban(now-day, "203.0.113.42/32")))
	if len(ds) != 1 || ds[0].Reason != "banned 2 times by netfilter" {
		t.Fatalf("got %+v", ds)
	}
}

func TestSetProtected(t *testing.T) {
	t.Cleanup(func() { SetProtected(nil) })
	if err := SetProtected([]string{"192.0.2.10", "nonsense"}); err == nil {
		t.Fatal("bad entry accepted")
	}
	if err := SetProtected([]string{"192.0.2.10", " 2001:db8:5::/48 "}); err != nil {
		t.Fatal(err)
	}
	if why, p := Protected("192.0.2.0/24", nil); !p || !strings.Contains(why, "PROTECT") {
		t.Fatalf("got %q %v", why, p)
	}
	if _, p := Protected("2001:db8:5::1/128", nil); !p {
		t.Fatal("ipv6 entry ignored")
	}
}

// mailcow bans IPv6 attackers as a /64 (IPV6_NETBAN_SIZE) and logs that prefix.
func TestNetbanPrefixKept(t *testing.T) {
	a := att(now-3*day, "2001:db8:1:2::abcd", 3)
	ds := Evaluate(in(a, ban(now-2*day, "2001:db8:1:2::/64"), ban(now-day, "2001:db8:1:2::/64")))
	if got := nets(ds); !reflect.DeepEqual(got, []string{"R1 2001:db8:1:2::/64"}) {
		t.Fatalf("got %v", got)
	}
	if ds[0].Reason != "banned 2 times by netfilter (rule 3)" {
		t.Fatalf("reason %q", ds[0].Reason)
	}
	// IPV4_NETBAN_SIZE 24: the logged /24 is banned by R1, and R2 does not count it as one address
	ds = Evaluate(in(ban(now-2*day, "198.51.100.0/24"), ban(now-day, "198.51.100.0/24")))
	if got := nets(ds); !reflect.DeepEqual(got, []string{"R1 198.51.100.0/24"}) {
		t.Fatalf("v4 got %v", got)
	}
}

// Unbanning one address must not wipe the R2 evidence of its neighbours.
func TestR2PardonOnlyOwnAddress(t *testing.T) {
	evs := []store.StoredEvent{ban(now-5*day, "192.0.2.1/32"), ban(now-4*day, "192.0.2.2/32"), ban(now-day, "192.0.2.3/32")}
	unb := now - 3*day
	i := in(evs...)
	i.Bans = []store.Ban{{Network: "192.0.2.50/32", Active: false, Unbanned: &unb}}
	if got := nets(Evaluate(i)); !reflect.DeepEqual(got, []string{"R2 192.0.2.0/24"}) {
		t.Fatalf("got %v", got)
	}
	// unbanning the /24 itself still resets it
	i.Bans = []store.Ban{{Network: "192.0.2.0/24", Active: false, Unbanned: &unb}}
	if got := nets(Evaluate(i)); len(got) != 0 {
		t.Fatalf("pardoned /24 gave %v", got)
	}
}
