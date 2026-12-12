package nflog

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

func line(t *testing.T, ts int64, msg string) string {
	b, err := json.Marshal(map[string]any{"time": ts, "priority": "warn", "message": msg})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseAttemptRule3(t *testing.T) {
	ev, err := Parse(line(t, 100, "203.0.113.149 matched rule id 3 (MAILCOWAUTH: Login failed for user contact@example.com with service smtp from IP 203.0.113.149)"))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != Attempt || ev.IP != "203.0.113.149" || ev.Rule != 3 || ev.User != "contact@example.com" || ev.Service != "smtp" || ev.Time != 100 {
		t.Fatalf("got %+v", ev)
	}
	if ev.Raw != "MAILCOWAUTH: Login failed for user contact@example.com with service smtp from IP 203.0.113.149" {
		t.Fatalf("raw %q", ev.Raw)
	}
}

func TestParseBan(t *testing.T) {
	ev, _ := Parse(line(t, 1, "Banning 203.0.113.42/32 for 1366 minutes"))
	if ev.Kind != Ban || ev.IP != "203.0.113.42/32" || ev.Minutes != 1366 {
		t.Fatalf("got %+v", ev)
	}
}

func TestParseUnban(t *testing.T) {
	ev, _ := Parse(line(t, 1, "Unbanning 203.0.113.149/32"))
	if ev.Kind != Unban || ev.IP != "203.0.113.149/32" {
		t.Fatalf("got %+v", ev)
	}
}

func TestParseOther(t *testing.T) {
	ev, err := Parse(line(t, 1, "2 more attempts in the next 43000 seconds until 1.2.3.4/32 is banned"))
	if err != nil || ev.Kind != Other {
		t.Fatalf("got %+v %v", ev, err)
	}
}

func TestParseBinaryJunk(t *testing.T) {
	raw := `{"time": 5, "priority": "warn", "message": "203.0.113.179 matched rule id 4 (warning: non-SMTP command from x[203.0.113.179]: \\026\\003\\003\\001Y` + "\xff\xfe" + `)"}`
	ev, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != Attempt || ev.Rule != 4 || ev.IP != "203.0.113.179" {
		t.Fatalf("got %+v", ev)
	}
	if !utf8.ValidString(ev.Raw) || !utf8.ValidString(ev.Message) {
		t.Fatalf("invalid utf8 %q", ev.Raw)
	}
}

func TestParseIPv6(t *testing.T) {
	ev, _ := Parse(line(t, 1, "2001:db8::1 matched rule id 3 (MAILCOWAUTH: Login failed for user a with service imap from IP 2001:db8::1)"))
	if ev.Kind != Attempt || ev.IP != "2001:db8::1" || ev.Service != "imap" {
		t.Fatalf("got %+v", ev)
	}
}

func TestParseBadJSON(t *testing.T) {
	if _, err := Parse("not json"); err == nil {
		t.Fatal("want error")
	}
}
