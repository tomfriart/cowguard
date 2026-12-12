package mailcow

import (
	"context"
	"reflect"
	"testing"

	"github.com/alicebob/miniredis/v2"
)

func TestClient(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.RequireAuth("pw")
	c := New(mr.Addr(), "pw")
	ctx := context.Background()
	mr.Lpush("NETFILTER_LOG", `{"time":1,"message":"old"}`)
	mr.Lpush("NETFILTER_LOG", `{"time":2,"message":"new"}`)
	got, err := c.ReadLog(ctx, 0, 10)
	if err != nil || !reflect.DeepEqual(got, []string{`{"time":2,"message":"new"}`, `{"time":1,"message":"old"}`}) {
		t.Fatalf("log %v %v", got, err)
	}
	if err := c.SetDeny(ctx, "1.2.3.4/32", true); err != nil {
		t.Fatal(err)
	}
	if v := mr.HGet("F2B_BLACKLIST", "1.2.3.4/32"); v != "1" {
		t.Fatalf("deny value %q", v)
	}
	d, _ := c.Denylist(ctx)
	if !reflect.DeepEqual(d, []string{"1.2.3.4/32"}) {
		t.Fatalf("denylist %v", d)
	}
	c.SetDeny(ctx, "1.2.3.4/32", false)
	if mr.Exists("F2B_BLACKLIST") {
		t.Fatal("not removed")
	}
	c.SetAllow(ctx, "9.9.9.0/24", true)
	a, _ := c.Allowlist(ctx)
	if !reflect.DeepEqual(a, []string{"9.9.9.0/24"}) {
		t.Fatalf("allow %v", a)
	}
	mr.HSet("F2B_ACTIVE_BANS", "5.5.5.5/32", "1800000000")
	tb, _ := c.ActiveBans(ctx)
	if len(tb) != 1 || tb[0].Network != "5.5.5.5/32" || tb[0].Expires != 1800000000 {
		t.Fatalf("temp %v", tb)
	}
	c.QueueUnban(ctx, "5.5.5.5/32")
	if mr.HGet("F2B_QUEUE_UNBAN", "5.5.5.5/32") != "1" {
		t.Fatal("not queued")
	}
	mr.HSet("F2B_PERM_BANS", "198.18.10.0/24", "1785106954")
	pt, _ := c.PermBanTimes(ctx)
	if pt["198.18.10.0/24"] != 1785106954 {
		t.Fatalf("perm %v", pt)
	}
}
