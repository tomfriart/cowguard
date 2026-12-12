package rules

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"cowguard/store"
)

var never = []struct {
	pfx netip.Prefix
	why string
}{
	{netip.MustParsePrefix("10.0.0.0/8"), "private network"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private network"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private network"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("100.64.0.0/10"), "carrier-grade NAT / Tailscale range"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("fc00::/7"), "private network"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
}

// extra holds the PROTECT setting: addresses that must never be banned,
// such as a relay that forwards mail to this server.
var (
	extraMu sync.RWMutex
	extra   []netip.Prefix
)

// SetProtected replaces the PROTECT list.
func SetProtected(entries []string) error {
	var out []netip.Prefix
	for _, e := range entries {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		p, err := store.ParsePrefix(e)
		if err != nil {
			return fmt.Errorf("PROTECT: %q is not an IP address or network", e)
		}
		out = append(out, p)
	}
	extraMu.Lock()
	extra = out
	extraMu.Unlock()
	return nil
}

// Protected reports why a network may never be banned: it overlaps a fixed
// never-ban range or an allowlist entry.
func Protected(network string, allow []string) (string, bool) {
	p, err := store.ParsePrefix(network)
	if err != nil {
		return "", false
	}
	for _, n := range never {
		if n.pfx.Overlaps(p) {
			return n.why + " (" + n.pfx.String() + ")", true
		}
	}
	extraMu.RLock()
	defer extraMu.RUnlock()
	for _, x := range extra {
		if x.Overlaps(p) {
			return "protected by the PROTECT setting (" + x.String() + ")", true
		}
	}
	for _, a := range allow {
		ap, err := store.ParsePrefix(a)
		if err == nil && ap.Overlaps(p) {
			return "on the allowlist (" + ap.String() + ")", true
		}
	}
	return "", false
}

// Normalize turns user or mailcow input into a masked CIDR string.
func Normalize(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty address")
	}
	p, err := store.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("%q is not an IP address or network (CIDR)", s)
	}
	if p.Addr().Is4() && p.Bits() < 16 {
		return "", fmt.Errorf("%s is too wide: IPv4 networks must be /16 or smaller", p)
	}
	if p.Addr().Is6() && p.Bits() < 48 {
		return "", fmt.Errorf("%s is too wide: IPv6 networks must be /48 or smaller", p)
	}
	return p.String(), nil
}
