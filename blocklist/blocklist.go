// Package blocklist drops traffic from public lists of bad networks with an
// nftables table of cowguard's own (inet cowguard), separate from mailcow's
// denylist so list size costs nothing.
package blocklist

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"cowguard/rules"
	"cowguard/store"
)

// MaxEntries caps one list, so a wrong URL can't load a huge file into the firewall.
const MaxEntries = 500000

var tokenRe = regexp.MustCompile(`[0-9A-Fa-f:./]+`)

// Parse reads one network per line from plain text or JSON lines (Spamhaus
// DROP). The first address or CIDR on a line counts; text after # or ; is a comment.
func Parse(r io.Reader, max int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		for _, tok := range tokenRe.FindAllString(line, -1) {
			if p, ok := parse(tok); ok {
				if len(out) >= max {
					return nil, fmt.Errorf("the list has more than %d entries", max)
				}
				out = append(out, p)
				break
			}
		}
	}
	return out, sc.Err()
}

func parse(tok string) (netip.Prefix, bool) {
	if strings.Contains(tok, "/") {
		p, err := netip.ParsePrefix(tok)
		if err != nil {
			return p, false
		}
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked(), true
	}
	if !strings.ContainsAny(tok, ".:") {
		return netip.Prefix{}, false
	}
	a, err := netip.ParseAddr(tok)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// Compact sorts networks and drops those inside another one (and duplicates).
func Compact(ps []netip.Prefix) []netip.Prefix {
	s := append([]netip.Prefix(nil), ps...)
	sort.Slice(s, func(i, j int) bool {
		if c := s[i].Addr().Compare(s[j].Addr()); c != 0 {
			return c < 0
		}
		return s[i].Bits() < s[j].Bits()
	})
	var out []netip.Prefix
	for _, p := range s {
		if n := len(out); n > 0 && out[n-1].Addr().BitLen() == p.Addr().BitLen() && out[n-1].Contains(p.Addr()) && out[n-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}

// Set is one list's networks, by family.
type Set struct {
	ID     int64
	V4, V6 []netip.Prefix
}

func elements(ps []netip.Prefix) string {
	if len(ps) == 0 {
		return ""
	}
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return " elements = { " + strings.Join(s, ", ") + " }"
}

// Script returns an nft script that replaces table inet cowguard in one
// transaction. Without sets it only removes the table.
func Script(iface string, sets []Set) string {
	var b strings.Builder
	b.WriteString("table inet cowguard\ndelete table inet cowguard\n")
	if len(sets) == 0 {
		return b.String()
	}
	b.WriteString("table inet cowguard {\n")
	for _, s := range sets {
		fmt.Fprintf(&b, "\tset l%dv4 { type ipv4_addr; flags interval; auto-merge;%s }\n", s.ID, elements(s.V4))
		fmt.Fprintf(&b, "\tset l%dv6 { type ipv6_addr; flags interval; auto-merge;%s }\n", s.ID, elements(s.V6))
	}
	// mangle priority runs after connection tracking (and before Docker's DNAT), so
	// "ct state new" drops only connections opened from a listed network; replies to
	// connections this server opened, such as outgoing mail, still pass
	b.WriteString("\tchain pre {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	in := ""
	if iface != "" {
		in = fmt.Sprintf("iifname %q ", iface)
	}
	for _, s := range sets {
		fmt.Fprintf(&b, "\t\t%sct state new ip saddr @l%dv4 counter drop comment \"l%d\"\n", in, s.ID, s.ID)
		fmt.Fprintf(&b, "\t\t%sct state new ip6 saddr @l%dv6 counter drop comment \"l%d\"\n", in, s.ID, s.ID)
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// ValidIface reports whether s can be used as an interface name (empty: all).
func ValidIface(s string) bool {
	return s == "" || regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`).MatchString(s)
}

// parseCounters reads `nft -j list table inet cowguard` and sums the packet
// counters of the rules of each list (comment "l<id>").
func parseCounters(js []byte) (map[int64]uint64, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		return nil, err
	}
	out := map[int64]uint64{}
	for _, item := range doc.Nftables {
		raw, ok := item["rule"]
		if !ok {
			continue
		}
		var r struct {
			Comment string                       `json:"comment"`
			Expr    []map[string]json.RawMessage `json:"expr"`
		}
		if json.Unmarshal(raw, &r) != nil || !strings.HasPrefix(r.Comment, "l") {
			continue
		}
		id, err := strconv.ParseInt(r.Comment[1:], 10, 64)
		if err != nil {
			continue
		}
		for _, e := range r.Expr {
			if c, ok := e["counter"]; ok {
				var cnt struct {
					Packets uint64 `json:"packets"`
				}
				json.Unmarshal(c, &cnt)
				out[id] += cnt.Packets
			}
		}
	}
	return out, nil
}

// Firewall applies scripts and reads counters.
type Firewall interface {
	Apply(script string) error
	Counters() (map[int64]uint64, error)
}

// NFT runs the nft command (needs the NET_ADMIN capability).
type NFT struct{ Bin string }

func (n NFT) bin() string {
	if n.Bin != "" {
		return n.Bin
	}
	return "nft"
}

func (n NFT) Apply(script string) error {
	cmd := exec.Command(n.bin(), "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		return fmt.Errorf("%v: %s", err, msg)
	}
	return nil
}

func (n NFT) Counters() (map[int64]uint64, error) {
	out, err := exec.Command(n.bin(), "-j", "list", "table", "inet", "cowguard").Output()
	if err != nil {
		return nil, err // no table yet
	}
	return parseCounters(out)
}

// Status is the firewall side, for the page.
type Status struct {
	Applied int64  `json:"applied"` // when the table was last written
	Entries int    `json:"entries"` // networks in it
	Error   string `json:"error"`
	Iface   string `json:"iface"`
}

// Manager fetches the lists and keeps the firewall table in step with them.
type Manager struct {
	St     *store.Store
	FW     Firewall
	Client *http.Client
	Iface  string // only traffic coming in here is dropped; empty: all interfaces
	UA     string
	Allow  func(context.Context) ([]string, error) // allowlists; never blocked
	Now    func() int64
	Log    *slog.Logger

	MaxBytes int64 // largest list accepted; 0: 64 MiB

	fetchMu  sync.Mutex   // one round of fetching at a time
	fetching atomic.Int32 // fetches under way (tests)
	mu       sync.Mutex   // one rebuild of the table at a time
	smu      sync.Mutex
	status   Status
}

func (m *Manager) Status() Status {
	m.smu.Lock()
	defer m.smu.Unlock()
	s := m.status
	s.Iface = m.Iface
	return s
}

func (m *Manager) setStatus(s Status) {
	m.smu.Lock()
	m.status = s
	m.smu.Unlock()
}

// Live returns the packet counters since the table was last written.
func (m *Manager) Live() map[int64]uint64 {
	c, err := m.FW.Counters()
	if err != nil {
		return map[int64]uint64{}
	}
	return c
}

func (m *Manager) fetch(ctx context.Context, url string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	if m.UA != "" {
		req.Header.Set("User-Agent", m.UA)
	}
	res, err := m.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("the server answered %s", res.Status)
	}
	max := m.MaxBytes
	if max == 0 {
		max = 64 << 20
	}
	ps, err := Parse(&capped{r: res.Body, left: max}, MaxEntries)
	if err != nil {
		return nil, err
	}
	if len(ps) == 0 {
		return nil, fmt.Errorf("no addresses found in it")
	}
	return ps, nil
}

// Refresh fetches lists that are switched on and older than a day (all of them
// with force), then rewrites the firewall table. A failed fetch keeps the last
// good copy and is retried after an hour.
func (m *Manager) Refresh(ctx context.Context, force bool) error {
	// fetching can take minutes; it does not hold the table lock, so a rebuild
	// after an allowlist change is not kept waiting
	m.fetchMu.Lock()
	defer m.fetchMu.Unlock()
	ls, err := m.St.Blocklists()
	if err != nil {
		return err
	}
	now := m.Now()
	for _, l := range ls {
		if !l.On {
			continue
		}
		stale := l.Updated == 0 || now-l.Updated >= 86400
		retry := l.Error == "" || now-l.Tried >= 3600
		if !force && !(stale && retry) {
			continue
		}
		m.fetching.Add(1)
		ps, err := m.fetch(ctx, l.URL)
		m.fetching.Add(-1)
		if err != nil {
			m.Log.Warn("blocklist", "list", l.Name, "err", err)
			m.St.SaveBlocklistError(l.ID, now, err.Error())
			continue
		}
		var b strings.Builder
		for _, p := range ps {
			b.WriteString(p.String())
			b.WriteByte('\n')
		}
		if err := m.St.SaveBlocklistData(l.ID, b.String(), len(ps), now); err != nil {
			return err
		}
	}
	return m.Rebuild(ctx)
}

// Rebuild rewrites the firewall table from the stored copies, e.g. after a list
// was switched or the allowlist changed.
func (m *Manager) Rebuild(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rebuild(ctx)
}

func (m *Manager) rebuild(ctx context.Context) error {
	allow, err := m.Allow(ctx)
	if err != nil {
		return err // never write the table without knowing what must not be blocked
	}
	ls, err := m.St.Blocklists()
	if err != nil {
		return err
	}
	var sets []Set
	total := 0
	for _, l := range ls {
		if !l.On {
			continue
		}
		data, err := m.St.BlocklistData(l.ID)
		if err != nil || data == "" {
			continue
		}
		ps, _ := Parse(strings.NewReader(data), MaxEntries)
		var keep []netip.Prefix
		for _, p := range ps {
			if _, prot := rules.Protected(p.String(), allow); !prot {
				keep = append(keep, p)
			}
		}
		s := Set{ID: l.ID}
		for _, p := range Compact(keep) {
			if p.Addr().Is4() {
				s.V4 = append(s.V4, p)
			} else {
				s.V6 = append(s.V6, p)
			}
		}
		total += len(s.V4) + len(s.V6)
		sets = append(sets, s)
	}
	// the counts of the table that is about to be replaced; kept only once it is
	counts, cerr := m.FW.Counters()
	if err := m.FW.Apply(Script(m.Iface, sets)); err != nil {
		st := m.Status()
		st.Error = "cowguard can't change the firewall (does the container have the NET_ADMIN capability?): " + err.Error()
		m.setStatus(st)
		return err
	}
	if cerr == nil {
		m.St.AddDropped(counts)
	}
	m.setStatus(Status{Applied: m.Now(), Entries: total})
	return nil
}

// capped reads at most left bytes and fails past that, so a cut-off list is
// never taken for a whole one (its last line could become a much wider network).
type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, _ := c.r.Read(one[:]); n > 0 {
			return 0, fmt.Errorf("the list is larger than the limit")
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
