// Package rules turns stored netfilter events into ban decisions. It is pure:
// no I/O, everything comes in through Input.
package rules

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"cowguard/nflog"
	"cowguard/store"
)

type Input struct {
	Now      int64
	Events   []store.StoredEvent // ban and attempt events of at least the last R2Days days
	Bans     []store.Ban         // all bans; inactive ones carry pardon times
	Allow    []string
	Settings store.Settings
	// RulesSeen lists, per bare address, every netfilter rule its attempts ever matched (for reasons).
	RulesSeen map[string][]int
}

type evaluator struct {
	in      Input
	active  []netip.Prefix
	pardons []pardon
}

type pardon struct {
	pfx netip.Prefix
	at  int64
}

func single(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// pardonedAt returns the latest unban time of an inactive ban overlapping p.
func (e *evaluator) pardonedAt(p netip.Prefix) int64 {
	var at int64
	for _, x := range e.pardons {
		if x.pfx.Overlaps(p) && x.at > at {
			at = x.at
		}
	}
	return at
}

// pardonedWhole returns the latest unban time of an inactive ban covering all of p.
func (e *evaluator) pardonedWhole(p netip.Prefix) int64 {
	var at int64
	for _, x := range e.pardons {
		if x.pfx.Bits() <= p.Bits() && x.pfx.Contains(p.Addr()) && x.at > at {
			at = x.at
		}
	}
	return at
}

func (e *evaluator) covered(p netip.Prefix) bool {
	for _, a := range e.active {
		if a.Bits() <= p.Bits() && a.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// Evaluate returns decisions for networks that are not banned yet.
func Evaluate(in Input) []store.Decision {
	e := &evaluator{in: in}
	for _, b := range in.Bans {
		p, err := store.ParsePrefix(b.Network)
		if err != nil {
			continue
		}
		if b.Active {
			e.active = append(e.active, p)
		} else if b.Unbanned != nil {
			e.pardons = append(e.pardons, pardon{p, *b.Unbanned})
		}
	}
	st := in.Settings
	evs := append([]store.StoredEvent(nil), in.Events...)
	sort.SliceStable(evs, func(i, j int) bool {
		if evs[i].Time != evs[j].Time {
			return evs[i].Time < evs[j].Time
		}
		return evs[i].ID < evs[j].ID
	})

	bansByNet := map[netip.Prefix][]store.StoredEvent{}
	attByAddr := map[netip.Addr][]store.StoredEvent{}
	var order []netip.Prefix
	for _, ev := range evs {
		p, err := store.ParsePrefix(ev.IP)
		if err != nil {
			continue
		}
		a := p.Addr()
		if ev.Kind == nflog.Attempt {
			p = single(a)
		}
		// a ban event keeps the network netfilter banned: a /64 for IPv6 by default,
		// and wider than /32 when IPV4_NETBAN_SIZE is set lower
		if ev.Time <= e.pardonedAt(p) {
			continue
		}
		switch ev.Kind {
		case nflog.Ban:
			if _, seen := bansByNet[p]; !seen {
				order = append(order, p)
			}
			bansByNet[p] = append(bansByNet[p], ev)
		case nflog.Attempt:
			attByAddr[a] = append(attByAddr[a], ev)
		}
	}

	var out []store.Decision
	decided := []netip.Prefix{}
	add := func(p netip.Prefix, rule, reason string, ev []store.StoredEvent) {
		if _, prot := Protected(p.String(), in.Allow); prot || e.covered(p) {
			return
		}
		for _, d := range decided {
			if d.Bits() <= p.Bits() && d.Contains(p.Addr()) {
				return
			}
		}
		ids := make([]int64, len(ev))
		for i, x := range ev {
			ids[i] = x.ID
		}
		decided = append(decided, p)
		out = append(out, store.Decision{Time: in.Now, Network: p.String(), Rule: rule, Reason: reason, EvidenceIDs: ids})
	}

	// R2: several banned addresses in one IPv4 /24 within R2Days.
	since := in.Now - int64(st.R2Days)*86400
	type group struct {
		ips map[netip.Addr]bool
		ev  []store.StoredEvent
	}
	groups := map[netip.Prefix]*group{}
	var gorder []netip.Prefix
	for _, p := range order {
		if !p.Addr().Is4() || p.Bits() <= 24 {
			continue
		}
		g24 := netip.PrefixFrom(p.Addr(), 24).Masked()
		for _, ev := range bansByNet[p] {
			if ev.Time < since || ev.Time <= e.pardonedWhole(g24) {
				continue
			}
			g := groups[g24]
			if g == nil {
				g = &group{ips: map[netip.Addr]bool{}}
				groups[g24] = g
				gorder = append(gorder, g24)
			}
			g.ips[p.Addr()] = true
			g.ev = append(g.ev, ev)
		}
	}
	for _, g24 := range gorder {
		g := groups[g24]
		if st.R2IPs > 0 && len(g.ips) >= st.R2IPs {
			add(g24, "R2", fmt.Sprintf("%d banned addresses in this /24 within %d days", len(g.ips), st.R2Days), g.ev)
		}
	}

	// R1: banned by netfilter R1Bans times or more.
	for _, p := range order {
		b := bansByNet[p]
		if st.R1Bans > 0 && len(b) >= st.R1Bans {
			reason := fmt.Sprintf("banned %d times by netfilter", len(b))
			if rl := ruleList(within(p, attByAddr, in.RulesSeen)); rl != "" {
				reason += " (rule " + rl + ")"
			}
			add(p, "R1", reason, b)
		}
	}

	// R3: R3Attempts attempts within R3Minutes.
	win := int64(st.R3Minutes) * 60
	addrs := make([]netip.Addr, 0, len(attByAddr))
	for a := range attByAddr {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	for _, a := range addrs {
		at := attByAddr[a]
		if st.R3Attempts <= 0 {
			break
		}
		for i, j := 0, 0; j < len(at); j++ {
			for at[j].Time-at[i].Time >= win {
				i++
			}
			if j-i+1 >= st.R3Attempts {
				add(single(a), "R3", fmt.Sprintf("%d failed attempts within %d minutes", j-i+1, st.R3Minutes), at[i:j+1])
				break
			}
		}
	}
	return out
}

func ruleList(at []store.StoredEvent, history []int) string {
	seen := map[int]bool{}
	var ids []int
	for _, r := range history {
		if !seen[r] {
			seen[r] = true
			ids = append(ids, r)
		}
	}
	for _, ev := range at {
		if !seen[ev.Rule] {
			seen[ev.Rule] = true
			ids = append(ids, ev.Rule)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	sort.Ints(ids)
	s := make([]string, len(ids))
	for i, r := range ids {
		s[i] = strconv.Itoa(r)
	}
	return strings.Join(s, ", ")
}

// within gathers the attempts and the rule history of every address inside p.
func within(p netip.Prefix, att map[netip.Addr][]store.StoredEvent, seen map[string][]int) ([]store.StoredEvent, []int) {
	if p.IsSingleIP() {
		return att[p.Addr()], seen[p.Addr().String()]
	}
	var evs []store.StoredEvent
	var hist []int
	for a, x := range att {
		if p.Contains(a) {
			evs = append(evs, x...)
		}
	}
	for s, h := range seen {
		if a, err := netip.ParseAddr(s); err == nil && p.Contains(a) {
			hist = append(hist, h...)
		}
	}
	return evs, hist
}
