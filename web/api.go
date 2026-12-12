package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"cowguard/nflog"
	"cowguard/rules"
	"cowguard/store"
)

var RuleNames = map[int]string{
	1: "mailcow UI login failed", 2: "Rspamd UI login failed", 3: "mail login failed",
	4: "non-SMTP command", 5: "SMTP protocol error", 6: "rule 6", 9: "SOGo login failed", 10: "SOGo forbidden",
}

func now() int64 { return time.Now().Unix() }

func (s *Server) ctx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 5*time.Second)
}

// reconcile pushes store changes to mailcow right away; failures are retried by the engine loop.
func (s *Server) reconcile(r *http.Request) string {
	ctx, cancel := s.ctx(r)
	defer cancel()
	if err := s.eng.Reconcile(ctx); err != nil {
		return "saved, but mailcow could not be updated yet (" + err.Error() + "); cowguard will retry"
	}
	return ""
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := s.ctx(r)
	defer cancel()
	st, _ := s.st.Settings()
	act, err := s.st.ActiveBans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	temp := -1
	redisOK := true
	if tb, err := s.mc.ActiveBans(ctx); err == nil {
		temp = len(tb)
	} else {
		redisOK = false
	}
	db := s.st.DB()
	since := now() - 86400
	var att, nfb, cg int
	pending := len(s.eng.Pending())
	lastCheck, lastNew := s.eng.LastCheck()
	db.QueryRow(`SELECT count(*) FROM events WHERE kind='attempt' AND time>=?`, since).Scan(&att)
	db.QueryRow(`SELECT count(*) FROM events WHERE kind='ban' AND time>=?`, since).Scan(&nfb)
	db.QueryRow(`SELECT count(*) FROM bans WHERE active=1 AND source<>'mailcow' AND created>=?`, since).Scan(&cg)
	writeJSON(w, 200, map[string]any{
		"permanent": len(act), "temporary": temp, "attempts24h": att, "netfilterBans24h": nfb, "newBans24h": cg,
		"version": s.info.Version, "mailHost": s.info.MailHost, "dryRun": st.DryRun, "pending": pending, "lastCheck": lastCheck, "lastNewBans": lastNew, "redisOK": redisOK, "ruleNames": RuleNames, "now": now(),
		"mailcow": s.mailcowStatus(),
	})
}

type kv struct {
	Key     string `json:"key"`
	Count   int    `json:"count"`
	Country string `json:"country,omitempty"`
}

func (s *Server) top(q string, args ...any) []kv {
	rows, err := s.st.DB().Query(q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []kv{}
	for rows.Next() {
		var k kv
		rows.Scan(&k.Key, &k.Count)
		out = append(out, k)
	}
	return out
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 3650 {
		days = 90
	}
	since := now() - int64(days)*86400
	db := s.st.DB()
	type dayRow struct {
		Day    string         `json:"day"`
		ByRule map[string]int `json:"byRule"`
		Bans   int            `json:"bans"`
		Perm   int            `json:"perm"`
	}
	byDay := map[string]*dayRow{}
	get := func(d string) *dayRow {
		if byDay[d] == nil {
			byDay[d] = &dayRow{Day: d, ByRule: map[string]int{}}
		}
		return byDay[d]
	}
	if rows, err := db.Query(`SELECT date(time,'unixepoch','localtime') d, kind, rule, count(*) FROM events WHERE time>=? AND kind IN ('attempt','ban') GROUP BY d, kind, rule`, since); err == nil {
		for rows.Next() {
			var d, kind string
			var rule, n int
			rows.Scan(&d, &kind, &rule, &n)
			if kind == "attempt" {
				get(d).ByRule[strconv.Itoa(rule)] += n
			} else {
				get(d).Bans += n
			}
		}
		rows.Close()
	}
	if rows, err := db.Query(`SELECT date(created,'unixepoch','localtime') d, count(*) FROM bans WHERE created>=? AND source<>'mailcow' GROUP BY d`, since); err == nil {
		for rows.Next() {
			var d string
			var n int
			rows.Scan(&d, &n)
			get(d).Perm += n
		}
		rows.Close()
	}
	perDay := make([]*dayRow, 0, days+1)
	for t := time.Unix(since, 0); !t.After(time.Now()); t = t.AddDate(0, 0, 1) {
		perDay = append(perDay, get(t.Format("2006-01-02")))
	}

	topIPs := s.top(`SELECT addr, count(*) n FROM events WHERE kind='attempt' AND time>=? GROUP BY addr ORDER BY n DESC LIMIT 15`, since)
	for i := range topIPs {
		topIPs[i].Country = s.geo.Country(topIPs[i].Key)
	}
	topUsers := s.top(`SELECT user, count(*) n FROM events WHERE kind='attempt' AND user<>'' AND time>=? GROUP BY user ORDER BY n DESC LIMIT 15`, since)
	ruleMix := s.top(`SELECT CAST(rule AS TEXT), count(*) n FROM events WHERE kind='attempt' AND time>=? GROUP BY rule ORDER BY n DESC`, since)

	// per /24 and per country need Go-side grouping
	perIP := s.top(`SELECT addr, count(*) n FROM events WHERE kind='attempt' AND time>=? GROUP BY addr`, since)
	nets, countries := map[string]int{}, map[string]int{}
	for _, x := range perIP {
		countries[s.geo.Country(x.Key)] += x.Count
		if a, err := netip.ParseAddr(x.Key); err == nil && a.Is4() {
			nets[netip.PrefixFrom(a, 24).Masked().String()] += x.Count
		}
	}
	writeJSON(w, 200, map[string]any{
		"days": days, "perDay": perDay, "topIPs": topIPs, "topUsers": topUsers, "ruleMix": ruleMix,
		"topNets": topMap(nets, 15, s), "topCountries": topMap(countries, 15, nil), "uniqueIPs": len(perIP),
	})
}

func topMap(m map[string]int, n int, s *Server) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		x := kv{Key: k, Count: v}
		if s != nil {
			x.Country = s.geo.Country(k)
		}
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

type banRow struct {
	store.Ban
	Kind          string `json:"kind"` // permanent | temporary
	Country       string `json:"country"`
	FirstSeen     int64  `json:"firstSeen"`
	LastSeen      int64  `json:"lastSeen"`
	Attempts      int    `json:"attempts"`
	NetfilterBans int    `json:"netfilterBans"`
	CoveredBy     string `json:"coveredBy,omitempty"`
	AlsoTemporary int64  `json:"alsoTemporary,omitempty"` // expiry of a netfilter ban on the same network
}

type addrAgg struct {
	addr             netip.Addr
	first, last      int64
	attempts, nfBans int
}

func (s *Server) aggregates() []addrAgg {
	rows, err := s.st.DB().Query(`SELECT addr, min(time), max(time), sum(kind='attempt'), sum(kind='ban') FROM events WHERE addr<>'' AND kind IN ('attempt','ban') GROUP BY addr`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []addrAgg
	for rows.Next() {
		var a string
		var x addrAgg
		rows.Scan(&a, &x.first, &x.last, &x.attempts, &x.nfBans)
		if p, err := netip.ParseAddr(a); err == nil {
			x.addr = p
			out = append(out, x)
		}
	}
	return out
}

func fill(row *banRow, aggs []addrAgg) {
	p, err := store.ParsePrefix(row.Network)
	if err != nil {
		return
	}
	for _, a := range aggs {
		if !p.Contains(a.addr) {
			continue
		}
		if row.FirstSeen == 0 || a.first < row.FirstSeen {
			row.FirstSeen = a.first
		}
		if a.last > row.LastSeen {
			row.LastSeen = a.last
		}
		row.Attempts += a.attempts
		row.NetfilterBans += a.nfBans
	}
}

func (s *Server) listBans(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := s.ctx(r)
	defer cancel()
	act, err := s.st.ActiveBans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	temp, _ := s.mc.ActiveBans(ctx)
	tempBy := map[string]int64{}
	for _, t := range temp {
		if n, err := rules.Normalize(t.Network); err == nil {
			tempBy[n] = t.Expires
		}
	}
	aggs := s.aggregates()
	var prefixes []netip.Prefix
	for _, b := range act {
		if p, err := store.ParsePrefix(b.Network); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	out := []banRow{}
	for _, b := range act {
		row := banRow{Ban: b, Kind: "permanent", Country: s.geo.Country(b.Network), AlsoTemporary: tempBy[b.Network]}
		delete(tempBy, b.Network)
		if p, err := store.ParsePrefix(b.Network); err == nil {
			for _, o := range prefixes {
				if o.Bits() < p.Bits() && o.Contains(p.Addr()) {
					row.CoveredBy = o.String()
				}
			}
		}
		fill(&row, aggs)
		out = append(out, row)
	}
	for n, exp := range tempBy {
		e := exp
		row := banRow{Ban: store.Ban{Network: n, Source: "netfilter", Reason: "temporary ban by mailcow netfilter", Expires: &e, Active: true},
			Kind: "temporary", Country: s.geo.Country(n)}
		fill(&row, aggs)
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].LastSeen > out[j].LastSeen })
	writeJSON(w, 200, out)
}

func (s *Server) banDetail(w http.ResponseWriter, r *http.Request) {
	n, err := s.network(r.URL.Query().Get("network"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	b, err := s.st.BanByNetwork(n)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	evs, err := s.st.Events(store.EventQuery{Network: n, Limit: 1000})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if evs == nil {
		evs = []store.StoredEvent{}
	}
	var decisions []store.Decision
	all, _ := s.st.Decisions(100000)
	for _, d := range all {
		if d.Network == n {
			decisions = append(decisions, d)
		}
	}
	_, prot := rules.Protected(n, nil)
	writeJSON(w, 200, map[string]any{"network": n, "ban": b, "events": evs, "decisions": decisions, "country": s.geo.Country(n), "protected": prot})
}

type banReq struct {
	Network string `json:"network"`
	Expires *int64 `json:"expires"`
	Note    string `json:"note"`
	Widen   bool   `json:"widen"`
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		writeErr(w, 400, "bad request: "+err.Error())
		return false
	}
	return true
}

// checkBannable normalizes a network and refuses protected ones.
func (s *Server) checkBannable(ctx context.Context, raw string) (string, error) {
	n, err := rules.Normalize(raw)
	if err != nil {
		return "", err
	}
	allow, err := s.eng.Allowlist(ctx)
	if err != nil {
		return "", fmt.Errorf("can't read mailcow's allowlist, so nothing can be banned right now: %w", err)
	}
	if why, prot := rules.Protected(n, allow); prot {
		return "", fmt.Errorf("%s can't be banned: %s", n, why)
	}
	return n, nil
}

func (s *Server) addBan(w http.ResponseWriter, r *http.Request) {
	var req banReq
	if !decode(w, r, &req) {
		return
	}
	ctx, cancel := s.ctx(r)
	defer cancel()
	n, err := s.checkBannable(ctx, req.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Expires != nil && *req.Expires <= now() {
		writeErr(w, 400, "the expiry date is in the past")
		return
	}
	s.eng.Lock()
	old, err := s.st.BanByNetwork(n)
	if err == nil && old != nil && old.Active {
		s.eng.Unlock()
		writeErr(w, 409, n+" is already banned")
		return
	}
	b := &store.Ban{Network: n, Source: "manual", Reason: "added by hand", Note: req.Note, Created: now(), Expires: req.Expires, Active: true}
	err = s.st.PutBan(b)
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"ban": b, "warning": s.reconcile(r)})
}

func (s *Server) editBan(w http.ResponseWriter, r *http.Request) {
	var req banReq
	if !decode(w, r, &req) {
		return
	}
	n, err := s.network(req.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Expires != nil && *req.Expires <= now() {
		writeErr(w, 400, "the expiry date is in the past")
		return
	}
	s.eng.Lock()
	b, err := s.st.BanByNetwork(n)
	if err != nil || b == nil || !b.Active {
		s.eng.Unlock()
		writeErr(w, 404, n+" is not banned by cowguard")
		return
	}
	if !sameTime(b.Expires, req.Expires) {
		b.HandSet = true // the owner chose this end date; ban length changes leave it
	}
	b.Expires, b.Note = req.Expires, req.Note
	if req.Widen {
		p, _ := store.ParsePrefix(n)
		bits := 24
		if p.Addr().Is6() {
			bits = 64
		}
		if p.Bits() <= bits {
			s.eng.Unlock()
			writeErr(w, 400, n+" is already /"+strconv.Itoa(p.Bits()))
			return
		}
		ctx, cancel := s.ctx(r)
		defer cancel()
		wide, err := s.checkBannable(ctx, netip.PrefixFrom(p.Addr(), bits).Masked().String())
		if err != nil {
			s.eng.Unlock()
			writeErr(w, 400, err.Error())
			return
		}
		if err := s.st.Unban(n, now()); err != nil {
			s.eng.Unlock()
			writeErr(w, 500, err.Error())
			return
		}
		if old, err := s.st.BanByNetwork(wide); err == nil && old != nil && old.Active {
			// the wider network is banned already: keep that ban as it is
			s.eng.Unlock()
			writeJSON(w, 200, map[string]any{"ban": old, "warning": s.reconcile(r)})
			return
		}
		nb := *b
		nb.ID, nb.Network, nb.Created, nb.Unbanned = 0, wide, now(), nil
		nb.Reason = b.Reason + " (widened from " + n + ")"
		if nb.Source == "mailcow" {
			nb.Source = "manual" // the /24 is cowguard's now; it is not an entry made in mailcow
		}
		b = &nb
	}
	err = s.st.PutBan(b)
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ban": b, "warning": s.reconcile(r)})
}

func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	n, err := s.network(r.URL.Query().Get("network"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx, cancel := s.ctx(r)
	defer cancel()
	done := false
	s.eng.Lock()
	if b, _ := s.st.BanByNetwork(n); b != nil && b.Active {
		if err := s.st.Unban(n, now()); err != nil {
			s.eng.Unlock()
			writeErr(w, 500, err.Error())
			return
		}
		s.st.ResetStrikes(n) // the owner lifted it: a later ban starts at the first step again
		done = true
	}
	s.eng.Unlock()
	temp, err := s.mc.ActiveBans(ctx)
	if err != nil && !done {
		writeErr(w, 502, "mailcow's Redis is not reachable: "+err.Error())
		return
	}
	for _, t := range temp {
		if tn, _ := rules.Normalize(t.Network); tn == n {
			if err := s.mc.QueueUnban(ctx, t.Network); err != nil {
				writeErr(w, 502, err.Error())
				return
			}
			done = true
		}
	}
	if !done {
		writeErr(w, 404, n+" is not banned")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

func (s *Server) listAllow(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := s.ctx(r)
	defer cancel()
	entries, err := s.st.AllowEntries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ours := map[string]bool{}
	list := []store.AllowEntry{}
	for _, e := range entries {
		if e.On {
			list = append(list, e)
			ours[e.Network] = true
		}
	}
	mc := []string{}
	if m, err := s.mc.Allowlist(ctx); err == nil {
		for _, x := range m {
			if !ours[x] {
				mc = append(mc, x)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"cowguard": list, "mailcow": mc})
}

func (s *Server) addAllow(w http.ResponseWriter, r *http.Request) {
	var req banReq
	if !decode(w, r, &req) {
		return
	}
	n, err := rules.Normalize(req.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p, _ := store.ParsePrefix(n)
	s.eng.Lock()
	var lifted []string
	act, _ := s.st.ActiveBans()
	for _, b := range act {
		if bp, err := store.ParsePrefix(b.Network); err == nil && bp.Overlaps(p) {
			s.st.Unban(b.Network, now())
			s.st.ResetStrikes(b.Network)
			lifted = append(lifted, b.Network)
		}
	}
	err = s.st.SetAllow(n, req.Note, true)
	s.eng.Unlock()
	s.rebuildBlocklists() // an allowlisted network is never blocked
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"network": n, "unbanned": lifted, "warning": s.reconcile(r)})
}

func (s *Server) delAllow(w http.ResponseWriter, r *http.Request) {
	n, err := rules.Normalize(r.URL.Query().Get("network"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.eng.Lock()
	err = s.st.SetAllow(n, "", false)
	s.eng.Unlock()
	s.rebuildBlocklists()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	st, err := s.st.Settings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	old, _ := s.st.Settings()
	st := old // fields the page leaves out keep their value
	if !decode(w, r, &st) {
		return
	}
	for name, v := range map[string]int{"R1 bans": st.R1Bans, "R2 addresses": st.R2IPs, "R2 days": st.R2Days, "R3 attempts": st.R3Attempts, "R3 minutes": st.R3Minutes} {
		if v < 0 || v > 100000 {
			writeErr(w, 400, name+" must be between 0 and 100000 (0 turns the rule off)")
			return
		}
	}
	if st.R1Bans == 1 || st.R2IPs == 1 || (st.R3Attempts > 0 && st.R3Attempts < 3) {
		writeErr(w, 400, "that threshold would ban after a single mistake; use at least 2 bans, 2 addresses and 3 attempts")
		return
	}
	if (st.R2IPs > 0 && st.R2Days == 0) || (st.R3Attempts > 0 && st.R3Minutes == 0) {
		writeErr(w, 400, "a rule that is on needs a time window above 0")
		return
	}
	if st.RemindDays < 1 || st.RemindDays > 365 {
		writeErr(w, 400, "the update reminder must be between 1 and 365 days")
		return
	}
	if st.Escalate && (st.FirstDays < 1 || st.SecondDays < st.FirstDays || st.SecondDays > 3650) {
		writeErr(w, 400, "ban lengths: the first must be at least 1 day, the second at least as long as the first, and at most 3650 days")
		return
	}
	if err := s.st.SaveSettings(st); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if old.Escalate != st.Escalate || old.FirstDays != st.FirstDays || old.SecondDays != st.SecondDays {
		if err := s.eng.ApplyBanLengths(); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// run the rules now, so the owner sees the effect of the new settings at once
	ctx, cancel := s.ctx(r)
	defer cancel()
	ds, err := s.eng.Evaluate(ctx)
	if err != nil {
		writeJSON(w, 200, map[string]any{"settings": st, "banned": 0, "warning": "saved; the rules will run within 30 seconds (" + err.Error() + ")"})
		return
	}
	banned := 0
	for _, d := range ds {
		if d.Applied {
			banned++
		}
	}
	writeJSON(w, 200, map[string]any{"settings": st, "banned": banned, "warning": s.reconcile(r)})
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	evs, err := s.st.Events(store.EventQuery{Limit: limit})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type evRow struct {
		store.StoredEvent
		Country string `json:"country"`
	}
	out := make([]evRow, 0, len(evs))
	for _, e := range evs {
		c := ""
		if e.Kind != nflog.Other {
			c = s.geo.Country(e.IP)
		}
		out = append(out, evRow{e, c})
	}
	ds, _ := s.st.Decisions(limit)
	if ds == nil {
		ds = []store.Decision{}
	}
	writeJSON(w, 200, map[string]any{"events": out, "decisions": ds})
}

func (s *Server) pending(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.eng.Pending())
}

// network reads a network the page names. One cowguard would not accept for a new
// ban (wider than /16 or /48) is still accepted when it is on the ban list, as
// entries imported from mailcow can be, so it can be shown and unbanned.
func (s *Server) network(raw string) (string, error) {
	n, err := rules.Normalize(raw)
	if err == nil {
		return n, nil
	}
	if p, perr := store.ParsePrefix(strings.TrimSpace(raw)); perr == nil {
		if b, _ := s.st.BanByNetwork(p.String()); b != nil {
			return p.String(), nil
		}
	}
	return "", err
}

// mailcowStatus is the latest mailcow version check, or nil before the first one.
func (s *Server) mailcowStatus() any {
	if s.x.Watcher == nil {
		return nil
	}
	if st := s.x.Watcher.Status(); st.Checked > 0 {
		return st
	}
	return nil
}

func sameTime(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
