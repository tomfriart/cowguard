// Package engine runs cowguard's loops: copy NETFILTER_LOG into the store,
// evaluate the rules, and mirror bans and the allowlist into mailcow.
package engine

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"

	"cowguard/mailcow"
	"cowguard/nflog"
	"cowguard/rules"
	"cowguard/store"
)

type Engine struct {
	st  *store.Store
	mc  *mailcow.Client
	log *slog.Logger
	mu  sync.Mutex // serialises Evaluate/Reconcile with actions from the web page
	// what the latest Evaluate found in dry run (not yet banned, not covered)
	pending []store.Decision
	// when the rules last ran, and how many bans that run added
	lastCheck int64
	lastNew   int
	Now       func() int64
}

func New(st *store.Store, mc *mailcow.Client, log *slog.Logger) *Engine {
	return &Engine{st: st, mc: mc, log: log, Now: func() int64 { return time.Now().Unix() }}
}

// Lock lets callers (the web API) change bans without racing a reconcile.
func (e *Engine) Lock()   { e.mu.Lock() }
func (e *Engine) Unlock() { e.mu.Unlock() }

// Collect copies new NETFILTER_LOG entries into the store.
func (e *Engine) Collect(ctx context.Context) (int, error) {
	n := int64(500)
	if old, err := e.st.Events(store.EventQuery{Limit: 1}); err == nil && len(old) == 0 {
		n = 10000
	}
	lines, err := e.mc.ReadLog(ctx, n)
	if err != nil {
		return 0, err
	}
	evs := make([]nflog.Event, 0, len(lines))
	for i := len(lines) - 1; i >= 0; i-- { // oldest first
		ev, err := nflog.Parse(lines[i])
		if err != nil {
			continue
		}
		evs = append(evs, ev)
	}
	return e.st.AddEvents(evs)
}

// Evaluate runs the rules. New decisions are stored; outside dry run they become bans.
func (e *Engine) Evaluate(ctx context.Context) ([]store.Decision, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.st.Settings()
	if err != nil {
		return nil, err
	}
	now := e.Now()
	bans, err := e.st.Events(store.EventQuery{Kind: nflog.Ban})
	if err != nil {
		return nil, err
	}
	days := st.R2Days
	if days < 30 {
		days = 30
	}
	atts, err := e.st.Events(store.EventQuery{Kind: nflog.Attempt, Since: now - int64(days)*86400})
	if err != nil {
		return nil, err
	}
	all, err := e.st.AllBans()
	if err != nil {
		return nil, err
	}
	allow, err := e.Allowlist(ctx)
	if err != nil {
		return nil, err // never ban without knowing mailcow's allowlist
	}
	seen, err := e.st.RulesByAddr()
	if err != nil {
		return nil, err
	}
	ds := rules.Evaluate(rules.Input{Now: now, Events: append(bans, atts...), Bans: all, Allow: allow, Settings: st, RulesSeen: seen})
	e.pending = nil
	if st.DryRun {
		e.pending = append([]store.Decision{}, ds...)
	}
	var out []store.Decision
	for _, d := range ds {
		d.Applied = !st.DryRun
		if d.Applied {
			b := &store.Ban{Network: d.Network, Source: "rule", Rule: d.Rule, Reason: d.Reason, Created: now, Active: true, EvidenceIDs: d.EvidenceIDs}
			if old, _ := e.st.BanByNetwork(d.Network); old != nil {
				b.Note = old.Note
			}
			if err := e.st.PutBan(b); err != nil {
				return out, err
			}
			e.log.Info("ban", "network", d.Network, "rule", d.Rule, "reason", d.Reason)
		} else if seen, _ := e.st.HasDecision(d.Network, d.Reason, false); seen {
			continue
		}
		if err := e.st.AddDecision(d); err != nil {
			return out, err
		}
		out = append(out, d)
	}
	e.lastCheck = now
	e.lastNew = 0
	if !st.DryRun {
		e.lastNew = len(out)
	}
	return out, nil
}

// Reconcile makes mailcow's denylist and allowlist match the store.
func (e *Engine) Reconcile(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()

	deny, err := e.mc.Denylist(ctx)
	if err != nil {
		return err
	}
	perm, _ := e.mc.PermBanTimes(ctx)
	inRedis := map[string]string{} // normalized → field as stored
	for _, raw := range deny {
		n, err := rules.Normalize(raw)
		if err != nil {
			n = raw
		}
		inRedis[n] = raw
	}

	// expire
	act, err := e.st.ActiveBans()
	if err != nil {
		return err
	}
	for _, b := range act {
		if b.Expires != nil && *b.Expires <= now {
			if err := e.st.Unban(b.Network, now); err != nil {
				return err
			}
			e.log.Info("expired", "network", b.Network)
		}
	}

	// import entries made in mailcow; remove the ones cowguard unbanned
	for n, raw := range inRedis {
		b, err := e.st.BanByNetwork(n)
		if err != nil {
			return err
		}
		switch {
		case b == nil:
			created := perm[raw]
			if created == 0 {
				created = now
			}
			if err := e.st.PutBan(&store.Ban{Network: n, Source: "mailcow", Reason: "added in mailcow", Created: created, Active: true}); err != nil {
				return err
			}
			e.log.Info("imported", "network", n)
		case !b.Active && !b.Cleared:
			// unbanned or expired in cowguard: remove it from mailcow once
			if err := e.mc.SetDeny(ctx, raw, false); err != nil {
				return err
			}
			if err := e.st.MarkCleared(n); err != nil {
				return err
			}
			e.log.Info("removed from denylist", "network", n)
		case !b.Active:
			// added again in mailcow after cowguard removed it
			nb := &store.Ban{Network: n, Source: "mailcow", Reason: "added in mailcow", Note: b.Note, Created: now, Active: true}
			if err := e.st.PutBan(nb); err != nil {
				return err
			}
			e.log.Info("imported again", "network", n)
		}
	}

	// every active ban must be in the denylist
	act, err = e.st.ActiveBans()
	if err != nil {
		return err
	}
	for _, b := range act {
		if _, ok := inRedis[b.Network]; ok {
			continue
		}
		if b.Source == "mailcow" {
			// the owner deleted it in mailcow's admin page: respect that
			if err := e.st.Unban(b.Network, now); err != nil {
				return err
			}
			if err := e.st.MarkCleared(b.Network); err != nil {
				return err
			}
			e.log.Info("deleted in mailcow", "network", b.Network)
			continue
		}
		if err := e.mc.SetDeny(ctx, b.Network, true); err != nil {
			return err
		}
	}

	// allowlist mirror
	entries, err := e.st.AllowEntries()
	if err != nil {
		return err
	}
	for _, a := range entries {
		if err := e.mc.SetAllow(ctx, a.Network, a.On); err != nil {
			return err
		}
		if !a.On {
			if err := e.st.DeleteAllow(a.Network); err != nil {
				return err
			}
		}
	}
	return nil
}

// Run collects every 10 s and evaluates + reconciles every 30 s until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for i := 0; ; i++ {
		if n, err := e.Collect(ctx); err != nil {
			e.log.Warn("collect", "err", err)
		} else if n > 0 {
			e.log.Debug("collected", "events", n)
		}
		if i%3 == 0 {
			if _, err := e.Evaluate(ctx); err != nil {
				e.log.Warn("evaluate", "err", err)
			}
			if err := e.Reconcile(ctx); err != nil {
				e.log.Warn("reconcile", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Allowlist returns cowguard's allowlist plus mailcow's own F2B_WHITELIST.
// Host names in mailcow's list are resolved, as mailcow's netfilter does.
func (e *Engine) Allowlist(ctx context.Context) ([]string, error) {
	out, err := e.st.Allowlist()
	if err != nil {
		return nil, err
	}
	mc, err := e.mc.Allowlist(ctx)
	if err != nil {
		return nil, err
	}
	for _, entry := range mc {
		if _, err := store.ParsePrefix(entry); err == nil {
			out = append(out, entry)
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := net.DefaultResolver.LookupHost(rctx, entry)
		cancel()
		if err != nil {
			e.log.Warn("can't resolve mailcow allowlist entry", "entry", entry, "err", err)
			continue
		}
		out = append(out, addrs...)
	}
	return out, nil
}

// Pending returns what the latest evaluation would ban in dry run.
func (e *Engine) Pending() []store.Decision {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]store.Decision{}, e.pending...)
}

// LastCheck returns when the rules last ran and how many bans that run added.
func (e *Engine) LastCheck() (int64, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastCheck, e.lastNew
}
