package updates

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"

	"cowguard/notify"
	"cowguard/store"
)

// Watcher checks for mailcow updates and sends an alert once per new problem.
type Watcher struct {
	St       *store.Store
	Checker  *Checker
	InfoPath string
	Client   *http.Client // for alerts
	Now      func() int64
	Log      *slog.Logger

	mu     sync.Mutex
	status Status
}

// Status returns the latest check.
func (w *Watcher) Status() Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

// NotifyConfig returns the saved alert channels.
func NotifyConfig(st *store.Store) notify.Config {
	var c notify.Config
	if raw, _ := st.Get("notify"); raw != "" {
		json.Unmarshal([]byte(raw), &c)
	}
	return c
}

// Check reads the installed version, asks GitHub, stores the result and sends
// an alert for a problem that has not been alerted yet.
func (w *Watcher) Check(ctx context.Context) Status {
	now := w.Now()
	installed, ierr := Installed(w.InfoPath)
	set, _ := w.St.Settings()
	rel, adv, err := w.Checker.Fetch(ctx)
	var s Status
	switch {
	case err != nil && rel == nil:
		s = Status{Installed: installed, Level: "unknown", Behind: []Release{}, Advisories: []Advisory{}, Checked: now,
			Message: "cowguard couldn't check for mailcow updates.", Error: err.Error()}
	default:
		s = Assess(installed, rel, adv, now, set.RemindDays)
		if ierr != nil {
			s.Error = ierr.Error()
		}
		if err != nil { // releases came, the advisories did not: reminders still work
			s.Error = err.Error()
		}
	}
	w.mu.Lock()
	w.status = s
	w.mu.Unlock()
	if err != nil {
		w.Log.Warn("mailcow update check", "err", err)
	}
	w.alert(ctx, s)
	return s
}

var titles = map[string]string{
	"urgent":   "mailcow security update needed",
	"security": "mailcow security update available",
	"reminder": "mailcow update waiting",
}

func (w *Watcher) alert(ctx context.Context, s Status) {
	title, ok := titles[s.Level]
	if !ok || s.Key == "" {
		return
	}
	cfg := NotifyConfig(w.St)
	if !cfg.Configured() {
		return
	}
	link := ""
	if len(s.Advisories) > 0 {
		link = s.Advisories[0].URL
	} else if len(s.Behind) > 0 {
		link = s.Behind[len(s.Behind)-1].URL
	}
	m := notify.Message{Title: title, Text: s.Message, Link: link, Urgent: s.Level == "urgent"}
	// each channel on its own: one that fails is tried again at the next check,
	// without repeating the alert on the one that worked
	for _, ch := range []struct {
		name string
		cfg  notify.Config
	}{
		{"ntfy", notify.Config{NtfyURL: cfg.NtfyURL, NtfyToken: cfg.NtfyToken}},
		{"discord", notify.Config{DiscordURL: cfg.DiscordURL}},
	} {
		key := "notified:" + ch.name + ":" + s.Key
		if !ch.cfg.Configured() {
			continue
		}
		if done, _ := w.St.Get(key); done != "" {
			continue
		}
		if err := notify.Send(ctx, w.Client, ch.cfg, m); err != nil {
			w.Log.Warn("alert", "channel", ch.name, "err", err)
			continue
		}
		w.St.Put(key, "1")
	}
}
