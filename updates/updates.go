// Package updates watches the installed mailcow version against mailcow's
// releases and security advisories on GitHub.
package updates

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Release is a published mailcow release.
type Release struct {
	Tag       string `json:"tag"`
	Published int64  `json:"published"`
	URL       string `json:"url"`
	Security  bool   `json:"security"` // its notes mention a security fix or a CVE
}

// Advisory is a published GitHub security advisory for mailcow.
type Advisory struct {
	ID        string `json:"id"`
	CVE       string `json:"cve,omitempty"`
	Summary   string `json:"summary"`
	Severity  string `json:"severity"` // low | medium | high | critical
	URL       string `json:"url"`
	Fixed     string `json:"fixed"` // first release with the fix; empty if none yet
	Published int64  `json:"published"`
}

// Status is what the page shows and what alerts are sent for.
type Status struct {
	Installed  string     `json:"installed"`
	Latest     string     `json:"latest"`
	Level      string     `json:"level"` // ok | reminder | security | urgent | unknown
	Message    string     `json:"message"`
	Key        string     `json:"-"` // one alert per key
	Behind     []Release  `json:"behind"`
	Advisories []Advisory `json:"advisories"` // those the installed version lacks the fix for
	Checked    int64      `json:"checked"`
	Error      string     `json:"error,omitempty"`
}

var (
	tagRe     = regexp.MustCompile(`^\d{4}-\d{2}[a-z]?$`)
	tagInText = regexp.MustCompile(`\d{4}-\d{2}[a-z]?\b`)
	verRe     = regexp.MustCompile(`\$MAILCOW_GIT_VERSION\s*=\s*"([^"]*)"`)
	secRe     = regexp.MustCompile(`(?i)\bsecurity\b|\bCVE-\d{4}-\d+`)
)

// newer reports whether release tag a is newer than b. mailcow tags are
// YYYY-MM with an optional letter for follow-ups, so they sort as text.
func newer(a, b string) bool { return a > b }

// Installed reads the version from mailcow's data/web/inc/app_info.inc.php.
func Installed(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	m := verRe.FindSubmatch(b)
	if m == nil || !tagRe.Match(m[1]) {
		return "", fmt.Errorf("no mailcow version found in %s", path)
	}
	return string(m[1]), nil
}

var rank = map[string]int{"ok": 0, "reminder": 1, "security": 2, "urgent": 3}

// Assess compares the installed version with releases and advisories.
func Assess(installed string, rel []Release, adv []Advisory, now int64, remindDays int) Status {
	s := Status{Installed: installed, Level: "ok", Behind: []Release{}, Advisories: []Advisory{}, Checked: now}
	for _, r := range rel {
		if s.Latest == "" || newer(r.Tag, s.Latest) {
			s.Latest = r.Tag
		}
	}
	if installed == "" {
		s.Level = "unknown"
		s.Message = "cowguard can't read the installed mailcow version."
		return s
	}
	for _, r := range rel {
		if newer(r.Tag, installed) {
			s.Behind = append(s.Behind, r)
		}
	}
	sort.Slice(s.Behind, func(i, j int) bool { return s.Behind[i].Published < s.Behind[j].Published })
	for _, a := range adv {
		if a.Fixed != "" && newer(a.Fixed, installed) {
			s.Advisories = append(s.Advisories, a)
		}
	}
	sort.Slice(s.Advisories, func(i, j int) bool { return s.Advisories[i].ID < s.Advisories[j].ID })

	raise := func(level, key, msg string) {
		if rank[level] > rank[s.Level] {
			s.Level, s.Key, s.Message = level, key, msg
		}
	}
	if len(s.Behind) > 0 {
		oldest := s.Behind[0]
		if days := (now - oldest.Published) / 86400; days >= int64(remindDays) {
			raise("reminder", "reminder:"+s.Latest, fmt.Sprintf("mailcow %s has been out for %d days and is not installed (you run %s).", oldest.Tag, days, installed))
		}
		for _, r := range s.Behind {
			if r.Security {
				raise("security", "security:"+r.Tag, fmt.Sprintf("mailcow %s fixes security problems; you run %s.", r.Tag, installed))
			}
		}
	}
	if len(s.Advisories) > 0 {
		var ids, worst []string
		fix := ""
		for _, a := range s.Advisories {
			ids = append(ids, a.ID)
			if a.Severity == "critical" || a.Severity == "high" {
				worst = append(worst, a.Severity+": "+describe(a))
			}
			if newer(a.Fixed, fix) {
				fix = a.Fixed
			}
		}
		key := strings.Join(ids, ",")
		if len(worst) > 0 {
			raise("urgent", "urgent:"+key, fmt.Sprintf("mailcow %s has a known security hole (%s). Update to %s or later.", installed, strings.Join(worst, "; "), fix))
		} else {
			raise("security", "security:"+key, fmt.Sprintf("mailcow %s has %d known security %s of lower severity. Update to %s or later.", installed, len(ids), plural(len(ids), "problem", "problems"), fix))
		}
	}
	if s.Level == "ok" {
		s.Message = "mailcow " + installed + " is up to date."
		if len(s.Behind) > 0 {
			s.Message = fmt.Sprintf("mailcow %s is out; you run %s.", s.Latest, installed)
		}
	}
	return s
}

func describe(a Advisory) string {
	d := a.ID
	if a.CVE != "" {
		d = a.CVE
	}
	if a.Summary != "" {
		d += " " + a.Summary
	}
	return d
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// Checker reads releases and advisories from the GitHub API.
type Checker struct {
	API    string // https://api.github.com/repos/mailcow/mailcow-dockerized
	Client *http.Client
	UA     string
}

func (c *Checker) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", c.API+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if c.UA != "" {
		req.Header.Set("User-Agent", c.UA)
	}
	res, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("GitHub answered %s for %s", res.Status, path)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(v)
}

func ts(s string) int64 {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return 0
	}
	return t.Unix()
}

// Fetch returns mailcow's published releases (newest first) and its published
// security advisories.
func (c *Checker) Fetch(ctx context.Context) ([]Release, []Advisory, error) {
	var rr []struct {
		Tag        string `json:"tag_name"`
		Published  string `json:"published_at"`
		URL        string `json:"html_url"`
		Body       string `json:"body"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := c.get(ctx, "/releases?per_page=30", &rr); err != nil {
		return nil, nil, err
	}
	var rel []Release
	for _, r := range rr {
		if r.Draft || r.Prerelease || !tagRe.MatchString(r.Tag) {
			continue
		}
		rel = append(rel, Release{Tag: r.Tag, Published: ts(r.Published), URL: r.URL, Security: secRe.MatchString(r.Body)})
	}
	var aa []struct {
		ID        string  `json:"ghsa_id"`
		CVE       *string `json:"cve_id"`
		Summary   string  `json:"summary"`
		Severity  string  `json:"severity"`
		URL       string  `json:"html_url"`
		Published string  `json:"published_at"`
		Vulns     []struct {
			Patched string `json:"patched_versions"`
		} `json:"vulnerabilities"`
	}
	if err := c.get(ctx, "/security-advisories?state=published&per_page=100", &aa); err != nil {
		return rel, nil, err
	}
	var adv []Advisory
	for _, a := range aa {
		x := Advisory{ID: a.ID, Summary: a.Summary, Severity: strings.ToLower(a.Severity), URL: a.URL, Published: ts(a.Published)}
		if a.CVE != nil {
			x.CVE = *a.CVE
		}
		for _, v := range a.Vulns {
			if t := tagInText.FindString(v.Patched); t != "" && (x.Fixed == "" || newer(t, x.Fixed)) {
				x.Fixed = t
			}
		}
		adv = append(adv, x)
	}
	return rel, adv, nil
}
