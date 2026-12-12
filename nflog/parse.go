// Package nflog parses entries of mailcow's NETFILTER_LOG Redis list.
package nflog

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

type Kind string

const (
	Attempt Kind = "attempt"
	Ban     Kind = "ban"
	Unban   Kind = "unban"
	Other   Kind = "other"
)

// Event is one parsed NETFILTER_LOG entry.
type Event struct {
	Time    int64  `json:"time"`
	Kind    Kind   `json:"kind"`
	IP      string `json:"ip"` // bare IP (attempts) or CIDR (bans) as logged
	Rule    int    `json:"rule,omitempty"`
	Service string `json:"service,omitempty"`
	User    string `json:"user,omitempty"`
	Raw     string `json:"raw,omitempty"` // the original log line that matched
	Message string `json:"message"`
	Minutes int    `json:"minutes,omitempty"`
	// Seq numbers identical entries (same time and message) from the oldest, so a
	// burst of repeated lines in one second is kept as separate events.
	Seq int `json:"-"`
}

var (
	reAttempt = regexp.MustCompile(`^(\S+) matched rule id (\d+) \((.*)\)$`)
	reBan     = regexp.MustCompile(`^Banning (\S+) for (\d+) minutes`)
	reUnban   = regexp.MustCompile(`^Unbanning (\S+)`)
	reLogin   = regexp.MustCompile(`Login failed for user (.+) with service (\w*)`)
)

// Parse decodes one JSON line of NETFILTER_LOG.
func Parse(jsonLine string) (Event, error) {
	var in struct {
		Time    int64  `json:"time"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(strings.ToValidUTF8(jsonLine, "�")), &in); err != nil {
		return Event{}, err
	}
	msg := strings.ToValidUTF8(in.Message, "�")
	ev := Event{Time: in.Time, Kind: Other, Message: msg}
	if m := reAttempt.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.IP, ev.Raw = Attempt, m[1], m[3]
		ev.Rule, _ = strconv.Atoi(m[2])
		if l := reLogin.FindStringSubmatch(m[3]); l != nil {
			ev.User, ev.Service = l[1], l[2]
		}
	} else if m := reBan.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.IP = Ban, m[1]
		ev.Minutes, _ = strconv.Atoi(m[2])
	} else if m := reUnban.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.IP = Unban, m[1]
	}
	return ev, nil
}
