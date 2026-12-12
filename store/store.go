// Package store keeps cowguard's state in SQLite: events copied from
// NETFILTER_LOG, bans, rule decisions, the allowlist and settings.
package store

import (
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"

	"cowguard/nflog"

	_ "modernc.org/sqlite"
)

type Store struct{ db *sql.DB }

type Ban struct {
	ID          int64   `json:"id"`
	Network     string  `json:"network"`
	Source      string  `json:"source"` // rule | manual | mailcow
	Rule        string  `json:"rule,omitempty"`
	Reason      string  `json:"reason"`
	Note        string  `json:"note"`
	Created     int64   `json:"created"`
	Expires     *int64  `json:"expires"`
	Active      bool    `json:"active"`
	Unbanned    *int64  `json:"unbanned,omitempty"`
	EvidenceIDs []int64 `json:"evidence,omitempty"`
	// Cleared: an inactive ban whose entry cowguard already removed from mailcow.
	Cleared bool `json:"-"`
	// Strikes: which step of the escalating ban lengths a rule ban is on (0: none)
	Strikes int `json:"strikes,omitempty"`
	// Started: when the current step began (its end date counts from here; 0: Created)
	Started int64 `json:"-"`
	// HandSet: the owner set the end date; changing the ban lengths leaves it alone
	HandSet bool `json:"-"`
}

type Settings struct {
	DryRun     bool `json:"dryRun"`
	R1Bans     int  `json:"r1Bans"`
	R2IPs      int  `json:"r2IPs"`
	R2Days     int  `json:"r2Days"`
	R3Attempts int  `json:"r3Attempts"`
	R3Minutes  int  `json:"r3Minutes"`
	// Escalate: rule bans last FirstDays, then SecondDays when the address comes back, then for good
	Escalate   bool `json:"escalate"`
	FirstDays  int  `json:"firstDays"`
	SecondDays int  `json:"secondDays"`
	// RemindDays: show a reminder when a mailcow release has not been installed for this long
	RemindDays int `json:"remindDays"`
}

var DefaultSettings = Settings{DryRun: true, R1Bans: 2, R2IPs: 3, R2Days: 30, R3Attempts: 10, R3Minutes: 60, Escalate: true, FirstDays: 90, SecondDays: 365, RemindDays: 14}

type EventQuery struct {
	Network string // IP or CIDR; events whose address lies inside it
	Since   int64
	Kind    nflog.Kind
	Limit   int // 0 = no limit
}

type StoredEvent struct {
	ID int64 `json:"id"`
	nflog.Event
}

type Decision struct {
	Time        int64   `json:"time"`
	Network     string  `json:"network"`
	Rule        string  `json:"rule"`
	Reason      string  `json:"reason"`
	EvidenceIDs []int64 `json:"evidence"`
	Applied     bool    `json:"applied"`
}

type AllowEntry struct {
	Network string `json:"network"`
	Note    string `json:"note"`
	On      bool   `json:"on"`
	// Ours: cowguard wrote this entry into mailcow (it was not there already)
	Ours bool `json:"-"`
}

const eventsSchema = `
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, time INTEGER, kind TEXT, ip TEXT, addr TEXT, ipnum INTEGER,
  rule INTEGER, service TEXT, user TEXT, raw TEXT, message TEXT, minutes INTEGER, seq INTEGER NOT NULL DEFAULT 0,
  UNIQUE(time, message, seq));
CREATE INDEX IF NOT EXISTS events_time ON events(time);
CREATE INDEX IF NOT EXISTS events_ipnum ON events(ipnum);
CREATE INDEX IF NOT EXISTS events_addr ON events(addr);
`

const schema = `
CREATE TABLE IF NOT EXISTS bans(id INTEGER PRIMARY KEY, network TEXT UNIQUE, source TEXT, rule TEXT, reason TEXT, note TEXT,
  created INTEGER, expires INTEGER, active INTEGER, unbanned INTEGER, evidence TEXT);
CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY, time INTEGER, network TEXT, rule TEXT, reason TEXT, evidence TEXT, applied INTEGER);
CREATE TABLE IF NOT EXISTS allow(network TEXT PRIMARY KEY, note TEXT, on_ INTEGER, ours INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1), json TEXT);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS blocklists(id INTEGER PRIMARY KEY, name TEXT, url TEXT UNIQUE, on_ INTEGER, builtin INTEGER,
  entries INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL DEFAULT 0, tried INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '',
  dropped INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL DEFAULT '');
`

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	// added after the first release; fails harmlessly when the column exists
	db.Exec(`ALTER TABLE bans ADD COLUMN cleared INTEGER NOT NULL DEFAULT 0`)
	// rows from before 1.0.2 were all mirrored into mailcow by cowguard
	db.Exec(`ALTER TABLE allow ADD COLUMN ours INTEGER NOT NULL DEFAULT 1`)
	db.Exec(`ALTER TABLE bans ADD COLUMN strikes INTEGER NOT NULL DEFAULT 0`)
	db.Exec(`ALTER TABLE bans ADD COLUMN started INTEGER NOT NULL DEFAULT 0`)
	db.Exec(`ALTER TABLE bans ADD COLUMN handset INTEGER NOT NULL DEFAULT 0`)
	for _, b := range DefaultBlocklists {
		db.Exec(`INSERT OR IGNORE INTO blocklists(name,url,on_,builtin) VALUES(?,?,1,1)`, b.Name, b.URL)
	}
	if err := migrateEvents(db); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(eventsSchema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// migrateEvents rebuilds a 1.0 events table, unique on (time, message), as one
// unique on (time, message, seq). Event ids are kept, so ban evidence still points
// at the right rows.
func migrateEvents(db *sql.DB) error {
	var def string
	err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='events'`).Scan(&def)
	if err == sql.ErrNoRows || strings.Contains(def, "seq") {
		return nil
	}
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`ALTER TABLE events RENAME TO events_old`,
		eventsSchema,
		`INSERT INTO events(id,time,kind,ip,addr,ipnum,rule,service,user,raw,message,minutes,seq)
		   SELECT id,time,kind,ip,addr,ipnum,rule,service,user,raw,message,minutes,0 FROM events_old`,
		`DROP TABLE events_old`,
		eventsSchema, // the indexes went with the old table
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Close() error { return s.db.Close() }

// DB exposes the handle for read-only statistics queries.
func (s *Store) DB() *sql.DB { return s.db }

// addrOf returns the bare address of an IP or CIDR string and, for IPv4, its number.
func addrOf(ip string) (string, *int64) {
	ip = strings.SplitN(ip, "/", 2)[0]
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip, nil
	}
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		n := int64(binary.BigEndian.Uint32(b[:]))
		return a.String(), &n
	}
	return a.String(), nil
}

func (s *Store) AddEvents(evs []nflog.Event) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	st, err := tx.Prepare(`INSERT OR IGNORE INTO events(time,kind,ip,addr,ipnum,rule,service,user,raw,message,minutes,seq) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return 0, err
	}
	added := 0
	for _, e := range evs {
		addr, num := addrOf(e.IP)
		if e.IP == "" {
			addr = ""
		}
		r, err := st.Exec(e.Time, string(e.Kind), e.IP, addr, num, e.Rule, e.Service, e.User, e.Raw, e.Message, e.Minutes, e.Seq)
		if err != nil {
			return 0, err
		}
		if n, _ := r.RowsAffected(); n > 0 {
			added++
		}
	}
	return added, tx.Commit()
}

func (s *Store) Events(q EventQuery) ([]StoredEvent, error) {
	where := []string{"1=1"}
	args := []any{}
	var pfx netip.Prefix
	filterInGo := false
	if q.Network != "" {
		p, err := ParsePrefix(q.Network)
		if err != nil {
			return nil, err
		}
		pfx = p
		if p.Addr().Is4() {
			lo, hi := v4Range(p)
			where = append(where, "ipnum BETWEEN ? AND ?")
			args = append(args, lo, hi)
		} else if p.IsSingleIP() {
			where = append(where, "addr = ?")
			args = append(args, p.Addr().String())
		} else {
			where = append(where, "ipnum IS NULL AND addr LIKE '%:%'")
			filterInGo = true
		}
	}
	if q.Since > 0 {
		where = append(where, "time >= ?")
		args = append(args, q.Since)
	}
	if q.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, string(q.Kind))
	}
	sqlq := `SELECT id,time,kind,ip,rule,service,user,raw,message,minutes,addr FROM events WHERE ` + strings.Join(where, " AND ") + ` ORDER BY time DESC, id DESC`
	if q.Limit > 0 && !filterInGo {
		sqlq += " LIMIT ?"
		args = append(args, q.Limit)
	}
	rows, err := s.db.Query(sqlq, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredEvent
	for rows.Next() {
		var e StoredEvent
		var kind, addr string
		if err := rows.Scan(&e.ID, &e.Time, &kind, &e.IP, &e.Rule, &e.Service, &e.User, &e.Raw, &e.Message, &e.Minutes, &addr); err != nil {
			return nil, err
		}
		e.Kind = nflog.Kind(kind)
		if filterInGo {
			a, err := netip.ParseAddr(addr)
			if err != nil || !pfx.Contains(a) {
				continue
			}
		}
		out = append(out, e)
		if q.Limit > 0 && len(out) >= q.Limit {
			break
		}
	}
	return out, rows.Err()
}

// ParsePrefix accepts an IP or CIDR and returns the masked prefix.
func ParsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, err
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked(), nil
}

func v4Range(p netip.Prefix) (int64, int64) {
	b := p.Masked().Addr().As4()
	lo := int64(binary.BigEndian.Uint32(b[:]))
	size := int64(1) << (32 - p.Bits())
	return lo, lo + size - 1
}

const banCols = `id,network,source,rule,reason,note,created,expires,active,unbanned,evidence,cleared,strikes,started,handset`

func scanBan(sc interface{ Scan(...any) error }) (Ban, error) {
	var b Ban
	var exp, unb sql.NullInt64
	var active, cleared, handset int
	var ev string
	if err := sc.Scan(&b.ID, &b.Network, &b.Source, &b.Rule, &b.Reason, &b.Note, &b.Created, &exp, &active, &unb, &ev, &cleared, &b.Strikes, &b.Started, &handset); err != nil {
		return b, err
	}
	b.Active = active == 1
	b.Cleared = cleared == 1
	b.HandSet = handset == 1
	if exp.Valid {
		b.Expires = &exp.Int64
	}
	if unb.Valid {
		b.Unbanned = &unb.Int64
	}
	json.Unmarshal([]byte(ev), &b.EvidenceIDs)
	return b, nil
}

func (s *Store) bans(where string, args ...any) ([]Ban, error) {
	rows, err := s.db.Query(`SELECT `+banCols+` FROM bans `+where+` ORDER BY created DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ban
	for rows.Next() {
		b, err := scanBan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) ActiveBans() ([]Ban, error) { return s.bans(`WHERE active=1`) }
func (s *Store) AllBans() ([]Ban, error)    { return s.bans(``) }

func (s *Store) BanByNetwork(n string) (*Ban, error) {
	b, err := scanBan(s.db.QueryRow(`SELECT `+banCols+` FROM bans WHERE network=?`, n))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// PutBan inserts the ban or replaces the one with the same network, and sets b.ID.
func (s *Store) PutBan(b *Ban) error {
	ev, _ := json.Marshal(b.EvidenceIDs)
	if b.EvidenceIDs == nil {
		ev = []byte("[]")
	}
	active, cleared := 0, 0
	if b.Active {
		active = 1
	}
	if b.Cleared && !b.Active {
		cleared = 1
	}
	handset := 0
	if b.HandSet {
		handset = 1
	}
	err := s.db.QueryRow(`INSERT INTO bans(network,source,rule,reason,note,created,expires,active,unbanned,evidence,cleared,strikes,started,handset) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	  ON CONFLICT(network) DO UPDATE SET source=excluded.source, rule=excluded.rule, reason=excluded.reason, note=excluded.note,
	  created=excluded.created, expires=excluded.expires, active=excluded.active, unbanned=excluded.unbanned, evidence=excluded.evidence, cleared=excluded.cleared, strikes=excluded.strikes,
	  started=excluded.started, handset=excluded.handset
	  RETURNING id`, b.Network, b.Source, b.Rule, b.Reason, b.Note, b.Created, b.Expires, active, b.Unbanned, string(ev), cleared, b.Strikes, b.Started, handset).Scan(&b.ID)
	return err
}

// Unban deactivates a ban; at is remembered as the pardon time.
func (s *Store) Unban(network string, at int64) error {
	_, err := s.db.Exec(`UPDATE bans SET active=0, unbanned=?, cleared=0 WHERE network=?`, at, network)
	return err
}

func (s *Store) Allowlist() ([]string, error) {
	rows, err := s.db.Query(`SELECT network FROM allow WHERE on_=1 ORDER BY network`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		out = append(out, n)
	}
	return out, rows.Err()
}

// AllowEntries returns all allowlist rows, including those switched off but not yet removed from mailcow.
func (s *Store) AllowEntries() ([]AllowEntry, error) {
	rows, err := s.db.Query(`SELECT network,note,on_,ours FROM allow ORDER BY network`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AllowEntry
	for rows.Next() {
		var a AllowEntry
		var on, ours int
		rows.Scan(&a.Network, &a.Note, &on, &ours)
		a.On, a.Ours = on == 1, ours == 1
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SetAllow(network, note string, on bool) error {
	v := 0
	if on {
		v = 1
	}
	_, err := s.db.Exec(`INSERT INTO allow(network,note,on_,ours) VALUES(?,?,?,0) ON CONFLICT(network) DO UPDATE SET on_=excluded.on_,
	  note=CASE WHEN excluded.note<>'' THEN excluded.note ELSE allow.note END`, network, note, v)
	return err
}

// DeleteAllow forgets an allowlist row (after it was removed from mailcow).
func (s *Store) DeleteAllow(network string) error {
	_, err := s.db.Exec(`DELETE FROM allow WHERE network=?`, network)
	return err
}

func (s *Store) Settings() (Settings, error) {
	var raw string
	err := s.db.QueryRow(`SELECT json FROM settings WHERE id=1`).Scan(&raw)
	if err == sql.ErrNoRows {
		return DefaultSettings, nil
	}
	if err != nil {
		return DefaultSettings, err
	}
	st := DefaultSettings
	err = json.Unmarshal([]byte(raw), &st)
	return st, err
}

func (s *Store) SaveSettings(st Settings) error {
	b, _ := json.Marshal(st)
	_, err := s.db.Exec(`INSERT INTO settings(id,json) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET json=excluded.json`, string(b))
	return err
}

func (s *Store) AddDecision(d Decision) error {
	ev, _ := json.Marshal(d.EvidenceIDs)
	ap := 0
	if d.Applied {
		ap = 1
	}
	_, err := s.db.Exec(`INSERT INTO decisions(time,network,rule,reason,evidence,applied) VALUES(?,?,?,?,?,?)`, d.Time, d.Network, d.Rule, d.Reason, string(ev), ap)
	return err
}

func (s *Store) Decisions(limit int) ([]Decision, error) {
	rows, err := s.db.Query(`SELECT time,network,rule,reason,evidence,applied FROM decisions ORDER BY time DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Decision
	for rows.Next() {
		var d Decision
		var ev string
		var ap int
		if err := rows.Scan(&d.Time, &d.Network, &d.Rule, &d.Reason, &ev, &ap); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(ev), &d.EvidenceIDs)
		d.Applied = ap == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

// HasDecision reports whether a decision with this network, reason and applied state exists.
func (s *Store) HasDecision(network, reason string, applied bool) (bool, error) {
	ap := 0
	if applied {
		ap = 1
	}
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM decisions WHERE network=? AND reason=? AND applied=?`, network, reason, ap).Scan(&n)
	return n > 0, err
}

// MarkCleared records that an inactive ban's entry was removed from mailcow.
func (s *Store) MarkCleared(network string) error {
	_, err := s.db.Exec(`UPDATE bans SET cleared=1 WHERE network=? AND active=0`, network)
	return err
}

// RulesByAddr returns, per bare address, the distinct netfilter rules its attempts matched.
func (s *Store) RulesByAddr() (map[string][]int, error) {
	rows, err := s.db.Query(`SELECT DISTINCT addr, rule FROM events WHERE kind='attempt' ORDER BY addr, rule`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]int{}
	for rows.Next() {
		var a string
		var r int
		if err := rows.Scan(&a, &r); err != nil {
			return nil, err
		}
		out[a] = append(out[a], r)
	}
	return out, rows.Err()
}

// MarkAllowOurs records that cowguard wrote this allowlist entry into mailcow.
func (s *Store) MarkAllowOurs(network string) error {
	_, err := s.db.Exec(`UPDATE allow SET ours=1 WHERE network=?`, network)
	return err
}

// ResetStrikes starts the escalating ban lengths over for a network (after the
// owner unbanned it: that ban was a mistake, not a served one).
func (s *Store) ResetStrikes(network string) error {
	_, err := s.db.Exec(`UPDATE bans SET strikes=0 WHERE network=?`, network)
	return err
}

// Get returns a stored value ("" when unset).
func (s *Store) Get(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM kv WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// Put stores a value.
func (s *Store) Put(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// Blocklist is a public list of addresses dropped by cowguard's firewall table.
type Blocklist struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	On      bool   `json:"on"`
	Builtin bool   `json:"builtin"`
	Entries int    `json:"entries"` // in the last good copy
	Updated int64  `json:"updated"` // when the last good copy was fetched
	Tried   int64  `json:"tried"`   // last fetch attempt
	Error   string `json:"error"`   // of the last attempt; empty when it worked
	Dropped uint64 `json:"dropped"` // packets dropped, saved before each rebuild of the firewall table
}

// DefaultBlocklists are added on first start, switched on.
var DefaultBlocklists = []Blocklist{
	{Name: "Spamhaus DROP (IPv4)", URL: "https://www.spamhaus.org/drop/drop_v4.json"},
	{Name: "Spamhaus DROP (IPv6)", URL: "https://www.spamhaus.org/drop/drop_v6.json"},
	{Name: "blocklist.de mail attackers", URL: "https://lists.blocklist.de/lists/mail.txt"},
}

const blCols = `id,name,url,on_,builtin,entries,updated,tried,error,dropped`

func scanBlocklist(sc interface{ Scan(...any) error }) (Blocklist, error) {
	var b Blocklist
	var on, bi int
	err := sc.Scan(&b.ID, &b.Name, &b.URL, &on, &bi, &b.Entries, &b.Updated, &b.Tried, &b.Error, &b.Dropped)
	b.On, b.Builtin = on == 1, bi == 1
	return b, err
}

func (s *Store) Blocklists() ([]Blocklist, error) {
	rows, err := s.db.Query(`SELECT ` + blCols + ` FROM blocklists ORDER BY builtin DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Blocklist{}
	for rows.Next() {
		b, err := scanBlocklist(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) Blocklist(id int64) (*Blocklist, error) {
	b, err := scanBlocklist(s.db.QueryRow(`SELECT `+blCols+` FROM blocklists WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &b, err
}

func (s *Store) AddBlocklist(name, url string) (int64, error) {
	r, err := s.db.Exec(`INSERT INTO blocklists(name,url,on_,builtin) VALUES(?,?,1,0)`, name, url)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *Store) SetBlocklistOn(id int64, on bool) error {
	v := 0
	if on {
		v = 1
	}
	_, err := s.db.Exec(`UPDATE blocklists SET on_=? WHERE id=?`, v, id)
	return err
}

// DeleteBlocklist removes a list the owner added; built-in lists can only be switched off.
func (s *Store) DeleteBlocklist(id int64) error {
	r, err := s.db.Exec(`DELETE FROM blocklists WHERE id=? AND builtin=0`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SaveBlocklistData keeps a good copy of a list (one network per line).
func (s *Store) SaveBlocklistData(id int64, data string, entries int, at int64) error {
	_, err := s.db.Exec(`UPDATE blocklists SET data=?, entries=?, updated=?, tried=?, error='' WHERE id=?`, data, entries, at, at, id)
	return err
}

// SaveBlocklistError records a failed fetch; the last good copy stays.
func (s *Store) SaveBlocklistError(id int64, at int64, msg string) error {
	_, err := s.db.Exec(`UPDATE blocklists SET tried=?, error=? WHERE id=?`, at, msg, id)
	return err
}

func (s *Store) BlocklistData(id int64) (string, error) {
	var d string
	err := s.db.QueryRow(`SELECT data FROM blocklists WHERE id=?`, id).Scan(&d)
	return d, err
}

// AddDropped adds packet counts to the lists' totals.
func (s *Store) AddDropped(n map[int64]uint64) error {
	for id, c := range n {
		if _, err := s.db.Exec(`UPDATE blocklists SET dropped=dropped+? WHERE id=?`, c, id); err != nil {
			return err
		}
	}
	return nil
}
