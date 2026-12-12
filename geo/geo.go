// Package geo looks up countries in the DB-IP Lite country database
// (CC-BY 4.0, https://db-ip.com), downloaded into the data folder.
package geo

import (
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

type DB struct {
	mu  sync.RWMutex
	r   *maxminddb.Reader
	dir string
	log *slog.Logger
}

const file = "country.mmdb"

// Open loads the database and refreshes it in the background when it is
// missing or older than 35 days. It never fails: lookups return "??" until a
// database is available.
func Open(dir string, log *slog.Logger) *DB {
	d := &DB{dir: dir, log: log}
	d.load()
	go d.refreshLoop()
	return d
}

func (d *DB) load() {
	r, err := maxminddb.Open(filepath.Join(d.dir, file))
	if err != nil {
		return
	}
	d.mu.Lock()
	old := d.r
	d.r = r
	d.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

func (d *DB) refreshLoop() {
	for {
		fi, err := os.Stat(filepath.Join(d.dir, file))
		if err != nil || time.Since(fi.ModTime()) > 35*24*time.Hour {
			if err := d.download(); err != nil {
				d.log.Warn("country database download failed", "err", err)
			} else {
				d.load()
				d.log.Info("country database updated")
			}
		}
		time.Sleep(24 * time.Hour)
	}
}

func (d *DB) download() error {
	now := time.Now().UTC()
	var last error
	for _, m := range []time.Time{now, now.AddDate(0, -1, 0)} {
		url := fmt.Sprintf("https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz", m.Format("2006-01"))
		resp, err := http.Get(url)
		if err != nil {
			last = err
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			last = fmt.Errorf("%s: %s", url, resp.Status)
			continue
		}
		err = d.save(resp.Body)
		resp.Body.Close()
		return err
	}
	return last
}

func (d *DB) save(body io.Reader) error {
	gz, err := gzip.NewReader(body)
	if err != nil {
		return err
	}
	tmp := filepath.Join(d.dir, file+".tmp")
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(gz, 200<<20)); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if r, err := maxminddb.Open(tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("downloaded file is not a database: %w", err)
	} else {
		r.Close()
	}
	return os.Rename(tmp, filepath.Join(d.dir, file))
}

// Country returns the ISO code for an IP or CIDR, or "??".
func (d *DB) Country(ip string) string {
	if d == nil {
		return "??"
	}
	a, err := netip.ParseAddr(strings.SplitN(ip, "/", 2)[0])
	if err != nil {
		return "??"
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.r == nil {
		return "??"
	}
	var rec struct {
		Country struct {
			ISO string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := d.r.Lookup(a.Unmap()).Decode(&rec); err != nil || rec.Country.ISO == "" {
		return "??"
	}
	return rec.Country.ISO
}
