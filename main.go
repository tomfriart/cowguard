// cowguard keeps repeat attackers of a mailcow server banned. See README.md.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"cowguard/engine"
	"cowguard/geo"
	"cowguard/mailcow"
	"cowguard/rules"
	"cowguard/store"
	"cowguard/web"
)

// version is set at build time (-ldflags "-X main.version=1.2.3").
var version = "dev"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func list(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// confValue reads KEY=value from mailcow.conf.
func confValue(path, key string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), key+"="); ok {
			return strings.Trim(v, `"'`), nil
		}
	}
	return "", errors.New(key + " not found in " + path)
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	listen := env("LISTEN", ":41024")
	var allowNets []netip.Prefix
	var allowStr []string
	for _, s := range list(env("ALLOW_NET", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("ALLOW_NET: %w", err)
		}
		allowNets = append(allowNets, p.Masked())
		allowStr = append(allowStr, p.Masked().String())
	}
	if err := rules.SetProtected(list(os.Getenv("PROTECT"))); err != nil {
		return err
	}
	conf := env("MAILCOW_CONF", "/mailcow/mailcow.conf")
	pass, err := confValue(conf, "REDISPASS")
	if err != nil {
		return err
	}
	mailHost, _ := confValue(conf, "MAILCOW_HOSTNAME")
	dataDir := env("DATA_DIR", "/data")

	st, err := store.Open(filepath.Join(dataDir, "cowguard.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	mc := mailcow.New(env("REDIS_ADDR", "172.22.1.249:6379"), pass)
	eng := engine.New(st, mc, log)
	g := geo.Open(dataDir, log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go eng.Run(ctx)

	info := web.Info{Version: version, MailHost: mailHost}
	srv := &http.Server{
		Addr:              listen,
		Handler:           web.NewServer(info, st, eng, mc, g, allowNets, list(os.Getenv("ALLOWED_HOSTS"))),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("cowguard started", "version", version, "listen", listen, "allow", strings.Join(allowStr, ","))
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shut)
}
