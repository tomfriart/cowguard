// Package mailcow reads and writes the Redis keys of mailcow's netfilter.
// It only writes F2B_BLACKLIST, F2B_WHITELIST and F2B_QUEUE_UNBAN.
package mailcow

import (
	"context"
	"sort"
	"strconv"

	"github.com/redis/go-redis/v9"
)

type Client struct{ r *redis.Client }

type TempBan struct {
	Network string `json:"network"`
	Expires int64  `json:"expires"`
}

func New(addr, pass string) *Client {
	return &Client{r: redis.NewClient(&redis.Options{Addr: addr, Password: pass, MaxRetries: 1})}
}

func (c *Client) Ping(ctx context.Context) error { return c.r.Ping(ctx).Err() }

// ReadLog returns up to n NETFILTER_LOG entries starting at position from
// (0 is the newest), newest first.
func (c *Client) ReadLog(ctx context.Context, from, n int64) ([]string, error) {
	return c.r.LRange(ctx, "NETFILTER_LOG", from, from+n-1).Result()
}

func (c *Client) keys(ctx context.Context, key string) ([]string, error) {
	k, err := c.r.HKeys(ctx, key).Result()
	sort.Strings(k)
	return k, err
}

func (c *Client) set(ctx context.Context, key, field string, on bool) error {
	if on {
		return c.r.HSet(ctx, key, field, "1").Err()
	}
	return c.r.HDel(ctx, key, field).Err()
}

func (c *Client) Denylist(ctx context.Context) ([]string, error) { return c.keys(ctx, "F2B_BLACKLIST") }
func (c *Client) SetDeny(ctx context.Context, net string, on bool) error {
	return c.set(ctx, "F2B_BLACKLIST", net, on)
}
func (c *Client) Allowlist(ctx context.Context) ([]string, error) {
	return c.keys(ctx, "F2B_WHITELIST")
}
func (c *Client) SetAllow(ctx context.Context, net string, on bool) error {
	return c.set(ctx, "F2B_WHITELIST", net, on)
}

// ActiveBans returns netfilter's temporary bans.
func (c *Client) ActiveBans(ctx context.Context) ([]TempBan, error) {
	m, err := c.r.HGetAll(ctx, "F2B_ACTIVE_BANS").Result()
	if err != nil {
		return nil, err
	}
	out := make([]TempBan, 0, len(m))
	for k, v := range m {
		exp, _ := strconv.ParseInt(v, 10, 64)
		out = append(out, TempBan{Network: k, Expires: exp})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Expires > out[j].Expires })
	return out, nil
}

// QueueUnban asks netfilter to lift a temporary ban.
func (c *Client) QueueUnban(ctx context.Context, net string) error {
	return c.r.HSet(ctx, "F2B_QUEUE_UNBAN", net, "1").Err()
}

// PermBanTimes returns when netfilter applied each denylist entry (F2B_PERM_BANS).
func (c *Client) PermBanTimes(ctx context.Context) (map[string]int64, error) {
	m, err := c.r.HGetAll(ctx, "F2B_PERM_BANS").Result()
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for k, v := range m {
		out[k], _ = strconv.ParseInt(v, 10, 64)
	}
	return out, nil
}
