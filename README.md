<p align="center"><img src="web/static/icon.svg" alt="" width="112" height="112"></p>

<h1 align="center">cowguard</h1>

Keeps repeat attackers of a [mailcow](https://mailcow.email) server banned.

mailcow's netfilter bans an address after a few failed logins, but every ban
ends after `max_ban_time`. The same addresses come back day after day.
cowguard reads netfilter's log, decides who keeps coming back, and puts them in
mailcow's own permanent denylist, where netfilter blocks them. A LAN-only web
page shows statistics, every ban with the reason and the log lines behind it,
and lets you add, change and lift bans.

## What it does

- **Repeat offender:** netfilter banned an address 2 times → banned. It bans what
  netfilter banned: for IPv6 that is the whole /64 by default (`IPV6_NETBAN_SIZE`).
- **Bad range:** 3 different banned addresses in one /24 within 30 days → the whole /24 is banned.
- **Burst:** 10 failed attempts within 60 minutes → banned.

Rule bans get longer each time an address comes back: the first lasts 90 days,
the second a year, the third is for good. A banned /24 starts at a year.
Addresses are reassigned over time, so a one-time attacker is released while a
returning one ends up banned for good. Bans you add by hand, and entries made in
mailcow, never end unless you give them an end date.

The numbers can be changed on the page (Settings). It starts in **dry run**: the
rules only list what they would ban until you press *Start enforcing*.

Never banned: private networks, loopback, 100.64.0.0/10, the addresses in
`PROTECT`, and the allowlist (cowguard's own and mailcow's `F2B_WHITELIST`).
Unbanning is a pardon: an address is only banned again for new offences.

### Blocklists

cowguard can also drop traffic from public lists of known bad networks. They are
kept out of mailcow's denylist (where every entry costs a firewall rule) and go
into a firewall table of cowguard's own, `inet cowguard`, where a lookup costs the
same however long the lists are. Switched on by default:

- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), IPv4 and IPv6: hijacked and criminal networks
- [blocklist.de](https://www.blocklist.de) mail: addresses reported for attacking mail servers in the last 48 hours

Add your own lists on the Blocklists tab: any URL with one address or network
per line. Lists are fetched once a day; a failed fetch keeps the last good copy.
Private networks, `PROTECT` and both allowlists are never blocked, whatever a
list says. Set `BLOCK_IFACE` to drop only traffic arriving on one interface,
e.g. `wg0` when mail reaches mailcow through a WireGuard tunnel. This needs the
`NET_ADMIN` capability (in the example compose file).

### mailcow updates

cowguard reads the installed mailcow version and checks mailcow's releases and
security advisories on GitHub every 6 hours. The page shows a red banner when a
high or critical advisory applies to your version, an amber one for lower ones or
for a release that has not been installed for 14 days (adjustable), and the
version in the footer otherwise. Optionally the same warnings are sent to an
[ntfy](https://ntfy.sh) topic or a Discord webhook (Settings, with test buttons),
once per problem.

## How it works with mailcow

cowguard talks only to mailcow's Redis:

| Key | cowguard |
|---|---|
| `NETFILTER_LOG` | reads it every 10 s and keeps every entry in its own database (mailcow keeps only the last 10,000) |
| `F2B_BLACKLIST` | the permanent denylist; cowguard adds and removes its bans here, netfilter applies them within a minute |
| `F2B_WHITELIST` | read for protection; cowguard's allowlist is mirrored into it |
| `F2B_ACTIVE_BANS`, `F2B_QUEUE_UNBAN` | shows netfilter's temporary bans and can lift them |

Entries you add or delete in mailcow's admin page are respected. A ban cowguard
made comes back if it is deleted in mailcow; unban it in cowguard instead. If
cowguard stops, every ban it wrote stays in mailcow.

Outside your network cowguard connects only to: GitHub's API (mailcow releases
and advisories), the blocklist URLs, db-ip.com (country data, monthly), and the
ntfy or Discord address if you set one. It sends nothing about your server.

## Install

On the machine where mailcow-dockerized runs:

```sh
mkdir -p /opt/cowguard && cd /opt/cowguard
curl -fsSLo docker-compose.yml https://raw.githubusercontent.com/tomfriart/cowguard/main/docker-compose.example.yml
# edit LISTEN, ALLOW_NET and the rest, then:
docker compose up -d
docker logs -f cowguard
```

| Setting | Default | |
|---|---|---|
| `LISTEN` | `:41024` | address and port of the page; bind it to a LAN address |
| `ALLOW_NET` | private ranges | client networks that may open the page |
| `ALLOWED_HOSTS` | none | host names for the page, e.g. behind a reverse proxy; IP addresses always work |
| `PROTECT` | none | addresses or networks that are never banned, e.g. a relay in front of mailcow |
| `REDIS_ADDR` | `172.22.1.249:6379` | mailcow's Redis |
| `MAILCOW_CONF` | `/mailcow/mailcow.conf` | read for `REDISPASS` and `MAILCOW_HOSTNAME` |
| `MAILCOW_INFO` | `/mailcow/inc/app_info.inc.php` | read for the installed mailcow version (mount the `data/web/inc` folder, not the file) |
| `BLOCK_IFACE` | none (all) | blocklists drop only traffic arriving on this interface |
| `DATA_DIR` | `/data` | database and country data |

The page has no login. Access is limited to `ALLOW_NET` by client address,
requests that change something must come from the page itself, and unknown host
names are refused (DNS rebinding). Behind a reverse proxy cowguard sees the
proxy's address, so restrict access in the proxy.

## Versions

Images are published for amd64 and arm64 at `ghcr.io/tomfriart/cowguard`:

| Tag | Follows |
|---|---|
| `1.2.3` | exactly that release |
| `1.2` | patch releases of 1.2 |
| `1` | every 1.x release (recommended) |
| `latest` | the newest release |

Releases follow [semantic versioning](https://semver.org): a new major version
means you have to read the release notes before updating. The running version
is shown at the bottom of the page.

## Develop

```sh
go test ./...        # Go 1.26
docker build --build-arg VERSION=dev -t cowguard:dev .
```

A mailcow update could rename the Redis keys or log messages cowguard reads
(`nflog/parse.go`, `mailcow/mailcow.go`).

## License

MIT. Country data: [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0,
downloaded on first start and refreshed monthly.
