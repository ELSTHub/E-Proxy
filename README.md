# E-Proxy

[English](README.md) | [简体中文](README.zh-CN.md)

A single-binary explicit forward proxy with ACL, risk detection, and an embedded web console. It supports HTTP, HTTPS `CONNECT`, and SOCKS5, works with SQLite / MySQL / PostgreSQL, and ships the Vue console inside the executable.

## Features

- **Protocols**: HTTP forwarding, HTTPS `CONNECT` tunneling, and SOCKS5 (`CONNECT` command; RFC 1929 username/password auth).
- **ACL (five-tuple + path)**: source IP, source port, source MAC, destination IP/domain, destination port, and HTTP path prefix.
  - IP/host fields accept single IPs, CIDR (IPv4/IPv6), IP ranges (`192.168.0.1-10`, `192.168.0.1-192.168.0.10`), domains, and `*.example.com` wildcards.
  - Ports accept single values, ranges (`1000-2000`), and comma/space/semicolon separated lists.
  - Rules are evaluated by descending `priority`; the first match wins, with a configurable default policy (default `deny`).
  - Global rules apply to all clients; per-user rules apply to a proxy user with precedence over global rules.
  - `@name` references expand address groups and port groups.
  - Rules hot-reload on change; no restart required.
- **Proxy authentication** (optional, off by default): HTTP `407` + Basic, SOCKS5 RFC 1929. Accounts are bcrypt-hashed. Failed attempts are throttled per source IP.
- **High-risk destination library**: domain, wildcard, regex, and IP/CIDR/range entries with a DGA-style subdomain heuristic. Hits can block rule saving (`block`) or warn only (`warn`); runtime traffic is logged to alerts and never blocked by the library.
- **Upstream proxy (cascade)**: route egress through an HTTP or SOCKS5 upstream, with a direct-connect bypass list and connectivity testing.
- **DNS**: optional custom DNS servers for proxy resolution and a console DNS tester.
- **Limits & protection**: global and per-source bandwidth limits, per-source/per-user connection caps, per-user rate/connection/session TTL overrides, session lifetime limits, optional private/loopback destination blocking.
- **Web console**: Vue 3 + TypeScript + Element Plus, bilingual (EN / 中文), `admin` / `readonly` roles, JWT sessions, login throttling, audit logs, connection logs with search, CSV export, and retention cleanup, ACL tester, dashboard with live metrics.
- **Console source IP allowlist**: restrict who can access the management UI.
- **Branding**: upload logo/favicon and customize site/login titles from the console without rebuilding.
- **Single binary**: frontend and migrations are embedded; static, CGO-free build for Linux / macOS / Windows amd64/arm64.

## Build

Requirements: Go 1.23+ (module targets Go 1.25), Node.js 20+.

```bash
./scripts/build.sh
# outputs: dist/eproxy-{linux,darwin,windows}-{amd64,arm64}
# (Windows binaries use the .exe suffix)
```

Or build manually:

```bash
cd web && npm install && npm run build && cd ..
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o eproxy ./cmd/eproxy
```

## Run

```bash
./eproxy-linux-amd64 --config /etc/eproxy/eproxy.yaml
```

A commented `eproxy.yaml` template is created automatically on first start if the file is missing. On first start the console opens a setup wizard where you create the first administrator account and optionally adjust the database and listen addresses. No default credentials are shipped.

Everything else can be configured from the web console (**Settings → Runtime & Access** / **Startup Config** / **Branding**), and the service can be restarted from there after startup config changes.

## Deployment

### Systemd (recommended)

The install script handles everything in one step:

```bash
sudo ./scripts/install.sh
```

It detects the architecture, installs the binary to `/usr/local/bin/eproxy`,
creates the `eproxy` system user, prepares `/etc/eproxy/eproxy.yaml` and
`/var/lib/eproxy`, installs `deploy/eproxy.service` to
`/etc/systemd/system/eproxy.service`, then enables and starts the service.
Binary architecture is selected from `uname -m` (`amd64` / `arm64`); set
`BIN_SRC=/path/to/eproxy` to install a custom binary.

Uninstall (keeps config and data):

```bash
sudo ./scripts/install.sh --uninstall
```

### Manual systemd setup

```bash
sudo useradd --system --home-dir /var/lib/eproxy --shell /usr/sbin/nologin eproxy
sudo install -d -o eproxy -g eproxy -m 0750 /var/lib/eproxy
sudo install -d -m 0755 /etc/eproxy
sudo install -m 0755 dist/eproxy-linux-amd64 /usr/local/bin/eproxy
sudo install -m 0644 deploy/eproxy.service /etc/systemd/system/eproxy.service
sudo systemctl daemon-reload
sudo systemctl enable --now eproxy
```

Service management:

```bash
systemctl status eproxy
journalctl -u eproxy -f
systemctl restart eproxy
```

Default layout: config `/etc/eproxy/eproxy.yaml` (mode `0600`, root-owned),
data and SQLite database under `/var/lib/eproxy`, service unit
`deploy/eproxy.service`. The unit runs as the `eproxy` user with
`NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=full`, and `ProtectHome`.

### Docker

No Dockerfile is bundled yet; a minimal runtime image only needs the static
binary and a config file:

```dockerfile
FROM debian:stable-slim
COPY dist/eproxy-linux-amd64 /usr/local/bin/eproxy
COPY eproxy.yaml /etc/eproxy/eproxy.yaml
WORKDIR /var/lib/eproxy
EXPOSE 3128 1080 8080
ENTRYPOINT ["/usr/local/bin/eproxy", "--config", "/etc/eproxy/eproxy.yaml"]
```

Remember to publish the HTTP proxy port, SOCKS5 port, and console port, and to
mount `/var/lib/eproxy` (or configure MySQL/PostgreSQL) so configuration
survives container restarts.

## Configuration file

Startup configuration can live in a YAML file. Precedence is:

```text
CLI flags > environment variables > config file > built-in defaults
```

```yaml
http_addr: ":3128"
socks_addr: ":1080"
admin_addr: ":8080"
db_driver: "sqlite"
db_dsn: "eproxy.db"
admin_allow: "127.0.0.1/32,::1/128"
trust_proxy: false
```

Keys only need to be present if you want to override the default. The console exposes these keys as a form (no YAML editing required), validates them before saving, and offers a **Restart service** button to apply changes. Flags passed explicitly on the command line are shown in the console as overrides.

## Flags / environment variables

| Flag | Env | Default | Description |
| --- | --- | --- | --- |
| `--http-addr` | `EPROXY_HTTP_ADDR` | `:3128` | HTTP/HTTPS proxy listen address |
| `--socks-addr` | `EPROXY_SOCKS_ADDR` | `:1080` | SOCKS5 listen address |
| `--admin-addr` | `EPROXY_ADMIN_ADDR` | `:8080` | Web console listen address |
| `--config` | `EPROXY_CONFIG` | `eproxy.yaml` | Config file path |
| `--db-driver` | `EPROXY_DB_DRIVER` | `sqlite` | `sqlite` \| `mysql` \| `postgres` |
| `--db-dsn` | `EPROXY_DB_DSN` | `eproxy.db` | DSN or SQLite file path |
| `--admin-allow` | `EPROXY_ADMIN_ALLOW` | settings | Console source IP allowlist (CIDR/IP, comma separated) |
| `--trust-proxy` | `EPROXY_TRUST_PROXY` | `false` | Trust `X-Forwarded-For` for client IP |
| `--version` | | | Print version and exit |

Example DSNs:

```text
sqlite:   /var/lib/eproxy/eproxy.db
mysql:    user:pass@tcp(127.0.0.1:3306)/eproxy?charset=utf8mb4&parseTime=True&loc=Local
postgres: host=127.0.0.1 user=eproxy password=pass dbname=eproxy port=5432 sslmode=disable
```

## Using the proxy

```bash
# HTTP / HTTPS
curl -x http://proxy.example.com:3128 https://example.com

# SOCKS5 (with auth)
curl -x socks5h://user:pass@proxy.example.com:1080 https://example.com
```

## Behavior notes

- HTTPS is tunneled, not decrypted. Destination domain matching uses the `CONNECT` host; HTTP path-prefix rules are ignored for HTTPS and SOCKS5.
- Source MAC is resolved from the local kernel neighbour table (ARP/NDP) on Linux; on other platforms MAC resolution is disabled and returns empty. It is only meaningful for on-link clients; routed traffic reports the gateway MAC, so MAC conditions will not match across routers.
- SQLite is the default and recommended single-node option; MySQL/PostgreSQL are selected via `--db-driver`/`--db-dsn` and are auto-migrated on start.
- The console ships as plain HTTP. Put it behind a TLS-terminating reverse proxy when exposing it beyond a trusted network.
- `admin_allow` defaults to localhost only; set it explicitly (or use `0.0.0.0/0,::/0` to allow all) if you access the console remotely.

## Development

```bash
# backend
go run ./cmd/eproxy --admin-allow 127.0.0.1/32

# frontend dev server (proxies /api to :8080)
cd web && npm run dev
```

Tests:

```bash
go test ./...
cd web && npm run typecheck
```

## License

This project is licensed under the [MIT License](LICENSE).
