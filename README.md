# E-Proxy

[English](#english) | [简体中文](#简体中文)

---

## English

A single-binary explicit forward proxy with ACL, risk detection, and an embedded web console. It supports HTTP, HTTPS `CONNECT`, and SOCKS5, works with SQLite / MySQL / PostgreSQL, and ships the Vue console inside the executable.

### Features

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
- **Single binary**: frontend and migrations are embedded; static, CGO-free build for Linux amd64/arm64.

### Build

Requirements: Go 1.23+ (module targets Go 1.25), Node.js 20+.

```bash
./scripts/build.sh
# outputs: dist/eproxy-linux-amd64, dist/eproxy-linux-arm64
```

Or build manually:

```bash
cd web && npm install && npm run build && cd ..
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o eproxy ./cmd/eproxy
```

### Run

```bash
./eproxy-linux-amd64 --config /etc/eproxy/eproxy.yaml
```

A commented `eproxy.yaml` template is created automatically on first start if the file is missing. On first start the console opens a setup wizard where you create the first administrator account and optionally adjust the database and listen addresses. No default credentials are shipped.

Everything else can be configured from the web console (**Settings → Runtime & Access** / **Startup Config** / **Branding**), and the service can be restarted from there after startup config changes.

### Configuration file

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

### Flags / environment variables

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

### Using the proxy

```bash
# HTTP / HTTPS
curl -x http://proxy.example.com:3128 https://example.com

# SOCKS5 (with auth)
curl -x socks5h://user:pass@proxy.example.com:1080 https://example.com
```

### Behavior notes

- HTTPS is tunneled, not decrypted. Destination domain matching uses the `CONNECT` host; HTTP path-prefix rules are ignored for HTTPS and SOCKS5.
- Source MAC is resolved from the local kernel neighbour table (ARP/NDP). It is only meaningful for on-link clients; routed traffic reports the gateway MAC, so MAC conditions will not match across routers.
- SQLite is the default and recommended single-node option; MySQL/PostgreSQL are selected via `--db-driver`/`--db-dsn` and are auto-migrated on start.
- The console ships as plain HTTP. Put it behind a TLS-terminating reverse proxy when exposing it beyond a trusted network.
- `admin_allow` defaults to localhost only; set it explicitly (or use `0.0.0.0/0,::/0` to allow all) if you access the console remotely.

### Development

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

### License

This project is licensed under the [MIT License](LICENSE).

---

## 简体中文

单二进制的显式正向代理，内置 ACL、风险检测与嵌入式 Web 控制台。支持 HTTP、HTTPS `CONNECT` 与 SOCKS5，可使用 SQLite / MySQL / PostgreSQL，控制台已打包进可执行文件。

### 功能特性

- **协议支持**：HTTP 明文转发、HTTPS `CONNECT` 隧道、SOCKS5（`CONNECT` 命令，支持 RFC 1929 用户名/密码认证）。
- **ACL（五元组 + 路径）**：来源 IP、来源端口、来源 MAC、目的 IP/域名、目的端口、HTTP 路径前缀。
  - IP/主机字段支持单个 IP、CIDR（IPv4/IPv6）、IP 范围（`192.168.0.1-10`、`192.168.0.1-192.168.0.10`）、域名及 `*.example.com` 通配。
  - 端口支持单个值、范围（`1000-2000`）以及逗号/空格/分号分隔的列表。
  - 规则按 `priority` 降序匹配，首条命中生效；默认策略可配置（默认 `deny`）。
  - 全局规则对所有客户端生效；用户规则仅对指定代理用户生效，且优先于全局规则。
  - 支持使用 `@名称` 引用地址组与端口组。
  - 规则变更后自动热重载，无需重启。
- **代理认证**（可选，默认关闭）：HTTP `407` + Basic、SOCKS5 RFC 1929；账号密码使用 bcrypt 存储；失败尝试按来源 IP 限速。
- **高风险目标地址库**：支持域名、通配、正则与 IP/CIDR/范围条目，并提供 DGA 随机子域启发式检测。命中时可阻止保存规则（`block`）或仅告警（`warn`）；运行期流量仅记录风险告警，不会因风险库拦截转发。
- **上游代理（级联）**：可将出口流量转发至上游 HTTP 或 SOCKS5 代理，支持直连白名单与连通性测试。
- **DNS**：可为代理配置自定义 DNS 服务器，并提供控制台 DNS 解析测试。
- **限速与保护**：全局与按来源带宽限制、按来源/按用户连接数限制、单用户限速/连接数/会话有效期覆盖、会话有效期限制，以及可选的私网/回环目标封禁。
- **Web 控制台**：Vue 3 + TypeScript + Element Plus，中英文双语，`admin` / `readonly` 角色，JWT 会话，登录限流，审计日志，连接日志（搜索、CSV 导出、过期清理），ACL 测试，实时仪表盘。
- **控制台来源 IP 白名单**：限制可访问管理界面的来源地址。
- **品牌定制**：可在控制台上传 Logo/浏览器图标并自定义站点与登录页标题，无需重新编译。
- **单二进制**：前端与数据库迁移均内嵌，静态编译、无 CGO，支持 Linux amd64/arm64。

### 构建

环境要求：Go 1.23+（模块目标为 Go 1.25）、Node.js 20+。

```bash
./scripts/build.sh
# 输出：dist/eproxy-linux-amd64、dist/eproxy-linux-arm64
```

或手动构建：

```bash
cd web && npm install && npm run build && cd ..
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o eproxy ./cmd/eproxy
```

### 运行

```bash
./eproxy-linux-amd64 --config /etc/eproxy/eproxy.yaml
```

首次启动若配置文件不存在，会自动生成带注释的 `eproxy.yaml` 模板。首次打开控制台会进入初始化引导，创建首个管理员账号，并可选择调整数据库与监听地址。系统不内置任何默认账号密码。

其余配置均可通过 Web 控制台完成（**系统设置 → 运行与访问 / 启动配置 / 品牌设置**），修改启动配置后可在控制台直接重启服务使其生效。

### 配置文件

启动配置可保存于 YAML 文件。优先级为：

```text
命令行参数 > 环境变量 > 配置文件 > 内置默认值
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

只需填写需要覆盖默认值的键。控制台以表单方式展示这些配置（无需手动编辑 YAML），保存前会进行校验，并提供 **重启服务** 按钮应用更改。命令行显式传入的参数会在控制台显示为覆盖项。

### 命令行参数 / 环境变量

| 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--http-addr` | `EPROXY_HTTP_ADDR` | `:3128` | HTTP/HTTPS 代理监听地址 |
| `--socks-addr` | `EPROXY_SOCKS_ADDR` | `:1080` | SOCKS5 监听地址 |
| `--admin-addr` | `EPROXY_ADMIN_ADDR` | `:8080` | Web 控制台监听地址 |
| `--config` | `EPROXY_CONFIG` | `eproxy.yaml` | 配置文件路径 |
| `--db-driver` | `EPROXY_DB_DRIVER` | `sqlite` | `sqlite` \| `mysql` \| `postgres` |
| `--db-dsn` | `EPROXY_DB_DSN` | `eproxy.db` | 数据库 DSN 或 SQLite 文件路径 |
| `--admin-allow` | `EPROXY_ADMIN_ALLOW` | 系统设置 | 控制台来源 IP 白名单（CIDR/IP，逗号分隔） |
| `--trust-proxy` | `EPROXY_TRUST_PROXY` | `false` | 信任 `X-Forwarded-For` 获取客户端 IP |
| `--version` | | | 打印版本并退出 |

DSN 示例：

```text
sqlite:   /var/lib/eproxy/eproxy.db
mysql:    user:pass@tcp(127.0.0.1:3306)/eproxy?charset=utf8mb4&parseTime=True&loc=Local
postgres: host=127.0.0.1 user=eproxy password=pass dbname=eproxy port=5432 sslmode=disable
```

### 使用代理

```bash
# HTTP / HTTPS
curl -x http://proxy.example.com:3128 https://example.com

# SOCKS5（带认证）
curl -x socks5h://user:pass@proxy.example.com:1080 https://example.com
```

### 行为说明

- HTTPS 仅做隧道转发，不解密内容。目的域名匹配基于 `CONNECT` 请求的主机名；HTTP 路径前缀规则对 HTTPS 与 SOCKS5 不生效。
- 来源 MAC 通过本机内核邻居表（ARP/NDP）解析，仅对同网段客户端有效；跨路由流量会得到网关 MAC，因此 MAC 条件无法跨路由器匹配。
- SQLite 为默认且推荐的单机选项；MySQL/PostgreSQL 通过 `--db-driver`/`--db-dsn` 选择，启动时自动迁移表结构。
- 控制台默认以明文 HTTP 提供，如需暴露到可信网络之外，请置于 TLS 终止反向代理之后。
- `admin_allow` 默认仅允许本机访问；如需远程访问控制台，请显式配置（或使用 `0.0.0.0/0,::/0` 允许所有）。

### 开发

```bash
# 后端
go run ./cmd/eproxy --admin-allow 127.0.0.1/32

# 前端开发服务器（将 /api 代理到 :8080）
cd web && npm run dev
```

测试：

```bash
go test ./...
cd web && npm run typecheck
```

### 开源许可

本项目采用 [MIT 许可协议](LICENSE)。
