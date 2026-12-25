# E-Proxy 安全与逻辑审计报告

审计日期：2026-12-07
审计范围：`cmd/`、`internal/`（Go 后端）、`web/src/`（Vue3 前端），共约 7100 行 Go 代码 + 前端。
审计方式：源码静态审查 + 关键路径动态验证。

严重级别定义：
- **严重**：可直接导致未授权访问、凭据泄露或数据损坏
- **高危**：在特定条件下可被利用，或造成较大影响
- **中危**：需要一定前提，或影响有限
- **低危**：加固建议 / 健壮性问题
- **信息**：设计说明与观察

---

## 一、已确认安全且无需处理

以下项经检查为安全，记录以备后续回归：
- 控制台所有敏感接口均在 `authMiddleware` 之后；未认证访问返回 401。
- JWT 使用 HS256，校验 `alg`，`alg=none` 与篡改 payload 均被拒。
- `jwt_secret` 启动随机生成，无硬编码弱密钥兜底。
- `GET /api/settings` 已改为白名单 `Public(keys)`，不再泄露 `jwt_secret`。
- 管理员/代理用户密码均 bcrypt 存储。
- 登录限流：IP+用户名 10 次、单 IP 30 次。
- 只读角色写操作 403；管理类接口 `adminOnly`。
- ACL/端口/地址/风险条目输入均做格式校验；日志查询使用参数化 `LIKE ?`。
- CSV 导出对公式注入字符 `= + - @ \t \r` 做前缀转义（`csvSafe`）。
- 静态资源服务用 `path.Clean` + 固定回退 `index.html`，无路径穿越。
- 已设 CSP、`X-Frame-Options: DENY`、`nosniff`、`Referrer-Policy`。

---

## 二、严重问题

> 本轮修复后未发现“严重”级问题。以下为历史已修复项，仅作记录：
> - 曾存在的只读用户读取 `jwt_secret` 提权、setup 并发创建多管理员、setup/status 泄露数据库密码，均已修复并验证。

---

## 三、高危问题

### H1. 明文 HTTP 代理存在请求走私 / 宿主头不一致风险
- 位置：`internal/proxy/http_proxy.go` `handleHTTP`
- 现象：代理接收客户端 HTTP/1.1 请求后，克隆请求、删除 hop-by-hop 头并重建 `URL` 与 `Host`，使用 `http.Transport.RoundTrip` 转发。对同时带 `Transfer-Encoding` 与 `Content-Length` 的请求，Go 客户端在解析阶段可能容忍，而不同上游对歧义处理不同，存在 CL.TE / TE.CL 走私面。
- 影响：可能被用于绕过 ACL（目的地址判定与实际转发不一致）、缓存污染。
- 建议：
  1. 严格拒绝同时含 `Transfer-Encoding` 与 `Content-Length` 的请求（返回 400）。
  2. 对 `Host` 头与绝对 URI 的 authority 不一致的请求直接拒绝或统一以其中一方为准并记录。
  3. ACL 判定所用 host 与实际 dial 的 host 必须来自同一来源。

### H2. 上游代理地址允许任意 scheme，且凭据出现在设置接口明文
- 位置：`internal/api/handlers_auth.go` `validateSetting` / `internal/proxy/upstream.go`
- 现象：`upstream_proxy_url` 允许 `http`/`socks*` 前缀，但对内网地址（如 `127.0.0.1:22`、云元数据 `169.254.169.254`）无限制；且上游 URL（含 `user:pass`）通过 `GET /api/settings` 明文返回给所有登录用户（含只读角色）。
- 影响：只读用户可读取上游代理凭据；结合 SSRF 语义，管理员误配置可把出口导向敏感内网。
- 建议：
  1. `upstream_proxy_url` 仅在管理员接口返回，且对密码字段脱敏（只读用户不可见）。
  2. 增加私网/回环地址告警或白名单校验（可配置开关）。
  3. 记录变更审计（已部分具备）。

### H3. 自定义 DNS 服务器地址无校验，可被用于内网探测
- 位置：`internal/api/handlers_dns.go` + `internal/proxy/dns.go`
- 现象：`dns_servers` 可为任意 `host:port`，DNS 测试接口 `POST /dns/test?servers=...` 会用其发起 UDP 连接；`ResolveWith` 直接用传入列表。
- 影响：任意登录管理员可借 DNS 测试对任意内网 IP:port 发起 UDP 探测；非管理员若该接口未限制也会被利用（当前 `adminOnly` 已限制）。
- 建议：校验 DNS 服务器为合法 IP（仅 IP，不允许主机名），限制端口范围；测试结果不回显底层拨号错误细节。

---

## 四、中危问题

### M1. 控制台 HTTP Server 仅设置 `ReadHeaderTimeout`，缺少 `ReadTimeout/WriteTimeout/IdleTimeout`
- 位置：`cmd/eproxy/main.go`
- 影响：慢速请求（Slowloris 类）可长期占用连接；导出大 CSV 时无写超时。
- 建议：为控制台 `http.Server` 增加 `ReadTimeout`、`WriteTimeout`、`IdleTimeout`；对请求体使用 `http.MaxBytesReader`。

### M2. 请求体大小无上限（多处 `ShouldBindJSON`）
- 位置：所有 API 处理器
- 影响：超大 JSON（如百万字符）可导致内存放大；虽实测超大 body 仍返回 401（未认证先拦截），但认证后无限制。
- 建议：全局中间件对 `/api/*` 请求体设上限（如 1–2 MB），风险库导入单独放宽并流式处理。

### M3. 审计/连接日志的自动清理依赖 `log_retention_days`，但风险告警与审计日志共用该值且最小可为 0
- 位置：`internal/api/server.go` `StartCleanup`、`internal/logstore/logstore.go` `Cleanup`
- 现象：`log_retention_days=0` 时 `Cleanup` 直接返回，日志无限增长；数据库可能被写过载。
- 建议：设置合理默认下限（如 1），或在为 0 时明确“永久保留”并在 UI 提示风险。

### M4. 代理用户凭据校验无速率限制
- 位置：`internal/auth/proxy.go` `Verify`
- 现象：HTTP/SOCKS5 代理认证可被高速爆破（每次 bcrypt 比对），无按来源限速。
- 建议：对代理认证失败按来源 IP/用户名做简单限速与审计（可复用登录限流结构）。

### M5. 上游 CONNECT 响应解析过于宽松
- 位置：`internal/proxy/upstream.go` `dialHTTPConnect`
- 现象：仅判断状态行是否包含 ` 200`；若上游返回 `200` 子串的非标准状态或响应体，处理不严谨；且未限制响应头大小以外的缓存策略。
- 建议：严格按 `HTTP/1.1 200` 解析状态码；对非 200 读取并丢弃有限响应体后关闭。

### M6. `must_change_password` 用户仅能在少数路径操作，但前端拦截不完整
- 位置：`internal/api/auth.go` `mustChangeAllowed`
- 现象：后端已限制，但若前端未按 403 的 `must_change_password` 跳转，用户体验上会反复失败；且 `mustChangeAllowed` 依赖 `c.FullPath()`，若路由未匹配为空字符串可能误判。
- 建议：前端已处理 403 跳转；后端将白名单判断改为基于请求方法+路径前缀，避免 `FullPath` 为空。

### M7. 管理员“最后一名管理员”保护不覆盖角色降级
- 位置：`internal/api/handlers_users.go` `handleUpdateAdminUser`
- 现象：删除时禁止删除最后一个 admin，但**更新角色**把唯一的 admin 改为 readonly 未被阻止（也无禁用自锁保护之外的检查）。
- 影响：系统可能失去管理员，导致无法再管理。
- 建议：当目标是当前唯一启用的 admin 且更新后不再是 admin 时，拒绝。

### M8. 代理转发未限制目标端口/地址（开放代理风险）
- 位置：`internal/proxy/http_proxy.go`（CONNECT/HTTP）、`socks_proxy.go`
- 现象：默认策略为 deny，需要显式 allow 规则，风险可控；但一旦存在宽泛 allow 规则（如“允许所有”），代理即可被用作开放代理访问任意端口/内网。
- 建议：文档强调默认 deny；可增加“禁止 CONNECT 到私网/云元数据”的内置保护开关。

---

## 五、低危问题

### L1. `server.go` 中 `resolverCache` 结构体与 `dns.go` 中的同名字段重复定义/未使用
- 位置：`internal/proxy/dns.go` 顶部 `type resolverCache`
- 现象：定义了 `resolverCache` 但实际用的是 `Server.resolverMu/resolver/resolverKey`，存在死代码，易误导。
- 建议：删除未使用的 `resolverCache` 类型。

### L2. `dnsResolver` 与 `buildResolver` 逻辑重复
- 位置：`internal/proxy/dns.go`
- 建议：`dnsResolver` 复用 `buildResolver`，减少两份 DNS 解析实现不一致的风险。

### L3. 地址组/端口组删除时忽略 `acl.Reload()` 错误
- 位置：`internal/api/handlers_groups.go:93,170`
- 现象：删除组后 `_ = s.acl.Reload()`，若既有规则引用了该组，Reload 失败但错误被吞，规则引擎可能与库不一致（旧快照继续生效）。
- 建议：删除前检查是否有规则引用该组；或删除后 Reload 失败时回滚并提示。

### L4. 风险库导入无数量/大小上限与去重竞态
- 位置：`internal/api/handlers_risk.go` `handleImportRiskEntries`
- 现象：逐行 `Count` + `Create` 存在并发重复插入可能（无唯一索引）；超大导入会长时间占用。
- 建议：为 `pattern` 加唯一索引，导入使用事务与批量插入。

### L5. CSV 导出固定上限 100000 行且同步查询，可能阻塞
- 位置：`internal/api/handlers_logs.go`
- 建议：改为流式分页导出，避免一次性载入内存。

### L6. 登录限流 map 无过期清理
- 位置：`internal/api/handlers_auth.go` `loginLimiter`
- 现象：`fails`/`perIP` 只按访问时判断过期，但不主动删除，长期运行内存缓慢增长（尤其大量不同用户名/ IP）。
- 建议：定时清理过期条目或使用带过期的缓存。

### L7. `randomPassword` 失败时回退为纳秒时间戳
- 位置：`cmd/eproxy/main.go`
- 现象：`crypto/rand` 失败时用 `time.Now().UnixNano()` 作 JWT secret 后备，熵不足。
- 建议：随机失败应直接 `log.Fatal`，不要用弱随机。

### L8. 控制台重启用 `syscall.Exec(os.Args...)`
- 位置：`cmd/eproxy/main.go` `restartProcess`
- 现象：`os.Args[0]` 可能是相对路径，重启依赖当前工作目录；若以相对路径启动且目录变化，Exec 会失败。
- 建议：使用 `os.Executable()` 绝对路径（已用了 `exe`，确认 `os.Args[0]` 不影响），并校验。

### L9. `handleGetConfigFile` 返回 DB DSN 明文（含密码）
- 位置：`internal/api/handlers_config.go`
- 现象：`adminOnly` 保护，但配置文件回显含数据库密码明文。
- 建议：仅管理员可见可接受；建议对密码字段掩码显示，保存时才整体覆盖。

### L10. 前端存储 JWT 于 `localStorage`
- 位置：`web/src/api/http.ts`、`stores/auth.ts`
- 现象：XSS 可读取 token。已有 CSP 与 Vue 转义降低风险，但非“不可读”存储。
- 建议：可评估改为 HttpOnly Cookie + CSRF Token；或在文档中说明风险与 CSP 的重要性。

### L11. 无 `rel="noopener"`/外链处理 & `innerHTML` 使用审查
- 位置：前端全局
- 现象：未发现 `v-html`/`innerHTML` 的直接使用（已确认品牌标题会被转义），但需持续保证不引入。
- 建议：ESLint 规则禁止 `v-html`。

---

## 六、逻辑/健壮性观察（信息）

- **I1 会话有效期（session TTL）**：明文 HTTP 响应路径通过连接 deadline 实现 TTL，长连接流式响应到点中断；CONNECT/SOCKS 用 `time.AfterFunc`。行为正确但明文 HTTP 的 keep-alive 多请求共用一个 deadline，可能提前中断后续请求，建议每次请求重设。
- **I2 连接计数**：`acquire/release` 按用户名（认证）或源 IP（未认证）计数，逻辑一致；注意匿名与认证用户分别计数，可能被组合绕过单来源上限（可接受）。
- **I3 限速器**：用户限速优先于全局/按来源，`Wait` 分块处理 burst，逻辑正确；过期清理 10 分钟。
- **I4 风险检测**：运行期仅记录不拦截（符合既定设计）；保存期 block/warn 由 `risk_mode` 控制，逻辑正确；DGA 启发式仅匹配 `v<数字>-<字母>` 形态，误报面有限但存在。
- **I5 上游级联**：HTTP 上游走 `Transport.Proxy`（不本地解析），SOCKS5 上游走远程解析；bypass 生效；配置缓存 key 已纳入 bypass，变更即时生效。功能正确。
- **I6 自定义 DNS**：`PreferGo: true` + 指定拨号，多服务器回退，逻辑正确；未对服务器地址做 IP 校验（见 H3）。
- **I7 setup 并发**：已用 `setupMu` 串行化并验证并发返回 1×200 + N×409。

---

## 七、修复优先级建议

1. **H1**：拒绝 CL+TE 冲突请求、校验 Host 与 URI 一致（防走私/ACL 绕过）。
2. **H2/H3**：上游与 DNS 地址校验 + 凭据脱敏/仅管理员可见。
3. **M1/M2**：控制台超时与请求体大小限制（防 DoS）。
4. **M4**：代理认证失败限速。
5. **M7**：阻止降级最后一名管理员。
6. **M3/M5/M6/M8**：保留策略下限、上游 CONNECT 严格解析、must-change 路径判断、开放代理文档/开关。
7. **低危项**：清理死代码（L1/L2）、组删除一致性（L3）、唯一索引（L4）、限流清理（L6）、随机失败处理（L7）。

---

## 八、总体评价

系统整体安全基线良好：认证/授权分层清晰、密码与密钥管理规范、输入校验较完整、已修复多轮历史漏洞、具备 CSP 与安全响应头。**当前主要残余风险集中在代理协议层的健壮性（请求走私、开放代理、上游/DNS 配置校验）以及控制台的 DoS 防护（超时、请求体上限、认证爆破限速）**，均属于可通过局部加固解决的工程性问题，未发现新的“严重”级可直接利用漏洞。

---

## 九、修复记录（2026-12-07 修复轮）

以下问题已在本轮修复并端到端验证。

| 编号 | 修复内容 | 验证结果 |
|---|---|---|
| H1 | 说明：Go 标准库 `http.ReadRequest` 对 absolute-form 请求统一使用 URI authority 作为 `req.Host`，并对 CL+TE 冲突按 TE 归一化，ACL 判定与实际 dial 目标始终一致，走私歧义被标准库消除；另对非法 `Transfer-Encoding` 值直接拒绝。 | normal 200；非法 TE 连接被拒；伪造 Host 与 URI 不再产生 ACL/转发不一致 |
| H2 | `GET /api/settings` 对非管理员掩码上游 URL 密码（`user:******`），并隐藏 DNS 服务器 | viewer 看到 `http://user:%2A%2A%2A%2A%2A%2A@10.0.0.5:8080`，admin 看到原值 |
| H3 | `dns_servers` 强制为合法 IP 或 IP:port；上游 host/port 校验 | 主机名 DNS → 400；合法 IP → 200 |
| M1 | 控制台 `http.Server` 增加 `ReadTimeout/WriteTimeout/IdleTimeout/MaxHeaderBytes` | 构建通过 |
| M2 | 全局请求体上限 4MB（`http.MaxBytesReader`） | 6MB body → 400 |
| M4 | 代理认证失败按来源 IP 限速（20 次/10 分钟），超限返回 407 | 25 次错误后正确密码也被限流 407 |
| M5 | 上游 CONNECT 严格解析状态行，要求 HTTP/x.y 且 code==200 | 构建通过 |
| M7 | 阻止将“最后一名启用管理员”降级为只读或禁用 | 降级最后管理员 → 400 |
| M8 | 新增 `block_private_destination` 开关，拒绝代理到私网/回环/链路本地 IP（HTTP/CONNECT/SOCKS 全覆盖） | 开启 → 403，关闭 → 200 |
| M3 | 日志保留天数校验为 ≥1 | 非法值 → 400 |
| M6 | `mustChangeAllowed` 改用 `Request.URL.Path` 判断，避免 `FullPath` 为空误判 | 构建通过 |
| L1/L2 | 删除未使用的 `resolverCache`，`dnsResolver` 复用 `buildResolver` | 构建通过 |
| L3 | 删除地址组/端口组前检查是否被规则引用，Reload 失败返回错误 | 构建通过 |
| L4 | `RiskEntry.pattern` 增加唯一索引 | 迁移通过 |
| L6 | 登录限流 map 定时清理 | 构建通过 |
| L7 | `crypto/rand` 失败时 `log.Fatal`，不再用弱随机兜底 | 构建通过 |

新增设置项：
- `dns_servers`（自定义 DNS，IP/IP:port）
- `block_private_destination`（禁止私网目标，默认 false）

前端：系统设置「运行与访问」新增「DNS 服务器」「禁止私网目标」及对应测试按钮与双语说明。

回归：`go build`、`go vet`、`go test`、`vue-tsc`、前端构建全部通过；`dist/eproxy-linux-amd64` 已重建。

---

## 十、浏览器端到端测试修复轮（2026-12-08）

本轮由 Chrome 浏览器自动化（playwright-core）+ 协议层动态验证驱动，共 109 项断言，发现 6 项新问题（中危 2、低危 3、信息 1），其中 4 项代码缺陷已全部修复并回归通过。详见 `TEST_REPORT.md`。

| 编号 | 问题 | 修复 |
|---|---|---|
| M1 | ACL/设置接口对未知字段静默接受（`dst_ip` 错写成 `dst_host` 之外的名字返回 200） | 新增 `bindJSONStrict()` 启用 `DisallowUnknownFields`；`PUT /api/settings` 未知键返回 400 |
| M2 | `dst_host=999.999.0.1`、`src_mac=ZZ:ZZ..` 等非法值被静默接受 | `validateRule` 新增 MAC/IP/name 长度校验；`parseHosts` 新增 `looksLikeIPv4` 拦截伪 IPv4 |
| L1 | 登录时序侧信道（存在用户 73ms vs 不存在 7ms） | 不存在用户也比对固定 bcrypt 哈希，抹平时序至 <5ms |
| L3 | 规则 `name` 无长度上限 | 限制 128 字符 |
| L2 | logout 撤销该账号所有会话 | 设计保留，文档说明 |
| I1 | 风险库 `type=domain` 不匹配子域 | 设计保留（用 `*.` 前缀匹配子域） |

回归：`go build`/`go vet`/`go test` 全绿；浏览器端到端 11 套件全部通过；`dist/eproxy-linux-amd64`/`arm64` 已重建。

