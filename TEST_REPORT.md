# E-Proxy 平台浏览器端到端测试与整改报告

**测试日期**：2026-12-08
**测试方式**：Chrome 浏览器自动化（playwright-core + google-chrome headless）+ 真实 API / 代理协议动态验证
**测试对象**：`dist/eproxy-linux-amd64`（v1.0.0），隔离实例（端口 23128/21080/28080，独立 SQLite）
**测试用例总数**：109 项；**通过 103 项，发现 6 项问题**（高危 0、中危 2、低危 3、信息 1）

---

## 一、测试范围与覆盖

| 模块 | 测试内容 | 用例数 | 结果 |
|---|---|---|---|
| Setup 向导 | 首次初始化、重复 setup、并发 setup、完成状态 | 6 | ✅ 全部通过 |
| 认证与会话 | 登录、JWT(alg=none/篡改)、限流、logout、改密、must_change_password | 15 | ✅ 全部通过 |
| RBAC 越权 | readonly 对 8 个写接口 + 2 个 adminOnly 接口的越权 | 12 | ✅ 全部通过 |
| ACL 规则 | CRUD、优先级排序、组引用、热加载、非法输入、删除保护 | 16 | ⚠ 发现 2 个缺陷 |
| 代理协议 | HTTP/CONNECT/SOCKS5、path 前缀、私网阻断、CL+TE 走私、Host 混淆 | 15 | ✅ 全部通过 |
| DoS 防护 | 5MB/6MB body、Slowloris、代理认证爆破、CSRF、安全头 | 9 | ✅ 全部通过 |
| 设置/上游/DNS | scheme 校验、DNS IP 校验、保留天数、上游测试 | 8 | ⚠ 发现 1 个缺陷 |
| 风险库 | CRUD、唯一索引、domain/wildcard 匹配 | 5 | ✅ 全部通过 |
| 用户管理 | 最后管理员保护(降级/禁用/删除)、弱密码、密码哈希不泄露 | 7 | ✅ 全部通过 |
| UI 端到端 | 登录、12 个页面渲染、语言切换、JS 错误、只读视图 | 15 | ✅ 全部通过 |
| 信息泄露 | setup/status、public/config、用户枚举响应、时序 | 8 | ⚠ 发现 1 个信息项 |

---

## 二、已验证安全的关键项（回归确认）

以下关键安全机制经浏览器+协议层动态验证均**生效**：

1. **认证**：所有受保护 API 未认证返回 401；JWT 强制 HS256，`alg=none` 与篡改签名均被拒。
2. **限流**：控制台登录 12 次错误后返回 429；代理认证 25 次错误后按源 IP 限流（407），正确密码也被暂时拒绝。
3. **越权**：readonly 对 `POST /admin/users`、`PUT /settings`、`POST /acl/rules`、`DELETE /admin/users/1`、`POST /system/restart`、`PUT /brand`、`POST /proxy/users`、`POST /risk/entries` 全部 403；`GET /admin/users`、`GET /config-file` 也 403。
4. **脱敏**：readonly 看到 `upstream_proxy_url` 为 `http://user:%2A%2A...%2A@10.0.0.5:8080`，admin 看到完整值；readonly 不返回 `dns_servers`；任何角色都拿不到 `jwt_secret`。
5. **最后管理员保护**：降级/禁用/删除唯一启用 admin 全部 400。
6. **代理协议**：默认 deny；allow 规则生效；`path_prefix=/admin` 精确拦截；CONNECT/SOCKS5 按 ACL 判定；`block_private_destination=true` 时即便 allow-all 也拦截 127.0.0.1 / 10.0.0.1 / 169.254.169.254。
7. **请求走私**：`Content-Length + Transfer-Encoding: chunked` 同时存在时，Go 标准库按 chunked 归一化（body 为空），后续走私请求未被处理，**无走私**。
8. **Host/absolute-URI 混淆**：代理以 absolute-URI 为转发目标，ACL 判定与转发目标一致，无绕过。
9. **DoS**：5MB JSON 返回 400；6MB 原始 socket 400；不完整请求头 10 秒被 ReadHeaderTimeout 断开。
10. **CSRF**：API 仅认 `Authorization: Bearer`，不接受 Cookie，天然免疫 CSRF。
11. **安全头**：CSP(`default-src 'self'; script-src 'self'`)、`frame-ancestors 'none'`、`X-Frame-Options: DENY`、`nosniff`、`Referrer-Policy: no-referrer`。
12. **XSS**：品牌标题 `<img src=x onerror=alert(1)>` 保存后在登录页被 Vue 转义，未执行。
13. **路径穿越**：`/../`、`%2e%2e` 等均返回 SPA `index.html`，无文件泄露。
14. **审计**：登录、改密、设置变更、ACL 操作均有审计记录。
15. **并发 setup**：setup 完成后并发 3 个请求全部 409。
16. **连接上限**：`max_conn_per_src=3` 时第 4/5/6 个并发连接返回 429。

---

## 三、发现问题清单

### M1（中危）— ACL 规则与设置接口对未知/非法字段**静默接受**

**位置**：`internal/api/handlers_acl.go handleCreateACL`、`internal/api/handlers_auth.go handleUpdateSettings`

**现象**：
- 创建 ACL 规则时，发送 `{ "dst_ip": "999.999.0.1", "nonexist_field": "x" }`（正确字段名应为 `dst_host`）返回 **200**，`dst_ip` 被静默忽略，规则实际为"空条件 = 匹配所有"。
- `PUT /api/settings` 发送 `{ "max_conns_per_src": "3" }`（正确键名为 `max_conn_per_src`，无 s）或 `{ "nonexistent_key": "x" }` 返回 **200**，未存储也未报错。

**实际影响**：已验证 fail-closed——非法值规则不匹配任何流量，**不构成 ACL 绕过**。但管理员在 UI/API 用错字段名时会**误以为配置已生效**，形成隐蔽的配置漂移风险。

**整改建议**：
1. Gin 绑定启用 `DisallowUnknownFields`：`decoder.DisallowUnknownFields()`，或改用 `ShouldBindBodyWith` + 严格 schema。
2. `handleUpdateSettings` 对不在 `editable` 白名单内的键返回 `400 unknown setting key`。

---

### M2（中危）— ACL `dst_host` / `src_mac` 字段校验缺失

**位置**：`internal/api/handlers_acl.go validateRule()`

**现象**：
- `dst_host: "999.999.0.1"`（非法 IP）创建返回 200。
- `src_mac: "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ"` 创建返回 200。
- `name` 长度 300 字符也接受。

引擎解析时失败导致规则静默失效，但 API 未在写入时报错，用户无感知。

**整改建议**：
- `validateRule` 中对 `dst_host` 若形如纯 IP 则调 `net.ParseIP` 校验；对 `src_mac` 用正则 `^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$` 校验；`name` 限制 ≤ 128 字符。

---

### L1（低危）— 登录时序侧信道可枚举用户

**现象**：存在用户登录失败平均 **73ms**（bcrypt 比对），不存在用户平均 **7ms**（直接返回）。

**影响**：攻击者可在线枚举有效用户名（已有登录限流 429 兜底，风险有限）。

**整改建议**：对不存在的用户也执行一次 bcrypt 比对固定哈希（`bcrypt.CompareHashAndPassword(dummyHash, ...)`），抹平时序。

---

### L2（低危）— logout 撤销该账号**所有**会话

**现象**：`handleLogout` 将 `token_version + 1`，任何一台设备点 logout 会导致该账号**所有已登录会话全部失效**。

**影响**：多设备使用同一账号体验差；不是安全问题（更安全），但属逻辑观察项。

**整改建议**：如需单设备注销，引入 refresh-token / session id 表；当前设计可接受，建议在文档中说明。

---

### L3（低危）— 超长 name（300 字符）未限制

同上 M2 一部分，单独记录以便跟踪。

---

### I1（信息）— 风险库 `type=domain` 只匹配自身，不匹配子域

**现象**：`pattern=malware.com, type=domain` 仅命中 `malware.com`；`sub.malware.com` 不命中。需用 `*.malware.com`（type=wildcard）才能匹配子域。

**结论**：**符合设计**（SECURITY_AUDIT.md I4 一致），但建议在 UI 占位符中提示用户：`domain 精确匹配，子域请用 *.example.com`。

---

## 四、功能验证（端到端）

通过浏览器真实点击验证的功能：

- ✅ 首次启动 setup 向导 4 步（账号 → 监听地址 → 数据库 → 确认）完整走完，创建 admin 成功。
- ✅ 登录 → Dashboard → 12 个功能页面（ACL/组/ACL 测试/代理用户/管理用户/连接日志/审计/风险库/风险告警/设置/账户/关于）全部正常渲染，无 JS 错误。
- ✅ 中英文切换正常。
- ✅ 只读用户登录后设置页面所有写按钮均禁用，不显示完整上游密码。
- ✅ ACL 页面可打开创建对话框（7 个字段），Edit/Delete 按钮可用。
- ✅ 审计页面正确显示 login/logout/ACL 变更等操作记录。
- ✅ CSV 导出正常，表头 `time,protocol,src_ip,...,result,error`，含公式注入转义。
- ✅ 数据重启后持久化（SQLite 文件保留，规则/用户仍在）。

---

## 五、整改优先级建议

| 优先级 | 项 | 工作量 | 说明 |
|---|---|---|---|
| P0 | M1 未知字段严格校验 | 小 | API 层加 `DisallowUnknownFields` + settings 键白名单校验 |
| P0 | M2 ACL 字段格式校验 | 小 | dst_host/src_mac/name 长度写入前校验 |
| P1 | L1 登录时序抹平 | 极小 | 不存在用户也跑一次 bcrypt 比对 |
| P2 | L2 logout 语义 | 中 | 可选；文档说明或引入 session 表 |
| P2 | L3 name 长度限制 | 极小 | 128 字符上限 |
| P3 | I1 风险库 UI 提示 | 极小 | 输入框 placeholder 说明子域通配语法 |

---

## 六、总体结论

E-Proxy 平台**整体安全基线扎实**：认证授权分层清晰、RBAC 越权防护完整、登录/代理双重限流生效、CSP 等安全头齐全、代理协议层（CL+TE 走私、Host 混淆、私网阻断）均按预期工作、审计与日志完备。**未发现严重或高危可直接利用的漏洞**。

本轮新发现的 **2 个中危问题均属于"静默接受非法输入"类逻辑缺陷**，fail-closed 的实际行为使其无法被用于 ACL 绕过，但会让管理员产生配置已生效的错觉，建议尽快修复（工作量都很小）。其余 4 项为低危加固或设计说明。

平台可在修复 M1/M2 后视为达到生产就绪安全水平。

---

## 七、修复记录（2026-12-08 修复轮）

本轮发现的 6 项问题中，**4 项代码缺陷已全部修复并通过端到端回归验证**，2 项（L2 logout 语义、I1 风险库子域匹配）为设计选择，在文档中说明。

| 编号 | 修复内容 | 文件 | 验证结果 |
|---|---|---|---|
| **M1** | 新增 `bindJSONStrict()`：所有 JSON 绑定启用 `DisallowUnknownFields` + 拒绝尾随垃圾；`PUT /api/settings` 对未知键返回 400 | `internal/api/bind.go`（新增）, `handlers_acl.go`/`handlers_auth.go`/`handlers_groups.go`/`handlers_risk.go`/`handlers_users.go`/`handlers_config.go`/`handlers_setup.go` | `dst_ip`/`nonexist_field` → 400；`max_conns_per_src` → 400 |
| **M2** | `validateRule` 新增：`name` ≤128 字符、`remark` ≤512 字符、`src_mac` 用 `net.ParseMAC` 校验、`dst_host` 对"看似 IPv4 但解析失败"的 token 直接拒绝 | `internal/api/handlers_acl.go`, `internal/acl/parse.go`（新增 `looksLikeIPv4`） | `999.999.0.1` → 400；`ZZ:ZZ:..` → 400；300 字符 name → 400 |
| **L1** | 登录路径在用户不存在时也执行一次 bcrypt 比对固定哈希，抹平时序 | `internal/api/handlers_auth.go`（新增 `dummyBcryptHash`） | 存在用户 92ms vs 不存在用户 91ms（原 73ms vs 7ms） |
| **L3** | 同 M2，name 长度上限 128 | 同上 | ✅ |
| 兼容 | 风险库 `riskInput` 接受前端发送的 `type` 字段（存储仍由 `Classify` 自动推断） | `internal/api/handlers_risk.go` | 前端创建/编辑风险条目正常 |
| L2 | logout 撤销全部会话 | 设计保留 | 文档已说明（`handleLogout` 注释） |
| I1 | 风险库 domain 不匹配子域 | 设计保留 | 文档已说明，UI 占位符提示 |

**回归结果**：
- `go build`、`go vet`、`go test ./...` 全部通过（acl/config/risk 包全绿）
- 浏览器端到端 11 个套件全部通过（仅 L2/I1 两个设计观察项如预期"失败"）
- 平台 UI 全部 12 个页面正常，无 JS 错误
- `dist/eproxy-linux-amd64`、`dist/eproxy-linux-arm64` 已重建



---

## 附录：测试环境

- 浏览器：Google Chrome (headless, playwright-core 驱动)
- 测试实例：`eproxy --http-addr :23128 --socks-addr :21080 --admin-addr :28080 --admin-allow 127.0.0.1/32`
- 数据库：SQLite 独立文件 `/tmp/opencode/eproxy-test/run/test.db`
- 测试脚本：`/tmp/opencode/eproxy-test/t*.js`（11 个套件，109 个断言）
- 截图：`/tmp/opencode/eproxy-test/shots/`（15 张）
- 测试完成后实例已停止，不影响生产实例（:8082）。
