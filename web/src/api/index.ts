export interface User {
  id: number
  username: string
  role: 'admin' | 'readonly'
  enabled: boolean
  must_change_password: boolean
  last_login_at?: string
  created_at?: string
  version?: string
}

export interface Brand {
  logo: string
  icon: string
  site_title: string
  site_subtitle: string
  login_title: string
  login_subtitle: string
}

export interface PublicConfig {
  language: string
  proxy_auth_enabled: boolean
  logo: string
  icon: string
  site_title: string
  site_subtitle: string
  login_title: string
  login_subtitle: string
}

export interface DBForm {
  driver: string
  path: string
  host: string
  port: number
  user: string
  password: string
  name: string
  params: string
  sslmode: string
}

export interface SetupStatus {
  required: boolean
  language: string
  config?: ConfigValues
  database?: DBForm
  override?: string[]
}

export interface SetupInput {
  username: string
  password: string
  http_addr?: string
  socks_addr?: string
  admin_addr?: string
  db_driver?: string
  db_dsn?: string
  admin_allow?: string
  trust_proxy?: boolean
  database?: DBForm
}

export interface AddressGroup {
  id?: number
  name: string
  content: string
  remark: string
}

export interface PortGroup {
  id?: number
  name: string
  content: string
  remark: string
}

export interface RiskEntry {
  id?: number
  pattern: string
  type: string
  enabled: boolean
  remark: string
}

export interface RiskHit {
  target: string
  entry: string
  matched_on: string
  heuristic: boolean
}

export interface RiskAlert {
  id: number
  time: string
  protocol: string
  src_ip: string
  username: string
  dst_host: string
  dst_ip: string
  dst_port: number
  matched_on: string
  entry: string
  heuristic: boolean
  acl_action: string
  result: string
}

export interface ConfigValues {
  http_addr: string
  socks_addr: string
  admin_addr: string
  db_driver: string
  db_dsn: string
  admin_allow: string
  trust_proxy: boolean
}

export interface ACLRule {
  id?: number
  name: string
  username: string
  priority: number
  action: 'allow' | 'deny'
  src_ip: string
  src_port: string
  src_mac: string
  dst_host: string
  dst_port: string
  path_prefix: string
  enabled: boolean
  remark: string
  created_at?: string
}

export interface ProxyUser {
  id?: number
  username: string
  enabled: boolean
  remark: string
  rate_limit_kbps: number
  max_conns: number
  session_ttl_minutes: number
  created_at?: string
}

export interface ConnLog {
  id: number
  time: string
  protocol: string
  src_ip: string
  src_port: number
  src_mac: string
  username: string
  dst_host: string
  dst_ip: string
  dst_port: number
  path: string
  rule_id: number
  rule_name: string
  action: string
  bytes_in: number
  bytes_out: number
  duration_ms: number
  result: string
  error: string
}

export interface AuditLog {
  id: number
  time: string
  username: string
  action: string
  target: string
  detail: string
  ip: string
}

export interface HistoryPoint {
  time: number
  conns: number
  in: number
  out: number
}

export interface Stats {
  active: number
  total: number
  allowed: number
  denied: number
  bytes_in: number
  bytes_out: number
  http_total: number
  https_total: number
  socks_total: number
  uptime_seconds: number
  history: HistoryPoint[]
}

export interface Dashboard {
  stats: Stats
  acl_version: number
  rule_count: number
  allowed_today: number
  denied_today: number
  bytes_in_today: number
  bytes_out_today: number
  protocols_today: Record<string, number>
  dropped_logs: number
}

export interface Paged<T> {
  items: T[]
  total: number
  page: number
  size: number
}

export interface ACLTestInput {
  protocol: string
  username?: string
  src_ip: string
  src_port: number
  src_mac: string
  dst_host: string
  dst_port: number
  path: string
}

export interface ACLDecision {
  action: string
  rule_id: number
  rule_name: string
  reason: string
  version: number
}

import http from './http'

export const api = {
  login: (username: string, password: string) =>
    httpPost<{ token: string; user: User }>('/login', { username, password }),
  setupStatus: () => httpGet<SetupStatus>('/setup/status'),
  setup: (payload: SetupInput) =>
    httpPost<{ token?: string; user?: User; restart_required?: boolean; values?: ConfigValues; database?: DBForm }>('/setup', payload),
  publicConfig: () => httpGet<PublicConfig>('/public/config'),
  me: () => httpGet<User>('/me'),
  logout: () => httpPost('/logout', {}),
  changePassword: (old_password: string, new_password: string) =>
    httpPost<{ ok: boolean; token: string; expires_at: string }>('/me/password', { old_password, new_password }),

  dashboard: () => httpGet<Dashboard>('/dashboard'),

  listACL: () => httpGet<{ items: ACLRule[]; version: number }>('/acl/rules'),
  createACL: (rule: ACLRule) => httpPost<ACLRule>('/acl/rules', rule),
  updateACL: (id: number, rule: ACLRule) => httpPut<ACLRule>(`/acl/rules/${id}`, rule),
  deleteACL: (id: number) => httpDelete(`/acl/rules/${id}`),
  testACL: (input: ACLTestInput) => httpPost<ACLDecision>('/acl/test', input),
  reloadACL: () => httpPost('/acl/reload', {}),
  checkRisk: (dst_host: string) => httpPost<{ hits: RiskHit[]; mode: string }>('/risk/check', { dst_host }),

  listRiskEntries: (params?: Record<string, string>) => httpGet<{ items: RiskEntry[]; version: number }>('/risk/entries', params),
  createRiskEntry: (e: RiskEntry) => httpPost<RiskEntry>('/risk/entries', e),
  updateRiskEntry: (id: number, e: RiskEntry) => httpPut(`/risk/entries/${id}`, e),
  deleteRiskEntry: (id: number) => httpDelete(`/risk/entries/${id}`),
  importRiskEntries: (content: string) => httpPost<{ added: number; skipped: number; errors: string[] }>('/risk/entries/import', { content }),
  exportRiskEntries: () => {
    const token = localStorage.getItem('eproxy_token') || ''
    return fetch('/api/risk/entries/export', { headers: { Authorization: `Bearer ${token}` } })
  },
  listRiskAlerts: (params: Record<string, string | number>) => httpGet<Paged<RiskAlert>>('/risk/alerts', params),

  listAddressGroups: () => httpGet<{ items: AddressGroup[] }>('/acl/address-groups'),
  createAddressGroup: (g: AddressGroup) => httpPost<AddressGroup>('/acl/address-groups', g),
  updateAddressGroup: (id: number, g: AddressGroup) => httpPut(`/acl/address-groups/${id}`, g),
  deleteAddressGroup: (id: number) => httpDelete(`/acl/address-groups/${id}`),

  listPortGroups: () => httpGet<{ items: PortGroup[] }>('/acl/port-groups'),
  createPortGroup: (g: PortGroup) => httpPost<PortGroup>('/acl/port-groups', g),
  updatePortGroup: (id: number, g: PortGroup) => httpPut(`/acl/port-groups/${id}`, g),
  deletePortGroup: (id: number) => httpDelete(`/acl/port-groups/${id}`),

  listProxyUsers: () => httpGet<{ items: ProxyUser[] }>('/proxy/users'),
  createProxyUser: (u: ProxyUser & { password: string }) => httpPost<ProxyUser>('/proxy/users', u),
  updateProxyUser: (id: number, u: ProxyUser & { password?: string }) => httpPut(`/proxy/users/${id}`, u),
  deleteProxyUser: (id: number) => httpDelete(`/proxy/users/${id}`),

  listAdminUsers: () => httpGet<{ items: User[] }>('/admin/users'),
  createAdminUser: (u: User & { password: string }) => httpPost<User>('/admin/users', u),
  updateAdminUser: (id: number, u: Partial<User> & { password?: string }) => httpPut(`/admin/users/${id}`, u),
  deleteAdminUser: (id: number) => httpDelete(`/admin/users/${id}`),

  getSettings: () => httpGet<{ values: Record<string, string>; editable: string[] }>('/settings'),
  updateSettings: (values: Record<string, string>) => httpPut<{ values: Record<string, string> }>('/settings', values),

  getBrand: () => httpGet<Brand>('/brand'),
  updateBrand: (payload: Partial<Brand> & { clear_logo?: boolean; clear_icon?: boolean }) =>
    httpPut<Brand>('/brand', payload),

  getConfigFile: () => httpGet<{ path: string; exists: boolean; values: ConfigValues; database: DBForm; override: string[] }>('/config-file'),
  updateConfigFile: (values: ConfigValues & { database?: DBForm }) =>
    httpPut<{ ok: boolean; path: string; restart_required: boolean; values: ConfigValues; database: DBForm }>('/config-file', values),
  restartService: () => httpPost<{ ok: boolean; message: string }>('/system/restart', {}),
  testDNS: (host?: string, servers?: string) => {
    const qs = new URLSearchParams()
    if (host) qs.set('host', host)
    if (servers) qs.set('servers', servers)
    return httpPost<{ ok: boolean; host: string; ips?: string[]; error?: string; servers?: string }>(
      `/dns/test?${qs.toString()}`, {})
  },
  testUpstream: (target?: string) =>
    httpPost<{ ok: boolean; target: string; error?: string; remote?: string; upstream?: string }>(
      `/upstream/test${target ? `?target=${encodeURIComponent(target)}` : ''}`, {}),

  listConnLogs: (params: Record<string, string | number>) => httpGet<Paged<ConnLog>>('/logs/connections', params),
  listAuditLogs: (params: Record<string, string | number>) => httpGet<Paged<AuditLog>>('/logs/audit', params),
  exportConnLogs: (params: Record<string, string | number>) => {
    const qs = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== '' && v !== undefined && v !== null) qs.set(k, String(v))
    })
    const token = localStorage.getItem('eproxy_token') || ''
    return fetch(`/api/logs/connections/export?${qs.toString()}`, {
      headers: { Authorization: `Bearer ${token}` },
    })
  },
}

function httpGet<T>(url: string, params?: Record<string, unknown>) {
  return http.get<T>(url, { params }).then((r) => r.data)
}
function httpPost<T = { ok: boolean }>(url: string, body: unknown) {
  return http.post<T>(url, body).then((r) => r.data)
}
function httpPut<T = { ok: boolean }>(url: string, body: unknown) {
  return http.put<T>(url, body).then((r) => r.data)
}
function httpDelete<T = { ok: boolean }>(url: string) {
  return http.delete<T>(url).then((r) => r.data)
}
