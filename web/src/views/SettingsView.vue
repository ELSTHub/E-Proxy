<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('settings.title') }}</h2>
    </div>

    <el-alert
      v-if="overrides.length && auth.isAdmin()"
      :title="t('system.overrideNote') + ' ' + overrides.join(', ')"
      type="warning"
      :closable="false"
      show-icon
      style="margin-bottom: 14px"
    />

    <el-tabs v-model="tab">
      <el-tab-pane :label="t('settings.runtime')" name="runtime">
        <el-card shadow="never" v-loading="loading">
          <el-form :model="form" label-width="300px" :disabled="!auth.isAdmin()">
            <el-form-item :label="t('settings.defaultAction')">
              <el-radio-group v-model="form.default_action">
                <el-radio value="deny">{{ t('acl.deny') }}</el-radio>
                <el-radio value="allow">{{ t('acl.allow') }}</el-radio>
              </el-radio-group>
            </el-form-item>
            <el-form-item :label="t('settings.proxyAuth')">
              <el-switch v-model="proxyAuth" />
            </el-form-item>
            <el-form-item>
              <template #label>{{ t('settings.adminAllow') }}<HintTip :text="t('settings.adminAllowHint')" /></template>
              <el-input v-model="form.admin_allow" type="textarea" :rows="2" />
            </el-form-item>
            <el-form-item :label="t('settings.logRetention')">
              <el-input-number v-model="num.log_retention_days" :min="0" :max="3650" />
            </el-form-item>
            <el-form-item :label="t('settings.globalRate')">
              <el-input-number v-model="num.rate_limit_global_kbps" :min="0" :max="10000000" />
            </el-form-item>
            <el-form-item :label="t('settings.srcRate')">
              <el-input-number v-model="num.rate_limit_per_src_kbps" :min="0" :max="10000000" />
            </el-form-item>
            <el-form-item :label="t('settings.maxConn')">
              <el-input-number v-model="num.max_conn_per_src" :min="0" :max="1000000" />
            </el-form-item>
            <el-form-item>
              <template #label>{{ t('settings.proxySessionTtl') }}<HintTip :text="t('settings.proxySessionTtlHint')" /></template>
              <el-input-number v-model="num.proxy_session_ttl_minutes" :min="0" :max="100000" />
            </el-form-item>
            <el-form-item>
              <template #label>{{ t('settings.riskMode') }}<HintTip :text="t('settings.riskModeHint')" /></template>
              <el-radio-group v-model="form.risk_mode">
                <el-radio value="block">{{ t('settings.riskBlock') }}</el-radio>
                <el-radio value="warn">{{ t('settings.riskWarn') }}</el-radio>
              </el-radio-group>
            </el-form-item>
            <el-form-item>
              <template #label>{{ t('settings.riskDga') }}<HintTip :text="t('settings.riskDgaHint')" /></template>
              <el-switch v-model="riskDga" />
            </el-form-item>
            <el-form-item>
              <template #label>{{ t('settings.upstreamEnabled') }}<HintTip :text="t('settings.upstreamHint')" /></template>
              <el-switch v-model="upstreamEnabled" />
            </el-form-item>
            <el-form-item :label="t('settings.upstreamUrl')">
              <el-input v-model="upstreamUrl" placeholder="http://user:pass@host:8080 或 socks5://host:1080" style="max-width: 460px" :disabled="!upstreamEnabled" />
            </el-form-item>
            <el-form-item>
              <template #label>{{ t('settings.upstreamBypass') }}<HintTip :text="t('settings.upstreamBypassHint')" /></template>
              <el-input v-model="upstreamBypass" placeholder="127.0.0.1/32, 10.0.0.0/8, .local" style="max-width: 460px" :disabled="!upstreamEnabled" />
            </el-form-item>
            <el-form-item>
              <template #label>{{ t('settings.dnsServers') }}<HintTip :text="t('settings.dnsHint')" /></template>
              <el-input v-model="dnsServers" placeholder="114.114.114.114, 8.8.8.8" style="max-width: 460px" />
            </el-form-item>
            <el-form-item :label="t('settings.dnsTest')">
              <el-input v-model="dnsTestHost" placeholder="www.baidu.com" style="width: 220px; margin-right: 10px" :disabled="!auth.isAdmin()" />
              <el-button :loading="testingDNS" :disabled="!auth.isAdmin()" @click="runDNSTest">{{ t('settings.dnsTestBtn') }}</el-button>
              <el-tag v-if="dnsTestResult" :type="dnsTestResult.ok ? 'success' : 'danger'" style="margin-left: 10px">
                {{ dnsTestResult.ok ? (dnsTestResult.ips || []).join(', ') : (dnsTestResult.error || t('settings.upstreamFail')) }}
              </el-tag>
            </el-form-item>
            <el-form-item>
              <template #label>{{ t('settings.blockPrivate') }}<HintTip :text="t('settings.blockPrivateHint')" /></template>
              <el-switch v-model="blockPrivate" />
            </el-form-item>
            <el-form-item :label="t('settings.upstreamTest')">
              <el-input v-model="upstreamTestTarget" placeholder="www.baidu.com:443" style="width: 240px; margin-right: 10px" :disabled="!auth.isAdmin()" />
              <el-button :loading="testingUpstream" :disabled="!auth.isAdmin()" @click="runUpstreamTest">{{ t('settings.upstreamTestBtn') }}</el-button>
              <el-tag v-if="upstreamTestResult" :type="upstreamTestResult.ok ? 'success' : 'danger'" style="margin-left: 10px">
                {{ upstreamTestResult.ok ? t('settings.upstreamOk') : (upstreamTestResult.error || t('settings.upstreamFail')) }}
              </el-tag>
            </el-form-item>
            <el-form-item :label="t('settings.sessionTtl')">
              <el-input-number v-model="num.session_ttl_hours" :min="1" :max="720" />
            </el-form-item>
            <el-form-item :label="t('settings.language')">
              <el-select v-model="form.default_language" style="width: 200px">
                <el-option label="English" value="en" />
                <el-option label="中文" value="zh" />
              </el-select>
            </el-form-item>
          </el-form>
          <div v-if="auth.isAdmin()" class="tab-actions">
            <el-button type="primary" :loading="saving" @click="save">{{ t('common.save') }}</el-button>
            <el-button type="danger" plain :loading="restarting" @click="doRestart">{{ t('system.restart') }}</el-button>
          </div>
        </el-card>
      </el-tab-pane>

      <el-tab-pane :label="t('system.branding')" name="branding">
        <el-row :gutter="16">
          <el-col :lg="14" :md="24">
            <el-card shadow="never" class="brand-card">
              <template #header>
                <div class="card-header">
                  <el-icon><EditPen /></el-icon>
                  <span>{{ t('system.titlesSection') }}</span>
                </div>
              </template>
              <el-form :model="titles" label-position="top" :disabled="!auth.isAdmin()">
                <el-row :gutter="16">
                  <el-col :sm="12">
                    <el-form-item :label="t('system.siteTitle')">
                      <el-input v-model="titles.site_title" maxlength="80" show-word-limit placeholder="E-Proxy" />
                    </el-form-item>
                  </el-col>
                  <el-col :sm="12">
                    <el-form-item :label="t('system.siteSubtitle')">
                      <el-input v-model="titles.site_subtitle" maxlength="80" show-word-limit />
                    </el-form-item>
                  </el-col>
                  <el-col :sm="12">
                    <el-form-item :label="t('system.loginTitle')">
                      <el-input v-model="titles.login_title" maxlength="80" show-word-limit placeholder="E-Proxy" />
                    </el-form-item>
                  </el-col>
                  <el-col :sm="12">
                    <el-form-item :label="t('system.loginSubtitle')">
                      <el-input v-model="titles.login_subtitle" maxlength="80" show-word-limit />
                    </el-form-item>
                  </el-col>
                </el-row>
                <div class="hint">{{ t('system.siteTitleHint') }}</div>
                <div class="tab-actions">
                  <el-button v-if="auth.isAdmin()" type="primary" :loading="savingTitles" @click="saveTitles">{{ t('common.save') }}</el-button>
                </div>
              </el-form>
            </el-card>
          </el-col>

          <el-col :lg="10" :md="24">
            <el-card shadow="never" class="brand-card">
              <template #header>
                <div class="card-header">
                  <el-icon><Picture /></el-icon>
                  <span>{{ t('system.assetsSection') }}</span>
                </div>
              </template>

              <div class="asset-block">
                <div class="asset-preview">
                  <img v-if="brand.logo" :src="brand.logo" alt="logo" />
                  <div v-else class="placeholder">E</div>
                </div>
                <div class="asset-meta">
                  <div class="asset-name">{{ t('system.logo') }}<HintTip :text="t('system.logoHint')" /></div>
                  <div class="btn-row">
                    <el-upload
                      v-if="auth.isAdmin()"
                      :show-file-list="false"
                      accept="image/*"
                      :before-upload="(f: File) => upload(f, 'logo')"
                    >
                      <el-button size="small" :icon="Upload">{{ t('system.upload') }}</el-button>
                    </el-upload>
                    <el-button v-if="auth.isAdmin()" size="small" :disabled="!brand.logo" @click="clear('logo')">{{ t('system.clear') }}</el-button>
                  </div>
                </div>
              </div>

              <el-divider />

              <div class="asset-block">
                <div class="asset-preview small">
                  <img v-if="brand.icon" :src="brand.icon" alt="icon" />
                  <div v-else class="placeholder">E</div>
                </div>
                <div class="asset-meta">
                  <div class="asset-name">{{ t('system.icon') }}<HintTip :text="t('system.iconHint')" /></div>
                  <div class="btn-row">
                    <el-upload
                      v-if="auth.isAdmin()"
                      :show-file-list="false"
                      accept="image/*"
                      :before-upload="(f: File) => upload(f, 'icon')"
                    >
                      <el-button size="small" :icon="Upload">{{ t('system.upload') }}</el-button>
                    </el-upload>
                    <el-button v-if="auth.isAdmin()" size="small" :disabled="!brand.icon" @click="clear('icon')">{{ t('system.clear') }}</el-button>
                  </div>
                </div>
              </div>
            </el-card>
          </el-col>
        </el-row>
      </el-tab-pane>

      <el-tab-pane :label="t('settings.startup')" name="startup">
        <el-card shadow="never" v-loading="configLoading">
          <template #header>
            <div class="card-header">
              <span>{{ t('system.configFile') }}</span>
              <el-tag v-if="configPath" type="info" effect="plain" class="mono">{{ configPath }}</el-tag>
            </div>
          </template>
          <div class="hint" style="margin-bottom: 14px">{{ t('system.configHint') }}</div>
          <el-form :model="cfg" label-width="240px" :disabled="!auth.isAdmin()">
            <el-form-item :label="t('settings.httpAddr')">
              <el-input v-model="cfg.http_addr" placeholder=":3128" />
            </el-form-item>
            <el-form-item :label="t('settings.socksAddr')">
              <el-input v-model="cfg.socks_addr" placeholder=":1080" />
            </el-form-item>
            <el-form-item :label="t('settings.adminAddr')">
              <el-input v-model="cfg.admin_addr" placeholder=":8080" />
            </el-form-item>
            <el-form-item :label="t('settings.dbDriver')">
              <el-select v-model="db.driver" style="width: 220px" @change="onDriverChange">
                <el-option label="SQLite" value="sqlite" />
                <el-option label="MySQL" value="mysql" />
                <el-option label="PostgreSQL" value="postgres" />
              </el-select>
            </el-form-item>

            <template v-if="db.driver === 'sqlite'">
              <el-form-item>
                <template #label>{{ t('settings.dbPath') }}<HintTip :text="t('settings.dbPathHint')" /></template>
                <el-input v-model="db.path" placeholder="eproxy.db" />
              </el-form-item>
            </template>

            <template v-else>
              <el-form-item :label="t('settings.dbHost')" required>
                <div class="inline-two">
                  <el-input v-model="db.host" :placeholder="db.driver === 'mysql' ? '127.0.0.1' : '127.0.0.1'" />
                  <el-input-number v-model="db.port" :min="1" :max="65535" controls-position="right" style="width: 150px" />
                </div>
              </el-form-item>
              <el-form-item :label="t('settings.dbName')" required>
                <el-input v-model="db.name" placeholder="eproxy" />
              </el-form-item>
              <el-form-item :label="t('settings.dbUser')" required>
                <el-input v-model="db.user" placeholder="eproxy" />
              </el-form-item>
              <el-form-item :label="t('settings.dbPassword')">
                <el-input v-model="db.password" type="password" show-password />
              </el-form-item>
              <template v-if="db.driver === 'mysql'">
                <el-form-item>
                  <template #label>{{ t('settings.dbParams') }}<HintTip :text="t('settings.dbParamsHint')" /></template>
                  <el-input v-model="db.params" placeholder="charset=utf8mb4&amp;parseTime=True&amp;loc=Local" />
                </el-form-item>
              </template>
              <template v-else>
                <el-form-item :label="t('settings.dbSslMode')">
                  <el-select v-model="db.sslmode" style="width: 200px">
                    <el-option label="disable" value="disable" />
                    <el-option label="require" value="require" />
                    <el-option label="verify-ca" value="verify-ca" />
                    <el-option label="verify-full" value="verify-full" />
                  </el-select>
                </el-form-item>
              </template>
            </template>

            <el-form-item>
              <template #label>{{ t('settings.dbDsn') }}<HintTip :text="t('settings.dbDsnHint')" /></template>
              <el-input :model-value="dsnPreview" readonly class="mono" />
            </el-form-item>
            <el-form-item :label="t('settings.adminAllowConfig')">
              <el-input v-model="cfg.admin_allow" type="textarea" :rows="2" />
            </el-form-item>
            <el-form-item :label="t('settings.trustProxy')">
              <el-switch v-model="cfg.trust_proxy" />
            </el-form-item>
          </el-form>
          <div class="btn-row" style="justify-content: flex-end">
            <el-button v-if="auth.isAdmin()" type="primary" :loading="savingConfig" @click="saveConfig">
              {{ t('system.saveConfig') }}
            </el-button>
          </div>
        </el-card>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Upload, EditPen, Picture } from '@element-plus/icons-vue'
import HintTip from '@/components/HintTip.vue'
import { api, type ConfigValues, type DBForm } from '@/api'
import { useAuthStore } from '@/stores/auth'
import { useBrandStore } from '@/stores/brand'

const { t } = useI18n()
const auth = useAuthStore()
const brand = useBrandStore()

const tab = ref('runtime')
const loading = ref(false)
const saving = ref(false)
const proxyAuth = ref(false)
const riskDga = ref(true)
const upstreamEnabled = ref(false)
const upstreamUrl = ref('')
const upstreamBypass = ref('')
const upstreamTestTarget = ref('www.baidu.com:443')
const testingUpstream = ref(false)
const upstreamTestResult = ref<{ ok: boolean; error?: string } | null>(null)
const dnsServers = ref('')
const blockPrivate = ref(false)
const dnsTestHost = ref('www.baidu.com')
const testingDNS = ref(false)
const dnsTestResult = ref<{ ok: boolean; ips?: string[]; error?: string } | null>(null)
const form = reactive<Record<string, string>>({})
const num = reactive({
  log_retention_days: 30,
  rate_limit_global_kbps: 0,
  rate_limit_per_src_kbps: 0,
  max_conn_per_src: 0,
  proxy_session_ttl_minutes: 0,
  session_ttl_hours: 12,
})

const savingTitles = ref(false)
const titles = reactive({
  site_title: 'E-Proxy',
  site_subtitle: '',
  login_title: 'E-Proxy',
  login_subtitle: '',
})

const configLoading = ref(false)
const savingConfig = ref(false)
const restarting = ref(false)
const configPath = ref('')
const overrides = ref<string[]>([])
const cfg = reactive<ConfigValues>({
  http_addr: ':3128',
  socks_addr: ':1080',
  admin_addr: ':8080',
  db_driver: 'sqlite',
  db_dsn: 'eproxy.db',
  admin_allow: '127.0.0.1/32,::1/128',
  trust_proxy: false,
})
const db = reactive<DBForm>({
  driver: 'sqlite',
  path: 'eproxy.db',
  host: '127.0.0.1',
  port: 3306,
  user: '',
  password: '',
  name: 'eproxy',
  params: 'charset=utf8mb4&parseTime=True&loc=Local',
  sslmode: 'disable',
})

const dsnPreview = computed(() => buildDSN())

function buildDSN(): string {
  if (db.driver === 'sqlite') return db.path || 'eproxy.db'
  if (db.driver === 'mysql') {
    const cred = db.password ? `${db.user}:${db.password}` : db.user
    const params = (db.params || '').trim() || 'charset=utf8mb4&parseTime=True&loc=Local'
    return `${cred}@tcp(${db.host}:${db.port})/${db.name}?${params}`
  }
  const parts = [`host=${db.host}`, `port=${db.port}`, `user=${db.user}`]
  if (db.password) parts.push(`password=${db.password}`)
  parts.push(`dbname=${db.name}`, `sslmode=${db.sslmode || 'disable'}`)
  return parts.join(' ')
}

function onDriverChange(driver: string) {
  if (driver === 'mysql') {
    db.port = 3306
    if (!db.params) db.params = 'charset=utf8mb4&parseTime=True&loc=Local'
  } else if (driver === 'postgres') {
    db.port = 5432
    if (!db.sslmode) db.sslmode = 'disable'
  } else if (driver === 'sqlite') {
    if (!db.path) db.path = 'eproxy.db'
  }
}

const MAX_BYTES = 512 * 1024

async function load() {
  loading.value = true
  try {
    const res = await api.getSettings()
    Object.assign(form, res.values)
    proxyAuth.value = res.values.proxy_auth_enabled === 'true'
    num.log_retention_days = Number(res.values.log_retention_days || 30)
    num.rate_limit_global_kbps = Number(res.values.rate_limit_global_kbps || 0)
    num.rate_limit_per_src_kbps = Number(res.values.rate_limit_per_src_kbps || 0)
    num.max_conn_per_src = Number(res.values.max_conn_per_src || 0)
    num.proxy_session_ttl_minutes = Number(res.values.proxy_session_ttl_minutes || 0)
    num.session_ttl_hours = Number(res.values.session_ttl_hours || 12)
  } finally {
    loading.value = false
  }
}

async function loadConfig() {
  if (!auth.isAdmin()) return
  configLoading.value = true
  try {
    const res = await api.getConfigFile()
    Object.assign(cfg, res.values)
    Object.assign(db, res.database)
    configPath.value = res.path
    overrides.value = res.override || []
  } finally {
    configLoading.value = false
  }
}

async function save() {
  saving.value = true
  try {
    const payload: Record<string, string> = {
      default_action: form.default_action,
      proxy_auth_enabled: proxyAuth.value ? 'true' : 'false',
      admin_allow: form.admin_allow,
      default_language: form.default_language,
      log_retention_days: String(num.log_retention_days),
      rate_limit_global_kbps: String(num.rate_limit_global_kbps),
      rate_limit_per_src_kbps: String(num.rate_limit_per_src_kbps),
      max_conn_per_src: String(num.max_conn_per_src),
      proxy_session_ttl_minutes: String(num.proxy_session_ttl_minutes),
      risk_mode: form.risk_mode || 'block',
      risk_dga_enabled: riskDga.value ? 'true' : 'false',
      upstream_proxy_enabled: upstreamEnabled.value ? 'true' : 'false',
      upstream_proxy_url: upstreamUrl.value,
      upstream_proxy_bypass: upstreamBypass.value,
      dns_servers: dnsServers.value,
      block_private_destination: blockPrivate.value ? 'true' : 'false',
      session_ttl_hours: String(num.session_ttl_hours),
    }
    const res = await api.updateSettings(payload)
    Object.assign(form, res.values)
    ElMessage.success(t('common.saved'))
  } finally {
    saving.value = false
  }
}

async function saveTitles() {
  savingTitles.value = true
  try {
    const res = await api.updateBrand({ ...titles })
    brand.apply(res)
    Object.assign(titles, {
      site_title: res.site_title,
      site_subtitle: res.site_subtitle,
      login_title: res.login_title,
      login_subtitle: res.login_subtitle,
    })
    ElMessage.success(t('common.saved'))
  } finally {
    savingTitles.value = false
  }
}

async function saveConfig() {
  savingConfig.value = true
  try {
    const res = await api.updateConfigFile({ ...cfg, database: { ...db } })
    Object.assign(cfg, res.values)
    Object.assign(db, res.database)
    configPath.value = res.path
    ElMessage.success(t('common.saved'))
  } finally {
    savingConfig.value = false
  }
}

function readAsDataURL(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result))
    reader.onerror = () => reject(reader.error)
    reader.readAsDataURL(file)
  })
}

async function upload(file: File, kind: 'logo' | 'icon') {
  if (!file.type.startsWith('image/')) {
    ElMessage.error('Please choose an image file')
    return false
  }
  if (file.size > MAX_BYTES) {
    ElMessage.error('Image too large (max 512KB)')
    return false
  }
  try {
    const dataUrl = await readAsDataURL(file)
    const res = await api.updateBrand({ [kind]: dataUrl })
    brand.apply(res)
    ElMessage.success(t('common.saved'))
  } catch {
    /* handled globally */
  }
  return false
}

async function clear(kind: 'logo' | 'icon') {
  const res = await api.updateBrand(kind === 'logo' ? { clear_logo: true } : { clear_icon: true })
  brand.apply(res)
  ElMessage.success(t('common.saved'))
}

async function doRestart() {
  await ElMessageBox.confirm(t('system.restartConfirm'), t('common.confirm'), { type: 'warning' })
  restarting.value = true
  try {
    await api.restartService()
    ElMessage.info(t('system.restarting'))
    const started = Date.now()
    const poll = async () => {
      if (Date.now() - started > 30000) {
        restarting.value = false
        return
      }
      try {
        const resp = await fetch('/api/health', { cache: 'no-store' })
        if (resp.ok) {
          restarting.value = false
          ElMessage.success('Service restarted')
          location.reload()
          return
        }
      } catch {
        /* still down */
      }
      setTimeout(poll, 1000)
    }
    setTimeout(poll, 1500)
  } catch {
    restarting.value = false
  }
}

async function runDNSTest() {
  testingDNS.value = true
  dnsTestResult.value = null
  try {
    dnsTestResult.value = await api.testDNS(dnsTestHost.value || undefined, dnsServers.value || undefined)
  } catch (e: any) {
    dnsTestResult.value = { ok: false, error: e?.response?.data?.error || e.message }
  } finally {
    testingDNS.value = false
  }
}

async function runUpstreamTest() {
  testingUpstream.value = true
  upstreamTestResult.value = null
  try {
    upstreamTestResult.value = await api.testUpstream(upstreamTestTarget.value || undefined)
  } catch (e: any) {
    upstreamTestResult.value = { ok: false, error: e?.response?.data?.error || e.message }
  } finally {
    testingUpstream.value = false
  }
}

onMounted(async () => {
  load()
  loadConfig()
  try {
    const res = await api.getBrand()
    brand.apply(res)
    Object.assign(titles, {
      site_title: res.site_title,
      site_subtitle: res.site_subtitle,
      login_title: res.login_title,
      login_subtitle: res.login_subtitle,
    })
  } catch {
    /* handled globally */
  }
})
</script>

<style scoped>
.inline-two {
  display: flex;
  gap: 10px;
  width: 100%;
}
.tab-actions {
  display: flex;
  gap: 10px;
  justify-content: flex-end;
  margin-top: 18px;
  padding-top: 16px;
  border-top: 1px solid #eef1f6;
}
.card-header {
  display: flex;
  align-items: center;
  gap: 12px;
}
.brand-card {
  height: 100%;
}
.brand-card :deep(.el-card__header) {
  padding: 14px 18px;
}
.asset-block {
  display: flex;
  gap: 16px;
  align-items: flex-start;
}
.asset-preview {
  width: 76px;
  height: 76px;
  border-radius: 14px;
  background: #f3f5fa;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  flex-shrink: 0;
  border: 1px solid #eef1f6;
}
.asset-preview.small {
  width: 52px;
  height: 52px;
  border-radius: 10px;
}
.asset-preview img {
  width: 100%;
  height: 100%;
  object-fit: contain;
}
.asset-meta {
  flex: 1;
  min-width: 0;
}
.asset-name {
  font-weight: 600;
  margin-bottom: 4px;
}
.placeholder {
  font-weight: 800;
  font-size: 26px;
  color: #2f6fed;
}
.card-header {
  display: flex;
  align-items: center;
  gap: 12px;
}
.btn-row {
  display: flex;
  gap: 10px;
  margin-top: 10px;
  align-items: center;
}
</style>
