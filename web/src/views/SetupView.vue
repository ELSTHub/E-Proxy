<template>
  <div class="setup-wrap">
    <div class="setup-card">
      <div class="setup-brand">
        <div class="logo" :style="brand.logo ? { background: 'transparent', padding: 0 } : {}">
          <img v-if="brand.logo" :src="brand.logo" alt="logo" class="logo-img" />
          <template v-else>E</template>
        </div>
        <div>
          <div class="title">{{ brand.loginTitle }}</div>
          <div class="sub">{{ t('setup.subtitle') }}</div>
        </div>
      </div>

      <el-steps :active="restartRequired ? 3 : step" finish-status="success" align-center style="margin-bottom: 26px">
        <el-step :title="t('setup.stepAdmin')" />
        <el-step :title="t('setup.stepStartup')" />
        <el-step :title="t('setup.stepDatabase')" />
        <el-step :title="t('setup.stepDone')" />
      </el-steps>

      <div v-if="restartRequired" class="restart-box">
        <el-icon class="is-loading"><Loading /></el-icon>
        <div>
          <div class="restart-title">{{ t('setup.restarting') }}</div>
          <div class="hint">{{ t('setup.restartingHint') }}</div>
        </div>
      </div>

      <template v-else>
        <!-- Step 1: administrator -->
        <div v-show="step === 0" class="step-body">
          <div class="step-title">{{ t('setup.adminSection') }}</div>
          <div class="hint" style="margin-bottom: 16px">{{ t('setup.intro') }}</div>
          <el-form :model="form" label-position="top">
            <el-form-item :label="t('setup.username')" required>
              <el-input v-model="form.username" size="large" autofocus @keyup.enter="next">
                <template #prefix><el-icon><User /></el-icon></template>
              </el-input>
            </el-form-item>
            <el-form-item :label="t('setup.password')" required>
              <el-input v-model="form.password" type="password" show-password size="large">
                <template #prefix><el-icon><Lock /></el-icon></template>
              </el-input>
            </el-form-item>
            <el-form-item :label="t('setup.confirmPassword')" required>
              <el-input v-model="form.confirm" type="password" show-password size="large" @keyup.enter="next">
                <template #prefix><el-icon><Lock /></el-icon></template>
              </el-input>
            </el-form-item>
          </el-form>
        </div>

        <!-- Step 2: network & access -->
        <div v-show="step === 1" class="step-body">
          <div class="step-title">{{ t('setup.startupSection') }}</div>
          <div class="hint" style="margin-bottom: 16px">{{ t('setup.startupHint') }}</div>
          <el-form :model="form" label-position="top">
            <div class="inline-row">
              <el-form-item :label="t('settings.httpAddr')">
                <el-input v-model="form.http_addr" placeholder=":3128" />
              </el-form-item>
              <el-form-item :label="t('settings.socksAddr')">
                <el-input v-model="form.socks_addr" placeholder=":1080" />
              </el-form-item>
            </div>
            <el-form-item :label="t('settings.adminAddr')">
              <el-input v-model="form.admin_addr" placeholder=":8080" />
            </el-form-item>
            <el-form-item>
              <template #label>{{ t('settings.adminAllowConfig') }}<HintTip :text="t('settings.adminAllowHint')" /></template>
              <el-input v-model="form.admin_allow" type="textarea" :rows="2" />
            </el-form-item>
          </el-form>
        </div>

        <!-- Step 3: database -->
        <div v-show="step === 2" class="step-body">
          <div class="step-title">{{ t('setup.databaseSection') }}</div>
          <div class="hint" style="margin-bottom: 16px">{{ t('setup.databaseHint') }}</div>
          <el-form :model="db" label-position="top">
            <el-form-item :label="t('settings.dbDriver')">
              <el-select v-model="db.driver" style="width: 100%" @change="onDriverChange">
                <el-option label="SQLite" value="sqlite" />
                <el-option label="MySQL" value="mysql" />
                <el-option label="PostgreSQL" value="postgres" />
              </el-select>
            </el-form-item>
            <template v-if="db.driver === 'sqlite'">
              <el-form-item :label="t('settings.dbPath')">
                <el-input v-model="db.path" placeholder="eproxy.db" />
              </el-form-item>
            </template>
            <template v-else>
              <el-form-item :label="t('settings.dbHost')">
                <div class="host-row">
                  <el-input v-model="db.host" placeholder="127.0.0.1" />
                  <el-input-number v-model="db.port" :min="1" :max="65535" controls-position="right" style="width: 140px" />
                </div>
              </el-form-item>
              <el-form-item :label="t('settings.dbName')">
                <el-input v-model="db.name" placeholder="eproxy" />
              </el-form-item>
              <el-form-item :label="t('settings.dbUser')">
                <el-input v-model="db.user" placeholder="eproxy" />
              </el-form-item>
              <el-form-item :label="t('settings.dbPassword')">
                <el-input v-model="db.password" type="password" show-password />
              </el-form-item>
              <el-form-item v-if="db.driver === 'mysql'" :label="t('settings.dbParams')">
                <el-input v-model="db.params" placeholder="charset=utf8mb4&parseTime=True&loc=Local" />
              </el-form-item>
              <el-form-item v-else :label="t('settings.dbSslMode')">
                <el-select v-model="db.sslmode" style="width: 100%">
                  <el-option label="disable" value="disable" />
                  <el-option label="require" value="require" />
                  <el-option label="verify-ca" value="verify-ca" />
                  <el-option label="verify-full" value="verify-full" />
                </el-select>
              </el-form-item>
            </template>
            <div class="hint">{{ t('settings.dbDsn') }}: <span class="mono">{{ dsnPreview }}</span></div>
          </el-form>
        </div>

        <!-- Step 4: summary -->
        <div v-show="step === 3" class="step-body">
          <div class="step-title">{{ t('setup.reviewSection') }}</div>
          <el-descriptions :column="1" border size="small">
            <el-descriptions-item :label="t('setup.username')">{{ form.username }}</el-descriptions-item>
            <el-descriptions-item :label="t('settings.httpAddr')">{{ form.http_addr }}</el-descriptions-item>
            <el-descriptions-item :label="t('settings.socksAddr')">{{ form.socks_addr }}</el-descriptions-item>
            <el-descriptions-item :label="t('settings.adminAddr')">{{ form.admin_addr }}</el-descriptions-item>
            <el-descriptions-item :label="t('settings.dbDriver')">{{ db.driver }}</el-descriptions-item>
            <el-descriptions-item :label="t('settings.dbDsn')"><span class="mono">{{ dsnPreview }}</span></el-descriptions-item>
          </el-descriptions>
          <div class="hint" style="margin-top: 12px">{{ t('setup.reviewHint') }}</div>
        </div>

        <div class="wizard-actions">
          <el-button v-if="step > 0" @click="step--">{{ t('common.back') }}</el-button>
          <span class="spacer"></span>
          <el-button v-if="step < 3" type="primary" @click="next">{{ t('common.next') }}</el-button>
          <el-button v-else type="primary" :loading="loading" @click="submit">{{ t('setup.finish') }}</el-button>
        </div>

        <div class="lang-switch">
          <el-button text size="small" @click="toggleLang">{{ locale === 'en' ? '中文' : 'English' }}</el-button>
        </div>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { markSetupComplete } from '@/router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { User, Lock, Loading } from '@element-plus/icons-vue'
import HintTip from '@/components/HintTip.vue'
import { api, type DBForm } from '@/api'
import { useAuthStore } from '@/stores/auth'
import { useBrandStore } from '@/stores/brand'

const router = useRouter()
const auth = useAuthStore()
const brand = useBrandStore()
const { t, locale } = useI18n()
const loading = ref(false)
const restartRequired = ref(false)
const step = ref(0)

const form = reactive({
  username: '',
  password: '',
  confirm: '',
  http_addr: ':3128',
  socks_addr: ':1080',
  admin_addr: ':8080',
  admin_allow: '127.0.0.1/32,::1/128',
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
  } else if (driver === 'postgres') {
    db.port = 5432
  }
}

async function loadDefaults() {
  try {
    const res = await api.setupStatus()
    if (res.config) {
      form.http_addr = res.config.http_addr || form.http_addr
      form.socks_addr = res.config.socks_addr || form.socks_addr
      form.admin_addr = res.config.admin_addr || form.admin_addr
      form.admin_allow = res.config.admin_allow || form.admin_allow
    }
    if (res.database) Object.assign(db, res.database)
  } catch {
    /* ignore */
  }
}

function validateAdmin(): boolean {
  if (!form.username || !form.password) {
    ElMessage.warning(t('common.required'))
    return false
  }
  if (form.username.trim().length < 3) {
    ElMessage.warning(t('setup.usernameHint'))
    return false
  }
  if (form.password.length < 8) {
    ElMessage.warning(t('setup.passwordHint'))
    return false
  }
  if (form.password !== form.confirm) {
    ElMessage.warning(t('account.mismatch'))
    return false
  }
  return true
}

function next() {
  if (step.value === 0 && !validateAdmin()) return
  if (step.value < 3) step.value++
}

async function submit() {
  if (!validateAdmin()) {
    step.value = 0
    return
  }
  loading.value = true
  try {
    const res = await api.setup({
      username: form.username.trim(),
      password: form.password,
      http_addr: form.http_addr,
      socks_addr: form.socks_addr,
      admin_addr: form.admin_addr,
      admin_allow: form.admin_allow,
      database: { ...db },
    })
    if (res.restart_required) {
      restartRequired.value = true
      pollHealth()
      return
    }
    markSetupComplete()
    auth.logout()
    ElMessage.success(t('setup.success'))
    router.push('/login')
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.error || t('setup.failed'))
  } finally {
    loading.value = false
  }
}

function pollHealth() {
  const started = Date.now()
  const poll = async () => {
    if (Date.now() - started > 45000) return
    try {
      const resp = await fetch('/api/setup/status', { cache: 'no-store' })
      if (resp.ok) {
        const data = await resp.json()
        if (!data.required) {
          markSetupComplete()
          location.href = '/login'
          return
        }
      }
    } catch {
      /* still restarting */
    }
    setTimeout(poll, 1000)
  }
  setTimeout(poll, 2000)
}

function toggleLang() {
  const next = locale.value === 'en' ? 'zh' : 'en'
  locale.value = next
  localStorage.setItem('eproxy_lang', next)
}

onMounted(loadDefaults)
</script>

<style scoped>
.setup-wrap {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: radial-gradient(1200px 600px at 20% 10%, #1b2c4d 0%, #0b1526 60%, #070d18 100%);
  padding: 24px;
}
.setup-card {
  width: 540px;
  max-height: 92vh;
  overflow: auto;
  background: rgba(255, 255, 255, 0.98);
  border-radius: 18px;
  padding: 30px 32px 22px;
  box-shadow: 0 24px 80px rgba(0, 0, 0, 0.35);
}
.setup-brand {
  display: flex;
  gap: 14px;
  align-items: center;
  margin-bottom: 20px;
}
.logo {
  width: 46px;
  height: 46px;
  border-radius: 12px;
  background: linear-gradient(135deg, #2f6fed, #5b8cff);
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: 800;
  font-size: 22px;
}
.logo-img {
  width: 100%;
  height: 100%;
  object-fit: contain;
  border-radius: 12px;
}
.title {
  font-size: 20px;
  font-weight: 700;
}
.sub {
  font-size: 12px;
  color: #8a93a3;
}
.step-body {
  min-height: 320px;
}
.step-title {
  font-weight: 600;
  font-size: 15px;
  color: #2f6fed;
  margin-bottom: 10px;
}
.inline-row {
  display: flex;
  gap: 14px;
}
.inline-row :deep(.el-form-item) {
  flex: 1;
}
.host-row {
  display: flex;
  gap: 10px;
  width: 100%;
}
.wizard-actions {
  display: flex;
  align-items: center;
  margin-top: 18px;
  padding-top: 16px;
  border-top: 1px solid #eef1f6;
}
.wizard-actions .spacer {
  flex: 1;
}
.lang-switch {
  text-align: center;
  margin-top: 12px;
}
.restart-box {
  display: flex;
  gap: 14px;
  align-items: center;
  padding: 22px 8px;
}
.restart-box .el-icon {
  font-size: 28px;
  color: #2f6fed;
}
.restart-title {
  font-weight: 600;
  margin-bottom: 4px;
}
</style>
