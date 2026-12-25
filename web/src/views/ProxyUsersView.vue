<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('proxyUsers.title') }}</h2>
      <el-button v-if="auth.isAdmin()" type="primary" :icon="Plus" @click="openCreate">{{ t('common.add') }}</el-button>
    </div>
    <el-table :data="users" v-loading="loading" border stripe>
      <el-table-column prop="username" :label="t('proxyUsers.username')" min-width="140" />
      <el-table-column prop="remark" :label="t('proxyUsers.remark')" min-width="150" />
      <el-table-column :label="t('proxyUsers.rateLimit')" width="120" align="center">
        <template #default="{ row }">{{ limitLabel(row.rate_limit_kbps, 'Kbps') }}</template>
      </el-table-column>
      <el-table-column :label="t('proxyUsers.maxConns')" width="120" align="center">
        <template #default="{ row }">{{ limitLabel(row.max_conns, '') }}</template>
      </el-table-column>
      <el-table-column :label="t('proxyUsers.sessionTtl')" width="130" align="center">
        <template #default="{ row }">{{ limitLabel(row.session_ttl_minutes, 'min') }}</template>
      </el-table-column>
      <el-table-column :label="t('common.enabled')" width="90" align="center">
        <template #default="{ row }">
          <el-tag :type="row.enabled ? 'success' : 'info'">{{ row.enabled ? t('common.yes') : t('common.no') }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column v-if="auth.isAdmin()" :label="t('common.actions')" width="160" fixed="right">
        <template #default="{ row }">
          <el-button text type="primary" @click="openEdit(row)">{{ t('common.edit') }}</el-button>
          <el-button text type="danger" @click="remove(row)">{{ t('common.delete') }}</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="dialog" :title="editing ? t('common.edit') : t('common.add')" width="540px">
      <el-form :model="form" label-width="150px">
        <el-form-item :label="t('proxyUsers.username')" required>
          <el-input v-model="form.username" />
        </el-form-item>
        <el-form-item :label="t('proxyUsers.password')">
          <el-input v-model="form.password" type="password" show-password :placeholder="editing ? t('proxyUsers.passwordHint') : t('proxyUsers.passwordMin')" />
        </el-form-item>
        <el-form-item :label="t('proxyUsers.remark')">
          <el-input v-model="form.remark" />
        </el-form-item>
        <el-divider content-position="left">{{ t('proxyUsers.limitsSection') }}</el-divider>
        <el-form-item>
          <template #label>{{ t('proxyUsers.rateLimit') }}<HintTip :text="t('proxyUsers.inheritHint')" /></template>
          <el-input-number v-model="form.rate_limit_kbps" :min="0" :max="10000000" />
          <span class="unit">Kbps</span>
        </el-form-item>
        <el-form-item>
          <template #label>{{ t('proxyUsers.maxConns') }}<HintTip :text="t('proxyUsers.inheritHint')" /></template>
          <el-input-number v-model="form.max_conns" :min="0" :max="1000000" />
        </el-form-item>
        <el-form-item>
          <template #label>{{ t('proxyUsers.sessionTtl') }}<HintTip :text="t('proxyUsers.inheritHint')" /></template>
          <el-input-number v-model="form.session_ttl_minutes" :min="0" :max="100000" />
          <span class="unit">min</span>
        </el-form-item>
        <el-form-item :label="t('common.enabled')">
          <el-switch v-model="form.enabled" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialog = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="saving" @click="save">{{ t('common.save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import HintTip from '@/components/HintTip.vue'
import { api, type ProxyUser } from '@/api'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const auth = useAuthStore()
const users = ref<ProxyUser[]>([])
const loading = ref(false)
const dialog = ref(false)
const saving = ref(false)
const editing = ref<ProxyUser | null>(null)

const emptyForm = () => ({
  username: '',
  password: '',
  enabled: true,
  remark: '',
  rate_limit_kbps: 0,
  max_conns: 0,
  session_ttl_minutes: 0,
})
const form = reactive<ProxyUser & { password: string }>(emptyForm())

function limitLabel(value: number, unit: string) {
  if (!value || value <= 0) return t('proxyUsers.inheritGlobal')
  return unit ? `${value} ${unit}` : String(value)
}

async function load() {
  loading.value = true
  try {
    users.value = (await api.listProxyUsers()).items
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  Object.assign(form, emptyForm())
  dialog.value = true
}

function openEdit(row: ProxyUser) {
  editing.value = row
  Object.assign(form, {
    ...row,
    password: '',
    rate_limit_kbps: row.rate_limit_kbps ?? 0,
    max_conns: row.max_conns ?? 0,
    session_ttl_minutes: row.session_ttl_minutes ?? 0,
  })
  dialog.value = true
}

async function save() {
  if (!form.username) {
    ElMessage.warning(t('common.required'))
    return
  }
  saving.value = true
  try {
    if (editing.value?.id) {
      await api.updateProxyUser(editing.value.id, { ...form })
      ElMessage.success(t('common.saved'))
    } else {
      await api.createProxyUser({ ...form })
      ElMessage.success(t('common.created'))
    }
    dialog.value = false
    await load()
  } finally {
    saving.value = false
  }
}

async function remove(row: ProxyUser) {
  await ElMessageBox.confirm(t('common.deleteConfirm'), t('common.confirm'), { type: 'warning' })
  await api.deleteProxyUser(row.id!)
  ElMessage.success(t('common.deleted'))
  await load()
}

onMounted(load)
</script>

<style scoped>
.unit {
  margin-left: 8px;
  color: #8a93a3;
  font-size: 12px;
}
</style>
