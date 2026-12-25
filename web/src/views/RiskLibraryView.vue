<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('riskLibrary.title') }}</h2>
      <div v-if="auth.isAdmin()">
        <el-button :icon="Download" @click="exportAll">{{ t('common.export') }}</el-button>
        <el-button :icon="Upload" @click="importDialog = true">{{ t('riskLibrary.import') }}</el-button>
        <el-button type="primary" :icon="Plus" @click="openCreate">{{ t('common.add') }}</el-button>
      </div>
    </div>

    <el-alert :title="t('riskLibrary.hint')" type="warning" :closable="false" show-icon style="margin-bottom: 12px" />

    <div class="toolbar">
      <el-input v-model="filters.q" :placeholder="t('riskLibrary.searchPlaceholder')" clearable style="width: 260px" @keyup.enter="load" />
      <el-select v-model="filters.type" clearable :placeholder="t('riskLibrary.type')" style="width: 150px">
        <el-option v-for="opt in typeOptions" :key="opt.value" :label="opt.label" :value="opt.value" />
      </el-select>
      <el-button type="primary" @click="load">{{ t('common.search') }}</el-button>
    </div>

    <el-table :data="items" v-loading="loading" border stripe>
      <el-table-column prop="pattern" :label="t('riskLibrary.pattern')" min-width="240">
        <template #default="{ row }"><span class="mono">{{ row.pattern }}</span></template>
      </el-table-column>
      <el-table-column :label="t('riskLibrary.type')" width="120" align="center">
        <template #default="{ row }"><el-tag effect="plain">{{ typeLabel(row.type) }}</el-tag></template>
      </el-table-column>
      <el-table-column prop="remark" :label="t('riskLibrary.remark')" min-width="160" />
      <el-table-column :label="t('common.enabled')" width="100" align="center">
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

    <el-dialog v-model="dialog" :title="editing ? t('common.edit') : t('common.add')" width="520px">
      <el-form :model="form" label-width="90px">
        <el-form-item required>
          <template #label>{{ t('riskLibrary.pattern') }}<HintTip :text="t('riskLibrary.patternHint')" /></template>
          <el-input v-model="form.pattern" placeholder="*.v51124-3a.qpon" />
        </el-form-item>
        <el-form-item :label="t('riskLibrary.remark')">
          <el-input v-model="form.remark" />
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

    <el-dialog v-model="importDialog" :title="t('riskLibrary.import')" width="560px">
      <div class="hint" style="margin-bottom: 8px">{{ t('riskLibrary.importHint') }}</div>
      <el-input v-model="importContent" type="textarea" :rows="10" placeholder="*.evil.com&#10;1.2.3.4&#10;/^v\d+-[a-z]{2}\.qpon$/" />
      <template #footer>
        <el-button @click="importDialog = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="importing" @click="doImport">{{ t('riskLibrary.import') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Upload, Download } from '@element-plus/icons-vue'
import HintTip from '@/components/HintTip.vue'
import { api, type RiskEntry } from '@/api'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const auth = useAuthStore()
const items = ref<RiskEntry[]>([])
const loading = ref(false)
const dialog = ref(false)
const saving = ref(false)
const editing = ref<RiskEntry | null>(null)
const filters = reactive({ q: '', type: '' })

const form = reactive<RiskEntry>({ pattern: '', type: '', enabled: true, remark: '' })

// Localized labels for the pattern type column and filter. The stored value is
// always the English keyword; only the display is translated.
const typeOptions = computed(() => [
  { value: 'domain', label: t('riskLibrary.typeDomain') },
  { value: 'wildcard', label: t('riskLibrary.typeWildcard') },
  { value: 'regex', label: t('riskLibrary.typeRegex') },
  { value: 'ip', label: t('riskLibrary.typeIp') },
])

function typeLabel(typ: string): string {
  const key = `riskLibrary.type${typ.charAt(0).toUpperCase()}${typ.slice(1)}`
  const label = t(key)
  return label === key ? typ : label
}

const importDialog = ref(false)
const importing = ref(false)
const importContent = ref('')

async function load() {
  loading.value = true
  try {
    const params: Record<string, string> = {}
    if (filters.q) params.q = filters.q
    if (filters.type) params.type = filters.type
    items.value = (await api.listRiskEntries(params)).items
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  Object.assign(form, { pattern: '', type: '', enabled: true, remark: '' })
  dialog.value = true
}
function openEdit(row: RiskEntry) {
  editing.value = row
  Object.assign(form, { ...row })
  dialog.value = true
}

async function save() {
  if (!form.pattern) {
    ElMessage.warning(t('common.required'))
    return
  }
  saving.value = true
  try {
    if (editing.value?.id) {
      await api.updateRiskEntry(editing.value.id, { ...form })
      ElMessage.success(t('common.saved'))
    } else {
      await api.createRiskEntry({ ...form })
      ElMessage.success(t('common.created'))
    }
    dialog.value = false
    await load()
  } finally {
    saving.value = false
  }
}

async function remove(row: RiskEntry) {
  await ElMessageBox.confirm(t('common.deleteConfirm'), t('common.confirm'), { type: 'warning' })
  await api.deleteRiskEntry(row.id!)
  ElMessage.success(t('common.deleted'))
  await load()
}

async function doImport() {
  importing.value = true
  try {
    const res = await api.importRiskEntries(importContent.value)
    ElMessage.success(`${t('riskLibrary.importResult')}: +${res.added} / ${t('riskLibrary.skipped')} ${res.skipped}`)
    importDialog.value = false
    importContent.value = ''
    await load()
  } finally {
    importing.value = false
  }
}

async function exportAll() {
  const resp = await api.exportRiskEntries()
  const blob = await resp.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'risk-library.txt'
  a.click()
  URL.revokeObjectURL(url)
}

onMounted(load)
</script>
