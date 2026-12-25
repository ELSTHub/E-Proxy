<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('logs.title') }}</h2>
      <el-button :icon="Download" @click="exportCsv">{{ t('common.export') }}</el-button>
    </div>

    <el-card shadow="never" style="margin-bottom: 14px">
      <div class="toolbar" style="margin-bottom: 0">
        <el-select v-model="filters.protocol" :placeholder="t('logs.protocol')" clearable style="width: 130px">
          <el-option label="HTTP" value="http" />
          <el-option label="HTTPS" value="https" />
          <el-option label="SOCKS5" value="socks5" />
        </el-select>
        <el-select v-model="filters.action" :placeholder="t('logs.action')" clearable style="width: 130px">
          <el-option :label="t('acl.allow')" value="allow" />
          <el-option :label="t('acl.deny')" value="deny" />
        </el-select>
        <el-input v-model="filters.src_ip" :placeholder="t('logs.src')" clearable style="width: 150px" />
        <el-input v-model="filters.dst_host" :placeholder="t('logs.dst')" clearable style="width: 170px" />
        <el-button type="primary" @click="search">{{ t('common.search') }}</el-button>
        <el-button @click="reset">{{ t('common.reset') }}</el-button>
      </div>
    </el-card>

    <el-table :data="items" v-loading="loading" border stripe size="small">
      <el-table-column :label="t('logs.time')" width="170">
        <template #default="{ row }">{{ formatTime(row.time) }}</template>
      </el-table-column>
      <el-table-column prop="protocol" :label="t('logs.protocol')" width="90" />
      <el-table-column :label="t('logs.src')" min-width="150">
        <template #default="{ row }"><span class="mono">{{ row.src_ip }}:{{ row.src_port }}</span></template>
      </el-table-column>
      <el-table-column prop="src_mac" :label="t('logs.mac')" width="140" />
      <el-table-column :label="t('logs.dst')" min-width="190">
        <template #default="{ row }"><span class="mono">{{ row.dst_host }}:{{ row.dst_port }}</span></template>
      </el-table-column>
      <el-table-column prop="path" :label="t('logs.path')" min-width="150" show-overflow-tooltip />
      <el-table-column :label="t('logs.action')" width="90">
        <template #default="{ row }">
          <el-tag :type="row.action === 'allow' ? 'success' : 'danger'" size="small">{{ row.action }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('logs.rule')" min-width="130">
        <template #default="{ row }">{{ row.rule_name || '—' }}</template>
      </el-table-column>
      <el-table-column :label="t('logs.bytes')" width="140">
        <template #default="{ row }">{{ formatBytes(row.bytes_in) }} / {{ formatBytes(row.bytes_out) }}</template>
      </el-table-column>
      <el-table-column :label="t('logs.result')" width="120">
        <template #default="{ row }">
          <el-tag size="small" :type="resultType(row.result)">{{ t('resultLabel.' + row.result) || row.result }}</el-tag>
        </template>
      </el-table-column>
    </el-table>

    <el-pagination
      style="margin-top: 14px; justify-content: flex-end"
      layout="total, sizes, prev, pager, next"
      :total="total"
      :page-size="filters.size"
      :current-page="filters.page"
      :page-sizes="[20, 50, 100]"
      @current-change="(p: number) => { filters.page = p; load() }"
      @size-change="(s: number) => { filters.size = s; filters.page = 1; load() }"
    />
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Download } from '@element-plus/icons-vue'
import { api, type ConnLog } from '@/api'
import { formatBytes, formatTime } from '@/utils/format'

const { t } = useI18n()
const items = ref<ConnLog[]>([])
const total = ref(0)
const loading = ref(false)
const filters = reactive({
  protocol: '', action: '', src_ip: '', dst_host: '', page: 1, size: 20,
})

function resultType(r: string) {
  if (r === 'allowed' || r === 'allow') return 'success'
  if (r === 'denied' || r === 'deny') return 'danger'
  if (r === 'error') return 'warning'
  return 'info'
}

async function load() {
  loading.value = true
  try {
    const res = await api.listConnLogs({ ...filters })
    items.value = res.items
    total.value = res.total
  } finally {
    loading.value = false
  }
}

function search() {
  filters.page = 1
  load()
}

function reset() {
  Object.assign(filters, { protocol: '', action: '', src_ip: '', dst_host: '', page: 1 })
  load()
}

async function exportCsv() {
  try {
    const resp = await api.exportConnLogs({ ...filters })
    if (!resp.ok) throw new Error('export failed')
    const blob = await resp.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `eproxy-connections-${Date.now()}.csv`
    a.click()
    URL.revokeObjectURL(url)
  } catch {
    ElMessage.error('Export failed')
  }
}

onMounted(load)
</script>
