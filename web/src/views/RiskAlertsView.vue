<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('riskAlerts.title') }}</h2>
      <el-button :icon="Refresh" @click="load">{{ t('common.refresh') }}</el-button>
    </div>

    <div class="toolbar">
      <el-select v-model="filters.protocol" clearable :placeholder="t('logs.protocol')" style="width: 130px">
        <el-option label="HTTP" value="http" />
        <el-option label="HTTPS" value="https" />
        <el-option label="SOCKS5" value="socks5" />
      </el-select>
      <el-input v-model="filters.dst_host" :placeholder="t('logs.dst')" clearable style="width: 170px" />
      <el-input v-model="filters.entry" :placeholder="t('riskAlerts.entry')" clearable style="width: 170px" />
      <el-select v-model="filters.heuristic" clearable :placeholder="t('riskAlerts.heuristic')" style="width: 150px">
        <el-option :label="t('riskAlerts.heuristicOnly')" value="true" />
        <el-option :label="t('riskAlerts.libraryOnly')" value="false" />
      </el-select>
      <el-button type="primary" @click="search">{{ t('common.search') }}</el-button>
      <el-button @click="reset">{{ t('common.reset') }}</el-button>
    </div>

    <el-table :data="items" v-loading="loading" border stripe size="small">
      <el-table-column :label="t('logs.time')" width="170">
        <template #default="{ row }">{{ formatTime(row.time) }}</template>
      </el-table-column>
      <el-table-column prop="protocol" :label="t('logs.protocol')" width="90" />
      <el-table-column :label="t('logs.src')" min-width="140">
        <template #default="{ row }"><span class="mono">{{ row.src_ip }}</span></template>
      </el-table-column>
      <el-table-column prop="username" :label="t('logs.user')" width="110" />
      <el-table-column :label="t('logs.dst')" min-width="180">
        <template #default="{ row }"><span class="mono">{{ row.dst_host }}:{{ row.dst_port }}</span></template>
      </el-table-column>
      <el-table-column :label="t('riskAlerts.entry')" min-width="180">
        <template #default="{ row }">
          <span class="mono">{{ row.entry }}</span>
          <el-tag v-if="row.heuristic" size="small" type="warning" style="margin-left: 6px">DGA</el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('logs.action')" width="90">
        <template #default="{ row }">
          <el-tag size="small" :type="row.acl_action === 'allow' ? 'success' : 'danger'">{{ row.acl_action }}</el-tag>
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
import { Refresh } from '@element-plus/icons-vue'
import { api, type RiskAlert } from '@/api'
import { formatTime } from '@/utils/format'

const { t } = useI18n()
const items = ref<RiskAlert[]>([])
const total = ref(0)
const loading = ref(false)
const filters = reactive({ protocol: '', dst_host: '', entry: '', heuristic: '', page: 1, size: 20 })

async function load() {
  loading.value = true
  try {
    const params: Record<string, string | number> = { page: filters.page, size: filters.size }
    if (filters.protocol) params.protocol = filters.protocol
    if (filters.dst_host) params.dst_host = filters.dst_host
    if (filters.entry) params.entry = filters.entry
    if (filters.heuristic) params.heuristic = filters.heuristic
    const res = await api.listRiskAlerts(params)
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
  Object.assign(filters, { protocol: '', dst_host: '', entry: '', heuristic: '', page: 1 })
  load()
}
onMounted(load)
</script>
