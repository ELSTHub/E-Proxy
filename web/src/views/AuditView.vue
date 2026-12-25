<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('audit.title') }}</h2>
      <el-button :icon="Refresh" @click="load">{{ t('common.refresh') }}</el-button>
    </div>
    <el-table :data="items" v-loading="loading" border stripe size="small">
      <el-table-column :label="t('audit.time')" width="180">
        <template #default="{ row }">{{ formatTime(row.time) }}</template>
      </el-table-column>
      <el-table-column prop="username" :label="t('audit.user')" width="140" />
      <el-table-column prop="action" :label="t('audit.action')" width="170" />
      <el-table-column prop="target" :label="t('audit.target')" min-width="160" />
      <el-table-column prop="detail" :label="t('audit.detail')" min-width="200" show-overflow-tooltip />
      <el-table-column prop="ip" :label="t('audit.ip')" width="150" />
    </el-table>
    <el-pagination
      style="margin-top: 14px; justify-content: flex-end"
      layout="total, prev, pager, next"
      :total="total"
      :page-size="size"
      :current-page="page"
      @current-change="(p: number) => { page = p; load() }"
    />
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { Refresh } from '@element-plus/icons-vue'
import { api, type AuditLog } from '@/api'
import { formatTime } from '@/utils/format'

const { t } = useI18n()
const items = ref<AuditLog[]>([])
const total = ref(0)
const page = ref(1)
const size = 20
const loading = ref(false)

async function load() {
  loading.value = true
  try {
    const res = await api.listAuditLogs({ page: page.value, size })
    items.value = res.items
    total.value = res.total
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>
