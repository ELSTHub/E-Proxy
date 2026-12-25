<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('dashboard.title') }}</h2>
      <el-button :icon="Refresh" circle @click="load" />
    </div>

    <el-row :gutter="16">
      <el-col :xs="12" :sm="8" :md="6" v-for="card in cards" :key="card.label">
        <div class="stat-card" style="margin-bottom: 16px">
          <div class="label">{{ card.label }}</div>
          <div class="value">{{ card.value }}</div>
        </div>
      </el-col>
    </el-row>

    <el-row :gutter="16" style="margin-top: 8px">
      <el-col :md="16">
        <el-card shadow="never">
          <template #header>{{ t('dashboard.trend') }}</template>
          <div class="trend">
            <div v-for="(p, i) in data?.stats.history || []" :key="i" class="bar-wrap">
              <div class="bar" :style="{ height: barHeight(p.in + p.out) }" :title="`${formatBytes(p.in)} / ${formatBytes(p.out)}`"></div>
            </div>
            <div v-if="!data?.stats.history?.length" class="hint">{{ t('dashboard.trendWaiting') }}</div>
          </div>
        </el-card>
      </el-col>
      <el-col :md="8">
        <el-card shadow="never">
          <template #header>{{ t('dashboard.details') }}</template>
          <div class="detail-row"><span>{{ t('dashboard.httpToday') }}</span><b>{{ data?.protocols_today?.http ?? 0 }}</b></div>
          <div class="detail-row"><span>{{ t('dashboard.httpsToday') }}</span><b>{{ data?.protocols_today?.https ?? 0 }}</b></div>
          <div class="detail-row"><span>{{ t('dashboard.socksToday') }}</span><b>{{ data?.protocols_today?.socks5 ?? 0 }}</b></div>
          <el-divider />
          <div class="detail-row"><span>{{ t('dashboard.liveIn') }}</span><b>{{ formatBytes(data?.stats.bytes_in ?? 0) }}</b></div>
          <div class="detail-row"><span>{{ t('dashboard.liveOut') }}</span><b>{{ formatBytes(data?.stats.bytes_out ?? 0) }}</b></div>
          <el-divider />
          <div class="detail-row"><span>{{ t('dashboard.rules') }}</span><b>{{ data?.rule_count ?? 0 }}</b></div>
          <div class="detail-row"><span>{{ t('dashboard.aclVersion') }}</span><b>{{ data?.acl_version ?? 0 }}</b></div>
          <div class="detail-row"><span>{{ t('dashboard.uptime') }}</span><b>{{ formatUptime(data?.stats.uptime_seconds || 0) }}</b></div>
          <div class="detail-row"><span>{{ t('dashboard.dropped') }}</span><b>{{ data?.dropped_logs ?? 0 }}</b></div>
        </el-card>
      </el-col>
    </el-row>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { Refresh } from '@element-plus/icons-vue'
import { api, type Dashboard } from '@/api'
import { formatBytes, formatUptime } from '@/utils/format'

const { t } = useI18n()
const data = ref<Dashboard | null>(null)
let timer: number | undefined

const cards = computed(() => [
  { label: t('dashboard.active'), value: data.value?.stats.active ?? 0 },
  { label: t('dashboard.totalAll'), value: data.value?.stats.total ?? 0 },
  { label: t('dashboard.allowed'), value: data.value?.allowed_today ?? 0 },
  { label: t('dashboard.denied'), value: data.value?.denied_today ?? 0 },
  { label: t('dashboard.bytesInToday'), value: formatBytes(data.value?.bytes_in_today ?? 0) },
  { label: t('dashboard.bytesOutToday'), value: formatBytes(data.value?.bytes_out_today ?? 0) },
  { label: t('dashboard.httpToday'), value: data.value?.protocols_today?.http ?? 0 },
  { label: t('dashboard.httpsToday'), value: data.value?.protocols_today?.https ?? 0 },
])

function barHeight(total: number) {
  const history = data.value?.stats.history || []
  const max = Math.max(...history.map((p) => p.in + p.out), 1)
  const h = Math.max(4, Math.round((total / max) * 100))
  return `${h}%`
}

async function load() {
  try {
    data.value = await api.dashboard()
  } catch {
    /* handled globally */
  }
}

onMounted(() => {
  load()
  timer = window.setInterval(load, 5000)
})
onUnmounted(() => {
  if (timer) window.clearInterval(timer)
})
</script>

<style scoped>
.trend {
  display: flex;
  align-items: flex-end;
  gap: 3px;
  height: 180px;
  padding: 8px 0;
}
.bar-wrap {
  flex: 1;
  display: flex;
  align-items: flex-end;
  height: 100%;
}
.bar {
  width: 100%;
  min-width: 2px;
  background: linear-gradient(180deg, #5b8cff, #2f6fed);
  border-radius: 3px 3px 0 0;
  transition: height 0.3s ease;
}
.detail-row {
  display: flex;
  justify-content: space-between;
  padding: 7px 0;
  font-size: 14px;
  color: #5b6577;
}
.detail-row b {
  color: #1f2733;
}
</style>
