<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('aclTest.title') }}</h2>
    </div>
    <el-row :gutter="16">
      <el-col :md="12">
        <el-card shadow="never">
          <el-form :model="form" label-width="150px">
            <el-form-item :label="t('aclTest.protocol')">
              <el-select v-model="form.protocol" style="width: 100%">
                <el-option label="HTTP" value="http" />
                <el-option label="HTTPS" value="https" />
                <el-option label="SOCKS5" value="socks5" />
              </el-select>
            </el-form-item>
            <el-form-item :label="t('aclTest.username')">
              <el-select v-model="form.username" clearable :placeholder="t('acl.global')" style="width: 100%">
                <el-option :label="t('acl.global')" value="" />
                <el-option v-for="u in proxyUsers" :key="u.username" :label="u.username" :value="u.username" />
              </el-select>
            </el-form-item>
            <el-form-item :label="t('aclTest.srcIp')">
              <el-input v-model="form.src_ip" placeholder="192.168.1.10" />
            </el-form-item>
            <el-form-item :label="t('aclTest.srcPort')">
              <el-input-number v-model="form.src_port" :min="0" :max="65535" style="width: 100%" />
            </el-form-item>
            <el-form-item :label="t('aclTest.srcMac')">
              <el-input v-model="form.src_mac" placeholder="aa:bb:cc:dd:ee:ff" />
            </el-form-item>
            <el-form-item :label="t('aclTest.dstHost')">
              <el-input v-model="form.dst_host" placeholder="api.example.com" />
            </el-form-item>
            <el-form-item :label="t('aclTest.dstPort')">
              <el-input-number v-model="form.dst_port" :min="0" :max="65535" style="width: 100%" />
            </el-form-item>
            <el-form-item :label="t('aclTest.path')">
              <el-input v-model="form.path" placeholder="/api/v1/" />
            </el-form-item>
            <el-button type="primary" :loading="running" @click="run">{{ t('aclTest.run') }}</el-button>
          </el-form>
        </el-card>
      </el-col>
      <el-col :md="12">
        <el-card shadow="never" v-if="result">
          <template #header>{{ t('aclTest.result') }}</template>
          <el-result
            :icon="result.action === 'allow' ? 'success' : 'error'"
            :title="result.action === 'allow' ? t('acl.allow') : t('acl.deny')"
          />
          <div class="detail-row"><span>{{ t('aclTest.matchedRule') }}</span><b>{{ result.rule_name || '—' }} (#{{ result.rule_id || 0 }})</b></div>
          <div class="detail-row"><span>{{ t('aclTest.defaultPolicy') }}</span><b>{{ result.reason === 'default policy' ? t('common.yes') : t('common.no') }}</b></div>
          <div class="detail-row"><span>{{ t('aclTest.reason') }}</span><b>{{ result.reason }}</b></div>
          <div class="detail-row"><span>{{ t('dashboard.aclVersion') }}</span><b>{{ result.version }}</b></div>
        </el-card>
        <el-empty v-else :description="t('common.empty')" />
      </el-col>
    </el-row>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, type ACLDecision } from '@/api'

const { t } = useI18n()
const running = ref(false)
const result = ref<ACLDecision | null>(null)
const proxyUsers = ref<{ username: string }[]>([])
const form = reactive({
  protocol: 'http', username: '', src_ip: '127.0.0.1', src_port: 50000, src_mac: '',
  dst_host: 'example.com', dst_port: 80, path: '/',
})

onMounted(async () => {
  try {
    proxyUsers.value = (await api.listProxyUsers()).items
  } catch {
    /* ignore */
  }
})

async function run() {
  running.value = true
  try {
    result.value = await api.testACL({ ...form })
  } finally {
    running.value = false
  }
}
</script>

<style scoped>
.detail-row {
  display: flex;
  justify-content: space-between;
  padding: 8px 0;
  color: #5b6577;
}
.detail-row b {
  color: #1f2733;
}
</style>
