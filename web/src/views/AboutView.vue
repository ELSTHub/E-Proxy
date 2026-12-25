<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('about.title') }}</h2>
    </div>
    <el-card shadow="never">
      <div class="brand">
        <div class="logo">E</div>
        <div>
          <div class="title">E-Proxy</div>
          <div class="hint">{{ t('about.description') }}</div>
        </div>
      </div>
      <el-divider />
      <div class="info-row"><span>{{ t('about.version') }}</span><b>{{ version }}</b></div>
      <div class="info-row"><span>{{ t('about.links') }}</span></div>
      <ul class="hint">
        <li>HTTP / HTTPS: <span class="mono">http://&lt;host&gt;:3128</span></li>
        <li>SOCKS5: <span class="mono">socks5://&lt;host&gt;:1080</span></li>
        <li>Console: <span class="mono">http://&lt;host&gt;:8080</span></li>
      </ul>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '@/api'

const { t } = useI18n()
const version = ref('')
onMounted(async () => {
  try {
    const me = await api.me()
    version.value = (me as any).version || ''
  } catch {
    /* ignore */
  }
})
</script>

<style scoped>
.brand {
  display: flex;
  gap: 16px;
  align-items: center;
}
.logo {
  width: 54px;
  height: 54px;
  border-radius: 14px;
  background: linear-gradient(135deg, #2f6fed, #5b8cff);
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: 800;
  font-size: 26px;
}
.title {
  font-size: 20px;
  font-weight: 700;
  margin-bottom: 4px;
}
.info-row {
  display: flex;
  justify-content: space-between;
  padding: 8px 0;
  color: #5b6577;
}
</style>
