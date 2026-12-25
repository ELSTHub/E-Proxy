<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('account.title') }}</h2>
    </div>
    <el-card shadow="never" style="max-width: 560px">
      <div class="info-row"><span>{{ t('adminUsers.username') }}</span><b>{{ auth.user?.username }}</b></div>
      <div class="info-row"><span>{{ t('adminUsers.role') }}</span><b>{{ t('roles.' + (auth.user?.role || 'readonly')) }}</b></div>
      <el-divider />
      <el-form :model="form" label-width="140px">
        <el-form-item :label="t('account.oldPassword')">
          <el-input v-model="form.old_password" type="password" show-password />
        </el-form-item>
        <el-form-item :label="t('account.newPassword')">
          <el-input v-model="form.new_password" type="password" show-password />
        </el-form-item>
        <el-form-item :label="t('account.confirmPassword')">
          <el-input v-model="form.confirm" type="password" show-password />
        </el-form-item>
        <el-button type="primary" :loading="saving" @click="change">{{ t('account.change') }}</el-button>
      </el-form>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { api } from '@/api'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const auth = useAuthStore()
const saving = ref(false)
const form = reactive({ old_password: '', new_password: '', confirm: '' })

async function change() {
  if (form.new_password !== form.confirm) {
    ElMessage.warning(t('account.mismatch'))
    return
  }
  if (form.new_password.length < 8) {
    ElMessage.warning('Password must be at least 8 characters')
    return
  }
  saving.value = true
  try {
    const res = await api.changePassword(form.old_password, form.new_password)
    // The server rotates the token on password change; keep the new one.
    if (res?.token) {
      localStorage.setItem('eproxy_token', res.token)
      auth.token = res.token
    }
    ElMessage.success(t('account.success'))
    form.old_password = ''
    form.new_password = ''
    form.confirm = ''
    await auth.fetchMe()
  } finally {
    saving.value = false
  }
}
</script>

<style scoped>
.info-row {
  display: flex;
  justify-content: space-between;
  padding: 8px 0;
  color: #5b6577;
}
</style>
