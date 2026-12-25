<template>
  <div class="login-wrap">
    <div class="login-card">
      <div class="login-brand">
        <div class="logo" :style="brand.logo ? { background: 'transparent', padding: 0 } : {}">
          <img v-if="brand.logo" :src="brand.logo" alt="logo" class="logo-img" />
          <template v-else>E</template>
        </div>
        <div>
          <div class="title">{{ brand.loginTitle }}</div>
          <div class="sub">{{ brand.loginSubtitle || t('app.subtitle') }}</div>
        </div>
      </div>
      <el-form :model="form" @submit.prevent="submit">
        <el-form-item>
          <el-input v-model="form.username" :placeholder="t('login.username')" size="large" autofocus>
            <template #prefix><el-icon><User /></el-icon></template>
          </el-input>
        </el-form-item>
        <el-form-item>
          <el-input v-model="form.password" type="password" show-password :placeholder="t('login.password')" size="large" @keyup.enter="submit">
            <template #prefix><el-icon><Lock /></el-icon></template>
          </el-input>
        </el-form-item>
        <el-button type="primary" size="large" class="submit" :loading="loading" @click="submit">
          {{ t('login.submit') }}
        </el-button>
      </el-form>
      <div class="lang-switch">
        <el-button text size="small" @click="toggleLang">{{ locale === 'en' ? '中文' : 'English' }}</el-button>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { User, Lock } from '@element-plus/icons-vue'
import { useAuthStore } from '@/stores/auth'
import { useBrandStore } from '@/stores/brand'

const router = useRouter()
const route = useRoute()
const auth = useAuthStore()
const brand = useBrandStore()
const { t, locale } = useI18n()
const loading = ref(false)
const form = reactive({ username: '', password: '' })

async function submit() {
  if (!form.username || !form.password) {
    ElMessage.warning(t('common.required'))
    return
  }
  loading.value = true
  try {
    await auth.login(form.username, form.password)
    const redirect = (route.query.redirect as string) || '/dashboard'
    router.push(redirect)
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.error || t('login.failed'))
  } finally {
    loading.value = false
  }
}

function toggleLang() {
  const next = locale.value === 'en' ? 'zh' : 'en'
  locale.value = next
  localStorage.setItem('eproxy_lang', next)
}
</script>

<style scoped>
.login-wrap {
  height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: radial-gradient(1200px 600px at 20% 10%, #1b2c4d 0%, #0b1526 60%, #070d18 100%);
}
.login-card {
  width: 380px;
  background: rgba(255, 255, 255, 0.98);
  border-radius: 18px;
  padding: 34px 32px 24px;
  box-shadow: 0 24px 80px rgba(0, 0, 0, 0.35);
}
.login-brand {
  display: flex;
  gap: 14px;
  align-items: center;
  margin-bottom: 26px;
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
.submit {
  width: 100%;
  margin-top: 6px;
}
.lang-switch {
  text-align: center;
  margin-top: 14px;
}
</style>
