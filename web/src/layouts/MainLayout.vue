<template>
  <el-container class="layout">
    <el-aside width="228px" class="aside">
      <div class="brand">
        <div class="logo" :style="brand.logo ? { background: 'transparent', padding: 0 } : {}">
          <img v-if="brand.logo" :src="brand.logo" alt="logo" class="logo-img" />
          <template v-else>E</template>
        </div>
        <div>
          <div class="brand-title">{{ brand.siteTitle }}</div>
          <div class="brand-sub">{{ brand.siteSubtitle || t('app.subtitle') }}</div>
        </div>
      </div>
      <el-menu :default-active="route.path" router class="menu">
        <el-menu-item index="/dashboard"><el-icon><Odometer /></el-icon><span>{{ t('menu.dashboard') }}</span></el-menu-item>
        <el-menu-item index="/acl"><el-icon><Lock /></el-icon><span>{{ t('menu.acl') }}</span></el-menu-item>
        <el-menu-item index="/groups"><el-icon><FolderOpened /></el-icon><span>{{ t('menu.groups') }}</span></el-menu-item>
        <el-menu-item index="/acl-test"><el-icon><Aim /></el-icon><span>{{ t('menu.aclTest') }}</span></el-menu-item>
        <el-menu-item index="/risk-library"><el-icon><WarningFilled /></el-icon><span>{{ t('menu.riskLibrary') }}</span></el-menu-item>
        <el-menu-item index="/risk-alerts"><el-icon><Bell /></el-icon><span>{{ t('menu.riskAlerts') }}</span></el-menu-item>
        <el-menu-item index="/proxy-users"><el-icon><User /></el-icon><span>{{ t('menu.proxyUsers') }}</span></el-menu-item>
        <el-menu-item v-if="auth.isAdmin()" index="/admin-users"><el-icon><UserFilled /></el-icon><span>{{ t('menu.adminUsers') }}</span></el-menu-item>
        <el-menu-item index="/settings"><el-icon><Setting /></el-icon><span>{{ t('menu.settings') }}</span></el-menu-item>
        <el-menu-item index="/logs"><el-icon><Document /></el-icon><span>{{ t('menu.logs') }}</span></el-menu-item>
        <el-menu-item v-if="auth.isAdmin()" index="/audit"><el-icon><Tickets /></el-icon><span>{{ t('menu.audit') }}</span></el-menu-item>
        <el-menu-item index="/about"><el-icon><InfoFilled /></el-icon><span>{{ t('menu.about') }}</span></el-menu-item>
      </el-menu>
    </el-aside>
    <el-container>
      <el-header class="header">
        <div class="header-right">
          <el-tag :type="auth.isAdmin() ? 'success' : 'info'" effect="plain" round>
            {{ auth.user?.username }} · {{ t('roles.' + (auth.user?.role || 'readonly')) }}
          </el-tag>
          <el-button text @click="toggleLang">{{ locale === 'en' ? '中文' : 'EN' }}</el-button>
          <el-dropdown @command="onCommand">
            <el-button text><el-icon><Avatar /></el-icon></el-button>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="account">{{ t('menu.account') }}</el-dropdown-item>
                <el-dropdown-item command="logout" divided>{{ t('menu.logout') }}</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </el-header>
      <el-main class="main">
        <router-view />
      </el-main>
    </el-container>
  </el-container>
</template>

<script setup lang="ts">
import { onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import {
  Odometer, Lock, Aim, User, UserFilled, Setting, Document, Tickets, InfoFilled, Avatar, FolderOpened, WarningFilled, Bell
} from '@element-plus/icons-vue'
import { useAuthStore } from '@/stores/auth'
import { useBrandStore } from '@/stores/brand'
import { api } from '@/api'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const brand = useBrandStore()
const { t, locale } = useI18n()

onMounted(() => {
  auth.fetchMe().then(() => {
    if (auth.user?.must_change_password) {
      ElMessage.warning(t('account.mustChange') || 'Please change your password')
    }
  })
})

function toggleLang() {
  const next = locale.value === 'en' ? 'zh' : 'en'
  locale.value = next
  localStorage.setItem('eproxy_lang', next)
}

async function onCommand(cmd: string) {
  if (cmd === 'account') {
    router.push('/account')
    return
  }
  if (cmd === 'logout') {
    try {
      await api.logout()
    } catch {
      /* ignore */
    }
    auth.logout()
    router.push('/login')
  }
}
</script>

<style scoped>
.layout {
  height: 100vh;
}
.aside {
  background: #10203a;
  color: #fff;
  display: flex;
  flex-direction: column;
}
.brand {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 20px 18px;
}
.logo {
  width: 38px;
  height: 38px;
  border-radius: 10px;
  background: linear-gradient(135deg, #2f6fed, #5b8cff);
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: 800;
  font-size: 18px;
}
.logo-img {
  width: 100%;
  height: 100%;
  object-fit: contain;
  border-radius: 10px;
}
.brand-title {
  font-weight: 700;
  font-size: 16px;
}
.brand-sub {
  font-size: 11px;
  color: #8fa3c4;
}
.menu {
  border-right: none;
  background: transparent;
  flex: 1;
}
.menu :deep(.el-menu-item) {
  color: #b9c6dc;
}
.menu :deep(.el-menu-item.is-active) {
  background: rgba(47, 111, 237, 0.22);
  color: #fff;
}
.menu :deep(.el-menu-item:hover) {
  background: rgba(255, 255, 255, 0.06);
}
.header {
  background: #fff;
  display: flex;
  justify-content: flex-end;
  align-items: center;
  border-bottom: 1px solid #eef1f6;
}
.header-right {
  display: flex;
  align-items: center;
  gap: 10px;
}
.main {
  padding: 22px;
  overflow: auto;
}
</style>
