import { createRouter, createWebHistory } from 'vue-router'
import { api } from '@/api'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', name: 'login', component: () => import('@/views/LoginView.vue'), meta: { public: true } },
    { path: '/setup', name: 'setup', component: () => import('@/views/SetupView.vue'), meta: { public: true } },
    {
      path: '/',
      component: () => import('@/layouts/MainLayout.vue'),
      children: [
        { path: '', redirect: '/dashboard' },
        { path: 'dashboard', name: 'dashboard', component: () => import('@/views/DashboardView.vue') },
        { path: 'acl', name: 'acl', component: () => import('@/views/ACLView.vue') },
        { path: 'groups', name: 'groups', component: () => import('@/views/GroupsView.vue') },
        { path: 'risk-library', name: 'risk-library', component: () => import('@/views/RiskLibraryView.vue') },
        { path: 'risk-alerts', name: 'risk-alerts', component: () => import('@/views/RiskAlertsView.vue') },
        { path: 'acl-test', name: 'acl-test', component: () => import('@/views/ACLTestView.vue') },
        { path: 'proxy-users', name: 'proxy-users', component: () => import('@/views/ProxyUsersView.vue') },
        { path: 'admin-users', name: 'admin-users', component: () => import('@/views/AdminUsersView.vue'), meta: { admin: true } },
        { path: 'settings', name: 'settings', component: () => import('@/views/SettingsView.vue') },
        { path: 'logs', name: 'logs', component: () => import('@/views/LogsView.vue') },
        { path: 'audit', name: 'audit', component: () => import('@/views/AuditView.vue'), meta: { admin: true } },
        { path: 'about', name: 'about', component: () => import('@/views/AboutView.vue') },
        { path: 'account', name: 'account', component: () => import('@/views/AccountView.vue') },
      ],
    },
  ],
})

let setupRequired: boolean | null = null

// markSetupComplete clears the cached setup flag so the guard lets the user
// reach the login page immediately after finishing the wizard.
export function markSetupComplete() {
  setupRequired = false
}

router.beforeEach(async (to) => {
  // First-run wizard has priority over everything else.
  if (setupRequired === null) {
    try {
      setupRequired = (await api.setupStatus()).required
    } catch {
      setupRequired = false
    }
  }
  if (setupRequired) {
    return to.name === 'setup' ? true : { name: 'setup' }
  }
  if (to.name === 'setup') return { name: 'login' }
  if (to.meta.public) return true
  const token = localStorage.getItem('eproxy_token')
  if (!token) return { name: 'login', query: { redirect: to.fullPath } }
  return true
})

export default router
