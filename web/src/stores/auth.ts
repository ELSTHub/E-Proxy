import { defineStore } from 'pinia'
import { ref } from 'vue'
import { api, type User } from '@/api'

export const useAuthStore = defineStore('auth', () => {
  const user = ref<User | null>(null)
  const token = ref<string>(localStorage.getItem('eproxy_token') || '')

  async function login(username: string, password: string) {
    const res = await api.login(username, password)
    token.value = res.token
    user.value = res.user
    localStorage.setItem('eproxy_token', res.token)
  }

  function setSession(tok: string, u: User) {
    token.value = tok
    user.value = u
    localStorage.setItem('eproxy_token', tok)
  }

  async function fetchMe() {
    if (!token.value) return
    try {
      user.value = await api.me()
    } catch {
      user.value = null
    }
  }

  function logout() {
    token.value = ''
    user.value = null
    localStorage.removeItem('eproxy_token')
  }

  const isAdmin = () => user.value?.role === 'admin'

  return { user, token, login, setSession, fetchMe, logout, isAdmin }
})
