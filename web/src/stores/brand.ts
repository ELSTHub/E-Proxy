import { defineStore } from 'pinia'
import { ref } from 'vue'
import { api, type Brand } from '@/api'

// useBrand caches the console logo/icon so both the login page and the main
// layout can render consistent branding.
export const useBrandStore = defineStore('brand', () => {
  const logo = ref('')
  const icon = ref('')
  const siteTitle = ref('E-Proxy')
  const siteSubtitle = ref('')
  const loginTitle = ref('E-Proxy')
  const loginSubtitle = ref('')

  function apply(data: Partial<Brand>) {
    if (data.logo !== undefined) logo.value = data.logo
    if (data.icon !== undefined) icon.value = data.icon
    if (data.site_title !== undefined) siteTitle.value = data.site_title || 'E-Proxy'
    if (data.site_subtitle !== undefined) siteSubtitle.value = data.site_subtitle
    if (data.login_title !== undefined) loginTitle.value = data.login_title || 'E-Proxy'
    if (data.login_subtitle !== undefined) loginSubtitle.value = data.login_subtitle
    applyFavicon(icon.value)
    document.title = documentTitle()
  }

  function documentTitle() {
    return siteTitle.value || 'E-Proxy'
  }

  function applyFavicon(url: string) {
    let link = document.querySelector<HTMLLinkElement>("link[rel='icon']")
    if (!url) {
      if (link) link.remove()
      return
    }
    if (!link) {
      link = document.createElement('link')
      link.rel = 'icon'
      document.head.appendChild(link)
    }
    link.href = url
  }

  async function load() {
    try {
      const cfg = await api.publicConfig()
      apply(cfg)
    } catch {
      /* ignore when unauthenticated network errors */
    }
  }

  return { logo, icon, siteTitle, siteSubtitle, loginTitle, loginSubtitle, apply, load }
})
