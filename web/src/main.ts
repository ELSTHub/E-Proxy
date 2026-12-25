import { createApp } from 'vue'
import { createPinia } from 'pinia'
import ElementPlus from 'element-plus'
import 'element-plus/dist/index.css'
import './styles.css'
import App from './App.vue'
import router from './router'
import i18n from './locales'
import { useAuthStore } from './stores/auth'
import { useBrandStore } from './stores/brand'

const app = createApp(App)
app.use(createPinia())
app.use(router)
app.use(i18n)
app.use(ElementPlus)

const auth = useAuthStore()
const brand = useBrandStore()
Promise.all([auth.fetchMe(), brand.load()]).finally(() => app.mount('#app'))
