import axios from 'axios'
import { ElMessage } from 'element-plus'

const http = axios.create({
  baseURL: '/api',
  timeout: 20000,
})

http.interceptors.request.use((config) => {
  const token = localStorage.getItem('eproxy_token')
  if (token) {
    config.headers = config.headers ?? {}
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

http.interceptors.response.use(
  (resp) => resp,
  (error) => {
    const status = error?.response?.status
    const data = error?.response?.data
    if (status === 401) {
      localStorage.removeItem('eproxy_token')
      if (!location.pathname.startsWith('/login')) {
        location.href = '/login'
      }
    } else if (status === 403) {
      if (data?.must_change_password) {
        ElMessage.warning(data?.error || 'Password change required')
        if (!location.pathname.startsWith('/account')) {
          location.href = '/account'
        }
      } else {
        ElMessage.error(data?.error || 'Access denied')
      }
    } else if (status === 429) {
      ElMessage.error(data?.error || 'Too many requests')
    } else if (data?.error) {
      ElMessage.error(data.error)
    } else {
      ElMessage.error(error.message || 'Request failed')
    }
    return Promise.reject(error)
  },
)

export default http
