<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('adminUsers.title') }}</h2>
      <el-button type="primary" :icon="Plus" @click="openCreate">{{ t('common.add') }}</el-button>
    </div>
    <el-table :data="users" v-loading="loading" border stripe>
      <el-table-column prop="username" :label="t('adminUsers.username')" min-width="160" />
      <el-table-column :label="t('adminUsers.role')" width="140">
        <template #default="{ row }">
          <el-tag :type="row.role === 'admin' ? 'success' : 'info'">{{ t('roles.' + row.role) }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('common.enabled')" width="100" align="center">
        <template #default="{ row }">
          <el-tag :type="row.enabled ? 'success' : 'info'">{{ row.enabled ? t('common.yes') : t('common.no') }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('adminUsers.mustChange')" width="140" align="center">
        <template #default="{ row }">{{ row.must_change_password ? t('common.yes') : t('common.no') }}</template>
      </el-table-column>
      <el-table-column :label="t('adminUsers.lastLogin')" min-width="180">
        <template #default="{ row }">{{ formatTime(row.last_login_at) }}</template>
      </el-table-column>
      <el-table-column :label="t('common.actions')" width="170" fixed="right">
        <template #default="{ row }">
          <el-button text type="primary" @click="openEdit(row)">{{ t('common.edit') }}</el-button>
          <el-button text type="danger" :disabled="row.id === auth.user?.id" @click="remove(row)">{{ t('common.delete') }}</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="dialog" :title="editing ? t('common.edit') : t('common.add')" width="480px">
      <el-form :model="form" label-width="130px">
        <el-form-item :label="t('adminUsers.username')" required>
          <el-input v-model="form.username" />
        </el-form-item>
        <el-form-item :label="t('adminUsers.password')">
          <el-input v-model="form.password" type="password" show-password :placeholder="editing ? t('proxyUsers.passwordHint') : ''" />
        </el-form-item>
        <el-form-item :label="t('adminUsers.role')">
          <el-select v-model="form.role" style="width: 100%">
            <el-option :label="t('roles.admin')" value="admin" />
            <el-option :label="t('roles.readonly')" value="readonly" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('common.enabled')">
          <el-switch v-model="form.enabled" />
        </el-form-item>
        <el-form-item :label="t('adminUsers.mustChange')">
          <el-switch v-model="form.must_change_password" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialog = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="saving" @click="save">{{ t('common.save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { api, type User } from '@/api'
import { useAuthStore } from '@/stores/auth'
import { formatTime } from '@/utils/format'

const { t } = useI18n()
const auth = useAuthStore()
const users = ref<User[]>([])
const loading = ref(false)
const dialog = ref(false)
const saving = ref(false)
const editing = ref<User | null>(null)
const form = reactive<User & { password: string }>({
  id: 0, username: '', password: '', role: 'readonly', enabled: true, must_change_password: true,
})

async function load() {
  loading.value = true
  try {
    users.value = (await api.listAdminUsers()).items
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  Object.assign(form, { username: '', password: '', role: 'readonly', enabled: true, must_change_password: true })
  dialog.value = true
}

function openEdit(row: User) {
  editing.value = row
  Object.assign(form, { ...row, password: '' })
  dialog.value = true
}

async function save() {
  if (!form.username) {
    ElMessage.warning(t('common.required'))
    return
  }
  saving.value = true
  try {
    if (editing.value?.id) {
      await api.updateAdminUser(editing.value.id, { ...form })
      ElMessage.success(t('common.saved'))
    } else {
      await api.createAdminUser({ ...form })
      ElMessage.success(t('common.created'))
    }
    dialog.value = false
    await load()
  } finally {
    saving.value = false
  }
}

async function remove(row: User) {
  await ElMessageBox.confirm(t('common.deleteConfirm'), t('common.confirm'), { type: 'warning' })
  await api.deleteAdminUser(row.id)
  ElMessage.success(t('common.deleted'))
  await load()
}

onMounted(load)
</script>
