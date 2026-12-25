<template>
  <div>
    <div class="toolbar" style="justify-content: flex-end">
      <el-button v-if="auth.isAdmin()" type="primary" :icon="Plus" size="small" @click="openCreate">{{ t('common.add') }}</el-button>
    </div>
    <el-table :data="items" v-loading="loading" border stripe>
      <el-table-column prop="name" :label="t('groups.name')" min-width="140">
        <template #default="{ row }"><span class="mono">@{{ row.name }}</span></template>
      </el-table-column>
      <el-table-column prop="remark" :label="t('groups.remark')" min-width="140" />
      <el-table-column :label="t('groups.content')" min-width="240">
        <template #default="{ row }"><pre class="content">{{ row.content }}</pre></template>
      </el-table-column>
      <el-table-column v-if="auth.isAdmin()" :label="t('common.actions')" width="150" fixed="right">
        <template #default="{ row }">
          <el-button text type="primary" @click="openEdit(row)">{{ t('common.edit') }}</el-button>
          <el-button text type="danger" @click="emit('remove', row)">{{ t('common.delete') }}</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="dialog" :title="editing ? t('common.edit') : t('common.add')" width="560px">
      <el-form :model="form" label-width="90px">
        <el-form-item :label="t('groups.name')" required>
          <el-input v-model="form.name" placeholder="my-group" />
        </el-form-item>
        <el-form-item :label="t('groups.content')" required>
          <el-input v-model="form.content" type="textarea" :rows="8" :placeholder="fields.placeholder" />
        </el-form-item>
        <el-form-item :label="t('groups.remark')">
          <el-input v-model="form.remark" />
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
import { reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { useAuthStore } from '@/stores/auth'

interface GroupItem {
  id?: number
  name: string
  content: string
  remark: string
}

const props = defineProps<{
  items: GroupItem[]
  loading: boolean
  fields: { title: string; placeholder: string }
}>()
const emit = defineEmits<{
  (e: 'create', g: GroupItem): void
  (e: 'update', id: number, g: GroupItem): void
  (e: 'remove', g: GroupItem): void
}>()

const { t } = useI18n()
const auth = useAuthStore()
const dialog = ref(false)
const saving = ref(false)
const editing = ref<GroupItem | null>(null)
const form = reactive<GroupItem>({ name: '', content: '', remark: '' })

function openCreate() {
  editing.value = null
  Object.assign(form, { name: '', content: '', remark: '' })
  dialog.value = true
}
function openEdit(row: GroupItem) {
  editing.value = row
  Object.assign(form, { ...row })
  dialog.value = true
}
async function save() {
  if (!form.name || !form.content) {
    ElMessage.warning(t('common.required'))
    return
  }
  saving.value = true
  try {
    if (editing.value?.id) {
      emit('update', editing.value.id, { ...form })
    } else {
      emit('create', { ...form })
    }
    dialog.value = false
  } finally {
    saving.value = false
  }
}
</script>

<style scoped>
.content {
  margin: 0;
  white-space: pre-wrap;
  font-family: 'JetBrains Mono', Consolas, monospace;
  font-size: 12px;
}
</style>
