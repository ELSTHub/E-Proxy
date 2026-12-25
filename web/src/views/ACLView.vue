<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('acl.title') }}</h2>
      <div>
        <el-button :icon="Refresh" @click="load">{{ t('common.refresh') }}</el-button>
        <el-button v-if="auth.isAdmin()" type="primary" :icon="Plus" @click="openCreate">{{ t('common.add') }}</el-button>
      </div>
    </div>

    <el-alert :title="t('acl.hint')" type="info" :closable="false" show-icon style="margin-bottom: 8px" />
    <el-alert :title="t('acl.groupHint')" type="warning" :closable="false" show-icon style="margin-bottom: 12px" />

    <el-table :data="rules" v-loading="loading" border stripe>
      <el-table-column prop="priority" :label="t('acl.priority')" width="90" align="center" />
      <el-table-column prop="name" :label="t('acl.name')" min-width="140" />
      <el-table-column :label="t('acl.scope')" width="130" align="center">
        <template #default="{ row }">
          <el-tag :type="row.username ? 'warning' : 'info'" effect="plain">
            {{ row.username || t('acl.global') }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column :label="t('acl.action')" width="100" align="center">
        <template #default="{ row }">
          <el-tag :type="row.action === 'allow' ? 'success' : 'danger'" effect="dark">{{ t('acl.' + row.action) }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="src_ip" :label="t('acl.srcIp')" min-width="150" />
      <el-table-column prop="src_port" :label="t('acl.srcPort')" width="110" />
      <el-table-column prop="src_mac" :label="t('acl.srcMac')" min-width="150" />
      <el-table-column prop="dst_host" :label="t('acl.dstHost')" min-width="170" />
      <el-table-column prop="dst_port" :label="t('acl.dstPort')" width="110" />
      <el-table-column prop="path_prefix" :label="t('acl.path')" min-width="120" />
      <el-table-column :label="t('common.enabled')" width="90" align="center">
        <template #default="{ row }">
          <el-tag :type="row.enabled ? 'success' : 'info'" effect="plain">{{ row.enabled ? t('common.yes') : t('common.no') }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column v-if="auth.isAdmin()" :label="t('common.actions')" width="150" fixed="right">
        <template #default="{ row }">
          <el-button text type="primary" @click="openEdit(row)">{{ t('common.edit') }}</el-button>
          <el-button text type="danger" @click="remove(row)">{{ t('common.delete') }}</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="dialog" :title="editing ? t('common.edit') : t('common.add')" width="640px">
      <el-form :model="form" label-width="150px">
        <el-form-item :label="t('acl.name')" required>
          <el-input v-model="form.name" />
        </el-form-item>
        <el-form-item>
          <template #label>{{ t('acl.scope') }}<HintTip :text="t('acl.scopeHint')" /></template>
          <el-select v-model="form.username" clearable :placeholder="t('acl.global')" style="width: 100%">
            <el-option :label="t('acl.global')" value="" />
            <el-option v-for="u in proxyUsers" :key="u.username" :label="u.username" :value="u.username" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('acl.priority')">
          <el-input-number v-model="form.priority" :min="0" :max="100000" />
        </el-form-item>
        <el-form-item :label="t('acl.action')">
          <el-radio-group v-model="form.action">
            <el-radio value="allow">{{ t('acl.allow') }}</el-radio>
            <el-radio value="deny">{{ t('acl.deny') }}</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item :label="t('acl.srcIp')">
          <el-input v-model="form.src_ip" type="textarea" :rows="3" :placeholder="t('acl.srcIpHint')" />
        </el-form-item>
        <el-form-item :label="t('acl.srcPort')">
          <el-input v-model="form.src_port" type="textarea" :rows="2" :placeholder="t('acl.srcPortHint')" />
        </el-form-item>
        <el-form-item>
          <template #label>{{ t('acl.srcMac') }}<HintTip :text="t('acl.macHint')" /></template>
          <el-input v-model="form.src_mac" type="textarea" :rows="2" placeholder="aa:bb:cc:dd:ee:ff" />
        </el-form-item>
        <el-form-item :label="t('acl.dstHost')">
          <el-input v-model="form.dst_host" type="textarea" :rows="3" :placeholder="t('acl.dstHostHint')" />
        </el-form-item>
        <el-form-item :label="t('acl.dstPort')">
          <el-input v-model="form.dst_port" type="textarea" :rows="2" :placeholder="t('acl.dstPortHint')" />
        </el-form-item>
        <el-form-item>
          <template #label>{{ t('acl.path') }}<HintTip :text="t('acl.pathHint')" /></template>
          <el-input v-model="form.path_prefix" placeholder="/api/" />
        </el-form-item>
        <el-form-item :label="t('acl.remark')">
          <el-input v-model="form.remark" type="textarea" :rows="2" />
        </el-form-item>
        <el-form-item :label="t('common.enabled')">
          <el-switch v-model="form.enabled" />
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
import { Plus, Refresh } from '@element-plus/icons-vue'
import HintTip from '@/components/HintTip.vue'
import { api, type ACLRule } from '@/api'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const auth = useAuthStore()
const rules = ref<ACLRule[]>([])
const loading = ref(false)
const dialog = ref(false)
const saving = ref(false)
const editing = ref<ACLRule | null>(null)
const proxyUsers = ref<{ username: string }[]>([])

const empty = (): ACLRule => ({
  name: '', username: '', priority: 100, action: 'allow', src_ip: '', src_port: '', src_mac: '',
  dst_host: '', dst_port: '', path_prefix: '', enabled: true, remark: '',
})
const form = reactive<ACLRule>(empty())

async function load() {
  loading.value = true
  try {
    const res = await api.listACL()
    rules.value = res.items
    if (!proxyUsers.value.length) {
      proxyUsers.value = (await api.listProxyUsers()).items
    }
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  Object.assign(form, empty())
  dialog.value = true
}

function openEdit(row: ACLRule) {
  editing.value = row
  Object.assign(form, row)
  dialog.value = true
}

function formatRiskHits(hits: any[]): string {
  return hits.map((h) => `${h.target} → ${h.entry}`).join('\n')
}

async function save() {
  if (!form.name) {
    ElMessage.warning(t('common.required'))
    return
  }
  saving.value = true
  try {
    let res: any
    if (editing.value?.id) {
      res = await api.updateACL(editing.value.id, { ...form })
    } else {
      res = await api.createACL({ ...form })
    }
    if (res?.risk_hits?.length) {
      // warn mode: the rule was saved but flagged. Surface the alert.
      await ElMessageBox.alert(formatRiskHits(res.risk_hits), t('riskLibrary.riskWarning'), {
        type: 'warning',
        confirmButtonText: t('common.confirm'),
      })
    }
    ElMessage.success(editing.value?.id ? t('common.saved') : t('common.created'))
    dialog.value = false
    await load()
  } catch (e: any) {
    if (e?.response?.status === 422 && e.response.data?.risk_hits) {
      await ElMessageBox.alert(formatRiskHits(e.response.data.risk_hits), t('riskLibrary.riskBlocked'), {
        type: 'error',
        confirmButtonText: t('common.confirm'),
      })
    } else {
      throw e
    }
  } finally {
    saving.value = false
  }
}

async function remove(row: ACLRule) {
  await ElMessageBox.confirm(t('common.deleteConfirm'), t('common.confirm'), { type: 'warning' })
  await api.deleteACL(row.id!)
  ElMessage.success(t('common.deleted'))
  await load()
}

onMounted(load)
</script>
