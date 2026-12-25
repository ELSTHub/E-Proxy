<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('groups.title') }}</h2>
    </div>
    <el-tabs v-model="tab">
      <el-tab-pane :label="t('groups.addressTab')" name="address">
        <group-editor
          :items="addressGroups"
          :loading="addressLoading"
          :fields="addressFields"
          @create="createAddress"
          @update="updateAddress"
          @remove="removeAddress"
        />
      </el-tab-pane>
      <el-tab-pane :label="t('groups.portTab')" name="port">
        <group-editor
          :items="portGroups"
          :loading="portLoading"
          :fields="portFields"
          @create="createPort"
          @update="updatePort"
          @remove="removePort"
        />
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, type AddressGroup, type PortGroup } from '@/api'
import GroupEditor from '@/components/GroupEditor.vue'

const { t } = useI18n()
const tab = ref('address')
const addressGroups = ref<AddressGroup[]>([])
const portGroups = ref<PortGroup[]>([])
const addressLoading = ref(false)
const portLoading = ref(false)

const addressFields = computed(() => ({
  title: t('groups.addressTab'),
  placeholder: t('groups.addressPlaceholder'),
}))
const portFields = computed(() => ({
  title: t('groups.portTab'),
  placeholder: t('groups.portPlaceholder'),
}))

async function loadAddress() {
  addressLoading.value = true
  try {
    addressGroups.value = (await api.listAddressGroups()).items
  } finally {
    addressLoading.value = false
  }
}
async function loadPort() {
  portLoading.value = true
  try {
    portGroups.value = (await api.listPortGroups()).items
  } finally {
    portLoading.value = false
  }
}

async function createAddress(g: AddressGroup) {
  await api.createAddressGroup(g)
  ElMessage.success(t('common.created'))
  await loadAddress()
}
async function updateAddress(id: number, g: AddressGroup) {
  await api.updateAddressGroup(id, g)
  ElMessage.success(t('common.saved'))
  await loadAddress()
}
async function removeAddress(g: AddressGroup) {
  await ElMessageBox.confirm(t('common.deleteConfirm'), t('common.confirm'), { type: 'warning' })
  await api.deleteAddressGroup(g.id!)
  ElMessage.success(t('common.deleted'))
  await loadAddress()
}

async function createPort(g: PortGroup) {
  await api.createPortGroup(g)
  ElMessage.success(t('common.created'))
  await loadPort()
}
async function updatePort(id: number, g: PortGroup) {
  await api.updatePortGroup(id, g)
  ElMessage.success(t('common.saved'))
  await loadPort()
}
async function removePort(g: PortGroup) {
  await ElMessageBox.confirm(t('common.deleteConfirm'), t('common.confirm'), { type: 'warning' })
  await api.deletePortGroup(g.id!)
  ElMessage.success(t('common.deleted'))
  await loadPort()
}

onMounted(() => {
  loadAddress()
  loadPort()
})
</script>
