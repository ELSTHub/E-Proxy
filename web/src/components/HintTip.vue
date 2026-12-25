<template>
  <el-tooltip placement="top" :show-after="120" effect="dark" :hide-after="0">
    <template #content>
      <div class="hint-tooltip">{{ text }}</div>
    </template>
    <el-icon class="hint-tip"><InfoFilled /></el-icon>
  </el-tooltip>
</template>

<script setup lang="ts">
import { InfoFilled } from '@element-plus/icons-vue'

defineProps<{ text: string }>()
</script>

<style scoped>
.hint-tip {
  color: #9aa4b2;
  cursor: help;
  margin-left: 6px;
  vertical-align: middle;
  font-size: 15px;
}
</style>

<style>
.hint-tooltip {
  max-width: 340px;
  white-space: pre-line;
  line-height: 1.55;
}
</style>
