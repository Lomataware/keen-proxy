<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { NAlert, NButton, NSelect } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { api } from '../api'
import { canUseRouterVPN, routerVPNOptions } from '../routerInterface'
import { store } from '../store'
import type { RouterInterface } from '../types'

const props = defineProps<{ value: string | null; retained?: string; disabled?: boolean }>()
const emit = defineEmits<{
  'update:value': [value: string | null]
  choose: [device: RouterInterface]
  inventory: [devices: RouterInterface[] | null]
}>()
const { t } = useI18n()
const devices = ref<RouterInterface[]>()
const loading = ref(true)
const failed = ref(false)
let alive = true
onUnmounted(() => { alive = false })

async function load() {
  loading.value = true
  failed.value = false
  devices.value = undefined
  emit('inventory', null)
  try {
    const inventory = await api.interfaces()
    if (!alive) return
    devices.value = inventory
    if (!canUseRouterVPN(inventory, props.value, props.retained, store.state.config?.lan)) emit('update:value', props.retained ?? null)
    emit('inventory', inventory)
  } catch {
    if (!alive) return
    failed.value = true
    if (!canUseRouterVPN(null, props.value, props.retained)) emit('update:value', props.retained ?? null)
  } finally {
    if (alive) loading.value = false
  }
}
onMounted(load)

const selected = computed(() => devices.value?.find(device => device.name === props.value))
const options = computed(() => routerVPNOptions(devices.value ?? [], props.retained, store.state.config?.lan))
function choose(value: string | null) {
  if (!canUseRouterVPN(devices.value ?? null, value, props.retained, store.state.config?.lan)) return
  emit('update:value', value)
  const device = devices.value?.find(device => device.name === value)
  if (device) emit('choose', device)
}
</script>

<template>
  <div class="interface-field">
    <span>{{ t(retained ? 'ui.routerEditDevice' : 'ui.routerDevice') }}</span>
    <NSelect
      size="large"
      :value="value"
      :options="options"
      :aria-label="t(retained ? 'ui.routerEditDevice' : 'ui.routerDevice')"
      :placeholder="t(retained ? 'ui.routerEditDevice' : 'ui.routerPickDevice')"
      :loading="loading"
      :disabled="disabled || loading || !options.length"
      @update:value="choose"
    />
    <NAlert v-if="failed" type="error" :show-icon="false" role="alert">
      {{ t('ui.routerListFailed') }}
      <NButton size="small" :disabled="disabled" @click="load">{{ t('ui.routerRetry') }}</NButton>
    </NAlert>
    <span v-else-if="selected" class="muted" role="status">
      {{ t(selected.up ? 'ui.routerDeviceUp' : 'ui.routerDeviceDown') }}
    </span>
    <span v-else-if="devices && value" class="muted" role="status">{{ t('ui.routerDeviceMissing') }}</span>
    <span v-else-if="devices && !options.length" class="muted" role="status">
      {{ t('ui.routerListEmpty') }}
      <NButton size="small" :disabled="disabled || loading" @click="load">{{ t('ui.routerRetry') }}</NButton>
    </span>
  </div>
</template>

<style scoped>
.interface-field {
  display: grid;
  gap: 8px;
  min-width: 0;
}
.interface-field > span:first-child {
  font-weight: 600;
}
</style>
