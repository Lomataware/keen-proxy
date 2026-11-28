<script setup lang="ts">
import { computed, ref } from 'vue'
import { NButton, NFormItem, NInput, NModal, NSelect, useMessage } from 'naive-ui'
import { RouterLink } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { routerInterfaceName } from '../routerInterface'
import { store } from '../store'
import type { RouterInterface } from '../types'
import { isVPNIngress, stageVPNNetwork, vpnHintInterfaces, vpnHintPrefixes, vpnHintProblem } from '../vpnNetworkHints'

const props = defineProps<{ inventory: readonly RouterInterface[]; loading: boolean; failed: boolean }>()
const emit = defineEmits<{ manual: [] }>()
const { t } = useI18n()
const message = useMessage()
const show = ref(false)
const deviceName = ref<string | null>(null)
const cidr = ref('')
const draft = computed(() => store.state.config)
const devices = computed(() => draft.value && !props.loading && !props.failed ? vpnHintInterfaces(props.inventory, draft.value.lan) : [])
const selected = computed(() => devices.value.find(device => device.name === deviceName.value))
const options = computed(() => devices.value.map(device => {
  const label = routerInterfaceName(device)
  return { value: device.name, label: label === device.name ? label : `${label} (${device.name})` }
}))
const prefixes = computed(() => selected.value ? vpnHintPrefixes(selected.value) : [])
const ingressMissing = computed(() => !!selected.value && !!draft.value && !isVPNIngress(selected.value.name, draft.value.lan))
const problem = computed(() => draft.value ? vpnHintProblem(draft.value, props.inventory, deviceName.value, cidr.value) : 'interface')
const feedback = computed(() => {
  if (!cidr.value.trim()) return undefined
  if (problem.value === 'invalid') return t('clients.vpnHints.invalid')
  if (problem.value === 'overlap') return t('clients.vpnHints.overlap')
  return undefined
})
const settings = { name: 'settings', query: { section: 'network' } }

function selectDevice(name: string | null) {
  deviceName.value = name
  cidr.value = ''
}

function open() {
  selectDevice(null)
  show.value = true
}

function stage() {
  if (props.loading || props.failed || !draft.value || store.state.applying ||
      !stageVPNNetwork(draft.value, props.inventory, deviceName.value, cidr.value)) return
  show.value = false
  message.success(t('clients.vpnHints.staged'))
}

function addManually() {
  show.value = false
  emit('manual')
}
</script>

<template>
  <NButton size="small" aria-haspopup="dialog" @click="open">{{ t('clients.vpnHints.title') }}</NButton>
  <NModal v-model:show="show" preset="card" :title="t('clients.vpnHints.title')" :aria-label="t('clients.vpnHints.title')" style="width: min(520px, 94vw)">
    <div class="vpn-form">
      <p>{{ t('clients.vpnHints.intro') }}</p>
      <p v-if="loading" role="status">{{ t('clients.vpnHints.loading') }}</p>
      <template v-else-if="options.length">
        <NFormItem :label="t('clients.vpnHints.interface')" :label-props="{ for: 'vpn-hint-interface' }" :show-feedback="false">
          <NSelect :value="deviceName" :options="options" :input-props="{ id: 'vpn-hint-interface' }" filterable @update:value="selectDevice" />
        </NFormItem>
        <template v-if="selected">
          <p v-if="selected.role !== 'vpn-server'">{{ t('clients.vpnHints.configured') }}</p>
          <div v-if="prefixes.length">
            <p>{{ t('clients.vpnHints.direct') }}</p>
            <div class="vpn-prefixes">
              <NButton v-for="prefix in prefixes" :key="prefix" class="mono" size="small" :aria-pressed="cidr === prefix" @click="cidr = prefix">
                {{ prefix }}
              </NButton>
            </div>
          </div>
          <p v-else>{{ t('clients.vpnHints.manual') }}</p>
          <NFormItem :label="t('clients.vpnHints.cidr')" :label-props="{ for: 'vpn-hint-cidr' }" :validation-status="feedback ? 'error' : undefined" :show-feedback="!!feedback">
            <NInput v-model:value="cidr" class="mono" :input-props="{ id: 'vpn-hint-cidr', spellcheck: false, 'aria-describedby': feedback ? 'vpn-hint-cidr-error' : undefined }" />
            <template #feedback><span id="vpn-hint-cidr-error">{{ feedback }}</span></template>
          </NFormItem>
          <p v-if="ingressMissing">
            {{ t('clients.vpnHints.ingress') }}
            <RouterLink :to="settings" @click="show = false">{{ t('clients.vpnHints.settings') }}</RouterLink>
          </p>
        </template>
      </template>
      <p v-else>
        {{ t(failed ? 'clients.vpnHints.failed' : 'clients.vpnHints.empty') }}
        <RouterLink :to="settings" @click="show = false">{{ t('clients.vpnHints.settings') }}</RouterLink>
      </p>
    </div>
    <template #footer>
      <div class="vpn-actions">
        <NButton @click="show = false">{{ t('common.cancel') }}</NButton>
        <NButton v-if="!loading && !options.length" type="primary" :disabled="store.state.applying" @click="addManually">{{ t('clients.vpnHints.addManually') }}</NButton>
        <NButton v-else type="primary" :disabled="loading || failed || !!problem || store.state.applying" @click="stage">{{ t('features.toDraft') }}</NButton>
      </div>
    </template>
  </NModal>
</template>

<style scoped>
.vpn-form { display: grid; gap: 12px; }
.vpn-form p { margin: 0; }
.vpn-prefixes, .vpn-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.vpn-prefixes { margin-top: 6px; }
.vpn-actions { justify-content: flex-end; }
</style>
