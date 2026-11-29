<script lang="ts">
import { reactive } from 'vue'
import type { Network } from '../types'
import type { RoutingMode } from '../clientRouting'

// Keep a network's next mode for this draft, without overloading its fallback target.
const rememberedNetworkModes = reactive(new WeakMap<Network, RoutingMode>())
</script>

<script setup lang="ts">
import { computed, onMounted, ref, toRaw } from 'vue'
import { NButton, NInput, NSwitch, NTooltip, useDialog } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { Users, Plus, Trash2, RefreshCw, ChevronDown, ChevronRight, Network as NetIcon, Search, UserPlus } from '@lucide/vue'
import {
  store, selectableConnections, selectableSubscriptions, targetLabel, isEditorOnlyClient, markConfiguredClient, markEditorOnlyClient,
} from '../store'
import type { Client, Device, Mode, RouterInterface } from '../types'
import { deviceDisplayName, deviceMatches } from '../deviceNames'
import { api } from '../api'
import { discoveredLANs, discoveredLANState, inNet, setDiscoveredLANMode } from '../lanDiscovery'
import { routerInterfaceName } from '../routerInterface'
import {
  canResetClientOverride, clientRouting, clientRoutingView, clientTargetOverride, networkParticipationMode, networkRoutingMode,
  networkRoutingPolicy, participationPolicy, policyNetwork, resetClientOverride, routingPolicy,
  selectedRouting, setManualNetworkMode, type ClientRoutingPolicy,
} from '../clientRouting'
import VPNNetworkHints from '../components/VPNNetworkHints.vue'

const dialog = useDialog()
const { t } = useI18n()
const cfg = computed(() => store.state.config!)
const q = ref('')
const closed = ref<Record<string, boolean>>({})
// Full-mode tunnels include subscriptions: a subscription-only configuration
// must not fall through to Direct when a device or network enables full mode.
const tunnelChoices = computed(() => [...selectableConnections(), ...selectableSubscriptions()])
const firstConnection = computed(() => tunnelChoices.value[0]?.value)
const tunnelIDs = computed(() => new Set([
  ...cfg.value.connections!.map(c => c.id),
  ...(cfg.value.subscriptions ?? []).map(s => s.id),
]))
const manualLANEdits = reactive(new Set<string>())

function knownTarget(target?: string): string | undefined {
  return target && target !== 'block' && (target === 'direct' || tunnelIDs.value.has(target)) ? target : undefined
}

function connectionChoices(current?: string) {
  const choices = [...selectableConnections(current), ...selectableSubscriptions(current)]
  if (current && !choices.some(choice => choice.value === current)) {
    choices.unshift({ value: current, label: targetLabel(current) })
  }
  return choices
}

const inventory = ref<RouterInterface[]>([])
const inventoryLoading = ref(false)
const inventoryFailed = ref(false)
const discoveredSubnets = computed(() => discoveredLANs(inventory.value))
const inventoryReady = computed(() => !inventoryLoading.value && discoveredSubnets.value.length > 0)
const manualOverride = ref(false)
const canEditManually = computed(() => inventoryReady.value || manualOverride.value)
async function loadInventory() {
  if (inventoryLoading.value) return
  inventoryLoading.value = true
  inventoryFailed.value = false
  manualOverride.value = false
  try {
    inventory.value = await api.interfaces()
  } catch {
    inventory.value = []
    inventoryFailed.value = true
  } finally {
    inventoryLoading.value = false
  }
}
onMounted(loadInventory)

function refresh() {
  const devices = store.refreshDevices()
  void loadInventory()
  return devices
}

const online = computed(() => new Map(store.state.devices.map((d) => [d.mac.toLowerCase(), d])))
const discoveryContext = computed(() => ({
  inventory: inventory.value,
  onlineIPs: new Map([...online.value].map(([mac, device]) => [mac, device.ip])),
  bindingUnresolved: new Set([...online.value].filter(([, device]) => device.binding_unresolved).map(([mac]) => mac)),
}))

const detected = computed(() => !cfg.value ? [] : discoveredSubnets.value.map((subnet) => ({
  subnet,
  ...discoveredLANState(cfg.value, subnet, discoveryContext.value),
  key: `lan:${subnet.cidr}`,
  label: subnet.devices.map((device) => {
    const label = routerInterfaceName(device)
    return label === device.name ? label : `${label} (${device.name})`
  }).join(', '),
})).sort((a, b) => a.subnet.cidr.localeCompare(b.subnet.cidr)))

const networkKeys = new WeakMap<Network, string>()
let nextNetworkKey = 0
function networkKey(net: Network) {
  const key = networkKeys.get(net) ?? `policy:${nextNetworkKey++}`
  networkKeys.set(net, key)
  return key
}

function setDetectedMode(entry: (typeof detected.value)[number], mode?: Mode) {
  if (!inventoryReady.value) return
  setDiscoveredLANMode(cfg.value, entry.subnet, routerInterfaceName(entry.subnet.devices[0]), mode, discoveryContext.value)
}

const clientKeys = new WeakMap<Client, string>()
let nextClientKey = 0
function clientKey(client: Client) {
  const raw = toRaw(client)
  const found = clientKeys.get(raw)
  if (found) return found
  const key = `c:${nextClientKey++}`
  clientKeys.set(raw, key)
  return key
}

// Combines a configured client with its discovered address and online state.
interface Row {
  key: string
  client?: Client
  device?: Device
  ip: string
  mac: string
}

type PolicyRow = Row & {
  network?: Network
  policy: ClientRoutingPolicy
  effective: ClientRoutingPolicy
  suppressed: boolean
  bindingUnresolved: boolean
}

interface Section {
  net?: Network
  detected?: (typeof detected.value)[number]
  key: string
  rows: PolicyRow[]
  total: number
  inherited: number
}

function section(key: string, net?: Network, discovered?: Section['detected']): Section {
  return { key, net, detected: discovered, rows: [], total: 0, inherited: 0 }
}

// Merge configured and ARP-discovered devices, deduplicating by MAC.
const rows = computed<Row[]>(() => {
  const out: Row[] = []
  const seen = new Set<string>()
  for (const c of cfg.value.clients!) {
    const mac = c.mac.toLowerCase()
    seen.add(mac)
    const d = online.value.get(mac)
    out.push({ key: clientKey(c), client: c, device: d, ip: c.ip || d?.ip || '', mac })
  }
  for (const d of store.state.devices) {
    const mac = d.mac.toLowerCase()
    if (!seen.has(mac)) out.push({ key: 'd:' + mac, device: d, ip: d.ip, mac })
  }
  return out
})

const sections = computed(() => {
  const nets = cfg.value.networks!
  const detectedRows = detected.value.map(entry => section(entry.key, entry.network, entry))
  const byNetwork = new Map<Network, Section>()
  for (const sec of detectedRows) {
    if (sec.net) byNetwork.set(sec.net, sec)
  }
  const manual = nets.flatMap(net => {
    if (byNetwork.has(net)) return []
    const sec = section(networkKey(net), net)
    byNetwork.set(net, sec)
    return [sec]
  })
  const other = section('_other')
  const needle = q.value.trim().toLowerCase()
  for (const r of rows.value) {
    // A pinned static IP still identifies the network even when ARP sees
    // several bindings for the MAC.
    const bindingUnresolved = !!r.device?.binding_unresolved && !r.client?.ip
    const network = bindingUnresolved ? undefined : policyNetwork(nets, r.ip)
    const group = (network ? byNetwork.get(network) : detectedRows.find(sec => r.ip && inNet(r.ip, sec.detected!.subnet.cidr))) ?? other
    const view = clientRoutingView(r.client, network, r.device?.address_conflict, r.device?.binding_unresolved)
    group.total++
    if (view.effective.source === 'network') group.inherited++
    if (!needle || deviceMatches(needle, r.client, r.device, r.ip, r.mac)) {
      group.rows.push({ ...r, network, policy: view.saved, effective: view.effective, suppressed: view.suppressed, bindingUnresolved })
    }
  }
  const list = [...detectedRows, ...manual]
  return other.rows.length ? [...list, other] : list
})

function networkOn(sec: Section) {
  return !!sec.net && sec.net.mode !== 'off'
}

function manuallyEditing(sec: Section) {
  return !!sec.detected && manualLANEdits.has(sec.key)
}

function networkRoute(net?: Network) {
  return networkRoutingMode(net, net && rememberedNetworkModes.get(net))
}

function enablingNetworkMode(sec: Section) {
  return networkParticipationMode(sec.net, sec.net && rememberedNetworkModes.get(sec.net), knownTarget)
}

function networkParticipationDisabled(sec: Section) {
  const canEdit = sec.detected ? inventoryReady.value : canEditManually.value
  return !canEdit || (!networkOn(sec) &&
    (!enablingNetworkMode(sec) || (!!sec.detected?.blocked && !manuallyEditing(sec))))
}

function setNetworkParticipation(sec: Section, on: boolean) {
  if (networkParticipationDisabled(sec)) return
  const mode = on ? enablingNetworkMode(sec) : 'off'
  if (!mode) return
  if (!on && sec.net) rememberedNetworkModes.set(sec.net, networkRoute(sec.net))
  if (sec.detected && !manuallyEditing(sec)) {
    setDetectedMode(sec.detected, mode)
  } else {
    const subnet = sec.detected && { name: sec.detected.label, cidr: sec.detected.subnet.cidr }
    setManualNetworkMode(cfg.value.networks!, sec.net, mode, subnet)
  }
}

function networkRoutingDisabled(sec: Section) {
  return sec.detected
    ? !inventoryReady.value || (!!sec.detected.blocked && !manuallyEditing(sec))
    : !canEditManually.value
}

function chooseNetworkMode(sec: Section, mode: RoutingMode) {
  if (!sec.net || networkRoutingDisabled(sec)) return
  if (!networkOn(sec)) {
    rememberedNetworkModes.set(sec.net, mode)
  } else {
    setNetworkRouting(sec, mode, sec.net.target || firstConnection.value)
  }
}

function setNetworkRouting(sec: Section, mode: RoutingMode, target?: string) {
  const next = networkRoutingPolicy(sec.net, mode, networkOn(sec), knownTarget(target))
  if (sec.net && next && !networkRoutingDisabled(sec)) Object.assign(sec.net, next)
}

function canChooseFull(current?: string, canReplace = false) {
  return !!knownTarget(current) || ((!current || canReplace) && !!firstConnection.value)
}

function networkParticipationLabel(sec: Section) {
  return t('clients.detectedParticipation', {
    name: sec.net?.name || sec.detected?.label || t('clients.newNetwork'),
    cidr: sec.detected?.subnet.cidr || sec.net?.cidr || '—',
  })
}

function nextClientParticipation(r: PolicyRow, on: boolean) {
  return participationPolicy({ mode: r.policy.mode, target: r.policy.editableTarget }, on, knownTarget)
}

function clientParticipationDisabled(r: PolicyRow) {
  // Enabling a suppressed positive override cannot take effect.
  if (r.suppressed) return r.effective.mode === 'off'
  return r.policy.mode === 'off' && !nextClientParticipation(r, true)
}

function rowName(r: Row) {
  return deviceDisplayName(r.client, r.device, r.ip, r.mac)
}

function suppressionNote(r: PolicyRow) {
  return r.bindingUnresolved
    ? t('clients.bindingUnresolvedInactive')
    : t('clients.addressConflictInactive', { ip: r.ip || '—' })
}

function suppressionFallback(r: PolicyRow) {
  if (r.bindingUnresolved) return t('clients.bindingUnresolvedNetwork')
  return r.network
    ? t('clients.addressConflictNetwork', { mode: modeText(r.effective.mode) })
    : t('clients.addressConflictNoNetwork')
}

// Row controls show the effective policy; a suppressed override is called out separately.
function clientRoute(r: PolicyRow) {
  return selectedRouting({ mode: r.effective.mode, target: r.effective.editableTarget })
}

function resetClientRouting(r: PolicyRow) {
  resetClientOverride(cfg.value.clients!, r.client, r.network, r.client ? isEditorOnlyClient(r.client) : false)
}

// Create a draft override only when a discovered device is edited.
function ensureClient(r: Row): Client {
  if (r.client) return r.client
  const c: Client = { name: '', mac: r.mac }
  markEditorOnlyClient(c)
  cfg.value.clients!.push(c)
  return c
}

function setClientName(r: Row, name: string) {
  if (!r.client) return
  r.client.name = name
  markConfiguredClient(r.client)
}

function setClientMac(r: Row, mac: string) {
  if (!r.client) return
  r.client.mac = mac
  markConfiguredClient(r.client)
}

function setParticipation(r: PolicyRow, on: boolean) {
  const next = nextClientParticipation(r, on)
  if (next) Object.assign(ensureClient(r), next)
}

function setClientRouting(r: PolicyRow, mode: RoutingMode, target = r.policy.editableTarget || firstConnection.value) {
  if (mode === clientRoute(r) && (mode === 'split' || target === r.policy.editableTarget)) return
  const next = routingPolicy(mode, r.policy.mode !== 'off', knownTarget(target))
  if (next) Object.assign(ensureClient(r), next)
}

// A connection choice changes only the target; the mode stays inherited or explicit.
function setClientTarget(r: PolicyRow, target: string) {
  if (target === r.effective.editableTarget) return
  const next = clientTargetOverride(target, knownTarget)
  if (next) Object.assign(ensureClient(r), next)
}

function removeClient(r: PolicyRow) {
  if (!r.client) return
  dialog.warning({
    title: t('clients.removeTitle'),
    content: t(r.network ? 'clients.removeText' : 'clients.removeWithoutNetwork'),
    positiveText: t('clients.remove'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => {
      cfg.value.clients!.splice(cfg.value.clients!.indexOf(r.client!), 1)
    },
  })
}

function addNetworkManually() {
  manualOverride.value = true
  addNetwork()
}

function addNetwork() {
  cfg.value.networks!.push({ name: t('clients.newNetwork'), cidr: '', mode: 'off' })
}

function addClient() {
  cfg.value.clients!.push({ name: t('clients.newDevice'), mac: '', mode: '' })
}

function modeText(m: string) {
  return m === 'full' ? t('clients.mFull') : m === 'split' ? t('clients.mSplit') : t('clients.mOff')
}
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h1><Users :size="24" class="title-icon" /> {{ t('nav.clients') }}</h1>
        <p>{{ t('clients.intro') }}</p>
      </div>
    </div>

    <div class="toolbar">
      <NInput v-model:value="q" class="client-search" :placeholder="t('clients.search')" clearable size="small">
        <template #prefix><Search :size="14" /></template>
      </NInput>
      <NTooltip><template #trigger><NButton size="small" type="info" :aria-label="t('clients.addDevice')" @click="addClient"><template #icon><UserPlus :size="15" /></template></NButton></template>{{ t('clients.addDevice') }}</NTooltip>
      <NTooltip><template #trigger><NButton size="small" :aria-label="t('clients.newNetwork')" @click="addNetwork"><template #icon><Plus :size="15" /></template></NButton></template>{{ t('clients.newNetwork') }}</NTooltip>
      <NTooltip><template #trigger><NButton size="small" :aria-label="t('clients.refresh')" @click="refresh"><template #icon><RefreshCw :size="15" /></template></NButton></template>{{ t('clients.refresh') }}</NTooltip>
      <VPNNetworkHints :inventory="inventory" :loading="inventoryLoading" :failed="inventoryFailed" @manual="addNetworkManually" />
    </div>
    <details v-if="detected.length" class="discovery-help">
      <summary>{{ t('clients.detectedHelp') }}</summary>
      <p>
        {{ t('clients.detectedHint') }}
        <template v-if="sections.some(sec => sec.net && sec.detected)"> {{ t('clients.detectedCIDRHint') }}</template>
      </p>
    </details>
    <p v-if="inventoryFailed" class="hint" role="status">{{ t('clients.discoveryFailed') }}</p>
    <p v-else-if="!inventoryReady && !inventoryLoading" class="hint" role="status">{{ t('clients.discoveryEmpty') }}</p>
    <NButton v-if="!inventoryReady && !inventoryLoading && !manualOverride" text type="info" @click="manualOverride = true">
      {{ t('clients.editWithoutDiscovery') }}
    </NButton>

    <div class="table">
      <div class="thead">
        <span>{{ t('clients.thName') }}</span><span>{{ t('clients.thIP') }}</span><span>{{ t('clients.thMAC') }}</span><span>{{ t('groups.colTarget') }}</span>
        <span>{{ t('clients.routingMode') }}</span><span class="c">{{ t('clients.thPart') }}</span><span class="r">{{ t('clients.thActions') }}</span>
      </div>

      <template v-for="sec in sections" :key="sec.key">
        <div class="section">
          <button type="button" class="toggle" :aria-label="t(closed[sec.key] ? 'clients.expandGroup' : 'clients.collapseGroup', { name: sec.net?.name || sec.detected?.label || t('clients.outside') })" :aria-expanded="!closed[sec.key]" :aria-controls="`clients-${sec.key}`" @click="closed[sec.key] = !closed[sec.key]">
            <ChevronRight v-if="closed[sec.key]" :size="15" aria-hidden="true" /><ChevronDown v-else :size="15" aria-hidden="true" />
          </button>
          <NetIcon :size="16" class="net-icon" />
          <template v-if="sec.net">
            <NInput v-model:value="sec.net.name" size="tiny" class="net-name" :input-props="{ 'aria-label': t('clients.networkName') }" />
            <span v-if="sec.detected || !canEditManually" class="chip mono">{{ sec.detected?.subnet.cidr ?? (sec.net.cidr || '—') }}</span>
            <NInput v-else v-model:value="sec.net.cidr" size="tiny" class="mono net-cidr" placeholder="192.168.1.0/24" :input-props="{ 'aria-label': t('clients.networkCIDR') }" />
            <span class="group-count muted">{{ t('clients.inheritanceCount', { n: sec.inherited, total: sec.total }) }}</span>
            <span class="spacer" />
            <label v-if="sec.detected || canEditManually" class="net-field">
              <small class="muted">{{ t('clients.routingMode') }}</small>
              <select
                class="route-select"
                :aria-label="t('clients.routingModeFor', { name: sec.net.name })"
                :value="networkRoute(sec.net)"
                :disabled="networkRoutingDisabled(sec)"
                @change="chooseNetworkMode(sec, ($event.target as HTMLSelectElement).value as RoutingMode)"
              >
                <option value="split">{{ t('mode.split') }}</option>
                <option value="full" :disabled="!canChooseFull(sec.net.target, !networkOn(sec))">{{ t('mode.full') }}</option>
              </select>
              <small v-if="!networkOn(sec) && networkRoute(sec.net) === 'full'" class="muted">{{ t('clients.draftModeOnly') }}</small>
            </label>
            <span v-else class="muted">{{ modeText(sec.net.mode) }}</span>
            <label v-if="networkRoute(sec.net) === 'full' && (sec.detected || canEditManually)" class="net-field">
              <small class="muted">{{ t('groups.colTarget') }}</small>
              <select
                class="route-select"
                :aria-label="t('clients.connectionFor', { name: sec.net.name })"
                :value="sec.net.target || ''"
                :disabled="networkRoutingDisabled(sec)"
                @change="setNetworkRouting(sec, 'full', ($event.target as HTMLSelectElement).value)"
              >
                <option value="" disabled>{{ t('clients.connection') }}</option>
                <option v-for="choice in connectionChoices(sec.net.target)" :key="choice.value" :value="choice.value">{{ choice.label }}</option>
              </select>
            </label>
          </template>
          <template v-else-if="sec.detected">
            <b>{{ sec.detected.label }}</b>
            <span class="muted">({{ sec.total }})</span>
            <span class="chip mono">{{ sec.detected.subnet.cidr }}</span>
            <span class="spacer" />
            <span class="muted">{{ t('clients.detectedLAN') }} · {{ t('clients.unconfiguredNetwork') }}</span>
          </template>
          <template v-else>
            <b>{{ t('clients.outside') }}</b>
            <span class="muted">({{ sec.total }})</span>
          </template>
          <template v-if="sec.net || sec.detected">
            <span v-if="sec.detected && sec.net" class="muted">{{ sec.detected.label }}</span>
            <div class="part net-part">
              <NSwitch
                size="medium"
                :aria-label="networkParticipationLabel(sec)"
                :value="networkOn(sec)"
                :disabled="networkParticipationDisabled(sec)"
                :aria-disabled="networkParticipationDisabled(sec)"
                @update:value="(on: boolean) => setNetworkParticipation(sec, on)"
              />
              <small :class="networkOn(sec) ? 'ok' : 'muted'">{{ networkOn(sec) ? t('clients.participates') : t('mode.off') }}</small>
            </div>
            <NButton v-if="sec.net" size="small" quaternary type="error" :aria-label="t('clients.deleteNetworkFor', { name: sec.net.name })" @click="cfg.networks!.splice(cfg.networks!.indexOf(sec.net!), 1)">
              <template #icon><Trash2 :size="14" /></template>
            </NButton>
          </template>
        </div>

        <div v-if="sec.detected && (sec.detected.blocked || manuallyEditing(sec))" class="trow empty muted">
          <template v-if="sec.detected.blocked">{{ t(`clients.discoveryBlocked.${sec.detected.blocked}`) }}</template>
          {{ t('clients.manualPolicyOnly') }}
          <NButton v-if="!manuallyEditing(sec)" size="small" text type="info" :disabled="!inventoryReady" @click="manualLANEdits.add(sec.key)">
            {{ t('clients.editManually') }}
          </NButton>
        </div>
        <div v-else-if="sec.detected?.active && !sec.detected.ingress" class="trow empty muted">
          {{ t('clients.policyMissingIngress') }}
          <NButton size="small" text type="info" :disabled="!inventoryReady" @click="setDetectedMode(sec.detected!, sec.net?.mode)">
            {{ t('clients.addIngress') }}
          </NButton>
        </div>

        <div v-show="!closed[sec.key]" :id="`clients-${sec.key}`">
          <div v-for="r in sec.rows" :key="r.key" class="trow">
            <span class="name">
              <i :class="['dot', r.device ? 'on' : 'off']" :title="r.device ? t('clients.online') : t('clients.offline')" />
              <span class="device-identity">
                <NInput v-if="r.client" :value="r.client.name" size="tiny" :placeholder="deviceDisplayName(undefined, r.device, r.ip, r.mac)" :input-props="{ 'aria-label': t('clients.thName') }" @update:value="(name: string) => setClientName(r, name)" />
                <span v-else>{{ rowName(r) }}</span>
                <small v-if="r.device?.hostname && r.client?.name" class="muted">{{ t('clients.discoveredName', { name: r.device.hostname, source: r.device.hostname_source === 'dhcp' ? 'DHCP' : 'DNS' }) }}</small>
                <span v-if="r.effective.source === 'mixed'" class="muted">
                  {{ t(r.effective.mode === 'full' ? 'clients.inheritedModeOwnConnection' : 'clients.inheritedModeUnusedConnection') }}
                </span>
                <span v-else-if="r.effective.source === 'none' && !r.bindingUnresolved" class="muted">
                  {{ t(sec.detected ? 'clients.unconfiguredNetwork' : 'clients.noMatchingNetwork') }}
                </span>
                <span v-else-if="r.bindingUnresolved && !r.suppressed" class="muted">{{ t('clients.bindingUnresolvedHint') }}</span>
                <small v-if="r.effective.source === 'network'" class="muted">{{ t('clients.inheritsNetwork') }}</small>
                <small v-else-if="r.effective.source === 'own'" class="muted">{{ t('clients.clientOverride') }}</small>
                <small v-if="r.suppressed" class="conflict-note">
                  {{ suppressionNote(r) }}
                  {{ suppressionFallback(r) }}
                </small>
                <NButton
                  v-if="canResetClientOverride(r.client, r.network, r.policy, r.suppressed)"
                  class="reset-routing"
                  text
                  size="small"
                  type="info"
                  :aria-label="t('clients.resetRoutingFor', { name: rowName(r) })"
                  @click="resetClientRouting(r)"
                >{{ t('clients.resetRouting') }}</NButton>
              </span>
            </span>
            <span class="row-field">
              <small class="m-label muted">{{ t('clients.thIP') }}</small>
              <span><span class="chip mono">{{ r.ip || '—' }}</span></span>
            </span>
            <span class="row-field">
              <small class="m-label muted">{{ t('clients.thMAC') }}</small>
              <NInput v-if="r.client" :value="r.client.mac" size="tiny" class="mono" placeholder="aa:bb:cc:dd:ee:ff" :input-props="{ 'aria-label': t('clients.thMAC') }" @update:value="(mac: string) => setClientMac(r, mac)" />
              <span v-else class="chip mono">{{ r.mac }}</span>
            </span>
            <span class="row-field">
              <small class="m-label muted">{{ t('groups.colTarget') }}</small>
              <select
                v-if="clientRoute(r) === 'full'"
                class="route-select"
                :aria-label="t('clients.connectionFor', { name: rowName(r) })"
                :value="r.effective.editableTarget || ''"
                :disabled="r.suppressed"
                @change="setClientTarget(r, ($event.target as HTMLSelectElement).value)"
              >
                <option value="" disabled>{{ t('clients.directNoTunnel') }}</option>
                <option v-for="choice in connectionChoices(r.effective.editableTarget)" :key="choice.value" :value="choice.value">{{ choice.label }}</option>
              </select>
              <span v-else class="conn-text">
                {{ r.effective.mode === 'full' && r.effective.target ? targetLabel(r.effective.target) : r.effective.mode === 'split' ? t('clients.byRuleGroups') : t('clients.directNoTunnel') }}
              </span>
            </span>
            <span class="row-field">
              <small class="m-label muted">{{ t('clients.routingMode') }}</small>
              <select
                class="route-select"
                :aria-label="t('clients.routingModeFor', { name: rowName(r) })"
                :value="clientRoute(r)"
                :disabled="r.suppressed"
                @change="setClientRouting(r, ($event.target as HTMLSelectElement).value as RoutingMode)"
              >
                <option value="split">{{ t('mode.split') }}</option>
                <option value="full" :disabled="!canChooseFull(r.policy.editableTarget)">{{ t('mode.full') }}</option>
              </select>
            </span>
            <div class="c part">
              <NSwitch
                size="medium"
                :aria-label="t('clients.clientParticipation', { name: rowName(r) })"
                :value="r.effective.mode !== 'off'"
                :disabled="clientParticipationDisabled(r)"
                :aria-disabled="clientParticipationDisabled(r)"
                @update:value="(v: boolean) => setParticipation(r, v)"
              />
              <small :class="r.effective.mode !== 'off' ? 'ok' : 'muted'">{{ r.effective.mode !== 'off' ? t('clients.participates') : t('mode.off') }}</small>
            </div>
            <span class="r">
              <NButton v-if="r.client" size="tiny" quaternary type="error" :aria-label="t('clients.removeAria')" @click="removeClient(r)">
                <template #icon><Trash2 :size="14" /></template>
              </NButton>
            </span>
          </div>
          <div v-if="!sec.rows.length" class="trow empty muted">
            {{ t('clients.noDevices') }}
          </div>
        </div>
      </template>
    </div>
    <p class="hint">{{ t('clients.hint') }}</p>
  </div>
</template>

<style scoped>
.device-identity { display:flex; flex-direction:column; min-width:0; gap:3px; }
.device-identity small { overflow-wrap:anywhere; }
.conflict-note { color: var(--warn); }
.title-icon {
  color: #60a5fa;
}
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}
.client-search {
  flex: 1 1 280px;
}
.discovery-help {
  margin-bottom: 12px;
  font-size: 12px;
  color: var(--muted);
}
.discovery-help summary {
  width: fit-content;
  cursor: pointer;
}
.discovery-help p {
  margin: 6px 0 0;
  max-width: 76ch;
}
.table {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 10px;
  overflow: hidden;
  font-size: 13px;
}
.thead,
.trow {
  display: grid;
  grid-template-columns: minmax(0, 2.3fr) minmax(0, 1.1fr) minmax(0, 1.35fr) minmax(0, 1.5fr) minmax(0, 1.35fr) minmax(0, 1.1fr) 56px;
  gap: 12px;
  align-items: center;
  padding: 8px 14px;
}
.thead {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--muted);
  border-bottom: 1px solid var(--line);
}
.trow {
  border-bottom: 1px solid var(--line);
}
.trow:hover {
  background: rgba(148, 163, 184, 0.05);
}
.section {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 8px 14px;
  background: color-mix(in srgb, var(--muted) 8%, var(--card));
  border-bottom: 1px solid var(--line);
}
.toggle {
  background: none;
  border: 0;
  color: var(--muted);
  cursor: pointer;
  display: grid;
  place-items: center;
  min-width: 32px;
  min-height: 32px;
}
.net-icon {
  color: #60a5fa;
}
.net-name {
  max-width: 200px;
}
.net-cidr {
  max-width: 150px;
}
.net-field {
  display: grid;
  min-width: 122px;
  max-width: 220px;
  gap: 3px;
}
.group-count {
  font-variant-numeric: tabular-nums;
}
.reset-routing {
  align-self: flex-start;
}
.route-select {
  width: 100%;
  min-width: 0;
  min-height: 32px;
  appearance: none;
  padding: 4px 24px 4px 6px;
  border: 1px solid var(--line);
  border-radius: 4px;
  background:
    linear-gradient(45deg, transparent 50%, currentColor 51%) right 11px center / 4px 4px no-repeat,
    linear-gradient(135deg, currentColor 50%, transparent 51%) right 7px center / 4px 4px no-repeat,
    var(--card);
  color: inherit;
  font: inherit;
}
.route-select:disabled {
  opacity: 0.7;
}
@media (forced-colors: active) {
  .route-select { appearance: auto; }
}
.route-select:focus-visible,
.discovery-help summary:focus-visible,
.toggle:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: -2px;
}
.row-field {
  min-width: 0;
  overflow-wrap: anywhere;
}
.spacer {
  flex: 1;
}
.name {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex: none;
}
.dot.on {
  background: var(--ok);
}
.dot.off {
  background: var(--muted);
  opacity: 0.5;
}
.chip {
  border: 1px solid var(--line);
  border-radius: 4px;
  padding: 2px 6px;
}
.trow .chip {
  overflow-wrap: anywhere;
}
.conn-text {
  font-size: 12px;
}
.c {
  text-align: center;
}
.r {
  text-align: right;
}
.part {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
}
.net-part {
  white-space: nowrap;
}
.ok {
  color: var(--ok);
}
.empty {
  display: block;
  font-size: 12px;
}
.hint {
  font-size: 12px;
  color: var(--muted);
  margin-top: 12px;
}
.m-label {
  display: none;
}
/* Narrow screens show device rows as labeled, two-column cards. */
@media (max-width: 1000px) {
  .thead {
    display: none;
  }
  .trow {
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    padding: 10px 12px;
    border-bottom: 1px solid var(--line);
  }
  .c,
  .part {
    text-align: left;
    justify-content: flex-start;
  }
  .name {
    grid-column: 1 / -1;
  }
  .row-field {
    display: grid;
    gap: 4px;
  }
  .m-label {
    display: block;
  }
  .net-name {
    max-width: none;
    flex: 1 1 140px;
  }
  .net-cidr {
    max-width: none;
    flex: 1 1 130px;
  }
  .section .spacer {
    display: none;
  }
  .net-field {
    flex: 1 1 120px;
  }
  .reset-routing,
  .route-select,
  .toggle {
    min-height: 44px;
  }
  .toggle,
  .part :deep([role='switch']) {
    min-width: 44px;
  }
  .part :deep([role='switch']) {
    min-height: 44px;
    display: inline-flex;
    align-items: center;
  }
}
</style>
