import { computed, reactive, ref, toRaw } from 'vue'
import { api } from './api'
import { ApiError } from './apiError'
import { dnsUpstreamsIncomplete } from './dnsSettings'
import { t } from './i18n'
import type { Client, Config, Device, Status } from './types'

// All screens edit this shared draft; Apply sends it in one daemon reload.
const state = reactive({
  config: null as Config | null,
  saved: '',
  status: null as Status | null,
  statusError: '',
  devices: [] as Device[],
  applying: false,
  error: '',
})
let statusRequest = 0
let statusSettled = 0
let devicesRequest = 0
let pendingApply: Promise<void> | undefined
let draftSession = 0

// A client row created only by the routing editor for a discovered MAC is
// removable until it is saved or edited as a device. This provenance never
// enters the configuration payload.
const editorOnlyClients = new WeakSet<Client>()

export function markEditorOnlyClient(client: Client) {
  editorOnlyClients.add(toRaw(client))
}

export function markConfiguredClient(client: Client) {
  editorOnlyClients.delete(toRaw(client))
}

export function isEditorOnlyClient(client: Client) {
  return editorOnlyClients.has(toRaw(client))
}

function sameIngress(a: Config['lan'], b: Config['lan']) {
  // WAN is excluded from eligible ingress, so changing it can change the
  // active interface set even when the configured LAN names stay the same.
  if (a.interface !== b.interface || a.wan !== b.wan) return false
  const left = new Set(a.additional_interfaces ?? [])
  const right = new Set(b.additional_interfaces ?? [])
  return left.size === right.size && [...left].every(name => right.has(name))
}

const invalidDNSUpstreams = computed(() => state.config !== null && dnsUpstreamsIncomplete(
  state.config.dns.upstreams,
  state.saved ? (JSON.parse(state.saved) as Config).dns.upstreams : [],
))

export const authed = ref<boolean | null>(null)

// Records whether the current session entered from a trusted network.
export const session = reactive({ trusted: false, network: '', ip: '' })

// Fill optional collections in place so draft editors can mutate them safely.
// Null is inherit, same as omission. Do not invent an empty system object: that
// would make an untouched older config differ from the saved baseline.
export function normalize(c: Config): Config {
  c.connections ??= []
  c.subscriptions ??= []
  c.groups ??= []
  c.networks ??= []
  c.clients ??= []
  c.dns.upstreams ??= []
  if (c.lan.additional_interfaces?.length === 0) delete c.lan.additional_interfaces
  for (const g of c.groups) g.entries ??= []
  for (const preset of c.local_presets ?? []) preset.entries ??= []
  c.filters ??= { sources:[],exceptions:[] }
 c.filters.sources ??= []
 c.filters.exceptions ??= []
 c.geoip ??= { databases: [] }
 c.geoip.databases ??= []
  if (c.system == null || c.system.memory_limit_mib == null) {
    if (c.system) delete c.system.memory_limit_mib
    if (!c.system || Object.keys(c.system).length === 0) delete c.system
  }
  return c
}

// Owns the editable draft, last saved snapshot, and daemon status.
export const store = {
  state,
  dirty: computed(() => state.config !== null && JSON.stringify(state.config) !== state.saved),
  applied: computed(() => (state.saved ? (JSON.parse(state.saved) as Config) : null)),
  invalidDNSUpstreams,

  // Replace only the draft; the saved snapshot remains the dirty-state baseline.
  setDraft(c:Config){state.config=normalize(c);state.error=''},

  // Explicit logout discards the draft and invalidates pending configuration replies.
  resetDraft() {
    draftSession++
    state.config = null
    state.saved = ''
    state.error = ''
  },

  async load() {
    const sessionAtLoad = draftSession
    const cfg = normalize(await api.config())
    if (sessionAtLoad !== draftSession) return
    // A session renewal can follow a successful Apply with newer edits in memory.
    if (!this.dirty.value) state.config = cfg
    state.saved = JSON.stringify(cfg)
    state.error = ''
    authed.value = true
    void this.refreshStatus().catch(() => {}) // refreshStatus exposes the warning.
    void this.refreshDevices().catch(() => {})
  },

  async loadSession(open = false) {
    const sessionAtLoad = draftSession
    const s = await api.session(open)
    if (sessionAtLoad !== draftSession) return s
    session.trusted = s.trusted
    session.network = s.network ?? ''
    session.ip = s.ip
    return s
  },

  async refreshStatus() {
    const request = ++statusRequest
    try {
      const status = await api.status()
      if (request < statusSettled) return
      statusSettled = request
      state.status = status
      state.statusError = ''
    } catch (e) {
      if (request > statusSettled) {
        statusSettled = request
        state.statusError = e instanceof Error ? e.message : String(e)
      }
      throw e
    }
  },

  async refreshDevices() {
    const request = ++devicesRequest
    const devices = await api.devices()
    // A response that started earlier must not overwrite a newer snapshot.
    if (request !== devicesRequest) return
    state.devices = devices
  },

  // Pull a committed configuration change (for example a background feed
  // materialization) into the panel. A clean draft adopts the new state; a
  // dirty draft keeps its edits and its original base revision, so a later
  // save is still rejected as stale rather than rolling the change back.
  async syncConfig() {
    const cfg = normalize(await api.config())
    const savedRev = state.saved ? (JSON.parse(state.saved) as Config).revision : undefined
    if (cfg.revision === savedRev) return
    const wasDirty = this.dirty.value
    state.saved = JSON.stringify(cfg)
    if (!wasDirty) state.config = cfg
  },

  // Advance the saved baseline on success, without overwriting edits made after send.
  apply(): Promise<void> {
    if (pendingApply) return pendingApply
    if (!state.config || state.applying) return Promise.resolve()
    if (invalidDNSUpstreams.value) return Promise.reject(new Error(t('settings.dnsUpstreamsRequired')))
    const sent = JSON.stringify(state.config)
    const sentClients = state.config.clients ? [...state.config.clients] : []
    // Compare ingress with the pre-Apply baseline, not with newer draft edits.
    const previousLAN = state.saved ? (JSON.parse(state.saved) as Config).lan : undefined
    const sessionAtApply = draftSession
    state.applying = true
    state.error = ''
    // Send the same snapshot we use to check for edits when the response arrives.
    pendingApply = api.saveConfig(JSON.parse(sent) as Config).then((result) => {
      if (sessionAtApply !== draftSession) return
      const cfg = normalize(result)
      const unchanged = JSON.stringify(state.config) === sent
      state.saved = JSON.stringify(cfg)
      if (unchanged) {
        state.config = cfg
      } else if (state.config) {
        // Edits made after send are the operator's own on top of the snapshot
        // we just saved: rebase their revision so the next Apply is not stale.
        // A background rotation seen by polling keeps the draft's old revision
        // and is rejected with 409 instead of restoring old credentials.
        state.config.revision = cfg.revision
      }
      // Rows included in this successful save are configured devices now.
      for (const client of sentClients) markConfiguredClient(client)
      if (!previousLAN || !sameIngress(previousLAN, cfg.lan)) {
        void this.refreshDevices().catch(() => {}) // A failed refresh is not a failed save.
      }
      void this.refreshStatus().catch(() => {}) // A failed refresh is not a failed save.
    }).catch((e) => {
      if (sessionAtApply === draftSession) {
        state.error = e instanceof ApiError && e.status === 409 ? t('settings.staleConfig') : (e as Error).message
      }
      throw e
    }).finally(() => {
      pendingApply = undefined
      state.applying = false
    })
    return pendingApply
  },

  // Restore a fresh copy of the last saved configuration.
  discard() {
    if (state.saved) state.config = JSON.parse(state.saved)
    state.error = ''
  },
}

// Route choices include configured connections, subscriptions, and built-in actions.
export const targets = computed(() => {
  const conns = (state.config?.connections ?? []).filter((c) => !c.subscription).map((c) => ({ label: c.name || c.id, value: c.id }))
  const subs = (state.config?.subscriptions ?? []).map((s) => ({ label: s.name || s.id, value: s.id }))
  return [...conns, ...subs, { label: t('target.direct'), value: 'direct' }, { label: t('target.block'), value: 'block' }]
})

// Resolve built-in and configured targets, preserving unknown IDs for display.
export function targetLabel(id: string | undefined): string {
  if (!id) return '—'
  if (id === 'direct') return t('target.direct')
  if (id === 'block') return t('target.block')
  const c = state.config?.connections?.find((x) => x.id === id)
  if (c) return c.name || c.id
  const s = state.config?.subscriptions?.find((x) => x.id === id)
  return s ? s.name || s.id : id
}

function connectionChoice(id: string, name: string, disabled: boolean) {
  return { value: id, label: disabled ? t('groups.disabledChoice', { name }) : name }
}

// New choices exclude disabled profiles and subscription members, which are
// managed on the Subscriptions screen. The current reference stays visible.
export function selectableConnections(current?: string | null) {
  return (state.config?.connections ?? [])
    .filter((connection) => !connection.subscription || connection.id === current)
    .filter((connection) => !connection.disabled || connection.id === current)
    .map((connection) => connectionChoice(connection.id, connection.name || connection.id, !!connection.disabled))
}

// Subscription choices for routing targets; disabled feeds stay visible when referenced.
export function selectableSubscriptions(current?: string | null) {
  return (state.config?.subscriptions ?? [])
    .filter((sub) => !sub.disabled || sub.id === current)
    .map((sub) => connectionChoice(sub.id, sub.name || sub.id, !!sub.disabled))
}

export function selectableTargets(current?: string | null) {
  return [
    ...selectableConnections(current),
    ...selectableSubscriptions(current),
    { label: t('target.direct'), value: 'direct' },
    { label: t('target.block'), value: 'block' },
  ]
}

export const modeOptions = computed(() => [
  { label: t('mode.split'), value: 'split' },
  { label: t('mode.full'), value: 'full' },
  { label: t('mode.off'), value: 'off' },
])
