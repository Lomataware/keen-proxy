<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  NAlert, NButton, NCard, NCheckbox, NForm, NFormItem, NInput, NInputGroup, NInputNumber, NModal,
  NRadioButton, NRadioGroup, NSwitch, NTag, useDialog, useMessage,
} from 'naive-ui'
import { api } from '../api'
import { ApiError } from '../apiError'
import { store } from '../store'
import { protocolOf, serverOf } from '../conn'
import { bytes, ago } from '../format'
import { healthState } from '../health'
import type { Connection, Subscription, SubscriptionMode, SubscriptionPreview } from '../types'

const { t } = useI18n()
const message = useMessage()
const dialog = useDialog()
const cfg = computed(() => store.state.config!)
const subs = computed(() => cfg.value.subscriptions!)
const status = computed(() => store.state.status)
const busy = ref<Record<string, boolean>>({})

const showForm = ref(false)
const isNew = ref(false)
let editRevision: string | undefined
const form = ref({ id: '', name: '', url: '', mode: 'auto' as SubscriptionMode, selected: undefined as string | undefined, auto_update: true, minutes: 10 })
const preview = ref<SubscriptionPreview | null>(null)
const previewBusy = ref(false)
const previewError = ref('')

function newId(): string {
  return 'sub-' + Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('')
}
function validURL(raw: string): boolean {
  try {
    const u = new URL(raw)
    return u.protocol === 'http:' || u.protocol === 'https:'
  } catch {
    return false
  }
}
function openAdd() {
  isNew.value = true
  form.value = { id: newId(), name: '', url: '', mode: 'auto', selected: undefined, auto_update: true, minutes: 10 }
  preview.value = null
  previewError.value = ''
  showForm.value = true
}
function openEdit(s: Subscription) {
  isNew.value = false
  editRevision = cfg.value.revision
  form.value = { id: s.id, name: s.name, url: s.url, mode: s.mode, selected: s.selected, auto_update: s.auto_update, minutes: Math.max(1, Math.round((s.refresh_interval || 600) / 60)) }
  preview.value = null
  previewError.value = ''
  showForm.value = true
}
// The dialog reuses the card's mode transition: switching to manual picks an
// enabled server, switching to auto clears the selection, so Apply is never
// rejected for a mode change alone.
function setFormMode(mode: SubscriptionMode) {
  form.value.mode = mode
  const s = subs.value.find((x) => x.id === form.value.id)
  const list = s ? members(s) : []
  if (mode === 'manual') {
    if (!form.value.selected || !list.some((c) => c.id === form.value.selected && !c.disabled)) {
      form.value.selected = list.find((c) => !c.disabled)?.id
    }
  } else {
    form.value.selected = undefined
  }
}
async function runPreview() {
  if (!validURL(form.value.url)) {
    previewError.value = t('subs.urlInvalid')
    return
  }
  previewBusy.value = true
  previewError.value = ''
  preview.value = null
  try {
    preview.value = await api.subscriptionPreview(form.value.url)
  } catch (e) {
    previewError.value = (e as Error).message
  } finally {
    previewBusy.value = false
  }
}
function saveForm() {
  const f = form.value
  if (!isNew.value && (editRevision !== cfg.value.revision || !subs.value.some(s => s.id === f.id))) {
    message.error(t('subs.staleEdit'))
    showForm.value = false
    return
  }
  if (!validURL(f.url)) {
    message.error(t('subs.urlInvalid'))
    return
  }
  if (f.auto_update && f.minutes < 1) {
    message.error(t('subs.minutesInvalid'))
    return
  }
  let name = f.name.trim()
  if (!name) name = new URL(f.url).hostname
  const existing = subs.value.find((s) => s.id === f.id)
  const patch = {
    name, url: f.url.trim(), mode: f.mode,
    selected: f.mode === 'manual' ? f.selected : undefined,
    selection_required: f.mode === 'manual' && !f.selected && existing
      ? (existing.selection_required || members(existing).length > 0 || undefined)
      : undefined,
    auto_update: f.auto_update,
    refresh_interval: f.auto_update ? Math.round(f.minutes * 60) : undefined,
  }
  if (isNew.value) {
    subs.value.push({ id: f.id, ...patch })
  } else {
    if (existing) Object.assign(existing, patch)
  }
  showForm.value = false
  message.success(t('subs.saved'))
}

function members(s: Subscription): Connection[] {
  return (cfg.value.connections ?? []).filter((c) => c.subscription === s.id)
}
function info(s: Subscription) {
  return status.value?.subscriptions?.[s.id]
}
function refs(s: Subscription): number {
  const c = cfg.value
  return (c.groups ?? []).filter((g) => g.target === s.id).length
    + (c.networks ?? []).filter((n) => n.target === s.id).length
    + (c.clients ?? []).filter((cl) => cl.target === s.id).length
    + (c.dns.connection === s.id ? 1 : 0)
}
function remove(s: Subscription) {
  const n = refs(s)
  if (n > 0) {
    message.error(t('subs.inUse', { n }))
    return
  }
  dialog.warning({
    title: t('subs.delete'),
    content: t('subs.deleteConfirm', { name: s.name || s.id, n: members(s).length }),
    positiveText: t('subs.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => {
      cfg.value.connections = (cfg.value.connections ?? []).filter((c) => c.subscription !== s.id)
      cfg.value.subscriptions = subs.value.filter((x) => x.id !== s.id)
    },
  })
}
function setMode(s: Subscription, mode: SubscriptionMode) {
  if (s.mode === mode) return
  s.mode = mode
  if (mode === 'manual') {
    if (!s.selected || !members(s).some((c) => c.id === s.selected && !c.disabled)) {
      s.selected = members(s).find((c) => !c.disabled)?.id
    }
    if (!s.selected && members(s).length > 0) s.selection_required = true
  } else {
    delete s.selected
    delete s.selection_required
  }
}
function selectMember(s: Subscription, id: string) {
  s.selected = id
  delete s.selection_required
}
async function refresh(s: Subscription) {
  busy.value[s.id] = true
  try {
    await api.subscriptionRefresh(s.id)
    await store.load()
    await store.refreshStatus().catch(() => {})
    if (info(s)?.pending) message.info(t('subs.pending'))
    else message.success(t('subs.refreshed'))
  } catch (e) {
    message.error((e as Error).message)
  } finally {
    busy.value[s.id] = false
  }
}
// Bind the confirmation to both snapshots shown when opening the dialog.
// Apply the staged list without re-downloading from the provider.
function canApplyNow(s: Subscription, configRevision = cfg.value?.revision, pendingRevision = info(s)?.pending_revision) {
  return !!configRevision && !!pendingRevision && !busy.value[s.id] && !store.state.applying && !store.dirty.value &&
    configRevision === cfg.value?.revision && configRevision === status.value?.config_revision &&
    pendingRevision === info(s)?.pending_revision
}
function confirmApplyNow(s: Subscription) {
  const configRevision = cfg.value?.revision
  const pendingRevision = info(s)?.pending_revision
  if (!configRevision || !pendingRevision || !canApplyNow(s, configRevision, pendingRevision)) return
  dialog.warning({
    title: t('subs.applyNow'),
    content: t('subs.confirmApply'),
    positiveText: t('subs.applyNow'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => applyNow(s, configRevision, pendingRevision),
  })
}
async function applyNow(s: Subscription, configRevision: string, pendingRevision: string) {
  if (!canApplyNow(s, configRevision, pendingRevision)) {
    message.error(t('subs.staleRevision'))
    await store.refreshStatus().catch(() => {})
    return
  }
  busy.value[s.id] = true
  try {
    await api.subscriptionApply(s.id, configRevision, pendingRevision)
    await store.load()
    await store.refreshStatus().catch(() => {})
    message.success(t('subs.refreshed'))
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      message.error(t('subs.staleRevision'))
      await store.refreshStatus().catch(() => {})
    } else {
      message.error((e as Error).message)
    }
  } finally {
    busy.value[s.id] = false
  }
}
// A lost or disabled manual selection blocks traffic until another server is chosen.
function manualBlocked(s: Subscription): boolean {
  if (s.disabled || s.mode !== 'manual') return false
  if (s.selection_required) return true
  const list = members(s)
  return s.selected ? !list.some((c) => c.id === s.selected && !c.disabled) : list.length > 0
}
function checkedText(iso?: string): string {
  if (!iso || iso.startsWith('0001')) return ''
  const ms = Date.parse(iso)
  return Number.isFinite(ms) ? ago(ms) : ''
}
function clockText(iso?: string): string {
  if (!iso || iso.startsWith('0001')) return ''
  const ms = Date.parse(iso)
  return Number.isFinite(ms) ? new Date(ms).toLocaleTimeString() : ''
}
function serverHealth(id: string) {
  return status.value?.health?.[id]
}
function pingText(id: string): string {
  const h = serverHealth(id)
  const state = healthState(h)
  if (state === 'up') return `${h!.latency_ms} ms`
  if (state === 'down') return t('subs.down')
  return '—'
}
function userinfoText(s: Subscription): string {
  const u = info(s)?.userinfo
  if (!u) return ''
  const used = (u.upload ?? 0) + (u.download ?? 0)
  const parts: string[] = []
  if (u.total && u.total > 0) parts.push(t('subs.traffic', { used: bytes(used), total: bytes(u.total) }))
  if (u.expire && u.expire > 0) parts.push(t('subs.expires', { date: new Date(u.expire * 1000).toLocaleDateString() }))
  return parts.join(' · ')
}
</script>

<template>
  <div class="page-head">
    <div>
      <h1>{{ t('nav.subscriptions') }}</h1>
      <p>{{ t('subs.intro') }}</p>
    </div>
    <NButton type="primary" @click="openAdd">{{ t('subs.add') }}</NButton>
  </div>
  <NAlert type="info">{{ t('subs.applyHint') }}</NAlert>
  <p v-if="!subs.length" class="muted" style="margin-top: 12px">{{ t('subs.empty') }}</p>

  <NCard v-for="s in subs" :key="s.id" size="small" style="margin-top: 12px">
    <template #header>
      <div class="head">
        <b>{{ s.name || s.id }}</b>
        <NTag v-if="s.disabled" size="small" type="warning">{{ t('conn.disabled') }}</NTag>
      </div>
    </template>
    <template #header-extra>
      <div class="actions">
        <NSwitch size="small" :value="!s.disabled" @update:value="(v: boolean) => (s.disabled = !v)" />
        <NButton size="small" :loading="busy[s.id]" :disabled="store.dirty.value" @click="refresh(s)">{{ t('subs.refresh') }}</NButton>
        <NButton size="small" @click="openEdit(s)">{{ t('subs.edit') }}</NButton>
        <NButton size="small" type="error" ghost @click="remove(s)">{{ t('subs.delete') }}</NButton>
      </div>
    </template>

    <div class="muted url">{{ s.url }}</div>
    <div class="controls">
      <NRadioGroup size="small" :value="s.mode" @update:value="(v: SubscriptionMode) => setMode(s, v)">
        <NRadioButton value="auto">{{ t('subs.auto') }}</NRadioButton>
        <NRadioButton value="manual">{{ t('subs.manual') }}</NRadioButton>
      </NRadioGroup>
      <NTag v-if="manualBlocked(s)" size="small" type="warning">{{ t('subs.manualBlocked') }}</NTag>
      <NCheckbox :checked="s.auto_update" @update:checked="(v: boolean) => (s.auto_update = v)">{{ t('subs.autoUpdate') }}</NCheckbox>
      <span v-if="info(s) && checkedText(info(s)!.last_check)" class="muted">{{ t('subs.lastCheck', { time: checkedText(info(s)!.last_check) }) }}</span>
      <span v-if="info(s)?.next_check && clockText(info(s)!.next_check)" class="muted">{{ t('subs.nextCheck', { time: clockText(info(s)!.next_check) }) }}</span>
      <span v-if="userinfoText(s)" class="muted">{{ userinfoText(s) }}</span>
    </div>

    <NAlert v-if="info(s)?.error" type="error" style="margin-top: 8px">{{ info(s)!.error }}</NAlert>
    <NAlert v-if="info(s)?.pending" type="warning" style="margin-top: 8px">
      <div class="pending">
        <span>{{ t('subs.pending') }}</span>
        <NButton size="small" type="warning" :loading="busy[s.id]" :disabled="!canApplyNow(s)" @click="confirmApplyNow(s)">{{ t('subs.applyNow') }}</NButton>
      </div>
    </NAlert>

    <div class="servers">
      <div class="servers-head">{{ t('subs.servers') }}</div>
      <p v-if="!members(s).length" class="muted">{{ t('subs.noServers') }}</p>
      <div v-else class="table-wrap">
        <table>
          <thead>
            <tr>
              <th></th>
              <th>{{ t('subs.name') }}</th>
              <th>{{ t('journal.protocol') }}</th>
              <th>{{ t('conn.server') }}</th>
              <th>{{ t('subs.ping') }}</th>
              <th>{{ t('subs.use') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in members(s)" :key="c.id" :class="{ off: c.disabled }">
              <td>
                <input
                  v-if="s.mode === 'manual'"
                  type="radio"
                  :name="'sub-' + s.id"
                  :checked="s.selected === c.id"
                  :disabled="c.disabled"
                  @change="selectMember(s, c.id)"
                />
                <NTag v-else-if="info(s)?.active === c.id" size="small" type="success">{{ t('subs.active') }}</NTag>
              </td>
              <td>{{ c.name || c.id }}</td>
              <td>{{ protocolOf(c) }}</td>
              <td class="mono">{{ serverOf(c).host }}<span v-if="serverOf(c).port" class="muted">:{{ serverOf(c).port }}</span></td>
              <td>
                <span :class="{ ok: healthState(serverHealth(c.id)) === 'up', bad: healthState(serverHealth(c.id)) === 'down' }">{{ pingText(c.id) }}</span>
              </td>
              <td>
                <NSwitch size="small" :value="!c.disabled" @update:value="(v: boolean) => (c.disabled = !v || undefined)" />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </NCard>

  <NModal v-model:show="showForm" preset="card" :title="isNew ? t('subs.add') : t('subs.edit')" style="max-width: 560px; width: calc(100vw - 32px)">
    <NForm label-placement="top" :show-feedback="false">
      <NFormItem :label="t('subs.name')">
        <NInput v-model:value="form.name" placeholder="My VPN" />
      </NFormItem>
      <NFormItem :label="t('subs.url')">
        <NInputGroup>
          <NInput v-model:value="form.url" placeholder="https://provider.example/sub/…" />
          <NButton :loading="previewBusy" @click="runPreview">{{ t('subs.preview') }}</NButton>
        </NInputGroup>
      </NFormItem>
      <NAlert v-if="previewError" type="error" style="margin-bottom: 12px">{{ previewError }}</NAlert>
      <div v-if="preview" class="preview-box">
        <b>{{ t('subs.previewCount', { n: preview.servers.length }) }}</b>
        <ul class="preview-list muted">
          <li v-for="(p, i) in preview.servers.slice(0, 12)" :key="i">{{ p.name || p.server }} · {{ p.protocol }}</li>
          <li v-if="preview.servers.length > 12">…</li>
        </ul>
      </div>
      <NFormItem :label="t('subs.mode')">
        <div>
          <NRadioGroup :value="form.mode" @update:value="(v: SubscriptionMode) => setFormMode(v)">
            <NRadioButton value="auto">{{ t('subs.auto') }}</NRadioButton>
            <NRadioButton value="manual">{{ t('subs.manual') }}</NRadioButton>
          </NRadioGroup>
          <p class="muted hint">{{ t('subs.modeHint') }}</p>
        </div>
      </NFormItem>
      <NFormItem :label="t('subs.autoUpdate')">
        <div class="row">
          <NCheckbox v-model:checked="form.auto_update" />
          <NInputNumber v-model:value="form.minutes" :min="1" :max="1440" :disabled="!form.auto_update" size="small" style="width: 110px" />
          <span class="muted">{{ t('subs.minutes') }}</span>
        </div>
      </NFormItem>
      <p class="muted hint">{{ t('subs.dialogHint') }}</p>
    </NForm>
    <template #footer>
      <div class="row end">
        <NButton @click="showForm = false">{{ t('common.cancel') }}</NButton>
        <NButton type="primary" @click="saveForm">{{ t('common.save') }}</NButton>
      </div>
    </template>
  </NModal>
</template>

<style scoped>
.head { display: flex; gap: 8px; align-items: center; }
.actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.url { overflow-wrap: anywhere; font-size: 12px; margin-bottom: 8px; }
.controls { display: flex; gap: 14px; align-items: center; flex-wrap: wrap; margin: 8px 0; }
.pending { display: flex; gap: 12px; align-items: center; justify-content: space-between; flex-wrap: wrap; }
.servers { margin-top: 10px; }
.servers-head { font-weight: 600; margin-bottom: 6px; }
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid var(--line); white-space: nowrap; }
th { color: var(--muted); font-weight: 500; font-size: 12px; }
tr.off td { opacity: 0.55; }
.mono { font-family: var(--mono, monospace); }
.ok { color: var(--ok, #2e7d32); }
.bad { color: var(--bad, #c62828); }
.form { display: flex; flex-direction: column; gap: 12px; }
.form label { display: flex; flex-direction: column; gap: 6px; font-size: 13px; }
.row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.row.end { justify-content: flex-end; }
.hint { font-size: 12px; margin: 6px 0 0; }
.preview-box { margin-bottom: 12px; font-size: 13px; }
.preview-list { margin: 4px 0 0; padding-left: 18px; max-height: 140px; overflow-y: auto; font-size: 12px; }
p { margin: 6px 0; }
</style>