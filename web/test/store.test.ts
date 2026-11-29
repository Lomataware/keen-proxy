import assert from 'node:assert/strict'
import { register } from 'node:module'
import { beforeEach, test } from 'node:test'
import 'naive-ui'
import { api, setUnauthorizedHandler } from '../src/api.ts'
import { resetClientOverride } from '../src/clientRouting.ts'
import type { Client, Config, Device, Network, Session, Status } from '../src/types.ts'

register('./local-ts-resolver.mjs', import.meta.url)
// The store's startup imports need both the resolver and the document in place.
Object.defineProperty(globalThis, 'document', { configurable: true, value: { documentElement: {} } })
const { authed, store, isEditorOnlyClient, markEditorOnlyClient } = await import('../src/store.ts').finally(() => {
  Reflect.deleteProperty(globalThis, 'document')
})

function config(): Config {
  return {
    api: { listen: ':8080', token_file: 'panel.token' },
    lan: { interface: 'br0', wan: 'eth0' },
    dns: { listen: ':5353', upstreams: ['tls://dns.example'], fallback: '' },
    intercept: { mode: 'redirect', tcp_port: 12345, udp_port: 12346, fwmark: 1, route_table: 100 },
    geoip: { databases: [] },
    filters: { sources: [], exceptions: [] },
    connections: [], subscriptions: [], groups: [], networks: [], clients: [],
  }
}

function status(started: string): Status {
  return {
    started, mode: 'redirect', dns: ':5353', firewall: true, restored: 0,
    sources: 0, connections: 0, groups: 0, entries: 0, clients: 0, online_devices: 0,
    geoip: { loaded: false }, conn_countries: null,
  }
}

beforeEach(() => {
  store.resetDraft()
  store.setDraft(config())
  store.state.saved = JSON.stringify(store.state.config)
  store.state.status = null
  store.state.statusError = ''
  store.state.devices = []
})

test('the shared draft treats empty and omitted additional ingress interfaces alike', () => {
  const draft = config()
  draft.lan.additional_interfaces = []
  store.setDraft(draft)
  assert.equal(store.dirty.value, false)
  assert.equal(Object.hasOwn(store.state.config!.lan, 'additional_interfaces'), false)

  const withAdditional = config()
  withAdditional.lan.additional_interfaces = ['br-guest', 'wg0']
  store.setDraft(withAdditional)
  assert.equal(store.dirty.value, true)
  assert.deepEqual(store.state.config!.lan.additional_interfaces, ['br-guest', 'wg0'])
  store.discard()
  assert.equal(store.dirty.value, false)
})

test('Apply sends one snapshot and preserves edits made before the canonical reply', async (t) => {
  const reply = Promise.withResolvers<Response>()
  const put = t.mock.method(globalThis, 'fetch', (_url: RequestInfo | URL, _init?: RequestInit) => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-27T09:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  const draft = store.state.config!
  draft.lan.interface = 'br1'
  const sent = JSON.stringify(draft)
  const apply = store.apply()
  draft.dns.upstreams.push('tls://second.example')

  assert.strictEqual(store.apply(), apply)
  assert.equal(put.mock.callCount(), 1)
  const [path, init] = put.mock.calls[0].arguments
  assert.equal(path, '/api/config')
  assert.equal(init?.method, 'PUT')
  assert.equal(init?.body, sent)

  const canonical = config()
  canonical.lan.interface = 'br-canonical'
  reply.resolve(Response.json(canonical))
  await apply

  assert.deepEqual(store.applied.value, canonical)
  assert.strictEqual(store.state.config, draft)
  assert.equal(draft.lan.interface, 'br-canonical')
  assert.deepEqual(draft.dns.upstreams, ['tls://dns.example', 'tls://second.example'])
  assert.equal(store.dirty.value, true)
  assert.equal(store.state.applying, false)
  store.discard()
  assert.deepEqual(store.state.config, canonical)
  assert.equal(store.dirty.value, false)
})

test('a status failure after PUT keeps the canonical save and the last status', async (t) => {
  const last = status('2026-11-27T08:00:00Z')
  const fresh = status('2026-11-27T10:00:00Z')
  const olderReply = Promise.withResolvers<Status>()
  const postSaveReply = Promise.withResolvers<Status>()
  const statuses = [Promise.resolve(last), olderReply.promise, postSaveReply.promise, Promise.resolve(fresh)]
  const readStatus = t.mock.method(api, 'status', () => statuses.shift()!)
  await store.refreshStatus()
  const olderPoll = store.refreshStatus()

  store.state.config!.lan.interface = 'br1'
  const canonical = config()
  canonical.lan.interface = 'br-canonical'
  t.mock.method(globalThis, 'fetch', async () => Response.json(canonical))
  t.mock.method(api, 'devices', async () => [])
  await store.apply()
  assert.equal(readStatus.mock.callCount(), 3)
  assert.equal(store.state.applying, false)

  postSaveReply.reject(new Error('status temporarily unavailable'))
  olderReply.resolve(status('2026-11-27T08:30:00Z'))
  await olderPoll

  assert.deepEqual(store.state.config, canonical)
  assert.deepEqual(store.applied.value, canonical)
  assert.equal(store.dirty.value, false)
  assert.equal(store.state.error, '')
  assert.deepEqual(store.state.status, last)
  assert.equal(store.state.statusError, 'status temporarily unavailable')
  await store.refreshStatus()
  assert.deepEqual(store.state.status, fresh)
  assert.equal(store.state.statusError, '')
})

test('renewing an expired session after Apply preserves subsequent draft edits', async (t) => {
  const reply = Promise.withResolvers<Response>()
  const unauthorized = Promise.withResolvers<void>()
  let signedIn = false
  setUnauthorizedHandler(() => {
    authed.value = false
    unauthorized.resolve()
  })
  t.after(() => setUnauthorizedHandler(() => {}))
  const canonical = config()
  canonical.lan.interface = 'br1'
  t.mock.method(api, 'devices', async () => [])
  t.mock.method(api, 'session', async () => ({ trusted: false, ip: '192.0.2.1' }) as Session)
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    if (url === '/api/config' && init?.method === 'PUT') return reply.promise
    if (url === '/api/config' && signedIn) return Response.json(canonical)
    if (url === '/api/status') {
      return signedIn ? Response.json(status('2026-11-27T10:00:00Z')) : new Response(null, { status: 401 })
    }
    throw new Error(`Unexpected request ${init?.method} ${url}`)
  })
  const draft = store.state.config!
  draft.lan.interface = 'br1'
  const apply = store.apply()
  draft.lan.wan = 'eth1'
  reply.resolve(Response.json(canonical))
  await apply
  await unauthorized.promise
  assert.equal(authed.value, false)
  signedIn = true
  await store.loadSession(true)
  await store.load()
  assert.equal(authed.value, true)
  assert.equal(store.applied.value?.lan.wan, 'eth0')
  assert.equal(store.state.config?.lan.wan, 'eth1')
  assert.equal(store.dirty.value, true)
})

test('explicit logout discards edits and ignores a pending save reply after login', async (t) => {
  const reply = Promise.withResolvers<Response>()
  const fresh = config()
  fresh.lan.interface = 'br-other'
  t.mock.method(api, 'config', async () => fresh)
  t.mock.method(api, 'status', async () => status('2026-11-27T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  store.state.config!.lan.interface = 'br1'
  const apply = store.apply()
  store.state.config!.lan.wan = 'eth1'

  store.resetDraft()
  await store.load()
  const saved = config()
  saved.lan.interface = 'br1'
  reply.resolve(Response.json(saved))
  await apply

  assert.deepEqual(store.applied.value, fresh)
  assert.deepEqual(store.state.config, fresh)
  assert.equal(store.dirty.value, false)
})

test('a rejected PUT preserves both the saved baseline and unsaved changes', async (t) => {
  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  const devices = t.mock.method(api, 'devices', async () => [])
  const draft = store.state.config!
  draft.lan.interface = 'br1'
  const apply = store.apply()
  draft.lan.wan = 'eth1'
  reply.resolve(Response.json({ error: 'reload failed' }, { status: 503 }))

  await assert.rejects(apply, { message: 'reload failed' })
  assert.deepEqual(store.applied.value, config())
  assert.strictEqual(store.state.config, draft)
  assert.deepEqual(draft.lan, { interface: 'br1', wan: 'eth1' })
  assert.equal(store.dirty.value, true)
  assert.equal(store.state.error, 'reload failed')
  assert.equal(store.state.applying, false)
  assert.equal(devices.mock.callCount(), 0)
})

test('resetting an editor-only override restores the saved draft byte for byte', () => {
  const before = JSON.stringify(store.state.config)
  const drafted: Client = { name: '', mac: 'aa:bb:cc:dd:ee:10', target: 'direct' }
  const clients = store.state.config!.clients!
  clients.push(drafted)
  markEditorOnlyClient(drafted)
  assert.equal(store.dirty.value, true)

  const network: Network = { name: 'LAN', cidr: '192.168.7.0/24', mode: 'full', target: 'direct' }
  const draftedRow = clients[clients.length - 1]!
  resetClientOverride(clients, draftedRow, network, isEditorOnlyClient(draftedRow))
  assert.equal(JSON.stringify(store.state.config), before)
  assert.equal(store.dirty.value, false)
})

test('a successful Apply refreshes devices when the saved ingress changed', async (t) => {
  const canonical = config()
  canonical.lan.additional_interfaces = ['br-guest']
  t.mock.method(globalThis, 'fetch', async () => Response.json(canonical))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const listed: Device[] = [
    { mac: '02:00:00:00:00:10', ip: '192.168.50.10', address_conflict: true },
    { mac: '02:00:00:00:00:20', ip: '192.168.50.10', address_conflict: true },
  ]
  const devices = t.mock.method(api, 'devices', async () => listed)

  store.state.config!.lan.additional_interfaces = ['br-guest']
  await store.apply()
  await Promise.resolve()

  assert.equal(devices.mock.callCount(), 1)
  assert.deepEqual(store.state.devices, listed)
  assert.deepEqual(store.applied.value, canonical)
})

test('Apply without an ingress change does not refresh devices', async (t) => {
  const canonical = config()
  canonical.dns.upstreams = ['tls://changed.example']
  t.mock.method(globalThis, 'fetch', async () => Response.json(canonical))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const devices = t.mock.method(api, 'devices', async () => [])

  store.state.config!.dns.upstreams = ['tls://changed.example']
  await store.apply()

  assert.equal(devices.mock.callCount(), 0)
})

test('a WAN change refreshes devices and keeps edits made after send', async (t) => {
  const canonical = config()
  canonical.lan.wan = 'eth1'
  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const listed: Device[] = [{ mac: '02:00:00:00:00:10', ip: '192.168.50.10', address_conflict: true }]
  const devices = t.mock.method(api, 'devices', async () => listed)

  store.state.config!.lan.wan = 'eth1'
  const apply = store.apply()
  store.state.config!.lan.wan = 'eth2'
  reply.resolve(Response.json(canonical))
  await apply
  await Promise.resolve()

  assert.equal(devices.mock.callCount(), 1)
  assert.deepEqual(store.state.devices, listed)
  assert.equal(store.state.config!.lan.wan, 'eth2')
  assert.equal(store.applied.value?.lan.wan, 'eth1')
})

test('Apply compares ingress with the saved baseline, not later draft edits', async (t) => {
  const canonical = config()
  canonical.dns.upstreams = ['tls://changed.example']
  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const devices = t.mock.method(api, 'devices', async () => [])

  store.state.config!.dns.upstreams = ['tls://changed.example']
  const apply = store.apply()
  store.state.config!.lan.wan = 'eth1'
  reply.resolve(Response.json(canonical))
  await apply

  assert.equal(devices.mock.callCount(), 0)
  assert.equal(store.state.config!.lan.wan, 'eth1')
  assert.equal(store.applied.value?.lan.wan, 'eth0')
})

test('a devices failure after a successful Apply does not fail the save', async (t) => {
  const canonical = config()
  canonical.lan.interface = 'br1'
  t.mock.method(globalThis, 'fetch', async () => Response.json(canonical))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const devices = t.mock.method(api, 'devices', async () => { throw new Error('devices unavailable') })

  store.state.config!.lan.interface = 'br1'
  await store.apply()

  assert.equal(devices.mock.callCount(), 1)
  assert.equal(store.state.error, '')
  assert.deepEqual(store.applied.value, canonical)
  assert.equal(store.state.applying, false)
})

test('a stale device response cannot overwrite a newer snapshot', async (t) => {
  const older = Promise.withResolvers<Device[]>()
  const newer = Promise.withResolvers<Device[]>()
  const replies = [older.promise, newer.promise]
  t.mock.method(api, 'devices', () => replies.shift()!)
  store.state.devices = []

  const first = store.refreshDevices()
  const second = store.refreshDevices()
  const latest: Device[] = [{ mac: '02:00:00:00:00:20', ip: '192.168.50.20' }]
  newer.resolve(latest)
  await second
  assert.deepEqual(store.state.devices, latest)

  older.resolve([{ mac: '02:00:00:00:00:10', ip: '192.168.50.10' }])
  await first
  assert.deepEqual(store.state.devices, latest)
})

test('a stale draft save is a conflict that keeps the edits for review', async (t) => {
  const raw = config()
  raw.revision = 'base:z'
  raw.lan.interface = 'br-edited'
  store.setDraft(raw)
  const draft = store.state.config!
  store.state.saved = JSON.stringify({ ...config(), revision: 'base:z' })
  const put = t.mock.method(globalThis, 'fetch', async (_url: RequestInfo | URL, _init?: RequestInit) => Response.json(
    { error: 'configuration revision is stale: reload the panel and reapply your edits' },
    { status: 409 },
  ))
  await assert.rejects(store.apply())
  assert.equal(JSON.parse(put.mock.calls[0].arguments[1]!.body as string).revision, 'base:z')
  // The raw server text is replaced by a localized explanation.
  assert.notEqual(store.state.error, '')
  assert.doesNotMatch(store.state.error, /reload the panel/)
  assert.strictEqual(store.state.config, draft)
  assert.equal(store.state.config!.lan.interface, 'br-edited')
  assert.equal(store.state.config!.revision, 'base:z')
  assert.equal(store.state.applying, false)
})

test('a successful Apply rebases newer edits onto the canonical revision', async (t) => {
  const raw = config()
  raw.revision = 'base:z'
  store.setDraft(raw)
  const draft = store.state.config!
  store.state.saved = JSON.stringify(raw)
  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  const apply = store.apply()
  draft.lan.interface = 'br-newer'
  const canonical = config()
  canonical.revision = 'save:a'
  reply.resolve(Response.json(canonical))
  await apply
  assert.strictEqual(store.state.config, draft)
  assert.equal(draft.lan.interface, 'br-newer')
  assert.equal(draft.revision, 'save:a')
})

test('a second Apply preserves later DNS edits without restoring the previous source members', async (t) => {
  const draft = store.state.config!
  draft.revision = 'base:z'
  draft.subscriptions = [{ id: 'feed', name: 'Feed', url: 'https://a.example', mode: 'auto', auto_update: true }]
  draft.connections = [{ id: 'member-a', name: 'Old member', type: 'link', subscription: 'feed' }]
  store.state.saved = JSON.stringify(draft)
  draft.subscriptions[0]!.url = 'https://b.example'

  const firstReply = Promise.withResolvers<Config>()
  const replies = [firstReply.promise]
  const put = t.mock.method(api, 'saveConfig', async (snapshot: Config) => replies.shift() ?? { ...snapshot, revision: 'second:c' })
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])

  const firstApply = store.apply()
  draft.dns.upstreams.push('tls://later.example')
  const sent = put.mock.calls[0].arguments[0]
  firstReply.resolve({ ...sent, connections: [], revision: 'source-b:a' })
  await firstApply
  await store.apply()

  const second = put.mock.calls[1].arguments[0]
  assert.deepEqual(second.dns.upstreams, ['tls://dns.example', 'tls://later.example'])
  assert.deepEqual(second.connections, [])
  assert.equal(second.subscriptions![0]!.url, 'https://b.example')
  assert.equal(second.revision, 'source-b:a')
  assert.equal(store.dirty.value, false)
})

test('incompatible edits to a canonicalized field keep the draft and its stale token', async (t) => {
  const draft = store.state.config!
  draft.revision = 'base:z'
  store.state.saved = JSON.stringify(draft)
  const reply = Promise.withResolvers<Config>()
  const replies = [reply.promise]
  const put = t.mock.method(api, 'saveConfig', async (snapshot: Config) => {
    const pending = replies.shift()
    if (pending) return pending
    throw new Error(`Rejected revision ${snapshot.revision}`)
  })
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])

  draft.lan.interface = 'br-sent'
  const apply = store.apply()
  draft.lan.wan = 'eth-later'
  draft.dns.upstreams.push('tls://later.example')
  const canonical = config()
  canonical.lan.interface = 'br-canonical'
  canonical.revision = 'save:a'
  reply.resolve(canonical)
  await apply

  assert.strictEqual(store.state.config, draft)
  assert.deepEqual(draft.lan, { interface: 'br-sent', wan: 'eth-later' })
  assert.deepEqual(draft.dns.upstreams, ['tls://dns.example', 'tls://later.example'])
  assert.equal(store.applied.value?.revision, 'save:a')
  assert.equal(store.dirty.value, true)
  await assert.rejects(store.apply(), { message: 'Rejected revision base:z' })
  assert.equal(put.mock.calls[1].arguments[0].revision, 'base:z')
})

test('loading advances the saved baseline without rebasing a dirty draft', async (t) => {
  const draft = config()
  draft.revision = 'base:z'
  draft.lan.interface = 'br-edited'
  store.setDraft(draft)
  store.state.saved = JSON.stringify({ ...config(), revision: 'base:z' })
  const rotated = config()
  rotated.revision = 'rotation:a'
  t.mock.method(api, 'config', async () => rotated)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  await store.load()
  assert.equal(store.state.config!.revision, 'base:z')
  assert.equal(store.state.config!.lan.interface, 'br-edited')
  assert.equal(store.applied.value?.revision, 'rotation:a')
  assert.equal(store.dirty.value, true)
})

test('polling syncConfig adopts a committed change into a clean draft', async (t) => {
  const base = config()
  base.revision = 'base:z'
  store.setDraft(base)
  store.state.saved = JSON.stringify(base)
  const materialized = config()
  materialized.revision = 'rotation:a'
  materialized.connections = [{ id: 'feed-aaa', name: 'A', type: 'link', link: 'trojan://pw@a.example:443#A', subscription: 'feed' }]
  t.mock.method(api, 'config', async () => materialized)
  await store.syncConfig()
  assert.equal(store.state.config!.revision, 'rotation:a')
  assert.equal(store.state.config!.connections!.length, 1)
  assert.equal(store.dirty.value, false)
})

test('polling syncConfig keeps a dirty draft and its base revision', async (t) => {
  const base = config()
  base.revision = 'base:z'
  store.setDraft(base)
  store.state.saved = JSON.stringify(base)
  store.state.config!.lan.interface = 'br-edited'
  const rotated = config()
  rotated.revision = 'rotation:a'
  t.mock.method(api, 'config', async () => rotated)
  await store.syncConfig()
  assert.equal(store.state.config!.revision, 'base:z')
  assert.equal(store.state.config!.lan.interface, 'br-edited')
  assert.equal(store.applied.value?.revision, 'rotation:a')
  assert.equal(store.dirty.value, true)
})

test('staging a previous configuration cannot drop the dirty draft base revision', async (t) => {
  const base = { ...config(), revision: 'base:z' }
  store.setDraft(base)
  store.state.saved = JSON.stringify(base)
  store.state.config!.lan.interface = 'br-edited'
  t.mock.method(api, 'config', async () => ({ ...config(), revision: 'rotation:a' }))
  await store.syncConfig()

  const backup = config()
  backup.lan.interface = 'br-backup'
  store.setDraft(backup)
  assert.equal(store.state.config!.revision, 'base:z')
  assert.equal(store.state.config!.lan.interface, 'br-backup')
  assert.equal(store.applied.value?.revision, 'rotation:a')
  assert.equal(store.dirty.value, true)
})

test('concurrent polls share one read and an explicit load reads after it', async (t) => {
  const first = Promise.withResolvers<Config>()
  const second = Promise.withResolvers<Config>()
  const replies = [first.promise, second.promise]
  const read = t.mock.method(api, 'config', () => replies.shift()!)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])

  const poll = store.syncConfig()
  const overlappingPoll = store.syncConfig()
  const load = store.load()
  assert.equal(read.mock.callCount(), 1)
  first.resolve({ ...config(), revision: 'poll:z' })
  await Promise.all([poll, overlappingPoll])
  assert.equal(read.mock.callCount(), 2)
  assert.equal(store.applied.value?.revision, 'poll:z')

  second.resolve({ ...config(), revision: 'load:a' })
  await load
  assert.equal(store.applied.value?.revision, 'load:a')
  assert.equal(store.state.config!.revision, 'load:a')
  assert.equal(store.dirty.value, false)
})

test('a pre-Apply poll cannot overwrite the save or a subsequent fresh load', async (t) => {
  const beforeApply = Promise.withResolvers<Config>()
  const afterApply = Promise.withResolvers<Config>()
  const write = Promise.withResolvers<Config>()
  const replies = [beforeApply.promise, afterApply.promise]
  const read = t.mock.method(api, 'config', () => replies.shift()!)
  t.mock.method(api, 'saveConfig', () => write.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  store.state.config!.lan.interface = 'br-saved'

  const stalePoll = store.syncConfig()
  const apply = store.apply()
  const load = store.load()
  assert.equal(read.mock.callCount(), 1)

  const canonical = { ...config(), revision: 'saved:y' }
  canonical.lan.interface = 'br-saved'
  write.resolve(canonical)
  await apply
  assert.equal(store.applied.value?.revision, 'saved:y')

  const rotated = { ...canonical, revision: 'rotation:a' }
  afterApply.resolve(rotated)
  await load
  assert.equal(read.mock.callCount(), 2)
  beforeApply.resolve({ ...config(), revision: 'stale:z' })
  await stalePoll

  assert.deepEqual(store.applied.value, rotated)
  assert.deepEqual(store.state.config, rotated)
  assert.equal(store.dirty.value, false)
})

test('logout prevents a pending poll from restoring the draft', async (t) => {
  const reply = Promise.withResolvers<Config>()
  t.mock.method(api, 'config', () => reply.promise)
  const poll = store.syncConfig()
  store.resetDraft()
  reply.resolve({ ...config(), revision: 'old-session:z' })
  await poll
  assert.equal(store.applied.value, null)
  assert.equal(store.state.config, null)
  assert.equal(store.dirty.value, false)
})

test('logout clears snapshots and drops late device and status replies', async (t) => {
  const devices = Promise.withResolvers<Device[]>()
  const health = Promise.withResolvers<Status>()
  t.mock.method(api, 'devices', () => devices.promise)
  t.mock.method(api, 'status', () => health.promise)
  store.state.status = status('previous')
  const oldDevice = { name: 'private device', ip: '192.0.2.4' } as Device
  store.state.devices = [oldDevice]
  const poll = Promise.all([store.refreshDevices(), store.refreshStatus()])
  store.resetDraft()
  devices.resolve([oldDevice])
  health.resolve(status('late'))
  await poll
  assert.deepEqual(store.state.devices, [])
  assert.equal(store.state.status, null)
})

test('an old Apply cannot unlock or replace a new session’s pending Apply', async (t) => {
  const oldReply = Promise.withResolvers<Config>()
  const newReply = Promise.withResolvers<Config>()
  const replies = [oldReply.promise, newReply.promise]
  const write = t.mock.method(api, 'saveConfig', () => replies.shift()!)
  t.mock.method(api, 'config', async () => ({ ...config(), revision: 'login:z' }))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])

  const oldApply = store.apply()
  store.resetDraft()
  await store.load()
  store.state.config!.lan.interface = 'br-new-session'
  const newApply = store.apply()
  assert.equal(write.mock.callCount(), 2)

  oldReply.resolve({ ...config(), revision: 'old-session:a' })
  await oldApply
  assert.equal(store.applied.value?.revision, 'login:z')
  assert.equal(store.state.config!.lan.interface, 'br-new-session')
  assert.equal(store.state.applying, true)
  assert.strictEqual(store.apply(), newApply)

  const canonical = { ...config(), revision: 'new-session:a' }
  canonical.lan.interface = 'br-new-session'
  newReply.resolve(canonical)
  await newApply
  assert.equal(store.state.applying, false)
  assert.deepEqual(store.applied.value, canonical)
  assert.equal(store.dirty.value, false)
})

test('a successful Apply turns only the sent editor-only client into a configured row', async (t) => {
  const sentClient: Client = { name: '', mac: 'aa:bb:cc:dd:ee:01', mode: 'full' }
  const laterClient: Client = { name: '', mac: 'aa:bb:cc:dd:ee:02', mode: 'split' }
  store.state.config!.clients!.push(sentClient)
  markEditorOnlyClient(sentClient)

  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const apply = store.apply()
  store.state.config!.clients!.push(laterClient)
  markEditorOnlyClient(laterClient)
  reply.resolve(Response.json({ ...config(), clients: [sentClient] }))

  await apply
  assert.equal(isEditorOnlyClient(sentClient), false)
  assert.equal(isEditorOnlyClient(laterClient), true)
  assert.equal(isEditorOnlyClient(store.state.config!.clients![1]!), true)

  const appliedRow = store.state.config!.clients![0]!
  const network: Network = { name: 'LAN', cidr: '192.168.7.0/24', mode: 'full', target: 'direct' }
  resetClientOverride(store.state.config!.clients!, appliedRow, network, isEditorOnlyClient(appliedRow))
  assert.equal(store.state.config!.clients!.length, 2)
  assert.equal(appliedRow.mode, undefined)
})
