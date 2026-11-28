import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createDemo } from '../src/demo/model.ts'

test('demo Apply owns copies, retains previous state and resets per instance', () => {
  const demo = createDemo()
  const draft = demo.config()
  draft.groups![0]!.name = 'Edited draft'
  assert.notEqual(demo.config().groups![0]!.name, 'Edited draft')
  const original = demo.config()
  demo.save(draft)
  draft.groups![0]!.name = 'Later mutation'
  assert.equal(demo.config().groups![0]!.name, 'Edited draft')
  assert.deepEqual(demo.previous(), original)
  assert.deepEqual(createDemo().config(), original)
})

test('demo rejects invalid configurations without changing saved state', () => {
  const demo = createDemo()
  const before = demo.config()
  const invalid = demo.config()
  invalid.groups![0]!.target = 'missing'
  assert.throws(() => demo.save(invalid), /target/i)
  assert.deepEqual(demo.config(), before)
  const numeric = demo.config()
  numeric.groups![0]!.entries = ['*.10']
  assert.throws(() => demo.save(numeric), /not a domain/i)
  assert.deepEqual(demo.config(), before)
  const duplicate = demo.config()
  duplicate.connections!.push(duplicate.connections![0]!)
  assert.throws(() => demo.validate(duplicate), /unique/i)
})

test('demo memory limit survives Apply, omits a clear, and rejects invalid values', () => {
  const demo = createDemo()
  assert.equal(demo.config().system, undefined)

  const positive = demo.config()
  positive.system = { memory_limit_mib: 400 }
  demo.save(positive)
  assert.equal(demo.config().system?.memory_limit_mib, 400)

  const before = demo.config()
  for (const value of [0, -1, 1.5, 8_796_093_022_208]) {
    const invalid = demo.config()
    invalid.system = { memory_limit_mib: value }
    assert.throws(() => demo.save(invalid))
    assert.deepEqual(demo.config(), before)
  }

  const smallest = demo.config()
  smallest.system = { memory_limit_mib: 1 }
  demo.save(smallest)
  assert.equal(demo.config().system?.memory_limit_mib, 1)

  const maxed = demo.config()
  maxed.system = { memory_limit_mib: 8_796_093_022_207 }
  demo.save(maxed)
  assert.equal(demo.config().system?.memory_limit_mib, 8_796_093_022_207)

  const cleared = demo.config()
  delete cleared.system
  demo.save(cleared)
  assert.equal(demo.config().system, undefined)
  assert.equal(Object.hasOwn(demo.config(), 'system'), false)

  const explicitNull = demo.config()
  explicitNull.system = { memory_limit_mib: null }
  demo.save(explicitNull)
  assert.equal(demo.config().system, undefined)
})

test('preset preview changes only a returned draft and rejects unknown presets', () => {
  const demo = createDemo()
  const before = demo.config()
  const preview = demo.preview(before, 'sample-work', 'nl')
  assert.equal(preview.config.groups!.at(-1)!.target, 'nl')
  assert.equal(preview.config.groups!.at(-1)!.preset!.auto_update, false)
  assert.ok(preview.diff.added.includes('work.example.com'))
  assert.deepEqual(demo.config(), before)
  assert.deepEqual(before, demo.config())
  assert.throws(() => demo.preview(before, 'unknown', 'nl'), /preset/i)
})

test('all diagnostic and DNS data is explicitly simulated', () => {
  const demo = createDemo()
  assert.equal(demo.status().connections, 5)
  assert.equal(demo.status().groups, 7)
  assert.equal(demo.status().entries, 18)
  assert.equal(demo.status().health?.fi?.ok, true)
  assert.equal(demo.status().mode, 'tproxy')
  assert.ok(demo.status().geoip.built)
  assert.equal(demo.diagnostics('fi').demo, true)
  assert.deepEqual(demo.diagnostics('fi').results.map(r => r.kind), ['http', 'https', 'transfer'])
  assert.equal(demo.diagnostics('fi').results.at(-1)!.bytes, 65536)
  assert.ok(demo.diagnostics('fi').results.every(r => r.ok && Number.isFinite(r.latency_ms)))
  assert.throws(() => demo.diagnostics('missing'), /connection/i)
  assert.equal(demo.domains(['work.example.com']).demo, true)
  assert.equal(demo.domains(['bad.invalid']).records[0]!.error, 'Synthetic NXDOMAIN')
  assert.deepEqual(demo.domains(['example.com', 'example.com']).records.map(r => r.name), ['example.com'])
  assert.equal(demo.domains(['bad.invalid']).records[0]!.addresses.length, 0)
  const record = demo.domains(['example.com']).records[0]!
  assert.ok(Date.parse(record.addresses[0]!.expires_at) > Date.parse(record.checked_at))
})

test('empty optional collections still render status, history and a preset preview', () => {
  const demo = createDemo()
  const config = demo.config()
  config.connections = null
  config.groups = null
  config.clients = null
  demo.save(config)
  const status = demo.status()
  assert.equal(status.connections, 0)
  assert.equal(status.groups, 0)
  assert.equal(status.clients, 0)
  assert.equal(status.entries, 0)
  assert.equal(demo.domains().records.length, 0)
  assert.deepEqual(demo.stats().outbounds!.map(o => o.tag), ['direct'])
  assert.throws(() => demo.diagnostics('fi'), /connection/)
  assert.equal(demo.preview(config, 'sample-work', 'direct', 0).config.groups!.length, 1)
})

test('synthetic traffic and journal records stay consistent with configured profiles', () => {
  const demo = createDemo()
  const stats = demo.stats()
  assert.deepEqual(stats.outbounds!.map(o => o.tag), ['fi', 'nl', 'de', 'sub-demo-a1', 'sub-demo-b2', 'direct'])
  assert.equal(stats.outbounds![0]!.series!.length, 60)
  for (const kind of ['routes', 'audit', 'system'] as const) assert.ok(demo.journal(kind).entries.length > 0)
  assert.ok(demo.domains().records.length > 0)
  const config = demo.config()
  config.connections = []
  config.groups = []
  demo.save(config)
  assert.equal(demo.status().connections, 0)
  assert.deepEqual(demo.status().health, {})
})

test('the demo advances one coherent sample and route event per polling interval', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  const first = demo.stats().outbounds![0]!
  const latest = demo.journal('routes').entries[0]!
  assert.equal(first.series!.at(-1)!.t, now)
  assert.deepEqual(demo.stats().outbounds![0], first)
  now += 3000
  const next = demo.stats().outbounds![0]!
  assert.deepEqual(next.series!.slice(0, -1), first.series!.slice(1))
  assert.equal(next.series!.at(-1)!.down, next.down)
  assert.equal(next.series!.at(-1)!.up, next.up)
  assert.equal(next.down, (next.down_total - first.down_total) * 8 / 3)
  assert.equal(next.up, (next.up_total - first.up_total) * 8 / 3)
  assert.notEqual(next.down, first.down)
  const route = demo.journal('routes').entries[0]!
  assert.ok(route.id > latest.id)
  assert.equal(Date.parse(route.time), next.series!.at(-1)!.t)
  assert.ok(demo.stats().outbounds!.find(o => o.tag === route.outbound)!.top!.some(h => h.host === route.host))
  now -= 3000
  assert.deepEqual(demo.stats().outbounds![0], next)
  assert.equal(demo.stats(false).outbounds![0]!.series, null)
})

test('simulated samples stay in range and counters grow across traffic peaks', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  for (let i = 0; i < 30; i++) {
    const before = demo.stats(false)
    now += 3000
    const after = demo.stats(false)
    assert.ok(after.system.cpu >= 0 && after.system.cpu <= 100)
    assert.ok(after.system.mem_pct > 0 && after.system.mem_pct < 100)
    const process = after.system.process
    assert.ok(process && process.cpu !== undefined && process.cpu >= 0 && process.cpu <= after.system.cpu)
    assert.ok(process.rss_bytes > 0 && process.rss_bytes <= after.system.mem_mb * 1024 ** 2)
    for (const [index, outbound] of after.outbounds!.entries()) {
      assert.ok(outbound.down > outbound.up && outbound.up > 0)
      assert.ok(outbound.peak_down >= outbound.down && outbound.peak_unique >= outbound.unique)
      assert.ok(outbound.active >= outbound.unique && outbound.unique > 0)
      assert.ok(outbound.down_total > before.outbounds![index]!.down_total)
      assert.ok(outbound.up_total > before.outbounds![index]!.up_total)
      assert.ok(outbound.top!.every(host => host.last_seen === now && host.requests > 0))
      assert.ok(outbound.top!.reduce((sum, host) => sum + host.down, 0) <= outbound.down_total)
    }
  }
})

test('demo journal filters, paginates and keeps prior routes after Apply', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  const first = demo.journal('routes', { limit: 1 })
  assert.equal(first.entries.length, 1)
  assert.equal(first.has_more, true)
  assert.ok(demo.journal('routes', { before: first.entries[0]!.id }).entries.every(e => e.id < first.entries[0]!.id))
  assert.ok(demo.journal('routes', { q: 'missing.example' }).entries.length === 0)
  assert.ok(first.facets.outbound!.length > 1)
  const filtered = demo.journal('routes', { outbound: first.entries[0]!.outbound, q: 'EXAMPLE.COM' })
  assert.ok(filtered.entries.length > 0)
  assert.ok(filtered.entries.every(e => e.outbound === first.entries[0]!.outbound))
  assert.equal(demo.journal('routes', { limit: 12 }).has_more, false)
  const config = demo.config()
  config.connections = []
  config.groups = []
  demo.save(config)
  now += 3000
  const newest = demo.journal('routes').entries
  assert.equal(newest[0]!.outbound, 'direct')
  assert.deepEqual(newest[1], first.entries[0])
  assert.equal(demo.journal('audit').entries[0]!.action, 'config.apply')
  const firstApply = demo.journal('audit').entries[0]!
  demo.save(config)
  assert.ok(demo.journal('audit').entries[0]!.id > firstApply.id)
  now += 24 * 60 * 60 * 1000
  const history = demo.journal('routes', { limit: 500 }).entries
  assert.equal(history.length, 120)
  assert.equal(Date.parse(history[0]!.time), now)
  assert.equal(Date.parse(history.at(-1)!.time), now - 119 * 3000)
})

test('preset updates report removed entries and retain their position', () => {
  const demo = createDemo()
  const config = demo.config()
  const old = config.groups![0]!.entries.slice()
  const result = demo.preview(config, 'sample-work', 'direct', 0)
  assert.equal(result.config.groups!.length, config.groups!.length)
  assert.equal(result.config.groups![0]!.preset!.id, 'sample-work')
  assert.deepEqual(result.diff.removed, old)
  const emptyId = demo.config()
  emptyId.connections![0]!.id = ''
  assert.throws(() => demo.validate(emptyId), /non-empty/i)
})
test('demo routing skips a disabled connection and entry and keeps preset switches', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  const config = demo.config()
  config.connections![0]!.disabled = true
  config.groups![1]!.disabled_entries = ['chatgpt.com']
  demo.save(config)
  assert.equal(demo.status().health?.fi, undefined)
  assert.equal(demo.status().health?.nl?.ok, true)
  assert.equal(demo.status().failover?.fi?.active, 'nl')
  assert.throws(() => demo.diagnostics('fi'), /disabled/)
  assert.equal(demo.diagnostics('nl').demo, true)
  const idle = demo.stats(false).outbounds!.find((outbound) => outbound.tag === 'fi')!
  assert.equal(idle.active, 0)
  assert.equal(idle.down, 0)
  assert.ok(!demo.domains().records.some((record) => record.name === 'chatgpt.com'))
  assert.ok(demo.domains().records.some((record) => record.name === 'openai.com'))
  now += 3000
  assert.notEqual(demo.journal('routes').entries[0]!.outbound, 'fi')
  config.groups![0]!.disabled = true
  config.groups![0]!.disabled_entries = ['youtube.com', 'later.example']
  config.groups![0]!.preset = { id: 'sample-work', version: 'old', base: ['youtube.com'], auto_update: true }
  const preview = demo.preview(config, 'sample-work', 'nl', 0)
  assert.equal(preview.config.groups![0]!.disabled, true)
  assert.ok(preview.config.groups![0]!.disabled_entries!.includes('later.example'))
  assert.equal(preview.diff.removed.includes('later.example'), false)
})

test('audit demo presents both recovery triggers, failed verification and a true legacy record', () => {
  const now = Date.parse('2026-01-01T12:00:00Z')
  const demo = createDemo(() => now)
  const all = demo.journal('audit').entries
  const rows = all.filter(e => e.target === 'firewall')
  assert.equal(rows.length, 4)
  assert.equal(new Set(all.map(e => e.id)).size, all.length)
  assert.ok(rows.every(e => Date.parse(e.time) < now && Date.parse(e.time) > now - 5 * 60000))
  assert.ok(rows.every((e, i) => i === 0 || Date.parse(e.time) < Date.parse(rows[i - 1]!.time)))
  assert.equal(rows.filter(e => e.firewall == null).length, 1)
  assert.ok(rows.some(e => e.firewall?.trigger === 'netfilter_hook' && e.firewall.outcome === 'restored'))
  assert.ok(rows.some(e => e.firewall?.trigger === 'watchdog' && e.firewall.outcome === 'restored'))
  assert.ok(rows.some(e => e.firewall?.outcome === 'verify_failed' && e.firewall.after?.target === 'KEENPROXY_QUIC'))
  for (const e of rows) {
    const restored = !e.firewall || e.firewall.outcome === 'restored'
    assert.equal(e.action, restored ? 'Interception rules restored' : 'Interception rules not restored')
    assert.equal(e.result, restored ? 'warn' : 'error')
    assert.ok(e.details!.includes(`trigger: ${e.firewall?.trigger || 'not recorded'}`))
  }
  const first = demo.journal('audit', { limit: 2 }).entries
  const rest = demo.journal('audit', { before: first.at(-1)!.id }).entries
  assert.deepEqual([...first, ...rest].map(e => e.id), all.map(e => e.id))
})

test('simulated journal applies country and category switches without rewriting saved rules', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  const config = demo.config()
  config.geoip.databases.push({ id: 'runetfreedom-services', enabled: true, kind: 'category' })
  config.groups = [{ name: 'selectors', target: 'block', entries: [], countries: ['US'], categories: ['GOOGLE'] }]
  demo.save(config)
  const routes = () => Array.from({ length: 12 }, () => {
    now += 3000
    return demo.journal('routes', { limit: 1 }).entries[0]!
  })
  const blocked = routes().filter(route => route.outbound === 'block')
  assert.ok(blocked.length > 0)
  assert.ok(blocked.every(route => demo.lookupGeo(route.ip!).country === 'US'))
  config.groups[0]!.disabled_countries = ['US']
  demo.save(config)
  assert.ok(routes().some(route => route.outbound === 'block'))
  config.groups[0]!.disabled_categories = ['GOOGLE']
  assert.ok(routes().some(route => route.outbound === 'block'), 'draft edits must not change applied routing')
  demo.save(config)
  assert.ok(routes().every(route => route.outbound !== 'block'))
  assert.deepEqual(demo.config().groups![0]!.countries, ['US'])
  assert.deepEqual(demo.config().groups![0]!.categories, ['GOOGLE'])
  config.groups = [{ name: 'address', target: 'block', entries: ['8.8.8.0/24'] }]
  demo.save(config)
  assert.ok(routes().some(route => route.outbound === 'block'))
  config.groups[0]!.disabled_entries = ['8.8.8.17/24']
  demo.save(config)
  assert.ok(routes().every(route => route.outbound !== 'block'))
})
