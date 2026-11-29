import assert from 'node:assert/strict'
import { test } from 'node:test'
import { effectScope, nextTick, shallowRef } from 'vue'
import { useCurrentDomainAddresses, useDomainRecordDetails } from '../src/domainAddresses.ts'
import type { DomainRecord } from '../src/types.ts'

test('draft DNS addresses expire without replacing the preview snapshot', (t) => {
  const start = Date.parse('2026-11-18T10:00:00Z')
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: start })
  const snapshot = shallowRef<DomainRecord[][]>([[{
    name: 'preview.example',
    checked_at: new Date(start).toISOString(), attempted_at: new Date(start).toISOString(), source: 'preview',
    addresses: [
      { ip: '192.0.2.1', expires_at: new Date(start + 1000).toISOString() },
      { ip: '192.0.2.2', expires_at: new Date(start + 2000).toISOString() },
    ],
  }]])
  const original = snapshot.value
  const scope = effectScope()
  t.after(() => scope.stop())
  const projection = scope.run(() => useCurrentDomainAddresses(() => snapshot.value))!
  const ips = () => projection.value[0]!.map(address => address.ip)
  assert.deepEqual(ips(), ['192.0.2.1', '192.0.2.2'])
  t.mock.timers.tick(1000)
  assert.equal(snapshot.value, original)
  assert.deepEqual(ips(), ['192.0.2.2'])
  t.mock.timers.tick(1000)
  assert.deepEqual(ips(), [])
})

test('Groups details label each name of one suffix and age only its own live address', async (t) => {
  const start = Date.parse('2026-11-29T10:00:00Z')
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: start })
  const at = (offset: number) => new Date(start + offset).toISOString()
  // All names match one domain_suffix entry, but each record keeps its own state.
  const records: DomainRecord[] = [
    { name: 'live.example.com', checked_at: at(0), attempted_at: at(0), source: 'observed', addresses: [{ ip: '192.0.2.1', expires_at: at(1000) }] },
    { name: 'expired.example.com', had_addresses: true, checked_at: at(0), attempted_at: at(0), source: 'resolved', addresses: [] },
    { name: 'empty.example.com', had_addresses: false, checked_at: at(0), attempted_at: at(0), source: 'resolved', addresses: [] },
    { name: 'legacy.example.com', checked_at: at(0), attempted_at: at(0), source: 'resolved', addresses: [] },
  ]
  const snapshot = shallowRef<DomainRecord[][]>([records])
  const scope = effectScope()
  t.after(() => scope.stop())
  const details = scope.run(() => useDomainRecordDetails(() => snapshot.value))!
  const states = () => Object.fromEntries(details.details.value[0]!.map(detail => [detail.record.name, detail.state]))
  assert.deepEqual(states(), {
    'live.example.com': 'active',
    'expired.example.com': 'expired',
    'empty.example.com': 'noUsableIPv4',
    'legacy.example.com': 'empty',
  })
  t.mock.timers.tick(1000)
  await nextTick()
  assert.deepEqual(states(), {
    'live.example.com': 'expired',
    'expired.example.com': 'expired',
    'empty.example.com': 'noUsableIPv4',
    'legacy.example.com': 'empty',
  })
})

test('a legacy pruned record distinguishes remembered expiry from an explicit empty answer', async (t) => {
  const start = Date.parse('2026-11-29T10:00:00Z')
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: start })
  const record: DomainRecord = {
    name: 'history.example.com', checked_at: new Date(start).toISOString(), attempted_at: new Date(start).toISOString(),
    source: 'observed', addresses: [{ ip: '192.0.2.1', expires_at: new Date(start + 60_000).toISOString() }],
  }
  const snapshot = shallowRef<DomainRecord[][]>([[record]])
  const scope = effectScope()
  t.after(() => scope.stop())
  const details = scope.run(() => useDomainRecordDetails(() => snapshot.value))!
  const state = () => details.details.value[0]![0]!.state
  assert.equal(state(), 'active')
  // An older backend prunes the expired answer and omits the field, but this tab saw the address.
  snapshot.value = [[{ ...record, addresses: [] }]]
  await nextTick()
  assert.equal(state(), 'expired')
  // A current backend serializes explicit false for a successful answer without cacheable IPv4.
  snapshot.value = [[{ ...record, addresses: [], had_addresses: false }]]
  await nextTick()
  assert.equal(state(), 'noUsableIPv4')
})

test('a failed preview never inherits expiry from live or earlier preview answers', async (t) => {
  const start = Date.parse('2026-11-29T12:00:00Z')
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: start })
  const at = (offset: number) => new Date(start + offset).toISOString()
  const name = 'switch.example.com'
  const snapshot = shallowRef<DomainRecord[][]>([[{
    name, checked_at: at(0), attempted_at: at(0), source: 'observed',
    addresses: [{ ip: '192.0.2.9', expires_at: at(1000) }],
  }]])
  const source = shallowRef<'live' | 'preview'>('live')
  const scope = effectScope()
  t.after(() => scope.stop())
  const details = scope.run(() => useDomainRecordDetails(() => snapshot.value, () => source.value))!
  const state = () => details.details.value[0]![0]!.state
  assert.equal(state(), 'active')
  // The same name's first preview lookup fails, so the isolated answer never succeeded.
  snapshot.value = [[{ name, checked_at: '0001-01-01T00:00:00Z', attempted_at: at(500), source: 'preview', error: 'NXDOMAIN', addresses: [] }]]
  source.value = 'preview'
  await nextTick()
  assert.equal(state(), 'empty')
  // A preview success is remembered, but a later failed answer still has no successful answer.
  snapshot.value = [[{ name, checked_at: at(600), attempted_at: at(600), source: 'preview', addresses: [{ ip: '192.0.2.10', expires_at: at(2000) }] }]]
  await nextTick()
  assert.equal(state(), 'active')
  snapshot.value = [[{ name, checked_at: '0001-01-01T00:00:00Z', attempted_at: at(900), source: 'preview', error: 'SERVFAIL', addresses: [] }]]
  await nextTick()
  assert.equal(state(), 'empty')
  // Live history stayed scoped and still expires a legacy pruned applied answer.
  snapshot.value = [[{ name, checked_at: at(0), attempted_at: at(0), source: 'observed', addresses: [] }]]
  source.value = 'live'
  await nextTick()
  assert.equal(state(), 'expired')
})
