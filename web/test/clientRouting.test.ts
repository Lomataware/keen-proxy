import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  clientRouting, networkParticipationMode, networkRoutingMode, networkRoutingPolicy, participationPolicy,
  policyNetwork, routingPolicy, selectedRouting, setManualNetworkMode,
} from '../src/clientRouting.ts'
import type { Client, Network } from '../src/types.ts'

const lan: Network = { name: 'LAN', cidr: '192.168.7.0/24', mode: 'full', target: 'primary' }
const client: Client = { name: 'Device', mac: 'aa:bb:cc:dd:ee:01' }
const knownTarget = (target?: string) => target === 'primary' || target === 'direct' ? target : undefined

test('the first matching configured subnet supplies settings, even when off', () => {
  const broad: Network = { name: 'Manual', cidr: '192.168.0.12/16', mode: 'off' }
  assert.equal(policyNetwork([broad, lan], '192.168.7.42'), broad)
  assert.equal(policyNetwork([lan, broad], '192.168.7.42'), lan)
  assert.equal(policyNetwork([lan], '192.168.8.42'), undefined)
  assert.equal(policyNetwork([lan], ''), undefined)
  assert.equal(policyNetwork([lan], '192.168.7.256'), undefined)
})

test('manual IPv6 prefixes follow compiler order and family matching', () => {
  const broad: Network = { name: 'Manual', cidr: 'fd00:7:abcd:42::1/64', mode: 'split' }
  const narrow: Network = { name: 'Specific', cidr: 'fd00:7:abcd:42::/112', mode: 'full', target: 'primary' }
  const mapped: Network = { name: 'Mapped', cidr: '::ffff:192.168.7.0/120', mode: 'off' }
  assert.equal(policyNetwork([broad, narrow], 'fd00:7:abcd:42:0:0:0:10'), broad)
  assert.equal(policyNetwork([narrow, broad], 'fd00:7:abcd:42::10'), narrow)
  assert.equal(policyNetwork([broad], 'fd00:7:abcd:43::10'), undefined)
  assert.equal(policyNetwork([lan, mapped], '::ffff:192.168.7.55'), mapped)
  assert.equal(policyNetwork([mapped], '192.168.7.55'), undefined)
})

test('only clients with neither override fully inherit an actual subnet policy', () => {
  const settings = [undefined, client, { ...client, mode: 'off' }, { ...client, mode: '', target: 'direct' }] satisfies (Client | undefined)[]
  assert.deepEqual(settings.map(entry => clientRouting(entry, lan).source), ['network', 'network', 'own', 'mixed'])
  assert.equal(clientRouting(undefined).source, 'none')
  assert.equal(clientRouting(undefined).mode, 'off')
  assert.equal(clientRouting(client, { ...lan, mode: 'off' }).source, 'network')
  assert.equal(clientRouting(undefined, { ...lan, mode: 'off' }).mode, 'off')
  assert.equal(clientRouting({ ...client, target: 'direct' }).mode, 'off')
})

test('a saved target overrides the network connection but not its mode', () => {
  const inherited: Client = { ...client, mode: '', target: 'direct' }
  const full = clientRouting(inherited, lan)
  assert.equal(full.mode, 'full')
  assert.equal(full.target, 'direct')
  assert.equal(full.source, 'mixed')
  assert.equal(clientRouting(inherited, { ...lan, mode: 'split' }).mode, 'split')
  assert.equal(clientRouting({ ...client, mode: 'full' }, lan).target, 'primary')
  assert.deepEqual(inherited, { ...client, mode: '', target: 'direct' })
})

test('off keeps a full connection across a saved round trip but does not react to later network refresh', () => {
  for (const target of ['primary', 'direct']) {
    const off = participationPolicy({ mode: 'full', target }, false, knownTarget)
    assert.deepEqual(off, { mode: 'off', target })
    const saved: Client = JSON.parse(JSON.stringify({ ...client, ...off }))
    const row = clientRouting(saved, { ...lan, target: 'different' })
    assert.equal(row.mode, 'off')
    assert.deepEqual(participationPolicy({ mode: row.mode, target: row.editableTarget }, true, knownTarget), { mode: 'full', target })
  }
  const explicitOff = clientRouting({ ...client, mode: 'off' }, lan)
  assert.equal(explicitOff.editableTarget, undefined)
  assert.deepEqual(participationPolicy({ mode: explicitOff.mode, target: explicitOff.editableTarget }, true, knownTarget), { mode: 'split', target: undefined })
})

test('editing mode and target while off stages choices without turning participation on', () => {
  const planned = routingPolicy('full', false, 'direct')!
  assert.deepEqual(planned, { mode: 'off', target: 'direct' })
  assert.equal(selectedRouting(planned), 'full')
  assert.deepEqual(routingPolicy('split', false, 'direct'), { mode: 'off', target: undefined })
  assert.deepEqual(routingPolicy('split', true, 'direct'), { mode: 'split', target: undefined })
  assert.deepEqual(participationPolicy({ mode: 'split', target: 'direct' }, false, knownTarget), { mode: 'off', target: undefined })
  assert.equal(routingPolicy('full', true), undefined)
  assert.equal(routingPolicy('full', false, 'block'), undefined)
})

test('network Split/Off keeps the connection fallback and does not imply planned Full', () => {
  const explicitFull: Client = { ...client, mode: 'full' }
  const network = { ...lan, ...networkRoutingPolicy(lan, 'split', true) }
  assert.equal(network.mode, 'split')
  assert.equal(clientRouting(explicitFull, network).target, 'primary')
  setManualNetworkMode([network], network, 'off')
  assert.equal(network.mode, 'off')
  assert.equal(clientRouting(explicitFull, network).target, 'primary')
  assert.equal(clientRouting(undefined, network).editableTarget, undefined)
  assert.equal(networkRoutingMode(network), 'split')
  assert.equal(networkParticipationMode(network, undefined, knownTarget), 'split')
  assert.equal(networkParticipationMode(network, 'full', knownTarget), 'full')
  assert.deepEqual(networkRoutingPolicy(network, 'full', false, 'direct'), { mode: 'off', target: 'direct' })
})

test('a previously valid full client with no target returns to full-direct when re-enabled', () => {
  const row = clientRouting({ ...client, mode: 'full' })
  assert.equal(row.target, 'direct')
  const off = participationPolicy({ mode: row.mode, target: row.editableTarget }, false, knownTarget)!
  assert.deepEqual(off, { mode: 'off', target: 'direct' })
  assert.deepEqual(participationPolicy(off, true, knownTarget), { mode: 'full', target: 'direct' })
})

test('a missing or unsupported target does not silently re-enable a full policy as Split', () => {
  for (const target of ['removed', 'block']) {
    assert.equal(networkParticipationMode({ ...lan, mode: 'off', target }, 'split', knownTarget), undefined)
    assert.equal(networkParticipationMode({ ...lan, mode: 'off', target }, 'full', knownTarget), undefined)
    const off = participationPolicy({ mode: 'full', target }, false, knownTarget)!
    assert.deepEqual(off, { mode: 'off', target })
    assert.equal(participationPolicy(off, true, knownTarget), undefined)
  }
  assert.equal(networkParticipationMode({ ...lan, mode: 'off', target: undefined }, 'full', knownTarget), undefined)
})

test('manual participation stages only the exact subnet policy, never ingress, DNS or clients', () => {
  const state = {
    networks: [] as Network[],
    lan: { interface: 'br0', additional_interfaces: ['br-guest'] },
    dns: { intercept: true },
    clients: [client],
  }
  const detected = { name: 'Ambiguous LAN', cidr: '192.168.30.0/24' }
  setManualNetworkMode(state.networks, undefined, 'off', detected)
  assert.equal(state.networks.length, 0)
  setManualNetworkMode(state.networks, undefined, 'split', detected)
  assert.deepEqual(state, {
    networks: [{ ...detected, mode: 'split' }],
    lan: { interface: 'br0', additional_interfaces: ['br-guest'] },
    dns: { intercept: true },
    clients: [client],
  })
})
