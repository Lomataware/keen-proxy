import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  canResetClientOverride, clientRouting, clientRoutingView, clientTargetOverride, networkParticipationMode,
  networkRoutingMode, networkRoutingPolicy, participationPolicy, policyNetwork, resetClientOverride,
  routingPolicy, selectedRouting, setManualNetworkMode,
} from '../src/clientRouting.ts'
import type { Client, Device, Network } from '../src/types.ts'

const lan: Network = { name: 'LAN', cidr: '192.168.7.0/24', mode: 'full', target: 'primary' }
const client: Client = { name: 'Device', mac: 'aa:bb:cc:dd:ee:01' }
const knownTarget = (target?: string) =>
  target === 'primary' || target === 'secondary' || target === 'direct' ? target : undefined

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

test('choosing a connection changes only the target and keeps inherited mode', () => {
  const inherited: Client = { ...client }
  Object.assign(inherited, clientTargetOverride('secondary', knownTarget)!)
  assert.deepEqual(inherited, { ...client, target: 'secondary' })
  assert.equal(clientRouting(inherited, lan).source, 'mixed')
  assert.equal(clientRouting(inherited, { ...lan, mode: 'off' }).mode, 'off')
  assert.equal(clientRouting(inherited, { ...lan, mode: 'split' }).mode, 'split')

  const explicit: Client = { ...client, mode: 'full', target: 'primary' }
  Object.assign(explicit, clientTargetOverride('direct', knownTarget)!)
  assert.deepEqual(explicit, { ...client, mode: 'full', target: 'direct' })
  assert.equal(clientRouting(explicit, { ...lan, mode: 'off' }).mode, 'full')

  assert.equal(clientTargetOverride('block', knownTarget), undefined)
  assert.equal(clientTargetOverride(undefined, knownTarget), undefined)
})

test('a conflicting learned override is inactive and falls back to its network policy', () => {
  const device: Device = { mac: client.mac, ip: '192.168.7.42', address_conflict: true }
  const env = { ...lan, name: 'Guest', cidr: '192.168.7.0/24', mode: 'split' as const, target: 'secondary' }
  const overrides: Client[] = [
    { ...client, mode: 'full', target: 'primary' },
    { ...client, target: 'primary' },
    { ...client, mode: 'split' },
  ]
  for (const override of overrides) {
    const view = clientRoutingView(override, env, device.address_conflict)
    assert.equal(view.suppressed, true)
    assert.deepEqual(view.effective, clientRouting(undefined, env))
    assert.equal(view.effective.mode, 'split')
    assert.equal(view.effective.target, 'secondary')
    assert.equal(view.saved.mode, override.mode || 'split')
    assert.equal(view.saved.target, override.target || 'secondary')
  }

  const withoutNetwork = clientRoutingView({ ...client, mode: 'full', target: 'primary' }, undefined, true)
  assert.equal(withoutNetwork.suppressed, true)
  assert.equal(withoutNetwork.effective.mode, 'off')

  const inheritedOnly = clientRoutingView(undefined, env, true)
  assert.equal(inheritedOnly.suppressed, false)
  assert.deepEqual(inheritedOnly.effective, clientRouting(undefined, env))

  const staticIP = clientRoutingView({ ...client, ip: '192.168.7.44', mode: 'full', target: 'primary' }, env, true)
  assert.equal(staticIP.suppressed, false)
  assert.equal(staticIP.effective.mode, 'full')
  assert.equal(staticIP.effective.target, 'primary')

  const off = clientRoutingView({ ...client, mode: 'off', target: 'primary' }, env, true)
  assert.equal(off.suppressed, false)
  assert.equal(off.effective.mode, 'off')
})

test('a MAC discovered at several IPv4 addresses keeps only static IP and Off overrides active', () => {
  const device: Device = { mac: client.mac, ip: '', binding_unresolved: true }
  const saved: Client = { ...client, mode: 'full', target: 'primary' }
  const view = clientRoutingView(saved, undefined, false, device.binding_unresolved)
  assert.equal(view.suppressed, true)
  assert.deepEqual(view.effective, clientRouting(undefined, undefined))
  assert.equal(view.saved.mode, 'full')
  assert.equal(view.saved.target, 'primary')

  const pinned = clientRoutingView({ ...saved, ip: '192.168.7.44' }, lan, false, true)
  assert.equal(pinned.suppressed, false)
  assert.equal(pinned.effective.mode, 'full')
  assert.equal(pinned.effective.target, 'primary')

  const off = clientRoutingView({ ...client, mode: 'off', target: 'primary' }, lan, false, true)
  assert.equal(off.suppressed, false)
  assert.equal(off.effective.mode, 'off')
})

test('a suppressed override without a network can still be reset', () => {
  const saved: Client = { name: 'TV', mac: client.mac, mode: 'full', target: 'primary' }
  const savedView = clientRoutingView(saved, undefined, true)
  assert.equal(savedView.suppressed, true)
  assert.equal(canResetClientOverride(saved, undefined, savedView.saved, savedView.suppressed), true)
  const savedRows = [saved]
  resetClientOverride(savedRows, saved, undefined, false)
  assert.deepEqual(savedRows, [saved])
  assert.deepEqual(saved, { name: 'TV', mac: client.mac })
  assert.equal(clientRoutingView(saved, undefined, true).suppressed, false)

  const editorOnly: Client = { name: '', mac: client.mac, mode: 'split' }
  const editorView = clientRoutingView(editorOnly, undefined, true)
  assert.equal(editorView.suppressed, true)
  assert.equal(canResetClientOverride(editorOnly, undefined, editorView.saved, editorView.suppressed), true)
  const editorRows = [editorOnly]
  resetClientOverride(editorRows, editorOnly, undefined, true)
  assert.deepEqual(editorRows, [])
  assert.deepEqual(editorOnly, { name: '', mac: client.mac, mode: 'split' })

  const unsuppressed: Client = { name: 'Phone', mac: client.mac, mode: 'full' }
  const unsuppressedView = clientRoutingView(unsuppressed, undefined, false)
  assert.equal(canResetClientOverride(unsuppressed, undefined, unsuppressedView.saved, unsuppressedView.suppressed), false)
  assert.equal(canResetClientOverride(undefined, undefined, savedView.saved, true), false)
})

test('reset removes only a discovered row created by the routing editor', () => {
  const discovered: Client = { name: '', mac: client.mac, mode: 'full' }
  const clients = [discovered]
  resetClientOverride(clients, discovered, lan, true)
  assert.deepEqual(clients, [])
  assert.deepEqual(discovered, { name: '', mac: client.mac, mode: 'full' })

  const saved: Client = { name: 'TV', mac: client.mac, mode: 'full', target: 'primary' }
  resetClientOverride([saved], saved, lan, false)
  assert.deepEqual(saved, { name: 'TV', mac: client.mac })

  const targetOnly: Client = { name: '', mac: client.mac, target: 'direct' }
  const untouched = [targetOnly]
  resetClientOverride(untouched, targetOnly, lan, true)
  assert.deepEqual(untouched, [])
  assert.deepEqual(targetOnly, { name: '', mac: client.mac, target: 'direct' })

  const inherited: Client = { name: '', mac: client.mac, mode: '' }
  resetClientOverride([inherited], inherited, lan, true)
  assert.deepEqual(inherited, { name: '', mac: client.mac, mode: '' })
  resetClientOverride([], undefined, lan, true)
})
