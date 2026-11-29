import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  discoveredLANs, discoveredLANState as readState,
  setDiscoveredLANMode as updateMode,
} from '../src/lanDiscovery.ts'
import { canUseRouterVPN, routerVPNOptions } from '../src/routerInterface.ts'
import type { Client, Config, Network, RouterInterface } from '../src/types.ts'

const inventory: RouterInterface[] = [
  { name: 'br0', role: 'lan', up: true, ipv4_subnets: ['192.168.7.0/24'] },
  { name: 'br-guest', role: 'lan', up: false, ipv4_subnets: ['192.168.50.0/24', '192.168.51.0/24'] },
  { name: 'br-empty', role: 'lan', up: true },
  { name: 'eth3', role: 'wan', up: true, ipv4_subnets: ['198.51.100.0/24'] },
  { name: 'nwg0', label: 'Home WireGuard', role: 'vpn-server', up: true, ipv4_subnets: ['10.20.0.0/24'] },
  { name: 'wg0', role: 'vpn-candidate', up: false, ipv4_subnets: ['10.13.13.0/24'] },
  { name: 'wg-unknown', kind: 'wireguard', up: true, ipv4_subnets: ['10.30.0.0/24'] },
  { name: 'br-work', role: 'lan', up: true, ipv4_subnets: ['10.21.0.0/24'] },
]

const context = { inventory }
const discoveredLANState: typeof readState = (draft, subnet, evidence = context) => readState(draft, subnet, evidence)
const setDiscoveredLANMode: typeof updateMode = (draft, subnet, name, mode, evidence = context) =>
  updateMode(draft, subnet, name, mode, evidence)
const [primary, guest, guest2] = discoveredLANs(inventory)

function config() {
  return {
    lan: { interface: 'br0', wan: 'eth3', additional_interfaces: ['br-work'] },
    networks: [{ name: 'Work LAN', cidr: '10.21.0.0/24', mode: 'full', target: 'fi' }],
    dns: { listen: '127.0.0.1:5353' },
  } satisfies Pick<Config, 'lan' | 'networks'> & { dns: Pick<Config['dns'], 'listen'> }
}

test('LAN inventory uses only explicit LAN IPv4 prefixes, even when the interface is down', () => {
  const draft = config()
  const before = structuredClone(draft)
  assert.deepEqual(discoveredLANs(inventory).map(lan => lan.cidr), ['192.168.7.0/24', '192.168.50.0/24', '192.168.51.0/24', '10.21.0.0/24'])
  assert.deepEqual(discoveredLANState(draft, primary), { network: undefined, active: false, ingress: true, blocked: undefined })
  assert.deepEqual(draft, before)
})

test('explicit LAN selection stages split and one ingress; off preserves DNS, ingress and other policies', () => {
  const draft = config()
  const before = structuredClone(draft)
  setDiscoveredLANMode(draft, primary, 'Home')
  assert.deepEqual(draft.lan, before.lan)
  setDiscoveredLANMode(draft, guest, 'Guest')
  setDiscoveredLANMode(draft, guest2, 'Guest')
  assert.deepEqual(draft.lan.additional_interfaces, ['br-work', 'br-guest'])
  assert.deepEqual(draft.networks, [
    ...before.networks,
    { name: 'Home', cidr: primary.cidr, mode: 'split' },
    { name: 'Guest', cidr: guest.cidr, mode: 'split' },
    { name: 'Guest', cidr: guest2.cidr, mode: 'split' },
  ])
  setDiscoveredLANMode(draft, guest, 'Guest', 'off')
  assert.deepEqual(draft.networks.map(network => network.mode), ['full', 'split', 'off', 'split'])
  assert.deepEqual(draft.lan.additional_interfaces, ['br-work', 'br-guest'])
  assert.deepEqual(draft.dns, before.dns)
  assert.deepEqual(discoveredLANs([]), [])
  assert.equal(draft.networks[2].cidr, guest.cidr)
})

test('selection reuses a matching edited policy and blocks broader, narrower and ambiguous subnets', () => {
  const draft: Pick<Config, 'lan' | 'networks'> = config()
  const existing = { name: 'My edited guest network', cidr: '192.168.50.99/24', mode: 'full' as const, target: 'nl' }
  draft.networks!.push(existing)
  setDiscoveredLANMode(draft, guest, 'Guest')
  assert.equal(draft.networks!.length, 2)
  assert.strictEqual(draft.networks![1], existing)
  assert.deepEqual(existing, { name: 'My edited guest network', cidr: '192.168.50.99/24', mode: 'full', target: 'nl' })
  assert.equal(discoveredLANState(draft, guest).ingress, true)

  setDiscoveredLANMode(draft, guest, 'Guest', 'off')
  assert.deepEqual(existing, { name: 'My edited guest network', cidr: '192.168.50.99/24', mode: 'off', target: 'nl' })
  assert.equal(discoveredLANState(draft, guest).ingress, true)
  for (const cidr of ['192.168.50.0/23', '192.168.50.128/25', '192.168.50.0/24']) {
    const overlap: Pick<Config, 'lan' | 'networks'> = config()
    overlap.networks!.push({ name: 'Manual scope', cidr, mode: 'off' })
    if (cidr === guest.cidr) overlap.networks!.push({ ...existing })
    const before = structuredClone(overlap)
    assert.equal(discoveredLANState(overlap, guest).blocked, 'overlap')
    setDiscoveredLANMode(overlap, guest, 'Guest')
    assert.deepEqual(overlap, before)
  }

  const [ambiguous] = discoveredLANs([
    { name: 'br0', role: 'lan', up: true, ipv4_subnets: [guest.cidr] },
    { name: 'br-guest', role: 'lan', up: true, ipv4_subnets: [guest.cidr] },
  ])
  const fresh = config()
  const before = structuredClone(fresh)
  assert.equal(discoveredLANState(fresh, ambiguous).blocked, 'ambiguous')
  setDiscoveredLANMode(fresh, ambiguous, 'Guest')
  assert.deepEqual(fresh, before)
})

test('adding ingress cannot implicitly activate another configured subnet on the same interface', () => {
  const draft: Pick<Config, 'lan' | 'networks'> = config()
  draft.networks!.push({ name: 'Other guest subnet', cidr: guest2.cidr, mode: 'split' })
  const before = structuredClone(draft)
  assert.equal(discoveredLANState(draft, guest).blocked, 'otherPolicy')
  setDiscoveredLANMode(draft, guest, 'Guest')
  assert.deepEqual(draft, before)
})

test('overlapping discovered prefixes on different interfaces cannot be enabled before any policy exists', () => {
  const overlaps: RouterInterface[] = [
    { name: 'br0', role: 'lan', up: true, ipv4_subnets: ['192.168.7.0/24', '192.168.7.0/25'] },
    { name: 'br-guest', role: 'lan', up: true, ipv4_subnets: ['192.168.7.128/25'] },
  ]
  const [home, firstHalf, guest] = discoveredLANs(overlaps)
  const draft = { lan: { interface: 'br0', wan: 'eth3' }, networks: [] as Network[] }
  const before = structuredClone(draft)
  for (const subnet of [home, guest]) {
    assert.equal(discoveredLANState(draft, subnet, { inventory: overlaps }).blocked, 'discoveredOverlap')
    setDiscoveredLANMode(draft, subnet, 'Overlap', undefined, { inventory: overlaps })
  }
  assert.equal(discoveredLANState(draft, firstHalf, { inventory: overlaps }).blocked, undefined)
  assert.deepEqual(draft, before)
})

test('a host-only bridge is not offered but still marks an overlapping candidate', () => {
  const hostInventory: RouterInterface[] = [
    { name: 'br0', role: 'lan', up: true, ipv4_subnets: ['10.10.0.0/32'] },
    { name: 'br-guest', role: 'lan', up: true, ipv4_subnets: ['10.10.0.0/24'] },
    { name: 'br31', role: 'lan', up: true, ipv4_subnets: ['10.20.0.0/31'] },
  ]
  const list = discoveredLANs(hostInventory)
  assert.deepEqual(list.map(row => row.cidr), ['10.10.0.0/24', '10.20.0.0/31'])
  assert.equal(list[0].overlapping, true)
  assert.equal(list[1].overlapping, false)

  const draft = { lan: { interface: 'br0', wan: 'eth3' }, networks: [] as Network[] }
  assert.equal(readState(draft, list[0], { inventory: hostInventory }).blocked, 'discoveredOverlap')
  setDiscoveredLANMode(draft, list[0], 'Guest', undefined, { inventory: hostInventory })
  assert.deepEqual(draft, { lan: { interface: 'br0', wan: 'eth3' }, networks: [] })

  // A manual /32 policy is still valid and overlaps the proposal.
  draft.networks.push({ name: 'Host', cidr: '10.10.0.0/32', mode: 'split' })
  assert.equal(readState(draft, list[0], { inventory: hostInventory }).blocked, 'overlap')
})

test('automatic ingress protects explicit client policies outside the selected subnet', () => {
  const mac = '02:00:00:00:00:10'
  const client: Client = { name: 'Phone', mac, mode: 'full', target: 'fi' }
  for (const [ip, online] of [
    ['192.168.51.7', '192.168.7.7'], // explicit static address takes precedence
    [undefined, '192.168.51.7'],
    [undefined, undefined], // unresolved explicit policy on an unknown interface
  ]) {
    const draft = { ...config(), clients: [{ ...client, ip }] }
    const context = { inventory, onlineIPs: online ? new Map([[mac, online]]) : new Map<string, string>() }
    const before = structuredClone(draft)
    assert.equal(discoveredLANState(draft, guest, context).blocked, 'otherClient')
    setDiscoveredLANMode(draft, guest, 'Guest', undefined, context)
    assert.deepEqual(draft, before)
  }
  const draft = { ...config(), clients: [client, { ...client, mode: 'off' as const, mac: '02:00:00:00:00:20' }] }
  const context = { inventory, onlineIPs: new Map([[mac, '192.168.7.7']]) }
  setDiscoveredLANMode(draft, guest, 'Guest', undefined, context)
  assert.equal(discoveredLANState(draft, guest, context).ingress, true)
  assert.deepEqual(draft.clients[0], client)
})

test('an unresolved learning binding does not block a subnet for its inactive client policy', () => {
  const mac = '02:00:00:00:00:10'
  const draft = { ...config(), clients: [{ name: 'Phone', mac, mode: 'full' as const, target: 'fi' }] }
  const unresolved = { inventory, bindingUnresolved: new Set([mac]) }
  assert.equal(discoveredLANState(draft, guest, unresolved).blocked, undefined)
  setDiscoveredLANMode(draft, guest, 'Guest', undefined, unresolved)
  assert.equal(discoveredLANState(draft, guest, unresolved).ingress, true)
  assert.equal(draft.clients[0]!.mode, 'full')

  const pinned = { ...config(), clients: [{ name: 'Phone', mac, ip: '192.168.51.7', mode: 'full' as const, target: 'fi' }] }
  assert.equal(discoveredLANState(pinned, guest, unresolved).blocked, 'otherClient')
})

test('VPN creation shows only candidates, while edit retains a legacy or missing saved binding', () => {
  const candidate = { value: 'wg0', label: 'wg0' }
  assert.deepEqual(routerVPNOptions(inventory), [candidate])
  assert.deepEqual(routerVPNOptions(inventory, 'wg0'), [candidate])
  assert.deepEqual(routerVPNOptions(inventory, 'nwg0'), [
    { value: 'nwg0', label: 'Home WireGuard (nwg0)' }, candidate,
  ])
  assert.deepEqual(routerVPNOptions(inventory, 'offline'), [
    { value: 'offline', label: 'offline' }, candidate,
  ])
  assert.deepEqual(routerVPNOptions(inventory.filter(device => device.role !== 'vpn-candidate')), [])
})

test('reload or failed inventory invalidates candidate selections but not the original edit binding', () => {
  assert.equal(canUseRouterVPN(inventory, 'wg0'), true)
  for (const snapshot of [null, [], [{ name: 'wg0', role: 'vpn-server', up: true } satisfies RouterInterface]]) {
    assert.equal(canUseRouterVPN(snapshot, 'wg0'), false)
    assert.equal(canUseRouterVPN(snapshot, 'wg0', 'nwg0'), false)
    assert.equal(canUseRouterVPN(snapshot, 'nwg0', 'nwg0'), true)
  }
})

test('new VPN profiles cannot use an ingress staged in the same draft', () => {
  const lan = { interface: 'br0', wan: 'eth3', additional_interfaces: ['wg0'] }
  assert.equal(canUseRouterVPN(inventory, 'wg0', undefined, lan), false)
  assert.deepEqual(routerVPNOptions(inventory, undefined, lan), [])
  assert.equal(canUseRouterVPN(inventory, 'wg0', 'wg0', lan), true)
})

test('a point-to-point ingress without known subnets blocks automatic participation', () => {
  for (const ipv4_subnets of [undefined, ['10.23.0.1/32']]) {
    const tun: RouterInterface = { name: 'tun0', up: true, kind: 'tun', ipv4_subnets }
    const withTunnel = [...inventory, tun]
    const draft = { lan: { interface: 'br0', wan: 'eth3', additional_interfaces: ['tun0'] }, networks: [] as Network[] }
    const guest = discoveredLANs(withTunnel).find(row => row.cidr === '192.168.50.0/24')!
    assert.equal(readState(draft, guest, { inventory: withTunnel }).blocked, 'unknownIngress')
    updateMode(draft, guest, 'Guest', 'split', { inventory: withTunnel })
    assert.deepEqual(draft.networks, [])
    assert.deepEqual(draft.lan.additional_interfaces, ['tun0'])
  }
})

test('overlap checks prefixes on configured ingress even when the interface role excludes LAN suggestions', () => {
  for (const role of ['vpn-server', 'wan', undefined] as const) {
    const alternate = { name: 'nwg0', role, up: true, ipv4_subnets: ['192.168.50.0/25'] }
    const fullInventory = [...inventory.filter(device => device.name !== alternate.name), alternate]
    const subnets = discoveredLANs(fullInventory)
    assert.ok(!subnets.some(subnet => subnet.cidr === '192.168.50.0/25'))
    const draft = { lan: { interface: 'br0', wan: 'eth3', additional_interfaces: ['nwg0'] }, networks: [] as Network[] }
    assert.equal(discoveredLANState(draft, guest, { inventory: fullInventory }).blocked, 'discoveredOverlap')
    setDiscoveredLANMode(draft, guest, 'Guest', undefined, { inventory: fullInventory })
    assert.deepEqual(draft.networks, [])
    assert.deepEqual(draft.lan.additional_interfaces, ['nwg0'])
  }
})

test('a known disjoint WireGuard ingress does not block adding a discovered LAN', () => {
  const tunnel: RouterInterface = {
    name: 'nwg0', kind: 'wireguard', role: 'vpn-server', up: true, ipv4_subnets: ['10.23.0.0/24'],
  }
  const context = { inventory: [...inventory.filter(device => device.name !== tunnel.name), tunnel] }
  const draft = { lan: { interface: 'br0', wan: 'eth3', additional_interfaces: ['nwg0'] }, networks: [] as Network[] }
  assert.ok(!discoveredLANs(context.inventory).some(subnet => subnet.cidr === '10.23.0.0/24'))
  setDiscoveredLANMode(draft, guest, 'Guest', 'split', context)
  assert.deepEqual(draft.lan.additional_interfaces, ['nwg0', 'br-guest'])
  assert.deepEqual(draft.networks.map(network => [network.cidr, network.mode]), [[guest.cidr, 'split']])
})

test('off-link active policies prevent automatic ingress; confined or off policies do not', () => {
  const draft: Pick<Config, 'lan' | 'networks'> = config()
  const policy: Network = { name: 'Routed office', cidr: '10.70.0.0/16', mode: 'split' }
  draft.networks!.push(policy)
  const before = structuredClone(draft)
  assert.equal(discoveredLANState(draft, guest).blocked, 'otherPolicy')
  setDiscoveredLANMode(draft, guest, 'Guest')
  assert.deepEqual(draft, before)
  draft.networks![1].mode = 'off'
  setDiscoveredLANMode(draft, guest, 'Guest')
  assert.equal(discoveredLANState(draft, guest).ingress, true)
})
