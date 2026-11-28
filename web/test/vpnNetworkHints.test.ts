import assert from 'node:assert/strict'
import test from 'node:test'
import { discoveredLANs } from '../src/lanDiscovery.ts'
import { routerVPNOptions } from '../src/routerInterface.ts'
import type { Config, RouterInterface } from '../src/types.ts'
import { stageVPNNetwork, vpnHintInterfaces, vpnHintPrefixes, vpnHintProblem } from '../src/vpnNetworkHints.ts'

const server: RouterInterface = { name: 'srv', label: 'Home VPN', role: 'vpn-server', kind: 'wireguard', up: true, ipv4_subnets: ['10.20.4.0/27'] }
const client: RouterInterface = { name: 'wg0', role: 'vpn-candidate', kind: 'wireguard', up: true, ipv4_subnets: ['10.21.0.0/24'] }
const lan: RouterInterface = { name: 'br0', role: 'lan', kind: 'bridge', up: true, ipv4_subnets: ['192.168.7.0/24'] }
const wan: RouterInterface = { name: 'eth3', role: 'wan', up: true, ipv4_subnets: ['198.51.100.0/24'] }
const inventory = [server, client, lan, wan]

function draft(): Pick<Config, 'lan' | 'networks'> {
  return { lan: { interface: lan.name, wan: wan.name }, networks: [{ name: 'LAN', cidr: '192.168.7.0/24', mode: 'split' }] }
}

test('declared servers and explicitly selected tunnels stay separate from LAN and outbound choices', () => {
  const config = draft()
  const before = structuredClone(config)
  assert.deepEqual(vpnHintInterfaces(inventory, config.lan), [server])
  assert.deepEqual(vpnHintPrefixes(server), ['10.20.4.0/27'])
  assert.deepEqual(discoveredLANs(inventory).map(entry => entry.cidr), ['192.168.7.0/24'])
  assert.deepEqual(routerVPNOptions(inventory, undefined, config.lan).map(option => option.value), [client.name])
  assert.deepEqual(config, before)
  // On firmware without server metadata, use a tunnel already chosen for ingress.
  config.lan.additional_interfaces = [client.name]
  assert.deepEqual(vpnHintInterfaces(inventory, config.lan), [server, client])
  config.lan.wan = server.name
  assert.deepEqual(vpnHintInterfaces(inventory, config.lan), [client])
  assert.deepEqual(vpnHintInterfaces([], config.lan), [])
})

test('VPN drafts require an explicit interface and canonical non-overlapping CIDR', () => {
  const config = draft()
  config.networks!.push({ name: 'Manual', cidr: '10.25.0.33/27', mode: 'off' })
  assert.equal(vpnHintProblem(config, inventory, null, '10.20.4.0/27'), 'interface')
  assert.equal(vpnHintProblem(config, inventory, client.name, '10.21.0.0/24'), 'interface')
  for (const raw of ['10.20.4.7/27', '10.20.4.7', '::/64', '0.0.0.0/0', '224.0.0.0/4']) {
    assert.equal(vpnHintProblem(config, inventory, server.name, raw), 'invalid', raw)
  }
  for (const raw of ['192.168.7.0/24', '10.25.0.0/24', '10.25.0.34/32', '198.51.100.0/25', '10.21.0.0/25']) {
    assert.equal(vpnHintProblem(config, inventory, server.name, raw), 'overlap', raw)
  }
  const before = structuredClone(config)
  assert.equal(stageVPNNetwork(config, [], server.name, '10.20.4.0/27'), false)
  assert.deepEqual(config, before)
  assert.equal(stageVPNNetwork(config, inventory, server.name, ' 10.20.4.0/27 '), true)
  assert.deepEqual(config.lan, before.lan)
  assert.deepEqual(config.networks, [...before.networks!, { name: 'Home VPN', cidr: '10.20.4.0/27', mode: 'off' }])
  assert.equal(stageVPNNetwork(config, inventory, server.name, '10.20.4.0/27'), false)
})

test('a server with no client subnet report permits entry but never turns its local host IP into a hint', () => {
  const noPrefix = { ...server, ipv4_subnets: undefined }
  const localHostOnly = { ...server, ipv4_subnets: ['10.20.4.1/32'] }
  assert.deepEqual(vpnHintPrefixes(noPrefix), [])
  assert.deepEqual(vpnHintPrefixes(localHostOnly), [])
  const config = draft()
  assert.equal(stageVPNNetwork(config, [noPrefix], server.name, ''), false)
  assert.equal(stageVPNNetwork(config, [noPrefix], server.name, '10.20.4.0/27'), true)
  assert.equal(config.networks!.at(-1)?.mode, 'off')
  assert.equal(config.lan.additional_interfaces, undefined)
})
