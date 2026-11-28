import { canonicalEntry } from './activation.ts'
import { inNet } from './lanDiscovery.ts'
import { routerInterfaceName } from './routerInterface.ts'
import type { Config, RouterInterface } from './types'

type Draft = Pick<Config, 'lan' | 'networks'>

const tunnelKinds = ['wireguard', 'tun', 'tap', 'tuntap']
const unusableIPv4 = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4']

function overlaps(a: string, b: string): boolean {
  return inNet(a.split('/')[0], b) || inNet(b.split('/')[0], a)
}

function validPrefix(cidr: string): boolean {
  if (!cidr.includes('/') || cidr.includes(':')) return false
  const entry = canonicalEntry(cidr)
  return entry.type === 'ip_cidr' && entry.value === cidr && !unusableIPv4.some(range => overlaps(cidr, range))
}

export function isVPNIngress(name: string, lan: Draft['lan']): boolean {
  return name === lan.interface || !!lan.additional_interfaces?.includes(name)
}

function canUseHints(device: RouterInterface, lan: Draft['lan']): boolean {
  if (device.name === lan.wan || device.name === 'lo' || device.role === 'wan' || device.role === 'lan') return false
  return device.role === 'vpn-server' || (tunnelKinds.includes(device.kind ?? '') && isVPNIngress(device.name, lan))
}

export function vpnHintInterfaces(inventory: readonly RouterInterface[], lan: Draft['lan']) {
  return inventory.filter(device => canUseHints(device, lan))
}

export function vpnHintPrefixes(device: RouterInterface) {
  // A directly assigned /32 is the router's address, not a client subnet.
  return (device.ipv4_subnets ?? []).filter(cidr => !cidr.endsWith('/32') && validPrefix(cidr))
}

export function vpnHintProblem(draft: Draft, inventory: readonly RouterInterface[], name: string | null, raw: string) {
  const device = inventory.find(row => row.name === name)
  if (!device || !canUseHints(device, draft.lan)) return 'interface'
  const cidr = raw.trim()
  if (!validPrefix(cidr)) return 'invalid'
  if (draft.networks?.some(network => overlaps(network.cidr, cidr)) ||
      inventory.some(row => row !== device && row.ipv4_subnets?.some(prefix => overlaps(prefix, cidr)))) return 'overlap'
  return undefined
}

export function stageVPNNetwork(draft: Draft, inventory: readonly RouterInterface[], name: string | null, raw: string): boolean {
  if (vpnHintProblem(draft, inventory, name, raw)) return false
  const device = inventory.find(row => row.name === name)!
  // A subnet policy is not an interface binding. Interception stays unchanged.
  draft.networks = [...(draft.networks ?? []), { name: routerInterfaceName(device), cidr: raw.trim(), mode: 'off' }]
  return true
}
