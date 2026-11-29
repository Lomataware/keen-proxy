import type { Config, Mode, Network, RouterInterface } from './types'

function ip4(s: string): number | null {
  const parts = s.split('.')
  if (parts.length !== 4 || parts.some(part => !/^(0|[1-9]\d{0,2})$/.test(part) || +part > 255)) return null
  return parts.reduce((ip, part) => ip * 256 + +part, 0)
}

function range(cidr: string): [number, number] | undefined {
  const [base, length, extra] = cidr.split('/')
  const address = ip4(base)
  if (address === null || extra !== undefined || !/^(0|[1-9]\d?)$/.test(length) || +length > 32) return
  const size = 2 ** (32 - +length)
  const start = Math.floor(address / size) * size
  return [start, start + size - 1]
}

function overlaps(a: [number, number], b: [number, number]) {
  return a[0] <= b[1] && b[0] <= a[1]
}

export function inNet(ip: string, cidr: string): boolean {
  const address = ip4(ip)
  const subnet = range(cidr)
  return address !== null && !!subnet && address >= subnet[0] && address <= subnet[1]
}

interface DiscoveredLAN {
  cidr: string
  devices: RouterInterface[]
  overlapping: boolean
}

export function discoveredLANs(inventory: readonly RouterInterface[]) {
  const subnets = new Map<string, DiscoveredLAN>()
  for (const device of inventory) {
    if (device.role !== 'lan') continue
    for (const cidr of device.ipv4_subnets ?? []) {
      if (!range(cidr)) continue
      const subnet = subnets.get(cidr)
      if (!subnet) subnets.set(cidr, { cidr, devices: [device], overlapping: false })
      else if (!subnet.devices.some(entry => entry.name === device.name)) subnet.devices.push(device)
    }
  }
  const candidates = [...subnets.values()]
  for (const [i, subnet] of candidates.entries()) {
    for (const other of candidates.slice(i + 1)) {
      if (subnet.devices.every(device => other.devices.every(entry => entry.name === device.name))) continue
      if (!overlaps(range(subnet.cidr)!, range(other.cidr)!)) continue
      subnet.overlapping = other.overlapping = true
    }
  }
  // A host address identifies no client subnet, but it still proves an
  // overlap with another candidate. Suggest only prefixes that can enroll.
  return candidates.filter(subnet => {
    const bounds = range(subnet.cidr)!
    return bounds[0] !== bounds[1]
  })
}

type Draft = Pick<Config, 'lan' | 'networks'> & Partial<Pick<Config, 'clients'>>
interface DiscoveryContext {
  inventory?: readonly RouterInterface[]
  onlineIPs?: ReadonlyMap<string, string>
  // MACs whose learned positive policy is suppressed by an ambiguous ARP binding.
  bindingUnresolved?: ReadonlySet<string>
}

function hasOtherClientPolicy(config: Draft, subnet: DiscoveredLAN, context: DiscoveryContext, ingressSubnets: string[]) {
  return config.clients?.some(client => {
    if (client.mode !== 'split' && client.mode !== 'full') return false
    // A static IP keeps the policy active, so only learned policies are skipped.
    if (!client.ip && context.bindingUnresolved?.has(client.mac.toLowerCase())) return false
    const ip = client.ip || context.onlineIPs?.get(client.mac.toLowerCase())
    if (!ip) return true
    if (inNet(ip, subnet.cidr)) return false
    if (subnet.devices[0].ipv4_subnets?.some(cidr => inNet(ip, cidr))) return true
    return !ingressSubnets.some(cidr => inNet(ip, cidr))
  }) ?? false
}

export function discoveredLANState(config: Draft, subnet: DiscoveredLAN, context: DiscoveryContext = {}) {
  const selected = range(subnet.cidr)!
  const [start, end] = selected
  const device = subnet.devices[0]
  const ingress = device.name === config.lan.interface || !!config.lan.additional_interfaces?.includes(device.name)
  const otherIngress = [config.lan.interface, ...(config.lan.additional_interfaces ?? [])].filter(name => name !== device.name)
  // An enrolled ingress need not be a LAN suggestion, but a host address
  // alone does not identify its client subnet.
  const unknownIngress = context.inventory !== undefined && otherIngress.some(name =>
    !context.inventory?.some(link => link.name === name && link.ipv4_subnets?.some(cidr => {
      const bounds = range(cidr)
      return bounds && bounds[0] !== bounds[1]
    })))
  const ingressSubnets = (context.inventory ?? [])
    .filter(other => other.name !== device.name && (other.name === config.lan.interface || config.lan.additional_interfaces?.includes(other.name)))
    .flatMap(other => other.ipv4_subnets ?? [])
  const ingressRanges = ingressSubnets.flatMap(cidr => {
    const bounds = range(cidr)
    return bounds ? [bounds] : []
  })
  // Ingress covers the interface, not just the subnet selected by the user.
  const otherSubnets = ingress ? [] : (device.ipv4_subnets ?? [])
    .filter(cidr => cidr !== subnet.cidr).map(range)
  let network: Network | undefined
  let overlap = false
  let otherPolicy = false
  for (const existing of config.networks ?? []) {
    const bounds = range(existing.cidr)
    if (!bounds) {
      if (existing.cidr && existing.mode !== 'off') otherPolicy = true
      continue
    }
    if (!network && start === bounds[0] && end === bounds[1]) {
      network = existing
    } else {
      if (overlaps(selected, bounds)) overlap = true
      if (existing.mode !== 'off' && (otherSubnets.some(other => other && overlaps(other, bounds)) ||
          !ingressRanges.some(known => known[0] <= bounds[0] && known[1] >= bounds[1]))) otherPolicy = true
    }
  }
  const blocked = overlap ? 'overlap'
    : subnet.devices.length > 1 ? 'ambiguous'
    : (subnet.overlapping || ingressRanges.some(known => overlaps(selected, known))) ? 'discoveredOverlap'
    : unknownIngress ? 'unknownIngress'
    : device.name === config.lan.wan ? 'wan'
    : !ingress && otherPolicy ? 'otherPolicy'
    : !ingress && hasOtherClientPolicy(config, subnet, context, ingressSubnets) ? 'otherClient'
    : undefined
  const active = !!network && network.mode !== 'off'
  return { network, active, ingress, blocked }
}

// Only explicit actions mutate the shared draft; discovery itself never writes to it.
export function setDiscoveredLANMode(config: Draft, subnet: DiscoveredLAN, name: string, mode?: Mode, context?: DiscoveryContext) {
  const state = discoveredLANState(config, subnet, context)
  if (mode === 'off') {
    if (state.network) state.network.mode = 'off'
    return
  }
  if (state.blocked) return
  const next = mode ?? (state.active ? state.network!.mode : 'split')
  if (state.network) state.network.mode = next
  else config.networks = [...(config.networks ?? []), { name, cidr: subnet.cidr, mode: next }]
  if (!state.ingress) config.lan.additional_interfaces = [...(config.lan.additional_interfaces ?? []), subnet.devices[0].name]
}
