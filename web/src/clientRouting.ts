import { inNet } from './lanDiscovery.ts'
import type { Client, Network } from './types'

export type RoutingMode = 'split' | 'full'
type Policy = { mode: RoutingMode | 'off'; target?: string }

function ipv6Address(ip: string): bigint | undefined {
  if (!ip.includes(':') || !/^[\da-f:.]+$/i.test(ip)) return
  try {
    // URL validates and canonicalizes compressed and IPv4-mapped addresses locally.
    const [head, tail] = new URL(`http://[${ip}]/`).hostname.slice(1, -1).split('::')
    const groups = head ? head.split(':') : []
    if (tail !== undefined) {
      const suffix = tail ? tail.split(':') : []
      groups.push(...Array<string>(8 - groups.length - suffix.length).fill('0'), ...suffix)
    }
    return BigInt(`0x${groups.map(group => group.padStart(4, '0')).join('')}`)
  } catch {
    return undefined
  }
}

// Like the compiler, use the first configured prefix, even if it is off.
export function policyNetwork(networks: readonly Network[], ip: string): Network | undefined {
  if (!ip) return
  if (!ip.includes(':')) return networks.find(network => inNet(ip, network.cidr))
  const address = ipv6Address(ip)
  if (address === undefined) return
  return networks.find(({ cidr }) => {
    const [base, length, extra] = cidr.split('/')
    if (extra !== undefined || !/^(0|[1-9]\d{0,2})$/.test(length) || +length > 128) return false
    const start = ipv6Address(base)
    const shift = BigInt(128 - +length)
    return start !== undefined && (address >> shift) === (start >> shift)
  })
}

export function clientRouting(client?: Client, network?: Network) {
  const mode = client?.mode || network?.mode || 'off'
  const target = client?.target || network?.target || (mode === 'full' ? 'direct' : undefined)
  const source = client?.mode ? 'own' : !network ? 'none' : client?.target ? 'mixed' : 'network'
  // An off network's target may just be a fallback for other clients.
  const editableTarget = mode === 'off' ? client?.target : target
  return { mode, target, source, editableTarget } as const
}

export function selectedRouting({ mode, target }: Policy): RoutingMode {
  // While off, a stored target is the only representation of a planned full policy.
  return mode === 'full' || (mode === 'off' && target) ? 'full' : 'split'
}

export function routingPolicy(mode: RoutingMode, on: boolean, target?: string): Policy | undefined {
  if (mode === 'full' && (!target || target === 'block')) return
  return { mode: on ? mode : 'off', target: mode === 'full' ? target : undefined }
}

export function participationPolicy(policy: Policy, on: boolean, knownTarget: (target?: string) => string | undefined): Policy | undefined {
  if (selectedRouting(policy) === 'split') return routingPolicy('split', on)
  const target = policy.target || 'direct' // A saved full client without a target routes directly.
  if (!on) return { mode: 'off', target }
  return routingPolicy('full', true, knownTarget(target))
}

export function networkRoutingMode(network?: Network, remembered?: RoutingMode): RoutingMode {
  return network?.mode === 'full' || network?.mode === 'split' ? network.mode : remembered ?? 'split'
}

export function networkRoutingPolicy(network: Network | undefined, mode: RoutingMode, on: boolean, target?: string): Policy | undefined {
  const next = routingPolicy(mode, on, target)
  if (!next) return
  // The compiler reads the network target as a client fallback even in split/off mode.
  return { mode: next.mode, target: mode === 'split' ? network?.target : target }
}

// This path writes a policy only. It is never allowed to infer or edit ingress.
export function setManualNetworkMode(networks: Network[], network: Network | undefined, mode: Policy['mode'], detected?: Pick<Network, 'name' | 'cidr'>) {
  if (network) network.mode = mode
  else if (detected && mode === 'split') networks.push({ ...detected, mode })
}

export function networkParticipationMode(network: Network | undefined, remembered: RoutingMode | undefined, knownTarget: (target?: string) => string | undefined): RoutingMode | undefined {
  const target = network?.target
  if (target && !knownTarget(target)) return
  const mode = networkRoutingMode(network, remembered)
  if (mode === 'full' && !target) return
  return mode
}
