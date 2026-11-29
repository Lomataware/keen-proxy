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

export interface ClientRoutingPolicy {
  mode: RoutingMode | 'off'
  target?: string
  source: 'none' | 'network' | 'mixed' | 'own'
  editableTarget?: string
}

export interface ClientRoutingStatus {
  // Stored policy, including an override that may be inactive.
  saved: ClientRoutingPolicy
  // Policy the compiler actually applies.
  effective: ClientRoutingPolicy
  suppressed: boolean
}

export function clientRouting(client?: Client, network?: Network): ClientRoutingPolicy {
  const configuredMode = client?.mode || network?.mode
  const mode: ClientRoutingPolicy['mode'] = configuredMode ? configuredMode : 'off'
  const target = client?.target || network?.target || (mode === 'full' ? 'direct' : undefined)
  const source = client?.mode ? 'own' : !network ? 'none' : client?.target ? 'mixed' : 'network'
  // An off network's target may just be a fallback for other clients.
  const editableTarget = mode === 'off' ? client?.target : target
  return { mode, target, source, editableTarget }
}

// The compiler ignores a learned positive client policy when different MACs
// claim one IPv4 or one MAC has several IPv4 addresses in multi-LAN mode.
// Static IP policies and Off stay active.
export function clientRoutingView(
  client: Client | undefined,
  network: Network | undefined,
  addressConflict = false,
  bindingUnresolved = false,
): ClientRoutingStatus {
  const saved = clientRouting(client, network)
  const suppressed = (addressConflict || bindingUnresolved) && !!client && !client.ip && saved.source !== 'network' &&
    (saved.mode === 'full' || saved.mode === 'split')
  return { saved, effective: suppressed ? clientRouting(undefined, network) : saved, suppressed }
}

// Choosing a connection overrides only the target. The client keeps its own
// mode or continues inheriting the network mode.
export function clientTargetOverride(target: string | undefined, knownTarget: (target?: string) => string | undefined): Pick<Client, 'target'> | undefined {
  const known = knownTarget(target)
  return known ? { target: known } : undefined
}

// A suppressed override without a matching network would otherwise leave
// disabled controls and no reset action. A network-inheriting row has no
// override to clear.
export function canResetClientOverride(client: Client | undefined, network: Network | undefined, policy: ClientRoutingPolicy, suppressed: boolean): boolean {
  return !!client && (!!network || suppressed) && policy.source !== 'network'
}

// Reset either clears saved policy fields or removes a row created only by
// the routing editor for a discovered MAC.
export function resetClientOverride(clients: Client[], client: Client | undefined, network: Network | undefined, editorOnly: boolean) {
  if (!client || clientRouting(client, network).source === 'network') return
  if (editorOnly) {
    const index = clients.indexOf(client)
    if (index >= 0) clients.splice(index, 1)
    return
  }
  delete client.mode
  delete client.target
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
