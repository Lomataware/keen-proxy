import type { Config, Connection, RouterInterface } from './types'
import { slugify } from './wgconf.ts'

// Only outbounds that the simple editor can reproduce without losing settings.
export function boundRouterInterface(connection: Connection): string | undefined {
  const { outbound } = connection
  if (connection.type !== 'singbox' || connection.endpoint || !outbound ||
      outbound.type !== 'direct' || Object.keys(outbound).length !== 2) return undefined
  const device = outbound.bind_interface
  return typeof device === 'string' && device.trim() ? device : undefined
}

// Retain the original ID verbatim so every existing routing reference remains valid.
export function editRouterInterface(connection: Connection, name: string, device: string | null): Connection {
  if (!device?.trim()) throw new Error('routerDevice')
  return {
    ...connection,
    name: name.trim() || connection.id,
    outbound: { ...connection.outbound, bind_interface: device },
  }
}

export function routerInterfaceName(device: RouterInterface): string {
  return device.label?.trim() || device.name
}

function isVPNCandidate(device: RouterInterface, lan?: Config['lan']) {
  return device.role === 'vpn-candidate' && device.name !== lan?.interface && device.name !== lan?.wan &&
    !lan?.additional_interfaces?.includes(device.name)
}

export function routerVPNOptions(inventory: readonly RouterInterface[], retained?: string, lan?: Config['lan']) {
  const choices = inventory.filter(device => isVPNCandidate(device, lan) || device.name === retained).map(device => {
    const label = routerInterfaceName(device)
    return { value: device.name, label: label === device.name ? label : `${label} (${device.name})` }
  })
  if (retained && !choices.some(option => option.value === retained)) {
    choices.unshift({ value: retained, label: retained })
  }
  return choices
}

export function canUseRouterVPN(inventory: readonly RouterInterface[] | null, value: string | null, retained?: string, lan?: Config['lan']) {
  return value !== null && (value === retained || inventory?.some(device => device.name === value && isVPNCandidate(device, lan)) === true)
}

// Keep the generated ID usable without asking for another field in the wizard.
export function routerInterfaceID(name: string, device: string, connections: readonly Connection[]): string {
  const slug = slugify(name) || slugify(device) || 'router-interface'
  // The compiler reserves failover-<id> for generated selectors.
  const base = slug === 'failover' || slug.startsWith('failover-') ? `router-${slug}`.slice(0, 32) : slug
  const taken = new Set(['direct', 'block', ...connections.map((connection) => connection.id)])
  let id = base
  for (let i = 2; taken.has(id); i++) {
    const suffix = `-${i}`
    id = base.slice(0, 32 - suffix.length) + suffix
  }
  return id
}
