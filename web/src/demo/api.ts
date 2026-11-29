import { catalog, createDemo } from './model.ts'
import { DEMO_JOURNAL_LIMIT, DEMO_TICK_MS } from './telemetry.ts'
import { createDemoUpdates, demoRevision } from './updates.ts'
import type { Config, Connection, JournalKind, LinkPreview, Status, SubscriptionPreview, TProxyReadiness, UpdatePreferences, UpdateSelection } from '../types'
import type { KernelFeature, KernelModuleDiagnostics, RouterInterface } from '../types'
import type { ResourceExport, ResourceFormat, ResourceList, ResourcePreview } from '../resourceExchange'

const demo = createDemo()
const updates = createDemoUpdates()
const resourceFileUnavailable = 'Resource file conversion requires the Go backend.'

// The demo accepts only metadata previews; it never connects to the supplied endpoint.
function parseLink(link: string): LinkPreview {
  const url = new URL(link)
  return { type: 'link', name: decodeURIComponent(url.hash.slice(1)) || 'Demo connection', protocol: url.protocol === 'tt:' ? 'trusttunnel' : url.protocol.slice(0, -1), server: url.hostname, port: Number(url.port) || 443, tls: url.protocol === 'tt:' || url.searchParams.get('security') !== 'none' }
}

function download(data: unknown, type: string) {
  return URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type }))
}

function redactInterfaces(lan: Config['lan'], networks: Config['networks']) {
  const aliases = new Map<string, string>()
  function alias(kind: string, name: string) {
    if (!name) return name
    const key = `${kind}\0${name}`
    let value = aliases.get(key)
    if (!value) {
      value = `${kind}:${aliases.size + 1}`
      aliases.set(key, value)
    }
    return value
  }
  lan.interface = alias('interface', lan.interface)
  lan.wan = alias('interface', lan.wan)
  if (lan.additional_interfaces) lan.additional_interfaces = lan.additional_interfaces.map(name => alias('interface', name))
  // A detected kernel name can be stored as a network label. Alias every
  // network name in the support-only export; ordinary backups keep originals.
  for (const network of networks ?? []) network.name = alias('network', network.name)
}

// Poll the local journal and deliver only records added after subscription.
function journalStream(kind: JournalKind) {
  let cursor = demo.journal(kind, { limit: 1 }).entries[0]?.id ?? 0
  const stream = {
    onopen: null as ((event: Event) => void) | null,
    onmessage: null as ((event: MessageEvent) => void) | null,
    close() { clearInterval(timer); stream.onopen = null; stream.onmessage = null },
  }
  const timer = setInterval(() => {
    const { entries, generation } = demo.journal(kind, { limit: DEMO_JOURNAL_LIMIT })
    for (const entry of entries.reverse()) {
      if (entry.id <= cursor) continue
      cursor = entry.id
      stream.onmessage?.(new MessageEvent('message', { data: JSON.stringify({ ...entry, generation }), lastEventId: generation }))
    }
  }, DEMO_TICK_MS)
  queueMicrotask(() => stream.onopen?.(new Event('open')))
  return stream
}

// Identical caller contract to the router API; all effects stay in this module's memory.
export const api = {
  diagnosticCheck: async (connection: string) => demo.diagnostics(connection),
  diagnosticBundle: async (): Promise<Blob> => { throw new Error('Diagnostics archives are available on the router only') },
  kernelModules: async (): Promise<KernelModuleDiagnostics> => ({
    guard: { state: 'unknown' }, tproxy: { state: 'unknown' }, token_required: true,
  }),
  loadKernelModule: async (_feature: KernelFeature, _oneShotToken?: string): Promise<KernelModuleDiagnostics> => {
    throw new Error('Firmware module loading is available on the router only')
  },
  setKernelModuleAutoload: async (_feature: KernelFeature, _enabled: boolean, _oneShotToken?: string): Promise<KernelModuleDiagnostics> => {
    throw new Error('Firmware module startup settings are available on the router only')
  },
  tproxyReadiness: async (): Promise<TProxyReadiness> => ({ state: 'ready' }),
  retryTProxy: async (): Promise<void> => { throw new Error('TPROXY startup recovery is available on the router only') },
  catalog: async () => structuredClone(catalog),
  features: async () => ({ demo: true, dns: { route: demo.dnsExit(), checked: new Date().toISOString(), fallbacks: 0, blocked: 18 }, filters: [] }),
  previewPreset: async (config: Config, id: string, target: string, index?: number) => demo.preview(config, id, target, index),
  resourceExchangeAvailable: false,
  previewResources: async (_format: ResourceFormat, _file: Blob): Promise<ResourcePreview> => { throw new Error(resourceFileUnavailable) },
  exportResources: async (_format: ResourceFormat, _list: ResourceList): Promise<ResourceExport> => { throw new Error(resourceFileUnavailable) },
  refreshFilters: async () => ({ demo: true }),
  checkDNS: async (config: Config) => {
    const route = demo.checkDNS(config)
    return { demo: true, rcode: route === 'block' ? 2 : 0, latency_ms: 0, route: `simulated: ${route}`, error: route === 'block' ? 'Configured DNS path is unavailable' : undefined }
  },
  geoip: async () => demo.geoip(),
  updateGeo: async (id = '') => demo.updateGeo(id),
  lookupGeo: async (ip: string, id = '') => demo.lookupGeo(ip, id),
  previousConfig: async () => demo.previous(),
  importYAML: async (_yaml: string | Blob): Promise<Config> => { throw new Error('YAML import is available in the router application. This browser demo does not parse credentials or configuration files.') },
  domains: async () => demo.domains(),
  resolveDomains: async (names: string[], _preview = false) => demo.domains(names),
  login: async (_token: string) => ({ ok: true }),
  logout: async () => ({ ok: true }),
  session: async (_open = false) => ({ authed: true, trusted: false, ip: '192.0.2.100' }),
  status: async (): Promise<Status> => {
    const { current: version } = updates.status()
    return {
      ...demo.status(),
      build: { version, variant: 'lite', arch: 'arm64', revision: version ? demoRevision(version) : undefined },
    }
  },
  updates: async () => updates.status(),
  checkUpdates: async () => updates.check(),
  saveUpdatePreferences: async (prefs: UpdatePreferences) => updates.save(prefs),
  installUpdate: async (selection: UpdateSelection) => updates.install(selection),
  config: async () => demo.config(),
  saveConfig: async (config: Config) => demo.save(config),
  validateConfig: async (config: Config) => { demo.validate(config); return { ok: true } },
  devices: async () => [
    { mac: '02:00:00:00:00:10', ip: '192.168.7.10', client: 'Phone', mode: 'full' as const, hostname: 'phone.local', hostname_source: 'dhcp' as const },
    { mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.7.20', client: 'TV', mode: 'split' as const },
    { mac: 'aa:bb:cc:dd:ee:02', ip: '192.168.7.30', client: 'Work laptop', mode: 'off' as const },
    { mac: '02:00:00:00:00:40', ip: '192.168.7.40', hostname: 'nas.local', hostname_source: 'dns' as const },
  ],
  interfaces: async (): Promise<RouterInterface[]> => [
    { name: 'br0', label: 'LAN', up: true, kind: 'bridge', role: 'lan', ipv4_subnets: ['192.168.7.0/24'] },
    { name: 'br-guest', label: 'Guest', up: true, kind: 'bridge', role: 'lan', ipv4_subnets: ['192.168.50.0/24'] },
    { name: 'eth3', label: 'Internet', up: true, kind: 'ether', role: 'wan', ipv4_subnets: ['198.51.100.0/24'] },
    { name: 'nwg0', label: 'Home WireGuard', up: true, kind: 'wireguard', role: 'vpn-server', ipv4_subnets: ['10.20.0.0/24'] },
    { name: 'wg0', up: false, kind: 'wireguard', role: 'vpn-candidate' },
  ],
  parseLink: async (link: string) => parseLink(link),
  subscriptionPreview: async (_url: string): Promise<SubscriptionPreview> => { throw new Error('Subscription preview requires the router backend.') },
  subscriptionRefresh: async (_id: string, _force = false) => ({ ok: true }),
  // The demo never stages feed updates, so there is nothing to force-apply.
  subscriptionApply: async (_id: string, _configRevision: string, _pendingRevision: string): Promise<{ ok: boolean }> => { throw new Error('No pending subscription update.') },
  importAmnezia: async (_uri: string): Promise<{ profiles: Connection[] }> => { throw new Error('amnezia_demo_unavailable') },
  stats: async (series = false) => demo.stats(series),
  hosts: async (tag: string, q = '', limit = 200) => {
    const hosts = (demo.stats(false).outbounds?.find(o => o.tag === tag)?.top ?? []).filter(h => h.host.toLowerCase().includes(q.toLowerCase()))
    return { hosts: hosts.slice(0, limit), total: hosts.length }
  },
  journal: async (kind: JournalKind, params: Record<string, string | number | undefined>) => demo.journal(kind, params),
  journalStream,
  journalExportURL: (kind: JournalKind, _since: string) => download(demo.journal(kind, { limit: DEMO_JOURNAL_LIMIT }).entries, 'application/json'),
  configExportURL: (redacted = false) => {
    const config = demo.config()
    if (!redacted) return download(config, 'application/json')

    // Match the support-only field policy in internal/api/yaml.go. Copy only
    // connection metadata so new protocol payloads cannot leak by default.
    delete config.local_presets
    redactInterfaces(config.lan, config.networks)
    config.dns.upstreams = ['REDACTED']
    delete config.dns.bypass_sources
    // Browser saves do not migrate the legacy single-database URL.
    if (config.geoip.url) config.geoip.url = 'REDACTED'
    for (const db of config.geoip.databases) if (db.url) db.url = 'REDACTED'
    if (config.failover) config.failover.url = 'REDACTED'
    for (const source of config.filters?.sources ?? []) source.url = 'REDACTED'
    for (const sub of config.subscriptions ?? []) sub.url = 'REDACTED'
    for (const group of config.groups ?? []) delete group.disabled_entries
    config.connections = config.connections?.map(({ id, name, type, disabled, fallback, subscription }) => ({
      id, name, type, disabled, fallback, subscription, link: 'REDACTED',
    })) ?? null

    // A JSON object is a YAML flow mapping.
    return URL.createObjectURL(new Blob([
      '# SUPPORT ONLY — secrets removed; not a restorable backup\n',
      JSON.stringify({ ...config, redacted: true }, null, 2),
    ], { type: 'application/yaml' }))
  },
} satisfies typeof import('../api').api

// Demo sessions are always local and never request authentication.
export function setUnauthorizedHandler(_fn: () => void) {}
