import type { Connection, DiagnosticReport, Catalog, FeatureStatus, DNSCheck, Config, GeoLookup, GeoStatus, Device, DomainStatus, Session, HostStat, JournalKind, JournalPage, LinkPreview, StatsSnapshot, Status, SubscriptionPreview } from './types'
import type { TProxyReadiness, UpdatePreferences, UpdateSelection, UpdateStatus } from './types'
import type { KernelFeature, KernelModuleDiagnostics, RouterInterface } from './types'
import type { ResourceExport, ResourceFormat, ResourceList, ResourcePreview } from './resourceExchange'
import { ApiError } from './apiError.ts'

export { ApiError } from './apiError.ts'

// The shell uses this callback to show login after an unauthorized request.
let onUnauthorized: () => void = () => {}
let authSession = 0
// Register the application-wide handler for expired or missing authentication.
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
}

// Preserve status even when an older build or intermediary sends plain text.
function httpError(status: number, text: string): ApiError {
  let detail: unknown
  try { ({ error: detail } = JSON.parse(text)) } catch { /* Use the status below. */ }
  const message = typeof detail === 'string' && detail ? detail : `HTTP ${status}`
  return new ApiError(status, message)
}

type RequestOptions = { fileType?: string; oneShotToken?: string }

// Share cookie authentication and the login handler across JSON and file requests.
async function send(method: string, path: string, body?: unknown, { fileType = 'application/octet-stream', oneShotToken }: RequestOptions = {}): Promise<Response> {
  const requestedIn = authSession
  const file = body instanceof Blob ? body : undefined
  const contentHeaders = body === undefined ? undefined : { 'Content-Type': file ? fileType : 'application/json' }
  const res = await fetch(path, {
    method,
    credentials: oneShotToken ? 'omit' : 'same-origin',
    redirect: oneShotToken ? 'error' : 'follow',
    headers: oneShotToken ? { ...contentHeaders, Authorization: `Bearer ${oneShotToken}` } : contentHeaders,
    body: file ?? (body === undefined ? undefined : JSON.stringify(body)),
  })
  if (!res.ok) {
    if (res.status === 401 && path !== '/api/login' && path !== '/api/logout' &&
        !oneShotToken && requestedIn === authSession) onUnauthorized()
    throw httpError(res.status, await res.text())
  }
  return res
}

async function request<T>(method: string, path: string, body?: unknown, options?: RequestOptions): Promise<T> {
  const text = await (await send(method, path, body, options)).text()
  return (text ? JSON.parse(text) : undefined) as T
}

// Reject an intermediary's HTML response before the browser saves it as a ZIP.
async function diagnosticBundle(): Promise<Blob> {
  const res = await send('GET', '/api/diagnostics/bundle')
  const mime = res.headers.get('Content-Type')?.split(';', 1)[0]
  if (mime?.trim().toLowerCase() !== 'application/zip') {
    throw new ApiError(res.status, 'Expected a diagnostics ZIP archive')
  }
  return res.blob()
}

// Typed API boundary; callers own draft changes and EventSource cleanup.
export const api = {
 diagnosticCheck:(connection:string)=>request<DiagnosticReport>('POST','/api/diagnostics/check',{connection}),
 diagnosticBundle,
 kernelModules:()=>request<KernelModuleDiagnostics>('GET','/api/diagnostics/kernel-modules'),
 loadKernelModule:(feature:KernelFeature, oneShotToken?:string)=>request<KernelModuleDiagnostics>(
   'POST',`/api/diagnostics/kernel-modules/${feature}/load`,undefined,{ oneShotToken }),
 setKernelModuleAutoload:(feature:KernelFeature, enabled:boolean, oneShotToken?:string)=>request<KernelModuleDiagnostics>(
   'PUT',`/api/diagnostics/kernel-modules/${feature}/autoload`,{enabled},{ oneShotToken }),
 tproxyReadiness:()=>request<TProxyReadiness>('GET','/api/diagnostics/tproxy'),
 retryTProxy: async (): Promise<void> => { await send('POST', '/api/diagnostics/tproxy/retry') },
 catalog:()=>request<Catalog>('GET','/api/catalog'),
 features:()=>request<FeatureStatus>('GET','/api/features'),
 previewPreset:(config:Config,id:string,target:string,index?:number)=>request<{config:Config;diff:{added:string[];removed:string[]}}>('POST','/api/presets/preview',{config,id,target,index}),
 resourceExchangeAvailable: true,
 previewResources: (format: ResourceFormat, file: Blob) => request<ResourcePreview>('POST', `/api/resources/preview?format=${format}`, file),
 exportResources: (format: ResourceFormat, list: ResourceList) => request<ResourceExport>('POST', `/api/resources/export?format=${format}`, list),
 refreshFilters:()=>request<unknown>('POST','/api/filters/refresh'),
 checkDNS:(cfg:Config)=>request<DNSCheck>('POST','/api/dns/check',cfg),
 // Country databases of the applied configuration; an id targets one database, even a disabled one.
 geoip:()=>request<GeoStatus>('GET','/api/geoip'),
 updateGeo:(id='')=>request<GeoStatus>('POST','/api/geoip/update',{id}),
 lookupGeo:(ip:string,id='')=>request<GeoLookup>('POST','/api/geoip/lookup',{ip,id}),
 previousConfig:()=>request<Config>('GET','/api/config/previous'),
 importYAML: (yaml: string | Blob) => request<Config>('POST', '/api/config/import',
   typeof yaml === 'string' ? new Blob([yaml]) : yaml, { fileType: 'application/yaml' }),

  domains: () => request<DomainStatus>('GET', '/api/domains'),
  resolveDomains: (names: string[], preview = false) => request<DomainStatus>('POST', '/api/domains/resolve', { names, preview }),
  login: (token: string) => request<{ ok: boolean }>('POST', '/api/login', { token }),
  logout: async () => {
    try {
      return await request<{ ok: boolean }>('POST', '/api/logout')
    } finally {
      // Late responses for the logged-out session must not log out its successor.
      authSession++
    }
  },
  // open=true audits trusted-network access when the panel is opened.
  session: (open = false) => request<Session>('GET', `/api/session${open ? '?open=1' : ''}`),
  status: () => request<Status>('GET', '/api/status'),
  updates: () => request<UpdateStatus>('GET', '/api/updates'),
  checkUpdates: () => request<UpdateStatus>('POST', '/api/updates/check', {}),
  saveUpdatePreferences: (prefs: UpdatePreferences) => request<UpdateStatus>('PUT', '/api/updates/preferences', prefs),
  installUpdate: (selection: UpdateSelection) => request<UpdateStatus>('POST', '/api/updates/install', selection),
  config: () => request<Config>('GET', '/api/config'),
  saveConfig: (cfg: Config) => request<Config>('PUT', '/api/config', cfg),
  validateConfig: (cfg: Config) => request<{ ok: boolean }>('POST', '/api/config/validate', cfg),
  devices: () => request<Device[]>('GET', '/api/devices'),
  interfaces: () => request<RouterInterface[]>('GET', '/api/interfaces'),
  parseLink: (link: string) => request<LinkPreview>('POST', '/api/links/parse', { link }),
  subscriptionPreview: (url: string) => request<SubscriptionPreview>('POST', '/api/subscriptions/preview', { url }),
  subscriptionRefresh: (id: string) => request<{ ok: boolean }>('POST', '/api/subscriptions/refresh', { id }),
  subscriptionApply: (id: string, config_revision: string, pending_revision: string) =>
    request<{ ok: boolean }>('POST', '/api/subscriptions/apply', { id, config_revision, pending_revision }),
  importAmnezia: (uri: string) => request<{ profiles: Connection[] }>('POST', '/api/amnezia/import', { uri }),
  stats: (series = false) => request<StatsSnapshot>('GET', `/api/stats${series ? '?series=1' : ''}`),
  hosts: (tag: string, q = '', limit = 200) =>
    request<{ hosts: HostStat[]; total: number }>(
      'GET',
      `/api/stats/hosts?tag=${encodeURIComponent(tag)}&q=${encodeURIComponent(q)}&limit=${limit}`,
    ),
  // Accepts q, before, limit, and column filters such as outbound or level.
  journal: (kind: JournalKind, params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') qs.set(k, String(v))
    return request<JournalPage>('GET', `/api/journal/${kind}?${qs}`)
  },
  journalStream: (kind: JournalKind): Pick<EventSource, 'onopen' | 'onmessage' | 'close'> => new EventSource(`/api/journal/${kind}/stream`),
  journalExportURL: (kind: JournalKind, since: string) => `/api/journal/${kind}/export?since=${since}`,
  configExportURL: (redacted = false) => `/api/config/yaml${redacted ? '?redacted=1' : ''}`,
}
