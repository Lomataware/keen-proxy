// Wire types mirror the backend JSON models in internal/model.

// Routing policy; an empty value inherits the enclosing/default policy.
export type Mode = '' | 'split' | 'full' | 'off'
// Kernel interception mechanism selected by the backend.
export type InterceptMode = 'redirect' | 'tproxy'
// Selects which protocol-specific connection payload is populated.
export type ConnType = 'wireguard' | 'amneziawg' | 'link' | 'singbox'

// Single WireGuard peer, including optional route and keepalive settings.
export interface WGPeer {
  endpoint: string
  public_key: string
  preshared_key?: string
  allowed_ips?: string[]
  keepalive?: number
}

// WireGuard interface credentials and its single peer.
export interface WireGuard {
  private_key: string
  address: string[]
  mtu?: number
  peer: WGPeer
}

// Named routing target with protocol payload and optional fallback.
export interface Connection {
  id: string
  name: string
  type: ConnType
  // Administrative state; saved profiles and fallback references are retained.
  disabled?: boolean
  wireguard?: WireGuard
  // Complete single-peer AWG .conf; contains secrets and is parsed server-side.
  amneziawg?: string
  link?: string
  outbound?: Record<string, unknown>
  endpoint?: Record<string, unknown>
  // Immediate fallback: another connection ID or direct.
  fallback?: string
  // Owner subscription ID; member connections are managed on the Subscriptions screen.
  subscription?: string
}

// Subscription selection mode: best-latency automatic or a fixed manual server.
export type SubscriptionMode = 'auto' | 'manual'

// Remote server feed materialized into connections carrying Connection.subscription.
export interface Subscription {
  id: string
  name: string
  url: string
  disabled?: boolean
  mode: SubscriptionMode
  // Member connection ID used in manual mode.
  selected?: string
  // Manual selection was lost; no member is selected until the operator picks one.
  selection_required?: boolean
  auto_update: boolean
  // Periodic refresh cadence in seconds; the backend defaults unset values.
  refresh_interval?: number
}

// Traffic accounting published by the provider in subscription-userinfo.
export interface SubscriptionUserinfo {
  upload: number
  download: number
  total: number
  expire: number
}

// Runtime feed state and selection reported by /api/status.
export interface SubscriptionInfo {
  active: string
  members: string[]
  last_check?: string
  last_updated?: string
  error?: string
  userinfo?: SubscriptionUserinfo | null
  pending: boolean
  pending_since?: string
  pending_reason?: string
  // Opaque identity of the staged list; Apply now must carry it back.
  pending_revision?: string
  next_check?: string
}

// One server of a subscription preview, before it enters the draft.
export interface SubscriptionPreviewServer {
  name: string
  type: ConnType
  protocol: string
  server: string
  port?: number
}

export interface SubscriptionPreview {
  servers: SubscriptionPreviewServer[]
  userinfo?: SubscriptionUserinfo | null
}

// Route group containing explicit domain/address entries or country selectors.
export interface Group {
 disabled?: boolean
 preset?: { id:string; version:string; base:string[]; auto_update:boolean }
  name: string
  target: string
  entries: string[]
  countries?: string[]
  // Labels from category databases, such as RU-BLOCKED; combined with countries.
  categories?: string[]
  except?: boolean
  // Value-based exclusions preserve entries, selector order and preset membership.
  disabled_entries?: string[]
  disabled_countries?: string[]
  disabled_categories?: string[]
}

// A user-owned list that has no routing effect until copied into a group.
export interface LocalPreset {
  id: string
  name: string
  entries: string[]
  disabled_entries?: string[]
}

// Subnet-level default routing policy for matching devices.
export interface Network {
  name: string
  cidr: string
  mode: Mode
  target?: string
}

// MAC-based routing override, optionally tied to a configured IP.
export interface Client {
  name: string
  mac: string
  ip?: string
  mode?: Mode
  target?: string
}

// Largest MiB value whose byte size still fits in a signed 64-bit integer.
export const maxMemoryLimitMiB = 8_796_093_022_207

// Whole configuration exchanged with the API and edited as one shared draft.
export interface Config {
 schema_version?: number
 filters?: {sources: FilterSource[]; exceptions:string[]}
  api: { listen: string; token_file: string; no_token_from?: string[] }
  lan: { interface: string; wan: string; additional_interfaces?: string[] }
  dns: DNSConfig
  intercept: { mode: InterceptMode; tcp_port: number; udp_port: number; fwmark: number; route_table: number }
  geoip: GeoIPConfig
  failover?: { url: string; interval: number; down_after: number; up_after: number }
  connections: Connection[] | null
  subscriptions?: Subscription[] | null
  groups: Group[] | null
  local_presets?: LocalPreset[]
  networks: Network[] | null
  clients: Client[] | null
  // Omitted or null uses the startup Go limit, or the daemon's 768 MiB default.
  system?: { memory_limit_mib?: number | null } | null
  // Opaque token stamped by the daemon; PUT carries the draft's base token.
  revision?: string
}

// Authentication and trusted-network policy for the requesting address.
export interface Session {
  authed: boolean
  trusted: boolean // Address matches api.no_token_from; no token required.
  network?: string
  ip: string
}

export interface UpdatePreferences {
  enabled: boolean
  time: string
}

export interface UpdateSelection {
  rollback: boolean
  target: string
}

export interface UpdateStatus {
  available: boolean
  demo?: boolean
  current?: string
  previous?: string
  latest?: string
  checked_at?: string
  check_failed?: boolean
  prefs: UpdatePreferences
  job?: { state: 'running' | 'success' | 'failed'; target: string }
  router_time?: string
}

// Public identity of the executable serving the panel.
export interface BuildIdentity {
  version?: string
  variant: 'full' | 'lite'
  arch: string
  revision?: string
  dirty?: boolean
}

// Applied daemon state, runtime capabilities, and connection observations.
export interface Status {
  build?: BuildIdentity
  started: string
  mode: string
  sources: number
  connections: number
  groups: number
  entries: number
  clients: number
  online_devices: number
  dns: string
  firewall: boolean
  restored: number
  // Primary database build and type; active counts databases answering lookups.
  geoip: { loaded: boolean; built?: string; type?: string; error?: string; active?: number; categories?: number; attributions?: GeoAttribution[] | null }
  conn_countries: Record<string, string> | null
  // Maps a connection ID to its applied chain and currently active exit.
  failover?: Record<string, { active: string; chain: string[] }> | null
  // Latest HTTP probe through each connection; does not verify HTTPS or DNS.
  health?: Record<string, { ok: boolean; checked: string; since: string; latency_ms: number; error?: string }> | null
  // Feed state and runtime selection per subscription ID.
  subscriptions?: Record<string, SubscriptionInfo> | null
  config_revision?: string
  // A live configuration whose YAML write failed is being retried; a restart
  // before it succeeds would restore older state.
  save_pending?: boolean
}

// Discovered LAN device and its resolved client/routing identity.
export interface Device {
  mac: string
  // Discovered address; empty for a binding_unresolved MAC.
  ip: string
  client?: string
  mode?: Mode
  hostname?: string
  hostname_source?: 'dhcp' | 'dns'
  // Different MACs were observed at this address in multi-LAN mode, so the
  // compiler ignores a positive learned-MAC policy here.
  address_conflict?: boolean
  // This MAC was observed at more than one IPv4 address in multi-LAN mode.
  // The row has no single address; the compiler ignores a positive learned-MAC
  // policy, while a static IP or Off policy stays active.
  binding_unresolved?: boolean
}

// Kernel device with an optional firmware description. Up is administrative state, not reachability.
export interface RouterInterface {
  name: string
  label?: string
  up: boolean
  kind?: string
  role?: 'lan' | 'wan' | 'vpn-candidate' | 'vpn-server'
  ipv4_subnets?: string[]
}

// Display metadata returned by the server-side connection-link parser.
export interface LinkPreview {
  type: ConnType
  name: string
  protocol: string
  server: string
  port?: number
  tls?: boolean
  addresses?: string[]
}

export const TARGET_DIRECT = 'direct'
export const TARGET_BLOCK = 'block'

// One traffic-history sample; t is an epoch timestamp in milliseconds.
export interface StatPoint {
  t: number
  unique: number
  down: number
  up: number
}

// Per-host traffic totals and last activity reported by the backend.
export interface HostStat {
  host: string
  down: number
  up: number
  requests: number
  last_seen: number
}

// Current rates, cumulative traffic, and optional history for one outbound tag.
export interface OutboundStats {
  tag: string
  active: number
  unique: number
  down: number
  up: number
  down_total: number
  up_total: number
  peak_down: number
  peak_unique: number
  series: StatPoint[] | null
  top: HostStat[] | null
}

// Outbound traffic and process resource usage captured by the daemon.
export interface StatsSnapshot {
  outbounds: OutboundStats[] | null
  system: { cpu: number; mem_pct: number; mem_mb: number; process?: { cpu?: number; rss_bytes: number } }
}

// Selects one of the independent route, audit, or system journals.
export type JournalKind = 'routes' | 'audit' | 'system'

// Failed entry-jump probe. A nonzero exit alone does not identify its cause.
export interface FirewallCheckFailure {
  table: string
  chain: string
  target: string
  exit_code: number
  reason: string
  error?: string
}

// Evidence for one watchdog repair. A restored outcome includes verification.
export interface FirewallEvent {
  trigger?: 'netfilter_hook' | 'watchdog'
  // Time spent checking and repairing; absent in historical entries.
  duration_ms?: number
  before: FirewallCheckFailure | null
  after?: FirewallCheckFailure
  outcome: 'restored' | 'apply_failed' | 'verify_failed'
  apply_error?: string
}

// Sparse journal wire record; available fields depend on journal kind.
export interface JournalEntry {
  destination_port?: number
  id: number
  time: string
  host?: string
  ip?: string
  client?: string
  network?: string
  outbound?: string
  rule?: string
  rule_raw?: string
  actor?: string
  action?: string
  target?: string
  result?: string
  details?: string
  firewall?: FirewallEvent
  level?: string
  source?: string
  message?: string
  count?: number
}

// Server-filtered entries with pagination state and column-filter choices.
export interface JournalPage {
  generation: string
  entries: JournalEntry[]
  has_more: boolean
  facets: Record<string, string[]>
}

// Resolved IP address with its expiration time.
export interface DomainAddress { ip: string; expires_at: string }
// Cached DNS answers and the outcome of the latest resolution attempt.
export interface DomainRecord { name: string; addresses: DomainAddress[]; had_addresses?: boolean; checked_at: string; attempted_at: string; error?: string; source: string; limited?: boolean }
// DNS cache, routing conflicts, and application status for live or preview data.
export interface DomainStatus { records: DomainRecord[]; conflicts: Record<string, string[]>; limited: boolean; error?: string; written_at: string; application: string; demo?: boolean }

// Resolver endpoints, routing and interception policy, bootstrap addresses, and blocking options.
export interface DNSConfig {listen:string;upstreams:string[];fallback:string;route?:''|'direct'|'connection';connection?:string;failure?:''|'strict'|'direct';bootstrap?:Record<string,string>;block_encrypted?:boolean;firefox_canary?:boolean;bypass_sources?:string[]}
// Versioned catalog entry used to preview and maintain a routing group.
export interface Preset {id:string;name:string;category:string;domains:string[];prefixes:string[] | null;description:string}
// Catalog resolver endpoints and bootstrap IP for a selectable DNS provider.
export interface DNSProfile {id:string;name:string;filtering:string;doh:string;dot:string;ip:string;bootstrap_ip?:string;source:string}
// Configured downloadable blocklist and its update policy.
export interface FilterSource {id:string;name:string;url:string;enabled:boolean;auto_update:boolean}
// Available blocklist with provenance and license metadata.
export interface FilterCatalog extends FilterSource {category:string;source:string;license:string}
// Bundled choices for routing presets, DNS resolvers, and blocklists.
export interface Catalog {presets:Preset[];dns:DNSProfile[];filters:FilterCatalog[];geoip:GeoBuiltin[]}
// Applied blocklist counts, version, and latest refresh outcome.
export interface FilterState {id:string;rules:number;skipped:number;bytes:number;updated:string;error?:string;version?:string;enabled:boolean}
// Runtime DNS and filter observations, optionally marked as synthetic demo data.
export interface FeatureStatus {demo?:boolean;dns:{route:string;checked:string;fallbacks:number;blocked:number};filters:FilterState[]}
// One DNS probe outcome; success alone does not verify the entire DNS path.
export interface DNSCheck {rcode:number;latency_ms:number;route:string;error?:string;demo?:boolean}

// Independent HTTP, verified HTTPS, or transfer test through an applied profile.
export interface DiagnosticResult {kind:'http'|'https'|'transfer';ok:boolean;checked:string;latency_ms:number;bytes?:number;error?:string}
// Connectivity results for a selected profile, separate from failover health.
export interface DiagnosticReport {connection:string;results:DiagnosticResult[];demo?:boolean}

// Preliminary interception capability, not proof that Apply or traffic will succeed.
export interface TProxyReadiness {
  state: 'ready' | 'unavailable' | 'unknown'
  reason?: 'target_not_registered' | 'module_not_loaded' | 'mangle_unavailable' | 'probe_failed'
  // The saved settings have not started routing because of the initial TPROXY check.
  startup_blocked?: boolean
}

export type KernelFeature = 'guard' | 'tproxy'
export interface KernelModuleStatus {
  state: 'registered' | 'unloaded' | 'not_found' | 'loaded_unregistered' | 'unknown'
  can_load?: boolean
  autoload?: boolean
  can_autoload?: boolean
  firmware_present?: boolean
}
type GuardFamilyStatus = 'registered' | 'unregistered' | 'unknown' | 'not_required'
export interface KernelModuleDiagnostics {
  guard: KernelModuleStatus & { ipv4?: GuardFamilyStatus; ipv6?: GuardFamilyStatus }
  tproxy: KernelModuleStatus
  token_required: boolean
}

// Country database entry: a built-in referenced by ID, or a custom HTTPS URL or local MMDB.
// List order is lookup priority; the first enabled database that knows an address wins.
// kind 'category' marks a custom database of labels used by group categories.
export interface GeoIPDatabase { id: string; name?: string; url?: string; file?: string; kind?: 'category'; enabled: boolean }
// Country databases; url and file are legacy single-database fields migrated by the backend.
export interface GeoIPConfig { databases: GeoIPDatabase[]; url?: string; file?: string }
// License credit shown while a database is in use.
export interface GeoAttribution { text: string; url: string }
// Bundled country database source with provenance and license metadata.
export interface GeoBuiltin { id: string; name: string; kind: 'country' | 'category'; categories?: string[]; homepage: string; license: string; attribution?: string; attribution_url?: string; updates: 'daily' | 'weekly' | 'monthly' | string; enabled: boolean; origin: string }
// Runtime state of one applied database; next is the next automatic check.
export interface GeoDatabaseInfo {
  id: string
  name: string
  builtin: boolean
  kind: 'country' | 'category'
  enabled: boolean
  local: boolean
  loaded: boolean
  present: boolean
  built?: string
  type?: string
  version?: string
  checked?: string
  updated?: string
  next?: string
  failures?: number
  error?: string
}
// Applied database states; error carries the latest manual download failure.
export interface GeoStatus { demo?: boolean; databases: GeoDatabaseInfo[]; error?: string }
// Per-database answers of a test lookup and the effective (first known) country.
// Categories are the address labels across category databases; country comes only from country databases.
export interface GeoLookup { ip: string; country?: string; database?: string; categories?: string[]; results: { id: string; name: string; enabled: boolean; kind: 'country' | 'category'; country?: string; error?: string }[] }
