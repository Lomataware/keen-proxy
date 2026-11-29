# User guide

These screenshots show the same Vue screens shipped by KeenProxy, running in the independent browser demo. Addresses, counters, profiles, and results are synthetic. The guide covers the implemented interface, rather than promising every feature shown in historical mockups.

## Access the panel

After a successful installation or command-line update, the installer prints the panel URL. Open it from your LAN. To display the current login token, run this command in the router's Entware shell:

```sh
keenproxy --key
```

Paste the token into the sign-in form. Treat it as a password: do not include it in screenshots, support reports or shared terminal output. The installer does not print the token automatically.

You can display the URL again with `keenproxy --url`. Both commands read the existing configuration without starting the daemon or changing its settings. `--key` reads the configured `api.token_file`; it does not create or rotate a missing token. For a non-default configuration:

```sh
keenproxy --key --config /path/to/config.yaml
keenproxy --url --config /path/to/config.yaml
```

The URL follows `api.listen`; wildcard listeners use an address from the configured LAN interface. If that interface has no usable address, no address is guessed. A loopback listener remains accessible only from the router or through a suitable SSH tunnel. See [installation and updates](getting-started.md#install-or-update-from-github).

## 1. Read the overview

Open **Overview** to see connection health, recent traffic, and the router's CPU and memory usage. The first resource row covers the whole router. The **KeenProxy** row shows its share of total router CPU time and its resident memory (RSS). This includes embedded sing-box. An external TrustTunnel client is measured by the router totals. When a new release is available, follow its notice to **Settings**. Traffic graphs describe observed activity and cannot establish whether traffic leaks.

On Keenetic, the Overview warns when a module needed for the saved TPROXY mode or managed updates is present in the firmware but not registered. Choose **Open diagnostics** to see the module status and [recovery steps](troubleshooting.md#keenetic-tproxy-apply).

![Overview with synthetic traffic and connection cards](../assets/screenshots/en-overview.png)

## 2. Configure a connection

Open **Connections**. Select a profile to inspect its settings and status. Choose **Add** to use the wizard: import a supported connection link/file or enter a supported protocol manually. Use a descriptive name and inspect the proposed protocol and endpoint before accepting.

Choose **VPN on the router** to use a tunnel already configured on the router. The wizard offers recognized tunnel interfaces, not ordinary LAN bridges or WAN interfaces. A tunnel can still be unsuitable for outbound traffic if its client/server role is not available. KeenProxy uses the kernel interface name for routing and shows a firmware description when it can match the interface unambiguously. A link being up does not prove reachability. KeenProxy does not configure or start the tunnel; apply the profile and test it in **Diagnostics**. Already saved interface bindings remain available when editing a profile.

**Version:** The router-interface wizard was added after `v0.10.2`.

Profiles created with **VPN on the router** can route client traffic but are not DNS tunnels. DNS eligibility for other profiles depends on their outbound type and fallback chain, not on whether they bind an interface. See [DNS routing](routing.md#dns).

The file picker accepts `.conf`, `.txt`, `.json`, and `.vpn` up to 2 MiB. For a sing-box file with multiple profiles, choose the outbound or endpoint to import. Router DNS and routes stay under KeenProxy control. In **Failover**, choose the immediate backup and review the inherited chain. Connection parameters stay hidden until you reveal them. See [how failover works](routing.md#fallback-chains).

When importing an ordinary WireGuard `.conf` from a file or pasted text, a bare IPv4 address in `Address` gets `/32`, and a bare IPv6 address gets `/128`. Explicit prefixes are preserved. The manual WireGuard form accepts the same bare addresses. KeenProxy checks `ListenPort` and `DNS` but does not apply them: the engine chooses the local port, and KeenProxy keeps its configured DNS. The peer's `Endpoint` port is unchanged.

Changes enter the shared draft. Real credentials belong only in your local management session. In the browser demo, use synthetic values.

Use the connection's **Enabled** switch to pause it without deleting its profile, credentials, or routing references. The switch changes the draft only; the running connection changes after **Apply**, and **Discard** restores the saved state. A disabled connection stays visible and editable, but its tunnel/client and availability checks do not run.

Groups, devices, networks, and DNS settings keep their references to a disabled connection. Traffic follows its configured enabled fallback chain; with no enabled fallback it is blocked, not silently routed directly or passed to the next rule. An explicitly configured **Direct** fallback remains intentional. DNS keeps its separate strict/direct failure policy: disabling a connection must not create a direct DNS path in strict mode.

Raw sing-box profiles keep their `detour` and selector references to the configured connection ID. When that connection is disabled, its runtime relay uses the same enabled fallback chain, or blocks if none is available; the saved raw profile is not rewritten.

**Traffic by host** ranks the selected connection's destinations by received traffic since KeenProxy started. It shows the 10 busiest hosts first; when more match, choose **Show all** to load the full list. Search filters the ranking and keeps the chosen view; selecting another connection returns to the top 10. The table refreshes every 5 seconds.

![Connection profiles and routing targets](../assets/screenshots/en-connections.png)

![Connection creation wizard](../assets/screenshots/en-wizard.png)

### AmneziaWG profiles (experimental lx build)

Import a single-peer AmneziaWG `.conf` file or paste its contents in the connection wizard. AWG fields select **AmneziaWG** automatically; you can also select the AmneziaWG protocol explicitly. The original profile stays in the shared draft and can be edited before **Apply**. Keep it private: it contains the tunnel's private key and may contain a preshared key.

`RandomTrailers` and `DisableCookies` accept `on`/`off`, `true`/`false`, or `1`/`0`. You do not need to rewrite boolean values in an exported profile. `Address` entries must keep an explicit prefix, such as `10.1.0.2/32`; unlike ordinary WireGuard import, KeenProxy does not add `/32` or `/128` to an AmneziaWG profile.

This build embeds [sing-box-lx 1.14.4-lx.37](https://github.com/Leadaxe/sing-box-lx/releases/tag/v1.14.4-lx.37). It supports AWG 2/3 client parameters and application TCP/UDP through a userspace WireGuard endpoint; the outer tunnel uses UDP. No kernel AWG module or additional daemon is required. Unsupported fields, executable hooks and multiple peers are rejected instead of being silently discarded.

For a standalone Amnezia `vpn://` client export, choose **AmneziaWG → Paste .conf / vpn://**, paste the complete link, enter a name and ID, and validate. You can also upload a text or `.vpn` file containing the link. Decoding happens locally in KeenProxy's backend, without contacting Amnezia or registering a device. If the export contains several AWG profiles, select one explicitly and validate again before saving it to the draft. Only the selected AWG client configuration is retained; SSH credentials, source-envelope metadata, DNS policy and other protocols are not imported. The static browser-only demo cannot decode these exports.

Compressed and uncompressed standalone exports with supported format versions (missing, 0 or 1) are accepted. The encoded URI is limited to 2 MiB and decoded JSON to 1 MiB. An export may contain at most 32 AWG candidates, with at most 1 MiB of native profile text in total; an over-limit export is rejected as a whole, without partial import. Damaged exports, unsupported protocol options, service/subscription keys and administrator-only exports without client keys are rejected. A `vpn://` link is not necessarily a ready-to-use tunnel: obtain a **client connection export**, not a subscription activation key.

To bound router memory use, junk bursts are limited to 256 packets and 1 MiB of worst-case payload per handshake. The same budget applies to native AWG profiles and core-decoded raw WireGuard endpoints.

The profile's `DNS` setting does not replace KeenProxy DNS settings. Existing routing rules and failover still select the connection; `AllowedIPs` does not install system routes. Application UDP requires **TPROXY** interception. The existing participant **UDP/443 rejection remains enabled**, so importing AWG does not enable client QUIC traffic. Amnezia subscription activation, server provisioning and service API integration are not supported.

For YAML configuration, store the profile as a block scalar:

```yaml
connections:
  - id: awg
    name: AmneziaWG
    type: amneziawg
    amneziawg: |
      [Interface]
      PrivateKey = <client-private-key-base64>
      Address = 10.77.0.2/32
      Jc = 3
      Jmin = 40
      Jmax = 80
      S1 = 20
      S2 = 30
      H1 = 1001
      H2 = 1002
      H3 = 1003
      H4 = 1004
      [Peer]
      PublicKey = <server-public-key-base64>
      Endpoint = vpn.example.com:51820
      AllowedIPs = 0.0.0.0/0
```

Replace the placeholders and obfuscation values with those exported by your server. Before rolling back to an official-sing-box build, remove or replace AmneziaWG connections in the draft and Apply: the older engine cannot use this profile type.

### sing-box-lx compatibility

Both builds support XHTTP and native TrustTunnel alongside existing VLESS, REALITY and AWG. Import server-exported links through the connection wizard or paste a raw sing-box outbound in **sing-box JSON**. Saving a connection only updates the shared draft; use the global **Apply** action to validate and activate it.

VLESS links retain their `encryption` setting instead of silently discarding it. REALITY's hybrid key exchange and VLESS encryption are different mechanisms; neither adds support for Xray's `pqv` signatures or `spiderX`. Use parameters matching the server rather than enabling encryption arbitrarily.

Supported link parameters include:

| Feature | Parameters |
| --- | --- |
| XHTTP | `type=xhttp` or `splithttp`, `host`, `path`, `mode=auto/packet-up/stream-up/stream-one`, URL-encoded `extra` JSON and `xmux` |
| VLESS encryption | `encryption=mlkem768x25519plus.…`; `none` leaves this layer disabled |
| REALITY | `key_share=hybrid` or `classical` (alias `keyShare`), alongside `pbk`, `sid`, `sni` and `fp` |
| TLS fragmentation | Explicit boolean `fragment`, `record_fragment` (alias `recordFragment`), and duration `fragment_fallback_delay` (alias `fragmentFallbackDelay`) |

Malformed flags, unsupported XHTTP options, non-empty `pqv`/`fm` and custom `spx` values fail import. Raw sing-box JSON remains available for engine-supported options without a share-link mapping; Apply performs engine validation.

XHTTP (`type=xhttp` or `splithttp`) with `flow=xtls-rprx-vision` requires an enabled VLESS `encryption` layer. Links with this combination and missing or `none` encryption are rejected at import; TLS/REALITY alone does not make it compatible. Encrypted XHTTP/Vision profiles remain supported.

The full build includes QUIC/HTTP/3. Lite keeps TCP/TLS transports, including XHTTP over HTTP/1.1 or HTTP/2 and TrustTunnel over HTTP/2; HTTP/3-only profiles require the full build. This engine-side transport choice does not change participant UDP/443 interception policy.

TrustTunnel uses `type: link` with the complete exported `tt://?…` link. Legacy `type: trusttunnel` sections are normalized when loaded and saved in the link representation on Apply; `binary` and `socks_port` no longer control a process. Previously installed external clients are left untouched but are not used. Keep an old configuration backup before migration if you need to return to an external-client build.

Upgrades and `--uninstall` leave legacy `bin/trusttunnel_client` and `share/keenproxy/trusttunnel/` files under the installation prefix (normally `/opt`). After confirming that the native connection works, remove these files manually only if no other service uses them and you no longer need an external-client rollback. Back up the old configuration first; generated client files may contain credentials.

The status API no longer returns the `trusttunnel` external-process field. External consumers must stop requiring that field; the native outbound does not have a separately supervised client process.

```yaml
connections:
  - id: tt
    name: TrustTunnel
    type: link
    link: "tt://?REPLACE_WITH_EXPORTED_LINK"
```

The placeholder is not a usable credential. TLS certificate verification stays enabled unless the imported profile explicitly disables it. If an exported option cannot be represented by the embedded implementation, import reports an error rather than silently weakening the profile.

Native TrustTunnel import rejects client-random authentication fields, subscription URLs, differing address ports and unsupported transports. Same-port IP lists use one address (IPv4 preferred), not the external client's address racing. HTTP/2 anti-DPI maps to TLS fragmentation; its packet timing is not identical to the external client. HTTP/3 with anti-DPI is rejected. Link DNS settings do not replace KeenProxy's DNS ownership.

For a link listing several IP addresses on the same port, import selects the first IPv4 address in exported order, otherwise the first IP address. The remaining addresses are not retained as automatic fallbacks: if the selected endpoint fails, the embedded client does not try the other exported addresses.

When certificate verification is enabled, `custom_sni` must match the exported `hostname` (case and a trailing dot are ignored). The native TLS schema cannot transmit one SNI while verifying a different hostname; such profiles are rejected rather than authenticating the wrong identity. This does not automatically disable verification.

### Subscriptions { #subscriptions }

Open **Network → Subscriptions** to add a provider feed instead of pasting individual links. A subscription URL may return a base64-encoded link list, a plain link list, or sing-box JSON outbounds; Clash YAML is not supported. JSON feeds are decoded as proxy profiles only: an explicit type and field allowlist accepts common proxy protocols and drops everything else, so a feed cannot configure engine internals or launch local processes. **Preview** downloads the feed, validates it against the running build, and lists its servers without changing the configuration. Saving the subscription updates the shared draft; **Apply** activates it and the daemon downloads the servers.

Each parsed server becomes a regular connection marked with its subscription. Routing groups, networks, devices, and the DNS tunnel target the subscription ID as a whole; the member list is managed on the subscription screen, where individual servers can be disabled. Members cannot carry their own fallback and cannot be referenced directly by rules, device/network full-mode targets, or the DNS tunnel — target the subscription instead. Device and network full-mode pickers offer subscriptions alongside standalone connections.

Server selection has two modes:

- **Automatic** routes new connections through the member with the best probe latency. A switch requires a clear improvement (roughly twice as fast, at least 50 ms), so close servers do not flap. When the active member fails beyond the failover `down_after`, traffic moves to the best responsive member.
- **Manual** routes through the selected server only. Changing the selection switches the exit at runtime without restarting the core. If the selected server is disabled or disappears without an unambiguous match, traffic stays blocked until you choose a server. The subscription does not switch to automatic mode.

With auto-update enabled, feeds are fetched periodically (`refresh_interval`, default 600 s) and when every member of an in-use subscription stays down. For an enabled feed, the first download after adding or changing the URL and the panel **Refresh** button work even with `auto_update: false`. Changing the URL removes the old servers and invalidates their pending downloads and lists. The subscription blocks until a usable list from the new source is applied.

Changes that require a restart wait for an idle window. The old core pauses new admissions and accounts for connections already accepted before the final check. If it cannot finish that check safely, it resumes admission without changing the active configuration or firewall. Failed health probes never exempt live connections from the check. **Refresh** does not force a restart. **Apply now** can interrupt traffic and requires both the pending list and the active configuration to still match the confirmation. Rejected updates leave the last working list in place, including when the new list would push the configuration beyond the 8 MiB JSON limit. Apply retries do not prevent later downloads. Identical feeds and provider-side renames do not restart the core.

Feed downloads follow at most five redirects, never forward the feed URL as a Referer, refuse redirects from HTTPS to HTTP, and report failures without echoing URLs or tokens. If an applied configuration cannot be written to disk, it stays live, the panel shows a save warning, and the daemon retries the write without another restart; a restart before the write succeeds restores the previous configuration.

Feed hostnames must resolve to public addresses. To use a LAN feed, configure its literal IP address. A redirect to a private address is allowed only on the feed's original scheme, IP address, and port. JSON feed entries that use Shadowsocks plugins are not imported. Imports retain up to 256 supported servers per feed and scan up to 4096 JSON outbound entries. XHTTP profiles with padding above 4096 bytes, session IDs above 256 characters, or a POST buffer above 1 MiB are skipped.

Hysteria and Hysteria2 profiles may specify up to 256 hopping ports each, counting overlaps. TUIC profiles from feeds use the engine's default heartbeat interval.

Proxy servers imported from subscriptions must also use public addresses, including when the feed itself is served on the LAN. This restriction does not apply to standalone connections configured by the operator.

If a previously saved subscription profile no longer passes these checks at startup, the panel remains available but interception is off. Disable the affected subscription and apply the configuration to restore interception without that feed.

```yaml
subscriptions:
  - id: provider
    name: My VPN provider
    url: "https://provider.example/sub/REPLACE_WITH_TOKEN"
    mode: auto
    auto_update: true
    refresh_interval: 600
```

See `examples/subscriptions.yaml` for a manual-mode feed with materialized members. Subscription URLs contain provider tokens: support exports and journal masking redact them.



## 3. Add a routing group

Open **Rules → Whitelist**. Create a group, name it, select its target connection or subscription (or **Direct**/**Block**), and add domains or addresses. For example, direct `work.example.com` to the Netherlands profile. Review imported entries before confirming; country selectors express broader policies.

Use `ru`, `.ru`, or `*.ru` to match the entire `.ru` domain suffix. All three match `ru` itself and names such as `example.ru`, but not `guru` or `example.ru.com`. This matches domain names, not the country of an IP address.
The entry editor shows which entire zones will match before you save the draft. A single label consisting only of digits (such as `10`) is not a valid suffix; enter a full IP address or CIDR prefix to match by address.

To move several domain or country groups together, select their checkboxes, choose a target in **Change route**, and review the preview. Groups hidden by a filter can still be selected. Choose **Save to draft**, then **Apply** when ready.

Expand an entry to see its current DNS observations and expiration. When there are no current addresses, the details distinguish expired addresses from a DNS answer with no cacheable IPv4 addresses. KeenProxy schedules a background lookup before the cached addresses expire, without extending their DNS TTL. A resolved address alone does not prove that application traffic followed the intended tunnel.

Use the on/off switches to pause an entire group or an individual domain/IP rule without removing its value. Country/category groups also have group and per-selector switches. Disabled items remain visible; the active/total counts distinguish saved rules from effective rules. Turning a group off preserves its children's individual states, so turning it on again does not re-enable rules you had paused separately.

An off group or rule is skipped, not blocked: the remaining rules and device policy determine the route. In particular, disabling a block rule stops that rule from blocking. Off domain rules do not contribute active DNS rule sets or initiate background resolution. A country/category group with no active selectors is inactive even in **All except** mode; it never becomes a match-all rule. Review the shared draft and **Apply** to change live behavior.

In YAML, connection and group switches use `disabled: true`. Per-rule states are retained in `disabled_entries`, `disabled_countries`, and `disabled_categories`; the original entries/selectors remain present. Missing fields preserve the previous enabled behavior. Older releases reject unknown activation fields: prepare and validate a compatible configuration before downgrading. Removing the fields re-enables the corresponding items, so review the resulting routes first.

![Domain groups, targets, and address observations](../assets/screenshots/en-rules.png)

See [Country rules](routing.md#country-rules) for an illustrated setup, country exclusions, and rule precedence.

## 4. Try a preset

Open **Rules → Presets**. Pick a category on the left (in the selector on phones), or search the current category by service, domain, or IP range. Click a preset name to inspect its entries. Personal lists are under **Local presets**.

Choose a route for new rules, click **Preview**, inspect the changes, then load them into the draft. For a preset already in the draft's rules, **Open rule** reveals its route, switches, and update preview. Nothing changes on the router until you click **Apply**. The static demo includes one original example collection, not the full catalog.

The catalog shows domain lists without resolving them. KeenProxy resolves IPs for enabled presets after **Apply**. Enable **Update with new app versions** to adopt changes to the bundled preset after upgrading KeenProxy. Rebuilt presets record their pinned sources and licenses in `PRESET_SOURCES.md`. To block ads or other domains through DNS, see [DNS filters](routing.md#dns-filters).

Updating a preset preserves per-entry off states separately from deletions, including entries that disappear from one preset revision and return later. New suffixes that would overlap a disabled or removed entry are not added to the group. Disabling a rule does not remove it from the preset or discard your saved value.

Upgrading from 0.9.3 does not require editing YAML or fetching a catalog on the router. Existing preset IDs are retained. Groups with automatic preset updates turned off keep their entries; opted-in groups adopt the new bundled contents while preserving manual entries and exclusions.

### Exchange resource lists { #resource-lists }

Import a local file into a new or existing explicit-resource group or local preset. Choose append to keep existing entries or replace to remove entries absent from the file. Inspect duplicates, additions, removals, and diagnostics before staging the result. Invalid or unsupported rules block the whole import. **Apply** saves the draft; **Discard** restores the last saved configuration.

Local presets are reusable resource lists, separate from the bundled catalog. They do not change routing until you copy their entries into a group and apply the draft.

| Format | Representation |
| --- | --- |
| TXT | One domain suffix, IP address, or CIDR per line; blank lines and `#` comments are allowed. |
| CSV | UTF-8 `type,value` columns. Use `domain_suffix,example.com` or `ip_cidr,192.0.2.0/24`. |
| KeenProxy JSON | `{"version":1,"name":"Example","entries":[{"type":"domain_suffix","value":"example.com","disabled":true}]}`. Only this format preserves resource activation and the optional list name. |
| sing-box JSON / binary SRS | Import versions 1–5 for supported rules. Export version 2 for compatibility with sing-box 1.10 and later. Example source: `{"version":2,"rules":[{"domain_suffix":["example.com"]},{"ip_cidr":["2001:db8::/32"]}]}`. |

Only equivalent sing-box rules can be imported. An exact domain by itself does not match subdomains, and a leading-dot suffix by itself does not match the apex. Both are rejected unless another imported rule covers the missing part without widening the result. Logical rules, inversion, regex, keywords, and source or port filters are unsupported. An existing SRS file may already have combined adjacent CIDRs; import recovers the encoded address set, not the original source text. KeenProxy's SRS export preserves separate editable prefixes. This is not a configuration backup: connection settings, routing targets, country/category selectors, and catalog provenance are not exported. Review conversion losses before downloading; a format without activation flags omits disabled resources.

Files are limited to 2 MiB and 20,000 input entries; binary validation also bounds decompression and expansion. An export outside these limits is rejected rather than producing a file that KeenProxy cannot reimport. A local preset can hold up to 20,000 entries. The router stores up to 64 local presets and at most 40,000 combined values or 1 MiB of resource text, including disabled markers. Suffixes that would be stored as IP addresses, such as `*.192.0.2.1`, are not representable.

## 5. Choose devices and networks

Open **Connections → Clients**. Network defaults apply to matching subnets; per-device entries let you select a policy for individual clients. **Split** uses selective rules, **Full** uses the selected connection, and **Off** turns off participation in the routing policy. Review both the device and network settings before Apply. When available, the device row also shows a discovered hostname and its DHCP/DNS source. A manually assigned name takes priority; searching matches either name. Discovery refreshes in the background and does not write names to configuration.

Expand a subnet to see its devices and how many inherit its settings. Change participation, routing mode, or connection directly in a device row to override the subnet policy for that device. **Reset to network settings** removes the override and uses the subnet's current settings. Changing the mode or connection of a device that is not participating does not turn participation on. Turning off participation is not an internet block and does not turn off DNS interception, which is configured separately. An overlapping active subnet can still intercept traffic from an Off subnet. Scanning does not create or enable device policies, and a device you explicitly turn off stays off. When you enable a subnet yourself, its policy applies to matching addresses, including devices not yet discovered.

Changing only a device's connection leaves its routing mode inherited. If the same discovered IPv4 address belongs to different MACs, or one MAC is discovered at more than one IPv4 address, the panel marks the affected Full or Split override inactive. A MAC with several discovered addresses and no configured static IP has no single learned address to match, so it is listed without an IP; each of its addresses can still follow its own network policy. A manually configured static IP is not treated as a learned address, and an Off override still applies on every interface where the MAC was discovered.

![Networks and individual client policies](../assets/screenshots/en-clients.png)

### Discover local networks

**Clients** suggests IPv4 subnets on recognized LAN interfaces. The suggestions do not change settings. Turn on a subnet to add its interface and a split-routing policy to the shared draft. You can change the mode before Apply. Turning a subnet off does not remove the interface or disable DNS interception on it. A missing interface does not delete an existing policy, and you can still configure a subnet manually.

If a discovered subnet overlaps another network or adding its interface would also activate a different policy, configure it manually instead. This avoids expanding interception beyond the selected subnet.

VPN tunnels, WAN interfaces, and host-only IPv4 prefixes (`/32`) are not offered as LAN networks.

### Add a VPN client network

Open **VPN client networks** in **Clients** and select the interface that receives traffic from VPN clients. Review the interface's IPv4 prefixes, if available, or enter the subnet from the VPN server settings. A client address does not establish the subnet mask; KeenProxy does not assume one. Adding the subnet stages a policy with participation off and does not change ingress or DNS.

KeenProxy uses firmware-reported WireGuard server information when it can match the server to a local interface. It also lists recognized tunnels already selected as ingress without claiming they are VPN servers. A peer's public endpoint is not a VPN client address.

To route traffic from that subnet, explicitly [select the tunnel as ingress](#multiple-lan-interfaces) if needed, enable the subnet policy, and Apply. If no hint is available, you can still configure the interface and subnet manually. The subnet policy matches source addresses on selected ingress interfaces; it is not tied to a single interface.

### Use more than one LAN interface { #multiple-lan-interfaces }

In **Settings → Network and interception**, keep the primary LAN interface and add each other client-facing interface separately under **Additional ingress interfaces**. For example:

```yaml
lan:
  interface: br0
  additional_interfaces: [br1, br2, nwg0]
dns:
  listen: 0.0.0.0:5354
```

Use the router's interface names, not a comma-separated string. A configured interface can appear after KeenProxy starts. Multiple interfaces require an IPv4 wildcard DNS listener, such as `0.0.0.0:5354`; KeenProxy does not change the binding or the router firewall's access policy for you.

`0.0.0.0:5354` is the default when no listener address is set. The interface list restricts interception, not direct access to the DNS listener. Keep the listener port restricted to trusted clients in the router firewall.

The additional ingress picker excludes known uplinks, including bridges with a port used by the default route. In multiple-interface mode, an interface that is missing or has no IPv4 address can remain configured, but KeenProxy does not intercept on it until it is eligible. This applies to DNS interception as well as application traffic.
If the discovered client addresses expand the interface-scoped rules beyond the firewall budget, KeenProxy rejects the new plan rather than dropping individual exclusions.

The list selects where IPv4 traffic can be intercepted; it does not assign a routing policy. Add each participating IPv4 subnet under **Connections → Clients** and apply once. For clients of a WireGuard server on the router, select its ingress interface and add the tunnel subnet. Those clients can route by subnet without appearing in the MAC-based device list. Use distinct subnets if you need different policies.

A MAC-based rule adds interception only on interfaces where the client address was learned. Subnet rules and static client IPs still match the source address on every configured ingress. If one of those rules independently intercepts the same IPv4 on another ingress, the routing engine cannot distinguish the two connections by ingress and may apply the same client policy. Use non-overlapping IPv4 address ranges across segments when their routing policies must differ.

Keep inter-segment access rules on the router. For ordinary IPv4 TCP and UDP, including QUIC, KeenProxy skips interception for router-local addresses and directly attached destinations on configured ingress or detected non-uplink LAN bridges. It uses a snapshot of the kernel's local and main route tables, not a per-flow policy routing lookup. Route changes take effect after the next runtime check and do not undo interception of existing connections. Adding ingress does not change panel access. DNS interception and the encrypted-DNS guard are separate settings; they can apply even without a network policy.

Keep a compatible YAML backup before enabling additional interfaces if you may return to a release that does not recognize `additional_interfaces`. Restore that backup or clear the list and Apply before downgrading.

## 6. Review and Apply

The change bar appears whenever the draft differs from the saved configuration. Review changes across screens, then choose **Apply** once. Wait for success. If validation/application fails, read the error and correct the draft. **Discard** restores the last saved snapshot.

![A pending change with shared Apply and Discard controls](../assets/screenshots/en-apply.png)

## 7. Verify the result

Open **Diagnostics** to see core uptime, applied configuration, interception, DNS settings, GeoIP, and the firewall restoration counter. Select an applied connection and choose **Run checks** to test HTTP, HTTPS with certificate verification, and a 64 KiB transfer separately. A new or edited profile must be applied first. The results leave the active failover selection unchanged. The DNS row describes the configured path. Use [a test from the affected device](network-flow.md#how-to-trace-one-request) to verify the actual path. The browser demo labels its check results as simulated and hides the ZIP download button.

![Separate HTTP, HTTPS, and transfer diagnostics](../assets/screenshots/en-diagnostics.png)

### Export journals and diagnostics { #export-journals }

On the router, open **Diagnostics → Diagnostics archive → Download ZIP**. See [what each download contains and what to review before sharing](troubleshooting.md#download-the-diagnostic-zip).

Watchdog recovery events include the failed firewall check and the verification result. The ZIP retains safe structured evidence. See [watchdog diagnostics](troubleshooting.md#why-does-the-watchdog-restore-interception-rules).

### Inspect one routing decision

Open **Logs** and switch between **Routing**, **Audit**, and **System**. In **Routing**, **Group repeats** combines matching loaded records in 30-second windows. Expand a group to see its members or clear the checkbox for individual entries. Search and filters narrow the view. A routing record explains which outbound was selected. Check the application separately to confirm that the connection and transfer succeeded. New routing records in the browser demo are generated locally by the simulation.

In **Logs → System**, **Hide remote QUIC stream cancellations with code 0** is checked by default. It hides only those specific sing-box records from history and live updates. Clear it to see the original `ERROR` entries. Other errors remain visible, and exports and diagnostic archives still include the hidden records. A code of zero does not prove that a transfer succeeded.

If the first page fails to load or a burst interrupts pagination, use **Reload latest entries** to restart from the newest records.
After a rollback, if an open Journal tab reports an older protocol, wait for any in-progress Apply to finish and apply or discard any remaining draft. Then choose **Reload panel** to load the panel that matches the daemon.

![Routing journal with synthetic records](../assets/screenshots/en-journal.png)

## 8. Find settings and manage backups

Open **Settings** with the gear icon. On narrow screens, choose a section from the dropdown. **DNS** opens by default. Use **YAML configuration** to manage backups. Use **Network and interception** for REDIRECT/TPROXY and interfaces, **Panel access** for the listener, token path, and trusted networks, and **Country databases** for GeoIP status. Use **Language and theme** for browser preferences. Routing and access changes use the shared **Apply** action. Changing the panel listener or token file also requires a service restart. **Updates** has its own controls.

Open **Settings → DNS** to choose the primary DNS server. The secondary is optional; clear its selection to remove it. Choose a provider and protocol from the list or select **Custom DNS server** and enter an IP address or a DoH, DoT, or UDP URL. The provider list includes Cloudflare, Google Public DNS, Quad9, AdGuard, Yandex DNS, Cisco OpenDNS, CleanBrowsing, and Control D. Each choice shows its filtering policy. KeenProxy tries the primary first and uses the secondary, if configured, when the primary is unavailable. The two servers must be different. **Advanced settings** contains any additional resolvers, bootstrap addresses, and the listening address. The DNS route and tunnel failure policy are configured separately. Imported YAML can also list just one server in `dns.upstreams`.

If you clear **Secondary DNS** while additional servers are configured, the first additional server moves into that slot. The other servers keep their priority order. To keep only the primary, remove all additional servers before clearing the secondary, then choose **Apply**.

If a LAN DNS forwarder's own queries are being redirected back to it, open **Advanced settings → Bypass DNS interception for source IPs**, add the forwarder's own IPv4 address (not its upstream's address), and choose **Apply**. To restore interception, remove the address and Apply again. See [DNS interception exceptions](routing.md#dns) for the YAML key and scope.

Open **Settings → YAML configuration** to import, export, or restore a configuration. Importing or restoring prepares a draft. Review it and Apply. Keep full backups private. The browser demo uses JSON-compatible export and disables YAML import. A full demo backup includes any profile data you entered; the redacted support export omits connection settings and is not a backup.

The panel accepts YAML backup files up to 3 MiB for preview and processes only one file conversion at a time. Applying the resulting draft still requires it to fit the 8 MiB configuration request limit. A larger full backup can exceed the panel's restore limit.

### Soft memory limit

Open **Settings → System** only if the router is running short of memory. **Soft Go memory limit, MiB** is an optional recommendation for the Go runtime, covering KeenProxy and its embedded sing-box. Lowering it makes garbage collection more frequent, increases CPU usage, and may reduce connection speed. Leave it empty if the router has no memory problems.

This is not a hard cap on process RSS and does not include all memory used by the operating system. Go may exceed the recommendation; leave room for the router firmware, network buffers, and other services. See the [Go memory-limit guide](https://go.dev/doc/gc-guide#Memory_limit).

Use the shared **Apply** button to save and activate the value. A memory-only change does not require restarting the service or sing-box; the saved setting is also applied at startup. An empty field uses the Go limit set before daemon startup, including `GOMEMLIMIT`; if no limit was set, KeenProxy uses **768 MiB (805306368 bytes)**. An explicit value in the panel takes priority. Clearing the field and applying restores this default mode. An explicitly supplied `GOMEMLIMIT=off` is respected and keeps the inherited mode unlimited.

For example, an explicit recommendation of 400 MiB is stored as:

```yaml
system:
  memory_limit_mib: 400
```

Only positive whole MiB values are accepted. To remove the override, omit `memory_limit_mib`, rather than setting it to zero. The demo saves this setting in memory without imposing a real process limit.

## 9. Install or roll back a release

The panel footer shows the running release and build variant, architecture, and short commit hash. A local build may lack a release tag or commit hash. **Settings → Updates** also shows the available update and the previous version when known. **Diagnostics → Build details** lets you copy the running build identity. The diagnostics ZIP includes the same information in `status.json`.

Open **Settings → Updates**. Apply or discard any routing draft before installing or rolling back. Confirm the version and wait for the service to reconnect. You can save a time for automatic installation or leave it off and install releases when ready. See [the update guide](getting-started.md#update-from-the-panel) for first-time setup and rollback requirements.
