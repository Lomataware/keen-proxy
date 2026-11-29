# How traffic flows through KeenProxy

This guide follows a DNS lookup and a connection from a LAN device through a Keenetic or Netcraze router. It explains which traffic KeenProxy sees, which rule chooses the exit, and where failures can occur.

## Where interception happens

KeenProxy runs on the router. Devices keep their usual LAN gateway and can use ordinary DNS and application connections. When an IPv4 packet enters the configured LAN interface, the router firewall decides whether to send it to a local KeenProxy listener or handle it normally.

[![LAN traffic branches into KeenProxy DNS, the routing engine, or the normal router path](network-diagrams/interception.svg)](network-diagrams/interception.svg)

| Traffic entering the LAN interface | What the router does |
| --- | --- |
| UDP or TCP to port 53 | Redirects it to the KeenProxy DNS frontend, even when the device addresses the router itself or a public DNS server. This rule applies on the configured interface independently of device routing policy, except for configured [DNS source exclusions](routing.md#dns). |
| TCP from a participating source to a destination outside the bypass ranges | Uses REDIRECT to hand the connection to sing-box. The engine can recover the original destination and open a separate outbound connection. |
| Other UDP from a participating source | In TPROXY mode, eligible packets are marked and policy routing delivers them locally without rewriting the destination. In REDIRECT mode, ordinary UDP is outside application interception. |
| Forwarded UDP to port 443 from a participating source | Rejected in either mode. Browsers commonly retry over TCP, but an application that requires QUIC may fail. |
| Traffic outside the configured scope | Follows the router's usual path. Examples include bypassed local ranges for application traffic and IPv6, which this IPv4 interception does not cover. Traffic switched directly between LAN devices may never reach these firewall rules. |

A network policy matches the source subnet. A device override is configured by MAC address and matched using its current IPv4 address learned through the router's neighbor table, or a configured static address. **Not included** excludes the device from application interception. It does not exempt it from the interface-wide DNS rule. Locally originated router traffic does not arrive through the LAN interception rules.

On startup, KeenProxy brings up the engine and DNS listeners before installing interception. On a normal shutdown it removes interception first. While running, it checks whether the router has removed its firewall rules and attempts to restore them. An intentional shutdown returns traffic to the router's usual forwarding rules, so it is distinct from a tunnel failing while KeenProxy is still running.

## How firewall rules recover after a firmware change

Router firmware may rebuild its firewall when port mappings, interfaces, or other network settings change. This can remove KeenProxy's entry jumps or chains. KeenProxy does not prevent that rebuild; it checks the resulting rules and repairs its interception when needed.

There are two ways to start that check:

| Trigger | Where it is available | What happens |
| --- | --- | --- |
| **Netfilter hook** | Compatible Keenetic/Netcraze NDM firmware on a managed installation | After an IPv4 `nat`, `filter`, or `mangle` table change, NDM runs KeenProxy's small callback. It notifies the running daemon, which checks its current entry jumps and repairs them if a check fails. The engine does not restart. |
| **Watchdog timer** | Every supported runtime, including experimental OpenWrt installations | The periodic check runs every 30 seconds by default. It remains enabled even when the NDM callback is active or could not be installed. |

The optional callback is enabled only for a root Linux process using the managed executable and configuration (equivalent configuration paths and symlinks are accepted), with the NDM core socket and OPKG hook infrastructure present. Ordinary OpenWrt installations do not provide NDM, so no NDM hook is installed; recovery continues through the timer. This does not add native firewall4/nftables support or change the existing [OpenWrt requirements](getting-started.md#experimental-openwrt-support).

Checks and repairs run sequentially while interception is active. Intentionally stopped interception is not reinstalled, and cancellation during shutdown is not reported as a failed recovery. Bursts of callbacks are coalesced, but a single firmware action may rebuild several tables at different times and therefore produce more than one repair. After applying its rules, KeenProxy checks the entry jumps again and increments the restoration counter only when verification passes. A present jump does not prove every rule, policy route, or application connection is healthy.

In **Logs → Audit**, each repair attempt shows its trigger, affected rule, outcome and check-and-recovery time. Expand the entry for raw command errors. Older records without source metadata show **Not recorded**. Successful recovery is not duplicated in the system journal; hook errors and failed recovery remain there. The recorded duration measures the check and repair, not a network outage. Callback queues and rule application still take time, so this mechanism does not promise zero packet loss.

Try the synthetic hook, timer and failure examples in the [browser demo](browser-demo.md). See [Troubleshooting](troubleshooting.md#why-does-the-watchdog-restore-interception-rules) for diagnostic evidence and export limits.

## DNS and the application connection are separate

[![A LAN device exchanges DNS messages with KeenProxy, which can query an upstream resolver and remember successful IPv4 answers](network-diagrams/dns.svg)](network-diagrams/dns.svg)

1. The DNS frontend receives the query. A matching DNS block can produce a local answer before contacting an upstream. When suppression of AAAA answers is enabled, the frontend can also return an empty IPv6 address response.
2. Otherwise, the frontend tries the configured resolvers in order. UDP, DNS over TLS (DoT), and DNS over HTTPS (DoH) are transports for the **router-to-resolver** leg. The device-to-router leg can still be ordinary DNS. An explicit DNS policy can send upstream queries directly or through a selected connection. The bootstrap IP for a named resolver lets the router connect without first resolving that hostname through another resolver, while TLS still verifies the configured server name.
3. If the DNS connection uses a fallback chain, the frontend follows its selected tunnel. If the chain selects Direct, the DNS frontend rejects that exit. It tries the resolvers directly only when DNS policy explicitly allows direct fallback. Otherwise, a failed connection path returns a DNS error. Older configurations without an explicit DNS route can have a separate system-resolver fallback.
4. The frontend returns the answer to the client. Successful IPv4 answers can populate a short-lived name-to-address mapping, including addresses reached through CNAME aliases. KeenProxy also resolves active configured names in the background. These addresses expire according to DNS TTLs. The engine reloads the derived rules asynchronously, so a cache change may take a short time to affect traffic.

Each name has its own background renewal deadline, taken from its most recent successful answer. Names are queried in deadline order, and a free resolver slot takes a newly due name even while a slower query is still running. A failed or empty answer is retried no sooner than 30 seconds later, and a retry keeps one slot when continuously expiring names fill the rest. Addresses retained from earlier client answers still route traffic, but they do not drive the refresh schedule.

TTLs run from when KeenProxy receives the DNS reply. The reply to a LAN client carries the remaining lifetime, not the original TTL: time spent in observation and route journaling is deducted, and an address whose A/CNAME lifetime has already elapsed is answered with SERVFAIL instead of a stale address. If retained client addresses fill the per-name limit, a bounded reserve holds still-valid client and current-answer addresses; when an expiring address frees a slot, KeenProxy rewrites the rule file while the reserve address is still valid, even without another DNS answer. The engine still reloads the files asynchronously. Under cache pressure, inactive names yield space without dropping matching client addresses that are still valid. Background refresh reserves cache capacity before a query leaves, so concurrent queries cannot overflow the cache or evict a route that a fresh client answer just protected. If the cache stays full, refresh keeps cached names and looks up at most one uncached name every 30 seconds. Live client answers and manual refreshes take priority and are never displaced by an older background result.

The next application connection carries its own destination IP and port. It may expose a hostname in an unencrypted HTTP Host header or TLS SNI. KeenProxy uses that name for matching while preserving the original destination. The DNS-derived IP rules are eligible only when the connection has **no readable hostname**. If a name is visible but matches no domain rule, KeenProxy does not retry domain matching by IP from DNS. Shared CDN addresses, stale answers, and resolvers invisible to the frontend make address inference imperfect.

## How the routing engine chooses the exit

[![After global checks, full tunnel and split routing select a route, which can point to an active member of a connection chain](network-diagrams/routing.svg)](network-diagrams/routing.svg)

1. The engine inspects the beginning of an intercepted flow for a usable name. It bypasses private destinations and then applies global block rules to the remaining traffic. These checks precede device and network routing.
2. A device override takes precedence over its network policy. **Full tunnel** selects the configured connection after the global checks. **Split** evaluates explicit domain and IP groups first, then DNS-derived IP matches for unnamed flows, then country and category groups. Unmatched split traffic goes Direct.
3. The selected route can open a direct connection or use a proxy or tunnel. A direct connection opened by the engine and a packet that bypassed interception can both exit without a VPN, but only the former passed through the engine's routing decision. For a tunnel or proxy route, the router connects to the configured remote endpoint, which carries or relays traffic toward the original destination.

For example, suppose **Store → Direct** matches an explicit domain, and a broader country rule sends traffic outside a selected country through a tunnel. A connection whose TLS SNI is `store.example` matches the explicit rule first. A second connection to the same IP with no readable name can still match Store if KeenProxy has a usable DNS mapping. Without that mapping or an explicit IP rule, the country rule may win. When ECH exposes an outer SNI, that visible name can prevent DNS fallback even though the real inner name is hidden.

## What changes when a connection fails

A route can point to a connection with an ordered fallback chain. The rule still chooses the same logical target, while KeenProxy changes which member of that chain carries traffic. It periodically sends an HTTP request through each connection. After the active member has failed for the configured time, KeenProxy selects the first available alternative. It returns to a higher-priority member only after sustained success. If no alternative is available, it keeps the current selection. Direct is an eligible exit only if it was explicitly added to the chain.

Switching can close existing connections, so clients may need to reconnect. The probe reports reachability and response time for its test URL. It cannot establish that a particular website, UDP application, or DNS resolver works through the same connection.

## How to trace one request { #how-to-trace-one-request }

| What you want to establish | What to inspect |
| --- | --- |
| Which DNS path the router used | Compare the configured path in **Diagnostics** with direct-fallback events in **Logs → Audit**. Observe traffic on the router's external interface to verify the actual resolver path. Blocking TCP/UDP port 853, if enabled, does not catch application DoH over HTTPS on port 443. |
| Which rule and exit matched | Reproduce the request from the affected device and inspect **Logs → Routing** for the client, destination, rule, and outbound. A route decision can be logged even if the remote request fails. |
| Whether the connection works end to end | Run an HTTPS or transfer check and reproduce the failing application request. For DNS privacy, test from the actual device and observe the router's external traffic under both normal operation and tunnel failure. |

See [Routing and DNS](routing.md) for policy configuration and [Troubleshooting](troubleshooting.md) for additional checks.
