#!/bin/sh
# Run real interception tests inside isolated network namespaces.
# make integration supplies /work/keenproxy in a privileged disposable container.
#
#   client (192.168.77.10) --br0-- router (this namespace) --veth-- wan (198.51.100.2)
#
# There is no router NAT. WAN has a return route only for the DNS bypass source;
# successful client HTTP still requires the embedded engine to carry the connection.
set -eu

KEENPROXY=/work/keenproxy
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok   $*"; }

update-alternatives --set iptables /usr/sbin/iptables-legacy >/dev/null 2>&1 || true
echo 1 >/proc/sys/net/ipv4/ip_forward
# Test routed IPv4 hooks, not the host kernel's optional bridge L2 shim.
# Some hosts inherit this enabled in new namespaces; a bridged datagram then
# hits the TPROXY rule but never reaches its socket. This write is test-local.
if [ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]; then
	echo 0 >/proc/sys/net/bridge/bridge-nf-call-iptables
fi

# --- Isolated LAN/router/WAN topology
ip netns add client
ip netns add wan
ip link add br0 type bridge && ip addr add 192.168.77.1/24 dev br0 && ip link set br0 up
ip link add veth-c type veth peer name eth0 netns client
ip link set veth-c master br0 up
ip -n client addr add 192.168.77.10/24 dev eth0
ip -n client addr add 192.168.77.11/24 dev eth0 # DNS forwarder source
ip -n client link set eth0 up && ip -n client link set lo up
ip -n client route add default via 192.168.77.1
ip link add veth-w type veth peer name eth0 netns wan
ip addr add 198.51.100.1/24 dev veth-w && ip link set veth-w up
ip -n wan addr add 198.51.100.2/24 dev eth0
ip -n wan addr add 198.51.100.3/24 dev eth0 # ordinary site; .2 hosts DNS and tunnel servers
ip -n wan addr add 198.51.100.4/24 dev eth0 # Steam: reachable directly, but mapped to Finland by GeoIP
ip -n wan addr add 198.51.100.5/24 dev eth0 # DNS fallback: RU, direct without a rule
ip -n wan link set eth0 up && ip -n wan link set lo up
ip -n wan route add 192.168.77.11/32 via 198.51.100.1

# --- Synthetic internet: controlled DNS and HTTP targets
ip netns exec wan dnsmasq -k --no-resolv --no-hosts --listen-address=198.51.100.2,198.51.100.3 --bind-interfaces \
	--local-ttl=5 --address=/fallback.test/198.51.100.5 --address=/example.test/198.51.100.2 --address=/ads.test/198.51.100.2 --log-queries --log-facility=/tmp/dnsmasq.log &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.3 >/tmp/http.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.4 >/tmp/steam.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.5 >/tmp/fallback-http.log 2>&1 &
# Hidden targets exist only inside the WAN namespace and have no router route.
# Reaching them proves use of the configured tunnel server.
ip -n wan addr add 203.0.113.80/32 dev lo
ip -n wan addr add 203.0.113.81/32 dev lo
ip netns exec wan python3 -u -m http.server 80 --bind 203.0.113.80 >/tmp/hidden.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 203.0.113.81 >/tmp/hidden2.log 2>&1 &
cat >/tmp/server.json <<'JSON'
{
  "log": {"level": "info"},
  "inbounds": [
    {"type": "shadowsocks", "listen": "198.51.100.2", "listen_port": 8388, "method": "aes-128-gcm", "password": "test-pass"},
    {"type": "vless", "listen": "198.51.100.2", "listen_port": 8443, "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}]}
  ],
  "outbounds": [{"type": "direct"}]
}
JSON
ip netns exec wan /work/sbserver /tmp/server.json >/tmp/sbserver.log 2>&1 &
# The primary server starts offline to exercise failover before recovery.
cat >/tmp/server-main.json <<'JSON'
{
  "log": {"level": "info"},
  "inbounds": [{"type": "shadowsocks", "listen": "198.51.100.2", "listen_port": 8389, "method": "aes-128-gcm", "password": "test-pass"}],
  "outbounds": [{"type": "direct"}]
}
JSON
sleep 1

# --- Establish the negative control before enabling interception
if ip netns exec client curl -s -m 3 -o /dev/null http://198.51.100.3/; then
	fail "HTTP must fail without keenProxy (no NAT)"
fi
ok "client HTTP fails without keenProxy"

/work/mkgeo /tmp/geo.mmdb 198.51.100.0/24=RU 198.51.100.4/32=FI 203.0.113.0/24=FI
SS="ss://$(printf 'aes-128-gcm:test-pass' | base64 | tr -d '=\n')@198.51.100.2:8388"
SS_MAIN="ss://$(printf 'aes-128-gcm:test-pass' | base64 | tr -d '=\n')@198.51.100.2:8389"
cat >/tmp/config.yaml <<YAML
lan: {interface: br0}
dns: {listen: "0.0.0.0:5354", upstreams: ["udp://198.51.100.2:53"], fallback: "127.0.0.1:53", bypass_sources: ["192.168.77.11"]}
intercept: {mode: redirect}
geoip: {file: /tmp/geo.mmdb}
connections:
  - {id: ss, type: link, link: "$SS"}
  - {id: vless, type: link, link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp"}
  - {id: main, name: Main, type: link, link: "$SS_MAIN", fallback: vless}
failover: {url: "http://203.0.113.80/", interval: 1, down_after: 2, up_after: 3}
groups:
  - {name: Advertising, target: block, entries: ["ads.test"]}
  - {name: All except Russia, target: ss, countries: [RU], except: true}
  - {name: Via VLESS, target: vless, entries: ["hidden.test"]}
  - {name: Steam direct, target: direct, entries: ["steam.test"]}
  - {name: With fallback, target: main, entries: ["backup.test"]}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
YAML

$KEENPROXY -config /tmp/config.yaml -rule-sets /tmp/rule-sets -watch 1s \
	-iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy.log 2>&1 &
KPID=$!
for i in $(seq 1 50); do
	iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
	kill -0 $KPID 2>/dev/null || { cat /tmp/keenproxy.log; fail "keenProxy exited"; }
	sleep 0.2
done
iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null || { cat /tmp/keenproxy.log; fail "interception rules were not installed"; }
ok "keenProxy started with interception rules installed"

# --- Intercept UDP/TCP DNS to any destination and block a selected domain
a=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 example.test A)
[ "$a" = "198.51.100.2" ] || fail "DNS UDP: '$a'"
ok "UDP DNS intercepted (our frontend answered a query to 8.8.8.8)"
a=$(ip netns exec client dig +tcp +short +time=2 +tries=1 @8.8.8.8 example.test A)
[ "$a" = "198.51.100.2" ] || fail "DNS TCP: '$a'"
ok "TCP DNS intercepted"
a=$(ip netns exec client dig -b 192.168.77.10 +short +time=2 +tries=1 @192.168.77.1 x.ads.test A)
[ "$a" = "0.0.0.0" ] || fail "blocking: '$a'"
ok "blocked domain → 0.0.0.0"
for transport in +notcp +tcp; do
	# .3 is not a tunnel endpoint; it has no destination bypass in the firewall.
	name="bypass-${transport#+}.ads.test"
	a=$(ip netns exec client dig "$transport" -b 192.168.77.11 +short +time=2 +tries=1 @198.51.100.3 "$name" A)
	[ "$a" = "198.51.100.2" ] || fail "DNS bypass ($transport): '$a'"
	grep -Fq "query[A] $name from 192.168.77.11" /tmp/dnsmasq.log || fail "DNS bypass ($transport) did not reach WAN directly"
	a=$(ip netns exec client dig "$transport" -b 192.168.77.10 +short +time=2 +tries=1 @198.51.100.3 "$name" A)
	[ "$a" = "0.0.0.0" ] || fail "DNS interception for other clients ($transport): '$a'"
done
ok "DNS bypass permits UDP/TCP port 53 only for the configured source"
r=$(ip netns exec client curl --interface 192.168.77.11 -s -m 5 -o /dev/null -w '%{http_code}' http://198.51.100.3/)
[ "$r" = "200" ] && grep -q '^198.51.100.1 ' /tmp/http.log || fail "DNS bypass must not exempt HTTP"
ok "DNS bypass source still uses TCP application interception"

# --- Prove TCP forwarding through sing-box
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || { cat /tmp/keenproxy.log; fail "HTTP through keenProxy"; }
grep -q '^198.51.100.1 ' /tmp/http.log || fail "server must see the router address: $(cat /tmp/http.log)"
ok "client HTTP passed through sing-box (server sees 198.51.100.1)"

# --- Hidden targets require the tunnel server in the WAN namespace
ip netns exec client curl -s -m 5 -o /dev/null http://203.0.113.80/ || { cat /tmp/keenproxy.log /tmp/sbserver.log; fail "Shadowsocks: restricted site is unavailable"; }
grep -q 'inbound/shadowsocks.*203.0.113.80' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "connection did not arrive through Shadowsocks"; }
ok "all-except-Russia group routed the restricted site through Shadowsocks"
# Sniffed HTTP Host selects VLESS; address .81 is absent from explicit groups.
ip netns exec client curl -s -m 5 -o /dev/null -H 'Host: hidden.test' http://203.0.113.81/ || { cat /tmp/keenproxy.log /tmp/sbserver.log; fail "domain-based VLESS route"; }
grep -q 'inbound/vless.*203.0.113.81' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "connection did not arrive through VLESS"; }
ok "explicit domain wins over country: hidden.test used VLESS instead of Shadowsocks"
# Explicit domain routing precedes country rules within a routed policy.
# The same address without a hostname takes the country-selected tunnel.
ip netns exec client curl -s -m 5 -o /dev/null -H 'Host: steam.test' http://198.51.100.4/ || { cat /tmp/keenproxy.log; fail "Steam direct"; }
grep -q '^198.51.100.1 ' /tmp/steam.log || { cat /tmp/steam.log; fail "Steam must connect directly (server sees the router)"; }
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.4/ || { cat /tmp/keenproxy.log; fail "Finnish address without a domain"; }
grep -q 'inbound/shadowsocks.*198.51.100.4' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "Finnish address without a domain must use Shadowsocks"; }
ok "outside-Russia tunnel with Steam direct: steam.test used direct, the same IP without a domain used Shadowsocks"

# --- The live tracker must account for bytes on each selected outbound
TOKEN=$(cat /opt/etc/keenproxy/token)
STATS=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8086/api/stats)
echo "$STATS" | python3 -c '
import json, sys
s = json.load(sys.stdin)
o = {x["tag"]: x for x in s["outbounds"] or []}
assert o.get("ss", {}).get("down_total", 0) > 0, o.get("ss")
assert o.get("vless", {}).get("down_total", 0) > 0, o.get("vless")
assert o.get("direct", {}).get("down_total", 0) > 0, o.get("direct")
' || { echo "$STATS"; fail "statistics did not count tunnel traffic"; }
HOSTS=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/stats/hosts?tag=vless")
echo "$HOSTS" | grep -q '203.0.113.81\|hidden.test' || { echo "$HOSTS"; fail "host is missing from the VLESS traffic table"; }
ok "statistics API counted ss/vless/direct bytes and listed the VLESS host"

# --- Read process counters after two procfs samples.
for attempt in $(seq 1 12); do
    STATS=$(curl -fsS -m 5 -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8086/api/stats)
    if echo "$STATS" | python3 -c '
import json, sys
process = json.load(sys.stdin)["system"].get("process", {})
sys.exit(not (process.get("rss_bytes", 0) > 0 and 0 <= process.get("cpu", -1) <= 100))
'; then
        break
    fi
    [ "$attempt" -lt 12 ] || fail "KeenProxy CPU or RSS is missing from live statistics"
    sleep 1
done
ok "statistics API reported live KeenProxy CPU and RSS"

# --- Verify route explanations, audit events and on-disk journal export
ROUTES=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/routes?limit=200")
echo "$ROUTES" | python3 -c '
import json, sys
e = json.load(sys.stdin)["entries"]
def find(host, out):
    for x in e:
        if x["host"] == host and x["outbound"] == out:
            return x
    raise SystemExit("missing record %s → %s: %s" % (host, out, [(x["host"], x["outbound"], x["rule"]) for x in e]))
assert find("steam.test", "direct")["rule"] == "network «LAN»: group «Steam direct»", find("steam.test", "direct")
assert find("hidden.test", "vless")["rule"] == "network «LAN»: group «Via VLESS»", find("hidden.test", "vless")
ss = find("198.51.100.4", "ss")
assert ss["rule"] == "network «LAN»: group «All except Russia» (all except RU)", ss
assert ss["client"].startswith("192.168.77.10:"), ss
' || { echo "$ROUTES" | head -c 3000; fail "routing journal"; }
AUDIT=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/audit")
echo "$AUDIT" | grep -q 'Start keenProxy' || { echo "$AUDIT"; fail "startup audit record is missing"; }
[ -s /tmp/journal/routes.jsonl ] && [ -s /tmp/journal/audit.jsonl ] || { ls -la /tmp/journal; fail "journals are not written to disk"; }
curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/routes/export?since=1h" | grep -q 'steam.test.*Steam direct' || fail "journal export"
ok "journal: Steam direct and country routes, startup audit, files and export"

# --- DNS fallback: preview is isolated; a live rule-set reload changes routing.
api_get() { curl -fsS -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/$1"; }
api_post() { curl -fsS -m 10 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "$2" "http://127.0.0.1:8086/api/$1"; }

# Remove the exception through the same configuration endpoint the panel uses.
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin); del c["dns"]["bypass_sources"]; print(json.dumps(c))' >/tmp/dns-no-bypass.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @/tmp/dns-no-bypass.json http://127.0.0.1:8086/api/config >/dev/null || fail "clear DNS bypass"
for transport in +notcp +tcp; do
	a=$(ip netns exec client dig "$transport" -b 192.168.77.11 +short +time=2 +tries=1 @198.51.100.3 x.ads.test A)
	[ "$a" = "0.0.0.0" ] || fail "DNS interception not restored on Apply ($transport): '$a'"
done
ok "clearing DNS bypass through Apply restores UDP/TCP interception"

api_post domains/resolve '{"names":["fallback.test"],"preview":true}' >/tmp/dns-preview.json
api_get domains | python3 -c 'import json,sys; assert not any(r["name"]=="fallback.test" for r in json.load(sys.stdin)["records"])' || fail "preview changed active cache"
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin);c["groups"].append({"name":"DNS reserve","target":"vless","entries":["fallback.test"]});print(json.dumps(c))' >/tmp/dns-config.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @/tmp/dns-config.json http://127.0.0.1:8086/api/config >/dev/null || fail "DNS group apply"
api_post domains/resolve '{"names":["fallback.test"]}' >/dev/null
dns_routed() {
 api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; assert any(x.get("ip")=="198.51.100.5" and x["outbound"]=="vless" and "DNS" in x["rule"] for x in json.load(sys.stdin)["entries"])' 2>/dev/null
}
for i in $(seq 1 20); do
 ip netns exec client curl -s -m 2 --http1.0 -H 'Host:' http://198.51.100.5/ >/dev/null || true
 dns_routed && break
 sleep 0.1
done
dns_routed || { cat /tmp/keenproxy.log; fail "no-SNI DNS fallback"; }
ip netns exec client curl -fsS -m 3 -H 'Host: unrelated.test' http://198.51.100.5/ >/dev/null
api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; assert any(x["host"]=="unrelated.test" and x["outbound"]=="direct" for x in json.load(sys.stdin)["entries"])' || fail "shared IP overrode Host"
# The live resolver renews this answer. Reject its UDP queries so the last
# positive answer has to expire, rather than replacing it with an empty answer.
iptables -I OUTPUT -d 198.51.100.2 -p udp --dport 53 -j REJECT
dns_expired() {
 api_get domains | python3 -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["records"] if r["name"]=="fallback.test"); assert r.get("error") and r.get("had_addresses") and not r["addresses"]' 2>/dev/null
}
for i in $(seq 1 35); do
 sleep 0.2
 dns_expired && break
done
dns_expired || fail "last positive answer did not expire after DNS became unavailable"
expired_direct() {
 ip netns exec client curl -fsS -m 3 --http1.0 -H 'Host:' http://198.51.100.5/ >/dev/null
 api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; r=[x for x in json.load(sys.stdin)["entries"] if x.get("ip")=="198.51.100.5" and x.get("host")=="198.51.100.5"]; assert r and r[0]["outbound"]=="direct"' 2>/dev/null
}
for i in $(seq 1 15); do expired_direct && break; sleep 0.2; done
expired_direct || fail "expired DNS still routes"
iptables -D OUTPUT -d 198.51.100.2 -p udp --dport 53 -j REJECT
ok "DNS reserve: preview isolated, no-SNI via VLESS, readable Host direct, TTL expiry removed route"

# --- Simulate firmware removing an interception jump; the watchdog repairs it
iptables -t nat -D PREROUTING -j KEENPROXY_TCP
for i in $(seq 1 25); do
	iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
	sleep 0.2
done
iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null || fail "watchdog did not restore the removed jump"
first=$(iptables -t nat -S PREROUTING | awk '/^-A PREROUTING -j KEENPROXY_(TCP|DNS)$/ { print $4; exit }')
[ "$first" = "KEENPROXY_TCP" ] || fail "watchdog regression must exercise TCP before DNS"
a=$(ip netns exec client dig +tcp -b 192.168.77.10 +short +time=2 +tries=1 @198.51.100.3 watchdog.ads.test A) || fail "TCP DNS query after watchdog repair"
[ "$a" = "0.0.0.0" ] || fail "TCP DNS after watchdog repair: '$a'"
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || fail "HTTP after recovery"
ok "watchdog restored the TCP jump before DNS; both HTTP and TCP DNS still work"
curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/audit?actor=watchdog" | grep -q 'Interception rules restored' || fail "watchdog audit record is missing"
# A direct connection to a closed port must produce an engine error record.
ip netns exec client curl -s -m 3 -o /dev/null http://198.51.100.3:81/ || true
SYS=""
for i in $(seq 1 25); do
	SYS=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/system?source=sing-box")
	echo "$SYS" | grep -q '"source":"sing-box"' && break
	sleep 0.2
done
echo "$SYS" | grep -q '"source":"sing-box"' || { echo "$SYS"; tail -20 /tmp/keenproxy.log; fail "sing-box journal is not collected"; }
ok "audit records watchdog repairs and sing-box errors reach the system journal"
api_get 'journal/audit?actor=watchdog' | python3 -c 'import json,sys; events=[e for e in json.load(sys.stdin)["entries"] if e.get("action")=="Interception rules restored"]; assert any(e.get("firewall",{}).get("outcome")=="restored" and e["firewall"].get("trigger")=="watchdog" and e["firewall"].get("duration_ms",-1)>=0 and e["firewall"]["before"]["table"]=="nat" and e["firewall"]["before"]["chain"]=="PREROUTING" and e["firewall"]["before"]["target"]=="KEENPROXY_TCP" and e["firewall"]["before"]["exit_code"]==1 and "after" not in e["firewall"] for e in events)' || fail "verified watchdog repair evidence is missing"
ok "watchdog records the missing jump and verifies recovery"


# --- Fail over from the offline primary, then recover after the up hysteresis
api() { curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086$1"; }
waitfor() { # API path, pattern, seconds
	for i in $(seq 1 $(($3 * 5))); do
		api "$1" | grep -q "$2" && return 0
		sleep 0.2
	done
	api "$1"; tail -20 /tmp/keenproxy.log; return 1
}
# Schedule a request and verify its host, actual outbound and route explanation.
route_is() {
	ip netns exec client curl -s -m 5 -o /dev/null -H 'Host: backup.test' http://203.0.113.80/ || fail "backup.test is unavailable"
	api "/api/journal/routes?limit=20" | python3 -c '
import json, sys
out, note = sys.argv[1], sys.argv[2]
e = [x for x in json.load(sys.stdin)["entries"] if x["host"] == "backup.test"][0]
assert e["outbound"] == out and note in e["rule"], e
' "$1" "$2" || fail "backup.test must use $1"
}
waitfor "/api/journal/audit?target=main" 'Switch to fallback' 10 || fail "did not switch to fallback"
waitfor "/api/status" '"main":{"active":"vless"' 2 || fail "status does not show fallback"
route_is vless "fallback: «Main» is unavailable"
ok "primary unavailable: traffic uses fallback VLESS, confirmed by audit and routing journal"
ip netns exec wan /work/sbserver /tmp/server-main.json >/tmp/sbserver-main.log 2>&1 &
waitfor "/api/journal/audit?target=main" 'Return to primary' 15 || fail "did not return to primary"
route_is main "group «With fallback»"
grep -q 'inbound/shadowsocks.*203.0.113.80' /tmp/sbserver-main.log || fail "primary server did not receive the connection"
ok "primary recovered and traffic returned after up_after"

# --- DNS guard must also catch TCP already redirected into a local inbound.
ip netns exec wan python3 -u -m http.server 853 --bind 198.51.100.3 >/tmp/dot-guard.log 2>&1 &
sleep 1
ip netns exec client curl -fsS -m 3 http://198.51.100.3:853/ >/dev/null || fail "853 baseline"
api_get config | python3 -c 'import json,sys;c=json.load(sys.stdin);c["dns"]["block_encrypted"]=True;print(json.dumps(c))' >/tmp/guard-config.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @/tmp/guard-config.json http://127.0.0.1:8086/api/config >/dev/null || fail "guard apply"
if ip netns exec client curl -fsS -m 3 http://198.51.100.3:853/ >/dev/null 2>&1; then fail "DoT guard bypassed by TCP redirect"; fi
api_get config/previous | python3 -c 'import json,sys;assert not json.load(sys.stdin)["dns"].get("block_encrypted",False)' || fail "previous YAML backup"
dig +short +time=2 +tries=1 @127.0.0.1 -p 5354 example.test A | grep -q '198.51.100.2' || fail "guard blocked own DNS"
ok "DNS guard rejects redirected port 853, own resolver works, previous YAML available"

# --- Activation is applied through the real API without deleting profiles or references.
# Register cleanup before creating this phase's uniquely owned temporary directory.
ACTIVATION_TMP=""
activation_cleanup() {
	if [ -n "$ACTIVATION_TMP" ]; then
		rm -rf "$ACTIVATION_TMP"
		[ ! -e "$ACTIVATION_TMP" ] || fail "activation temporary files remain"
	fi
}
trap activation_cleanup 0
trap 'exit 1' 1 2 15
ACTIVATION_TMP=$(mktemp -d /tmp/keenproxy-activation.XXXXXX)
api_get config >"$ACTIVATION_TMP/baseline.json"
curl -fsS -m 10 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/octet-stream' \
	--data-binary '{"version":1,"entries":[{"type":"domain_suffix","value":"*.suffix-test"},{"type":"domain_suffix","value":"resource-off.test","disabled":true}]}' \
	'http://127.0.0.1:8086/api/resources/preview?format=json' >"$ACTIVATION_TMP/resources.json" || fail "resource preview"
api_get config | cmp -s "$ACTIVATION_TMP/baseline.json" - || fail "resource preview changed applied configuration"
resource_http() {
	ip netns exec client curl -fsS -m 3 -H "Host: $1" http://198.51.100.3/ >/dev/null 2>&1
}
resource_apply() {
	curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		--data-binary "@$1" http://127.0.0.1:8086/api/config >/dev/null
}
python3 - "$ACTIVATION_TMP/baseline.json" "$ACTIVATION_TMP/resources.json" "$ACTIVATION_TMP" <<'PY'
import json, pathlib, sys
config = json.load(open(sys.argv[1]))
preview = json.load(open(sys.argv[2]))
assert preview["valid"], preview
entries = preview["list"]["entries"]
assert [entry["value"] for entry in entries] == ["suffix-test", "resource-off.test"], entries
preset = {
    "id": "imported-list", "name": "Imported resources",
    "entries": [entry["value"] for entry in entries],
    "disabled_entries": [entry["value"] for entry in entries if entry.get("disabled")],
}
root = pathlib.Path(sys.argv[3])
config["local_presets"] = [preset]
(root / "local.json").write_text(json.dumps(config))
config["groups"].append({k: v for k, v in preset.items() if k != "id"} | {"target": "block"})
(root / "group.json").write_text(json.dumps(config))
PY
resource_apply "$ACTIVATION_TMP/local.json" || fail "local preset apply"
resource_http child.suffix-test || fail "local preset changed routing before group copy"
resource_apply "$ACTIVATION_TMP/group.json" || fail "imported group apply"
if resource_http suffix-test; then fail "imported TLD suffix did not block the apex"; fi
if resource_http child.suffix-test; then fail "imported TLD suffix did not block a subdomain"; fi
resource_http child.suffix-test.invalid || fail "imported TLD suffix matched a non-suffix"
resource_http notsuffix-test || fail "imported TLD suffix matched without a label boundary"
resource_http resource-off.test || fail "imported disabled entry was activated"
resource_apply "$ACTIVATION_TMP/baseline.json" || fail "resource scenario restore"
resource_http child.suffix-test || fail "clearing imported group did not restore routing"
ok "resource preview is read-only; local preset is inert; applied group honors suffix and disabled entry"

activation_apply() {
	python3 - "$ACTIVATION_TMP/baseline.json" "$1" >"$ACTIVATION_TMP/draft.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
mode=sys.argv[2]
for cn in c["connections"]:
    cn["disabled"] = cn["id"] == "main" or mode in ("blocked", "client-blocked", "direct")
    if mode == "intermediate" and cn["id"] == "vless":
        cn["disabled"], cn["fallback"] = True, "ss"
    if mode == "direct" and cn["id"] == "main":
        cn["fallback"] = "direct"
if mode in ("blocked", "direct"):
    c["networks"][0]["mode"], c["networks"][0]["target"] = "full", "main"
if mode == "client-blocked":
    c["clients"] = [{"name":"Activation client","mac":"02:00:00:00:00:77","ip":"192.168.77.10","mode":"full","target":"main"}]
print(json.dumps(c))
PY
	curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		--data-binary @"$ACTIVATION_TMP/draft.json" http://127.0.0.1:8086/api/config >/dev/null || fail "activation $1 apply"
}
activation_rule_apply() {
	python3 - "$ACTIVATION_TMP/baseline.json" "$1" >"$ACTIVATION_TMP/draft.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
mode=sys.argv[2]
g={"name":"Activation rules","target":"block","entries":["ads.test","198.51.100.3/32"]}
if mode == "entries-off":
    g["disabled_entries"]=["ADS.TEST","198.51.100.3/32"]
elif mode in ("parent-off","parent-on"):
    g["disabled"]=mode == "parent-off"
    g["disabled_entries"]=["ADS.TEST"]
elif mode == "geo-off":
    g={"name":"Empty inverted geo","target":"block","countries":[" ru "],
       "disabled_countries":["rU"],"except":True}
c["groups"]=[g]
c["clients"]=[]
c["networks"][0]["mode"]="split"
c["networks"][0].pop("target",None)
print(json.dumps(c))
PY
	curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		--data-binary @"$ACTIVATION_TMP/draft.json" http://127.0.0.1:8086/api/config >/dev/null || fail "rule activation $1 apply"
}
activation_ads_allowed() {
	answer=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 x.ads.test A)
	[ "$answer" = "198.51.100.2" ] || fail "disabled block domain still affects DNS: $answer"
}
activation_apply reserve
route_is vless "group «With fallback»"
activation_apply intermediate
route_is ss "group «With fallback»"
for activation_mode in blocked client-blocked; do
	activation_apply "$activation_mode"
	if ip netns exec client curl -fsS -m 3 -H 'Host: backup.test' http://198.51.100.3/ >/dev/null 2>&1; then
		fail "all-disabled $activation_mode selection escaped directly"
	fi
	api_get status | python3 -c 'import json,sys;s=json.load(sys.stdin);assert s["failover"]["main"]["active"]=="block";assert all(not h["ok"] and h.get("error")=="connection is disabled" for h in s["health"].values())' || fail "disabled status or stale selection"
done
activation_apply direct
ip netns exec client curl -fsS -m 3 -H 'Host: backup.test' http://198.51.100.3/ >/dev/null || fail "explicit direct fallback"
curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @"$ACTIVATION_TMP/baseline.json" http://127.0.0.1:8086/api/config >/dev/null || fail "activation restore"
route_is main "group «With fallback»"
activation_rule_apply rules-on
if ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null 2>&1; then
	fail "active IP block did not reject traffic"
fi
answer=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 x.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "active domain block did not affect DNS"
activation_rule_apply entries-off
ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null || fail "disabled IP block remained active"
activation_ads_allowed
api_get config | python3 -c 'import json,sys;g=json.load(sys.stdin)["groups"][0];assert len(g["entries"])==2 and len(g["disabled_entries"])==2' || fail "off state deleted original rules"
activation_rule_apply parent-off
ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null || fail "disabled group remained active"
activation_ads_allowed
activation_rule_apply parent-on
if ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null 2>&1; then
	fail "re-enabled parent did not restore its active child"
fi
activation_ads_allowed
activation_rule_apply geo-off
ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null || fail "all-off inverted geo became a global block"
curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @"$ACTIVATION_TMP/baseline.json" http://127.0.0.1:8086/api/config >/dev/null || fail "rule activation restore"
route_is main "group «With fallback»"
ok "activation rules: off domain/IP and group release DNS/traffic; parent preserves child state; all-off country inversion stays inactive"
activation_cleanup
ACTIVATION_TMP=""
trap - 0 1 2 15
ok "activation: disabled primary and intermediate bypassed; all-off network/client references block; explicit direct and re-enable restore"

# --- Multiple ingress interfaces, with source-CIDR eligibility on all three links.
# The two extra clients have WAN return routes, so successful direct traffic
# (not a timeout) is the negative control for unselected and removed ingress.
for net in 78 79; do
	ip netns add "client$net"
	if [ "$net" = 79 ]; then
		ip link add lan79 type bridge
		ip link add veth-79 type veth peer name eth0 netns client79
		ip link set veth-79 master lan79 up
	else
		ip link add "lan$net" type veth peer name eth0 netns "client$net"
	fi
	ip addr add "192.168.$net.1/24" dev "lan$net"
	ip link set "lan$net" up
	ip -n "client$net" addr add "192.168.$net.10/24" dev eth0
	ip -n "client$net" link set eth0 up
	ip -n "client$net" link set lo up
	ip -n "client$net" route add default via "192.168.$net.1"
	ip -n wan route add "192.168.$net.0/24" via 198.51.100.1
done
ip -n client78 addr add 192.168.78.11/24 dev eth0 # DNS bypass source on additional ingress
# Neither protected destination is private or covered by a source policy.
ip addr add 192.0.2.1/24 dev br0
ip -n client addr add 192.0.2.10/24 dev eth0
ip addr add 198.18.79.1/24 dev lan79
ip -n client79 addr add 198.18.79.10/24 dev eth0
# A more-specific WAN route overlaps the primary LAN aggregate.
ip route add 192.0.2.128/25 dev veth-w src 198.51.100.1
ip -n wan addr add 192.0.2.130/32 dev eth0
ip netns exec wan python3 -u - <<'PY' >/tmp/multi-lan-udp.log 2>&1 &
import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("198.51.100.3", 3978))
    print("ready")
    while True:
        data, peer = s.recvfrom(1024)
        s.sendto(data + b" " + peer[0].encode(), peer)
PY
UDP_PID=$!
for i in $(seq 1 20); do
	grep -qx ready /tmp/multi-lan-udp.log && break
	sleep 0.1
done
grep -qx ready /tmp/multi-lan-udp.log || { cat /tmp/multi-lan-udp.log; fail "UDP echo server"; }

multi_lan_apply() {
	curl -fsS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		--data-binary @- http://127.0.0.1:8086/api/config >/dev/null || { tail -30 /tmp/keenproxy.log; fail "$1 Apply"; }
}
api_get config >/tmp/multi-lan-baseline.json
python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["additional_interfaces"] = ["lan78"]
c["lan"]["wan"] = "veth-w"
c["intercept"]["mode"] = "tproxy"
c["networks"][0]["cidr"] = "192.168.0.0/16"
c["dns"]["bypass_sources"] = ["192.168.77.11", "192.168.78.11"]
print(json.dumps(c))
' </tmp/multi-lan-baseline.json | multi_lan_apply 'enable multiple ingress'

# Unlike HTTPServer, TCPServer starts without a reverse-DNS lookup of its bind address.
lan_http='import http.server, socketserver, sys
with socketserver.TCPServer((sys.argv[1], 80), http.server.SimpleHTTPRequestHandler) as server:
    server.serve_forever()'

wait_lan_http() {
	for i in $(seq 1 20); do
		curl -fsS -m 1 --noproxy '*' "http://$1/" >/dev/null 2>&1 && return 0
		sleep 0.1
	done
	return 1
}

# A live service would be reachable via REDIRECT if it never entered FORWARD.
check_inter_lan_deny() ( # namespace, router output interface, host, destination range
	ns=$1 iface=$2 host=$3 prefix=$4
	ip netns exec "$ns" python3 -u -c "$lan_http" "$host" >"/tmp/inter-lan-$iface.log" 2>&1 &
	pid=$!
	wait_lan_http "$host" || { cat "/tmp/inter-lan-$iface.log"; fail "LAN service $host must be reachable from the router"; }
	iptables -w -N DENY_INTERLAN
	# Append after the KeenProxy FORWARD jump: a QUIC rejection must not hide this rule.
	iptables -w -A FORWARD -i lan78 -o "$iface" -d "$prefix" -j DENY_INTERLAN
	iptables -w -A DENY_INTERLAN -p tcp --dport 80 -j REJECT --reject-with tcp-reset
	iptables -w -A DENY_INTERLAN -p udp --dport 3978 -j DROP
	iptables -w -A DENY_INTERLAN -p udp --dport 443 -j DROP
	if ip netns exec client78 curl -fsS -m 3 --noproxy '*' --interface 192.168.78.10 -H 'Host: steam.test' "http://$host/" >/dev/null 2>&1; then
		fail "additional ingress bypassed the $iface FORWARD deny via REDIRECT"
	fi
	ip netns exec client78 python3 - "$host" <<'PY'
import socket, sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("192.168.78.10", 0))
    for port in (3978, 443):
        s.sendto(b"inter-lan", (sys.argv[1], port))
PY
	inter_lan_denied() {
		iptables -w -n -v -x -L DENY_INTERLAN | awk '
			$3 == "REJECT" || $3 == "DROP" {rules++; if ($1 > 0) hits++}
			END {exit !(rules == 3 && hits == 3)}
		'
	}
	for i in $(seq 1 20); do
		inter_lan_denied && break
		sleep 0.1
	done
	inter_lan_denied || { iptables -w -n -v -x -L DENY_INTERLAN; fail "TCP, UDP, and UDP/443 must hit the $iface FORWARD deny"; }
	iptables -w -D FORWARD -i lan78 -o "$iface" -d "$prefix" -j DENY_INTERLAN
	iptables -w -F DENY_INTERLAN
	iptables -w -X DENY_INTERLAN
	kill "$pid"
	wait "$pid" || true
	ok "TCP, UDP, and QUIC from additional ingress respect the router's $iface forwarding deny"
)
check_inter_lan_deny client br0 192.0.2.10 192.0.2.0/24
check_inter_lan_deny client79 lan79 198.18.79.10 198.18.79.0/24

ip netns exec wan python3 -u -c "$lan_http" 192.0.2.130 >/tmp/wan-carve-out.log 2>&1 &
WAN_CARVE_PID=$!
wait_lan_http 192.0.2.130 || { cat /tmp/wan-carve-out.log; fail "overlapping WAN host must be reachable from the router"; }
ip netns exec client78 curl -fsS -m 3 --noproxy '*' --interface 192.168.78.10 -H 'Host: steam.test' \
	'http://192.0.2.130/?wan-carve-out' >/dev/null || fail "connected WAN HTTP"
awk '$1 == "198.51.100.1" && $7 == "/?wan-carve-out" {found=1} END {exit !found}' /tmp/wan-carve-out.log ||
	fail "more-specific WAN destination bypassed the proxy"
kill "$WAN_CARVE_PID"
wait "$WAN_CARVE_PID" || true
ip -n wan addr del 192.0.2.130/32 dev eth0
ip route del 192.0.2.128/25 dev veth-w
ip -n client addr del 192.0.2.10/24 dev eth0
ip addr del 192.0.2.1/24 dev br0
ip -n client79 addr del 198.18.79.10/24 dev eth0
ip addr del 198.18.79.1/24 dev lan79
ok "an overlapping, more-specific connected WAN route still uses the proxy"

# A bare main-table route (no matching interface address) can appear
# after Apply, as with an unnumbered tunnel. Removal must retire its bypass too.
wait_protected_route() { # prefix, expected number of application bypass rules
	for i in $(seq 1 25); do
		rules=$(iptables-save) || return 1
		exact=$(printf '%s\n' "$rules" | awk -v dst="$1" '
			$1 == "-A" && $2 ~ /^KEENPROXY_(TCP|UDP|QUIC)$/ && $3 == "-d" && $4 == dst && $6 == "RETURN" {count++}
			END {print count+0}
		')
		[ "$exact" = "$2" ] && return 0
		sleep 0.2
	done
	return 1
}
ip route add 203.0.113.128/25 dev lan78
wait_protected_route 203.0.113.128/25 3 || fail "watchdog did not bypass a newly attached prefix on additional ingress"

# A failed Apply aimed at another ingress must not replace the live bypass.
api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["additional_interfaces"] = ["lan79"]
c["dns"]["listen"] = "0.0.0.0:8086"  # the panel already occupies this TCP listener
print(json.dumps(c))
' | curl -sS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @- http://127.0.0.1:8086/api/config >/tmp/inter-lan-rollback.json || fail "failed Apply request"
grep -q 'DNS: .*address already in use' /tmp/inter-lan-rollback.json || { cat /tmp/inter-lan-rollback.json; fail "expected DNS bind failure"; }
api_get config | python3 -c 'import json,sys; assert json.load(sys.stdin)["lan"]["additional_interfaces"] == ["lan78"]' || fail "Apply did not roll back ingress"
wait_protected_route 203.0.113.128/25 3 || fail "rollback lost the protected prefix on the previous ingress"
ip route del 203.0.113.128/25 dev lan78
wait_protected_route 203.0.113.128/25 0 || fail "watchdog kept bypassing a removed prefix"
ok "watchdog protects and retires bare directly connected routes on additional ingress"

probe_lan() { # namespace, client IPv4, expected DNS answer, expected WAN peer, fresh source port base
	for transport in +notcp +tcp; do
		answer=$(ip netns exec "$1" dig "$transport" -b "$2#$5" +short +time=2 +tries=1 \
			@198.51.100.3 "$5.ads.test" A) || fail "DNS $transport from $2 (probe $5)"
		[ "$answer" = "$3" ] || fail "DNS $transport from $2 (probe $5): '$answer', want '$3'"
	done
	ip netns exec "$1" curl -fsS -m 3 --noproxy '*' --interface "$2" --local-port "$(($5 + 1))" \
		"http://198.51.100.3/?multi-lan=$5" >/dev/null || fail "HTTP from $2 (probe $5)"
	awk -v peer="$4" -v uri="/?multi-lan=$5" '$1 == peer && $7 == uri { found=1 } END { exit !found }' \
		/tmp/http.log || fail "HTTP from $2 did not reach WAN as $4 (probe $5)"
	ip netns exec "$1" python3 - "$2" "$4" "$5" <<'PY' || fail "UDP from $2 did not reach WAN as $4 (probe $5)"
import socket, sys

source, peer, probe = sys.argv[1:]
payload = ("multi-lan-" + probe).encode()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind((source, int(probe) + 2))
    s.settimeout(2)
    s.connect(("198.51.100.3", 3978))
    s.sendall(payload)
    reply = s.recv(1024)
    assert reply == payload + b" " + peer.encode(), reply
PY
}
probe_lan client   192.168.77.10 0.0.0.0      198.51.100.1 22300
probe_lan client78 192.168.78.10 0.0.0.0      198.51.100.1 22310
probe_lan client78 192.168.78.11 198.51.100.2 198.51.100.1 22320
probe_lan client79 192.168.79.10 198.51.100.2 192.168.79.10 22330
ok "both selected ingress interfaces intercept DNS, TCP, and UDP TPROXY; DNS bypass and unselected ingress stay direct"

# Remove only the interface, keeping the eligible CIDR and TPROXY active.
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin); del c["lan"]["additional_interfaces"]; print(json.dumps(c))' |
	multi_lan_apply 'remove additional ingress'
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22340
probe_lan client   192.168.77.10 0.0.0.0      198.51.100.1 22350
multi_lan_apply 'restore baseline' </tmp/multi-lan-baseline.json
kill "$UDP_PID"
wait "$UDP_PID" || true
ok "removing one ingress via Apply stops intercepting new flows there without changing interception on the primary"

# --- Unnumbered ingress remains configured but receives no interception rules.
# The client sends direct frames to the router MAC with a static neighbor, so
# success proves the path bypasses REDIRECT/TPROXY while the primary keeps working.
ip netns add client76
ip link add lan76 type veth peer name eth0 netns client76
ip link set lan76 up
# Provide a return route before the unnumbered link has a connected subnet.
ip route replace 192.168.76.10/32 dev lan76
ip -n client76 link set eth0 address 02:00:00:00:76:10
ip -n client76 link set eth0 up
ip -n client76 link set lo up
ip -n client76 addr add 192.168.76.10/24 dev eth0
ip -n wan route add 192.168.76.0/24 via 198.51.100.1
echo 0 >/proc/sys/net/ipv4/conf/all/rp_filter
echo 0 >/proc/sys/net/ipv4/conf/lan76/rp_filter
echo 0 >/proc/sys/net/ipv4/conf/veth-w/rp_filter
ROUTER76_MAC=$(cat /sys/class/net/lan76/address)
ip -n client76 route add 198.51.100.3/32 dev eth0
ip -n client76 neigh replace 198.51.100.3 lladdr "$ROUTER76_MAC" dev eth0 nud permanent
# Pin the return direction too. lan76 has no IPv4 address, so a router ARP
# request carries a zero sender and the client answers it through the RFC 2131
# duplicate-address-detection branch; a static neighbor keeps this test about
# interception instead of depending on that resolution path.
ip neigh replace 192.168.76.10 lladdr 02:00:00:00:76:10 dev lan76 nud permanent

python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["additional_interfaces"] = ["lan76"]
c["lan"]["wan"] = "veth-w"
c["intercept"]["mode"] = "tproxy"
c["networks"][0]["cidr"] = "192.168.0.0/16"
c["dns"]["bypass_sources"] = ["192.168.77.11"]
print(json.dumps(c))
' </tmp/multi-lan-baseline.json >/tmp/unnumbered-config.json
multi_lan_apply 'add unnumbered ingress' </tmp/unnumbered-config.json
if iptables-save | grep -q ' -i lan76 '; then
	iptables-save | grep ' -i lan76 '
	fail "unnumbered ingress received interception rules"
fi

# A failure here must name the direction that broke: counters show whether the
# query left the unnumbered ingress, dnsmasq shows whether it arrived, and the
# conntrack rows and neighbor states show whether the reply came back.
unnumbered_diag() { # failing probe
	echo "--- unnumbered ingress diagnostic: $1"
	ip -s link show lan76
	ip -s link show veth-w
	ip neigh show dev lan76
	ip route show table all | grep -E '192\.168\.76|198\.51\.100' || true
	iptables-save -c
	cat /proc/net/nf_conntrack 2>/dev/null | grep -E '192\.168\.76\.10|198\.51\.100\.3' | tail -20 || true
	ip netns exec client76 ip -s link show eth0
	ip netns exec client76 ip neigh show
	ip netns exec client76 ip route show
	tail -20 /tmp/dnsmasq.log
}
unnumbered_direct_dns() { # transport, unique name
	answer=$(ip netns exec client76 dig "$1" +short +time=2 +tries=1 @198.51.100.3 "$2" A) || {
		unnumbered_diag "direct DNS $1 $2"
		fail "direct DNS $1 from unnumbered ingress"
	}
	[ "$answer" = "198.51.100.2" ] || fail "direct DNS $1 from unnumbered ingress: '$answer'"
	grep -Fq "query[A] $2 from 192.168.76.10" /tmp/dnsmasq.log || {
		unnumbered_diag "dnsmasq did not log $2"
		fail "direct DNS $1 did not bypass the router resolver"
	}
}
unnumbered_direct_dns +notcp unnumbered-udp.ads.test
unnumbered_direct_dns +tcp unnumbered-tcp.ads.test
ip netns exec client76 curl -fsS -m 3 --noproxy '*' --interface 192.168.76.10 \
	'http://198.51.100.3/?unnumbered=direct' >/dev/null || {
	unnumbered_diag "HTTP direct"
	fail "HTTP from unnumbered ingress"
}
awk '$1 == "192.168.76.10" && $7 == "/?unnumbered=direct" {found=1} END {exit !found}' /tmp/http.log ||
	fail "unnumbered ingress HTTP was intercepted instead of forwarded"
ok "unnumbered ingress passes UDP/TCP DNS and HTTP directly with no rules"

# A default-route port is never activated even when directly configured.
# The dedicated table gives the runtime snapshot real IPv4 default-route
# evidence without changing the forwarding table used by the probes.
ip route replace default via 198.51.100.2 dev veth-w table 4242
python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["additional_interfaces"] = ["lan76", "veth-w"]
c["lan"]["wan"] = "none0"
print(json.dumps(c))
' </tmp/unnumbered-config.json | multi_lan_apply 'add default-route port'
if iptables-save | grep -q ' -i veth-w '; then
	iptables-save | grep ' -i veth-w '
	fail "default-route port received interception rules"
fi
unnumbered_direct_dns +notcp unnumbered-uplink.ads.test
multi_lan_apply 'remove default-route port' </tmp/unnumbered-config.json
ip route del default via 198.51.100.2 dev veth-w table 4242
ok "default-route port stays ineligible and direct when configured"

# The address appears: only the eligible interfaces gain rules, and the
# neighboring numbered LAN keeps intercepting.
# Drop the pinned neighbor first: the numbered ingress must resolve the client
# dynamically so the ARP reader sees a completed (0x2) entry.
ip neigh del 192.168.76.10 dev lan76
ip addr add 192.168.76.1/24 dev lan76
# A dynamic completed neighbor (0x2) is what the ARP reader accepts; a
# permanent entry (0x6) would never make the Off exclusion testable.
ping -c1 -W1 192.168.76.10 >/dev/null || fail "router cannot ARP the numbered ingress client"
wait_ingress() { # interface, "present" or "absent"
	for i in $(seq 1 30); do
		if iptables-save | grep -q " -i $1 "; then
			[ "$2" = present ] && return 0
		else
			[ "$2" = absent ] && return 0
		fi
		sleep 0.2
	done
	return 1
}
wait_ingress lan76 present || { iptables-save; fail "numbered ingress did not gain rules"; }
answer=$(ip netns exec client76 dig +short +time=2 +tries=1 @198.51.100.3 numbered.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "numbered ingress DNS: '$answer'"
# A blocked name is answered locally, so prove upstream use with another name.
answer=$(ip netns exec client76 dig +short +time=2 +tries=1 @198.51.100.3 numbered.example.test A)
[ "$answer" = "198.51.100.2" ] || fail "numbered ingress upstream DNS: '$answer'"
grep -Fq "query[A] numbered.example.test from 198.51.100.1" /tmp/dnsmasq.log ||
	fail "numbered ingress DNS did not use the router resolver"
ip netns exec client76 curl -fsS -m 3 --noproxy '*' --interface 192.168.76.10 \
	'http://198.51.100.3/?unnumbered=numbered' >/dev/null ||
	fail "HTTP from newly numbered ingress"
awk '$1 == "198.51.100.1" && $7 == "/?unnumbered=numbered" {found=1} END {exit !found}' /tmp/http.log ||
	fail "newly numbered ingress HTTP did not use the proxy"
answer=$(ip netns exec client dig +short +time=2 +tries=1 @198.51.100.3 primary-still.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "primary ingress lost interception: '$answer'"
ok "address appearance enables only that ingress while the primary keeps intercepting"

# An ingress-scoped Off client bypasses application interception but not DNS.
api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
c["clients"] = [{"name": "Unnumbered off", "mac": "02:00:00:00:76:10", "mode": "off"}]
print(json.dumps(c))
' | multi_lan_apply 'add off client'
wait_ingress lan76 present || fail "off-client rules are missing"
for i in $(seq 1 30); do
	if iptables -w -t nat -C KEENPROXY_TCP -i lan76 -s 192.168.76.10/32 -j RETURN 2>/dev/null; then break; fi
	sleep 0.2
done
iptables -w -t nat -C KEENPROXY_TCP -i lan76 -s 192.168.76.10/32 -j RETURN 2>/dev/null ||
	{ iptables-save; fail "ingress-scoped Off bypass is missing"; }
ip netns exec client76 curl -fsS -m 3 --noproxy '*' --interface 192.168.76.10 \
	'http://198.51.100.3/?unnumbered=off' >/dev/null ||
	fail "HTTP from Off client"
awk '$1 == "192.168.76.10" && $7 == "/?unnumbered=off" {found=1} END {exit !found}' /tmp/http.log ||
	fail "Off client was intercepted"
answer=$(ip netns exec client76 dig +short +time=2 +tries=1 @198.51.100.3 off.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "Off client lost DNS interception: '$answer'"
multi_lan_apply 'remove off client' </tmp/unnumbered-config.json
ok "Off is ingress-scoped and leaves DNS interception active"

# The address disappears: rules retire while the primary and direct path stay.
ip addr del 192.168.76.1/24 dev lan76
# Removing the last IPv4 address flushes the link's routes. Restore the
# fixture's return route and neighbor before probing the unnumbered link.
ip route replace 192.168.76.10/32 dev lan76
ip neigh replace 192.168.76.10 lladdr 02:00:00:00:76:10 dev lan76 nud permanent
wait_ingress lan76 absent || { iptables-save; fail "unnumbered ingress kept rules after address removal"; }
unnumbered_direct_dns +notcp unnumbered-removed.ads.test
ip netns exec client76 curl -fsS -m 3 --noproxy '*' --interface 192.168.76.10 \
	'http://198.51.100.3/?unnumbered=removed' >/dev/null ||
	fail "HTTP after ingress address removal"
awk '$1 == "192.168.76.10" && $7 == "/?unnumbered=removed" {found=1} END {exit !found}' /tmp/http.log ||
	fail "removed ingress still intercepted"
answer=$(ip netns exec client dig +short +time=2 +tries=1 @198.51.100.3 primary-after.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "primary ingress lost interception after removal: '$answer'"
ok "address removal retires rules without falling back to the primary"

multi_lan_apply 'restore baseline after unnumbered probes' </tmp/multi-lan-baseline.json
ip netns del client76
ip link del lan76 2>/dev/null || true
ip -n wan route del 192.168.76.0/24 via 198.51.100.1
ip route del 192.168.76.10/32 dev lan76 2>/dev/null || true

# --- Shutdown removes all interception owned by KeenProxy
kill -TERM $KPID
wait $KPID || true
if iptables-save | grep -q KEENPROXY; then
	iptables-save | grep KEENPROXY
	fail "interception rules remain after shutdown"
fi
ok "SIGTERM removed all KEENPROXY rules"
# --- Optional NDM callback: emulate only the firmware socket and callback launch.
# Polling above ran on a non-NDM instance. Here an hour-long interval proves
# that the real generated shell hook, rather than polling, repairs traffic.
mkdir -p /opt/bin /opt/etc/keenproxy /opt/etc/ndm /var/run
cp "$KEENPROXY" /opt/bin/keenproxy
cp /tmp/config.yaml /opt/etc/keenproxy/config.yaml
# The same /opt layout can be used without NDM (for example OpenWrt/Entware).
# It must create no hook state and still repair through the periodic watchdog.
/opt/bin/keenproxy -config /opt/etc/keenproxy/config.yaml -rule-sets /tmp/portable/rule-sets -watch 1s \
    -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy-portable.log 2>&1 &
KPID=$!
waitfor "/api/status" '"firewall":true' 10 || { cat /tmp/keenproxy-portable.log; fail "non-NDM managed instance did not start"; }
[ ! -e /opt/etc/ndm/netfilter.d/99-keenproxy.sh ] || fail "hook installed without NDM"
[ ! -e /var/run/keenproxy/netfilter ] || fail "event state created without NDM"
iptables -t nat -D PREROUTING -j KEENPROXY_TCP
waitfor '/api/journal/audit?actor=watchdog' '"trigger":"watchdog"' 5 || fail "non-NDM managed polling did not repair"
iptables -t nat -C PREROUTING -j KEENPROXY_TCP || fail "non-NDM managed repair left missing jump"
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || fail "HTTP after non-NDM managed polling"
kill -TERM "$KPID"
wait "$KPID"
ok "managed Linux without NDM creates no hook and retains polling recovery"
python3 -u - <<'PY' >/tmp/ndm-fixture.log 2>&1 &
import socket,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.bind('/var/run/ndm.core.socket')
s.listen()
time.sleep(120)
PY
NDMPID=$!
for i in $(seq 1 20); do
    [ -S /var/run/ndm.core.socket ] && break
    sleep 0.1
done
/opt/bin/keenproxy -config /opt/etc/keenproxy/config.yaml -rule-sets /tmp/event-rule-sets -watch 1h \
    -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy-event.log 2>&1 &
KPID=$!
for i in $(seq 1 50); do
    iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
    kill -0 "$KPID" 2>/dev/null || { cat /tmp/keenproxy-event.log; fail "event instance exited"; }
    sleep 0.2
done
HOOK=/opt/etc/ndm/netfilter.d/99-keenproxy.sh
[ -x "$HOOK" ] || { cat /tmp/keenproxy-event.log; fail "NDM hook not installed"; }
iptables -t nat -D PREROUTING -j KEENPROXY_TCP
iptables -t nat -F KEENPROXY_TCP
iptables -t nat -X KEENPROXY_TCP
type=ip6tables table=nat sh "$HOOK"
type=iptables table=raw sh "$HOOK"
if iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null; then
    fail "irrelevant callback repaired IPv4 NAT"
fi
type=iptables table=nat sh "$HOOK"
for i in $(seq 1 30); do
    iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
    sleep 0.1
done
iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null || { cat /tmp/keenproxy-event.log; fail "NDM callback did not restore missing chain"; }
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || fail "HTTP after NDM event recovery"
api_get 'journal/audit?actor=watchdog' | python3 -c 'import json,sys; events=json.load(sys.stdin)["entries"]; assert any(e.get("firewall",{}).get("trigger")=="netfilter_hook" and e["firewall"]["outcome"]=="restored" and e["firewall"].get("duration_ms",-1)>=0 for e in events)' || fail "event recovery source or verification is missing"
if grep -Eq 'checking firewall after netfilter event|interception rules restored and verified|interception rule check failed' /tmp/keenproxy-event.log; then fail "successful event recovery duplicated into system log"; fi
ok "NDM callback restores a deleted chain and HTTP before the one-hour poll"
kill -TERM "$KPID"
wait "$KPID"
[ ! -e "$HOOK" ] || fail "owned NDM hook remains after stop"
[ ! -e /var/run/keenproxy/netfilter/changed ] || fail "event marker remains after stop"
kill "$NDMPID"
ok "NDM lifecycle cleanup is safe"

# Give both families direct return routes so the probes detect an unguarded gap.
ip -n wan route add 192.168.77.10/32 via 198.51.100.1
ip addr add 2001:db8:1::1/64 dev br0 nodad
ip addr add 2001:db8:2::1/64 dev veth-w nodad
ip -n client addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n wan addr add 2001:db8:2::2/64 dev eth0 nodad
ip -n client -6 route add default via 2001:db8:1::1
ip -n wan -6 route add default via 2001:db8:2::1
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
PYTHONPATH=/work/test/install python3 -B -m unittest test_update_guard
PYTHONPATH=/work/test/install python3 -B /work/test/netns/update_guard.py
ok "release replacement and rollback protect IPv4 and IPv6 forwarding"

echo "PASS"
