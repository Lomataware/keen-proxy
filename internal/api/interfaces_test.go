package api

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestRouterInterfaceInventory(t *testing.T) {
	// Field alignment and record headers follow the captured NDM CLI format.
	const ndm = `Interface, name = Wireguard0
               id: Wireguard0
            index: 0
   interface-name: Wireguard0
             type: Wireguard
      description: Home WireGuard: remote
             link: up
   security-level: private
      listen-port: 51820
         vpn-role: server
          address: 192.0.2.7/24
        wireguard:
               status:
                 peer:
                    id: NestedPeer
                     description: Not the interface name
                     type: Ethernet
                         address: 192.0.2.8

Interface, name = Wireguard1
               id: Wireguard1
             type: Wireguard
      description: Ambiguous source
          address: 192.0.2.9
Interface, name = Bridge0
                id: Bridge0
       description:
           address: 192.0.2.9
Interface, name = Wireguard2
               id: Wireguard2
             type: Wireguard
      description: Ambiguous kernel
          address: 192.0.2.10
Interface, name = Wireguard3
               id: Wireguard3
      description: Not present locally
          address: 192.0.2.11
`
	links := []net.Interface{
		{Name: "wg0", Flags: net.FlagUp}, {Name: "nwg3"}, {Name: "nwg2"},
		{Name: "nwg1"}, {Name: "nwg0", Flags: net.FlagUp | net.FlagPointToPoint}, {Name: "lo", Flags: net.FlagLoopback | net.FlagUp},
	}
	ips := map[string]string{"nwg0": "192.0.2.7", "wg0": "192.0.2.8", "nwg1": "192.0.2.9", "nwg2": "192.0.2.10", "nwg3": "192.0.2.10"}
	addresses := func(link *net.Interface) ([]net.Addr, error) {
		if ip := net.ParseIP(ips[link.Name]); ip != nil {
			return []net.Addr{&net.IPNet{IP: ip, Mask: net.CIDRMask(24, 32)}}, nil
		}
		return nil, nil
	}
	wantPlain := []routerInterface{
		{Name: "nwg0", Up: true}, {Name: "nwg1"}, {Name: "nwg2"}, {Name: "nwg3"}, {Name: "wg0", Up: true},
	}
	for _, tc := range []struct {
		name, raw string
		addrs     func(*net.Interface) ([]net.Addr, error)
		label     string
		kind      string
		role      string
	}{
		{"Keenetic", ndm, addresses, "Home WireGuard: remote", "wireguard", "vpn-candidate"},
		{"OpenWrt", "", addresses, "", "", ""},
		{"incomplete lookup", ndm, func(link *net.Interface) ([]net.Addr, error) {
			if link.Name == "lo" {
				return nil, errors.New("interface removed")
			}
			return addresses(link)
		}, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := append([]routerInterface(nil), wantPlain...)
			want[0].Label = tc.label
			want[0].Kind, want[0].Role = tc.kind, tc.role
			if got := interfaceInventory(links, interfaceTopology{}, ndmInterfaces([]byte(tc.raw)), model.LAN{}, tc.addrs); !reflect.DeepEqual(want, got) {
				t.Fatalf("inventory = %+v, want %+v", got, want)
			}
		})
	}
}

func TestRouterInterfaceRoles(t *testing.T) {
	const ndm = `Interface, name = GigabitEthernet1
               id: GigabitEthernet1
             type: GigabitEthernet
      description: Broadband connection
          address: 10.40.0.1
        defaultgw: yes
Interface, name = Bridge12
             id: Bridge12
           type: Bridge
        address: 10.40.0.2
          peer:
                 type: Wireguard
            defaultgw: yes
`
	for _, tc := range []struct {
		name, kind, want, ip string
		lan                  model.LAN
		routes, def          bool
	}{
		{name: "guest", kind: "bridge", want: "lan", routes: true},
		{name: "primary-vlan", kind: "vlan", want: "lan", routes: true, lan: model.LAN{Interface: "primary-vlan"}},
		{name: "bridge-uplink", kind: "bridge", want: "wan", def: true},
		{name: "physical-uplink", kind: "ether", want: "wan", def: true},
		{name: "firmware-uplink", kind: "ether", want: "wan", ip: "10.40.0.1"},
		{name: "nested-is-not-uplink", kind: "bridge", want: "lan", routes: true, ip: "10.40.0.2"},
		{name: "eth3", want: "wan", lan: model.LAN{WAN: "eth3"}},
		{name: "configured-wan-wins", kind: "wireguard", want: "wan", lan: model.LAN{WAN: "configured-wan-wins"}},
		{name: "native", kind: "wireguard", want: "vpn-candidate", def: true},
		{name: "tunnel", kind: "tun", want: "vpn-candidate", ip: "10.40.0.1"},
		{name: "userspace", kind: "tap", want: "vpn-candidate"},
		{name: "ingress", kind: "wireguard", lan: model.LAN{AdditionalInterfaces: []string{"ingress"}}},
		{name: "nwg0", routes: true},
		{name: "br0", routes: true, lan: model.LAN{Interface: "br0"}},
		{name: "ppp", kind: "ppp", def: true},
		{name: "veth", kind: "veth", routes: true, lan: model.LAN{Interface: "veth"}},
		{name: "gre", kind: "gre", routes: true},
		{name: "rfc1918", kind: "ether", routes: true, ip: "10.40.0.3"},
		{name: "routes-unavailable", kind: "bridge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			links := []net.Interface{{Name: tc.name, Index: 1}}
			topology := interfaceTopology{
				links:       map[int]kernelInterface{1: {name: tc.name, kind: tc.kind}},
				defaults:    map[int]bool{1: tc.def},
				routesKnown: tc.routes,
			}
			rows := interfaceInventory(links, topology, ndmInterfaces([]byte(ndm)), tc.lan, func(*net.Interface) ([]net.Addr, error) {
				if tc.ip == "" {
					return nil, nil
				}
				return []net.Addr{&net.IPNet{IP: net.ParseIP(tc.ip), Mask: net.CIDRMask(24, 32)}}, nil
			})
			if len(rows) != 1 || rows[0].Name != tc.name || rows[0].Kind != tc.kind || rows[0].Role != tc.want {
				t.Fatalf("inventory = %+v, want %q (%q), role %q", rows, tc.name, tc.kind, tc.want)
			}
		})
	}
}

func TestRouterInterfaceStaleTopologyAndWANBridge(t *testing.T) {
	links := []net.Interface{{Name: "br-wan", Index: 1}, {Name: "wan", Index: 2}, {Name: "nwg0", Index: 3}}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "br-wan", kind: "bridge"},
			2: {name: "wan", kind: "ether", master: 1},
			3: {name: "replaced", kind: "wireguard"},
		},
		routesKnown: true,
	}
	got := interfaceInventory(links, topology, nil, model.LAN{WAN: "wan"}, func(*net.Interface) ([]net.Addr, error) { return nil, nil })
	want := []routerInterface{{Name: "br-wan", Kind: "bridge", Role: "wan"}, {Name: "nwg0"}, {Name: "wan", Kind: "ether", Role: "wan"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("inventory = %+v, want %+v", got, want)
	}
}

func TestRouterInterfaceDefaultRouteMember(t *testing.T) {
	links := []net.Interface{
		{Name: "br-isp", Index: 1}, {Name: "eth-isp", Index: 2},
		{Name: "br-home", Index: 3}, {Name: "eth-home", Index: 4},
	}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "br-isp", kind: "bridge"},
			2: {name: "eth-isp", kind: "ether", master: 1},
			3: {name: "br-home", kind: "bridge"},
			4: {name: "eth-home", kind: "ether", master: 3},
		},
		defaults:    map[int]bool{2: true},
		routesKnown: true,
	}
	got := interfaceInventory(links, topology, nil, model.LAN{}, nil)
	// protectedLinks treats a bridge with a default-route member as an uplink,
	// so the inventory must not offer it as a discovered LAN.
	want := []routerInterface{
		{Name: "br-home", Kind: "bridge", Role: "lan"},
		{Name: "br-isp", Kind: "bridge", Role: "wan"},
		{Name: "eth-home", Kind: "ether"},
		{Name: "eth-isp", Kind: "ether", Role: "wan"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("inventory = %+v, want %+v", got, want)
	}
}

func TestRouterInterfaceTunnelOnlyBridge(t *testing.T) {
	links := []net.Interface{{Name: "tunnel-bridge", Index: 1}, {Name: "port1", Index: 2},
		{Name: "mixed-bridge", Index: 3}, {Name: "port2", Index: 4}, {Name: "port3", Index: 5}}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "tunnel-bridge", kind: "bridge"},
			2: {name: "port1", kind: "tap", master: 1},
			3: {name: "mixed-bridge", kind: "bridge"},
			4: {name: "port2", kind: "tuntap", master: 1},
			5: {name: "port3", kind: "tap", master: 3},
			6: {name: "port4", kind: "ether", master: 3},
		},
		routesKnown: true,
	}
	got := interfaceInventory(links, topology, nil, model.LAN{}, nil)
	want := []routerInterface{{Name: "mixed-bridge", Kind: "bridge", Role: "lan"},
		{Name: "port1", Kind: "tap"}, {Name: "port2", Kind: "tuntap"}, {Name: "port3", Kind: "tap"},
		{Name: "tunnel-bridge", Kind: "bridge"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("inventory = %+v, want %+v", got, want)
	}
}

func TestRouterInterfaceConflictedNDMHints(t *testing.T) {
	const ndm = `Interface, name = ISP
               id: ISP
      description: Same label
          address: 192.0.2.1
        defaultgw: yes
Interface, name = Bridge0
               id: Bridge0
      description: Same label
          address: 192.0.2.2
          address: 192.0.2.3
Interface, name = Wireguard0
               id: Wireguard0
             type: Wireguard
      description: Same label
          address: 192.0.2.3
          address: 192.0.2.4
`
	for _, tc := range []struct {
		name string
		ips  []string
		want string
	}{
		{name: "different records with WAN", ips: []string{"192.0.2.1/24", "192.0.2.2/24"}, want: "Same label"},
		{name: "different records with tunnel", ips: []string{"192.0.2.2/24", "192.0.2.4/24"}, want: "Same label"},
		{name: "identical address in two NDM records", ips: []string{"192.0.2.3/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var addresses []interfaceAddress
			for _, ip := range tc.ips {
				addresses = append(addresses, interfaceAddress{prefix: netip.MustParsePrefix(ip), usableSubnet: true})
			}
			topology := interfaceTopology{
				links:       map[int]kernelInterface{1: {name: "br0", kind: "bridge"}},
				ipv4Addrs:   map[int][]interfaceAddress{1: addresses},
				routesKnown: true,
			}
			got := interfaceInventory([]net.Interface{{Index: 1, Name: "br0"}}, topology, ndmInterfaces([]byte(ndm)), model.LAN{}, nil)
			want := []routerInterface{{Name: "br0", Kind: "bridge", Label: tc.want, IPv4Subnets: []string{"192.0.2.0/24"}}}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("inventory = %+v, want %+v", got, want)
			}
		})
	}
}

func TestRouterInterfacePrefixes(t *testing.T) {
	cidrs := []string{
		"198.51.100.7/32", "10.20.0.2/24", "10.2.0.7/24", "100.64.0.1/10", "198.51.100.8/24",
		"10.2.0.8/24", "192.0.2.5/0", "0.0.0.0/32", "127.0.0.1/8", "126.0.0.1/7",
		"169.254.3.1/16", "169.252.3.1/14", "224.1.2.3/24", "192.0.2.5/2", "255.255.255.255/32", "2001:db8::1/64",
	}
	var addresses []interfaceAddress
	for _, cidr := range cidrs {
		addresses = append(addresses, interfaceAddress{prefix: netip.MustParsePrefix(cidr), usableSubnet: true})
	}
	addresses = append(addresses, interfaceAddress{prefix: netip.MustParsePrefix("198.18.1.5/24")})
	links := []net.Interface{{Index: 1, Name: "wg-not-evidence", Flags: net.FlagUp}}
	topology := interfaceTopology{
		links:     map[int]kernelInterface{1: {name: "wg-not-evidence"}},
		ipv4Addrs: map[int][]interfaceAddress{1: addresses},
	}
	got := interfaceInventory(links, topology, nil, model.LAN{}, nil)
	raw, err := json.Marshal(got)
	want := `[{"name":"wg-not-evidence","up":true,"ipv4_subnets":["10.2.0.0/24","10.20.0.0/24","100.64.0.0/10","198.51.100.0/24","198.51.100.7/32"]}]`
	if err != nil || string(raw) != want {
		t.Fatalf("inventory JSON = %s (%v), want %s", raw, err, want)
	}
}

// Exercise the production handler against the actual kernel inventory, including
// when this test binary is run in the disposable OpenWrt userspace.
func TestRouterInterfacesProduction(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "GET", "/api/interfaces", "", "secret", lan)
	var got []routerInterface
	if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || err != nil || got == nil {
		t.Fatalf("unexpected kernel inventory: %d %s (%v)", w.Code, w.Body, err)
	}
	_, ndmErr := os.Stat("/var/run/ndm.core.socket")
	expected := os.Getenv("KEENPROXY_TEST_ROUTER_INTERFACE")
	seen := make(map[string]routerInterface, len(got))
	for _, link := range got {
		if _, duplicate := seen[link.Name]; link.Name == "" || link.Name == "lo" || link.Name == "lo0" || duplicate {
			t.Fatalf("unselectable or duplicate kernel interface exposed: %+v", link)
		}
		seen[link.Name] = link
		if os.IsNotExist(ndmErr) && link.Label != "" {
			t.Fatalf("unexpected firmware description without NDM: %+v", link)
		}
	}
	if expected != "" {
		got, found := seen[expected]
		if !found || !got.Up || got.Label != "" {
			t.Fatalf("expected an enabled, unlabeled kernel interface %q, got %+v", expected, got)
		}
	}
}

func TestRouterInterfacesAPI(t *testing.T) {
	s, d := newServer()
	s.D = NewDemo(d.cfg)
	for _, req := range []struct {
		token, remote string
		status        int
	}{{"", lan, http.StatusUnauthorized}, {"secret", "203.0.113.10:4567", http.StatusForbidden}, {"secret", lan, http.StatusOK}} {
		w := do(t, s.Handler(), "GET", "/api/interfaces", "", req.token, req.remote)
		if w.Code != req.status {
			t.Fatalf("status = %d, want %d: %s", w.Code, req.status, w.Body)
		}
		if w.Code == http.StatusOK {
			var got []map[string]any
			want := []map[string]any{
				{"name": "br0", "label": "LAN", "up": true, "kind": "bridge", "role": "lan", "ipv4_subnets": []any{"192.168.7.0/24"}},
				{"name": "br-guest", "label": "Guest", "up": true, "kind": "bridge", "role": "lan", "ipv4_subnets": []any{"192.168.50.0/24"}},
				{"name": "eth3", "label": "Internet", "up": true, "kind": "ether", "role": "wan", "ipv4_subnets": []any{"198.51.100.0/24"}},
				{"name": "nwg0", "label": "Home WireGuard", "up": true, "kind": "wireguard", "role": "vpn-server", "ipv4_subnets": []any{"10.20.0.0/24"}},
				{"name": "wg0", "up": false, "kind": "wireguard", "role": "vpn-candidate"},
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("unexpected interface response: %s (%v)", w.Body, err)
			}
		}
	}
}

func TestRouterInterfaceProfileValidateAndApply(t *testing.T) {
	s, d := newServer()
	cfg := *d.cfg
	out := map[string]any{"type": "direct", "bind_interface": "wg0"}
	cfg.Connections = []model.Connection{{ID: "native", Name: "Router tunnel", Type: model.ConnSingBox, Outbound: out}}
	raw, err := json.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	w := do(t, s.Handler(), "POST", "/api/config/validate", string(raw), "secret", lan)
	if w.Code != http.StatusOK || len(d.cfg.Connections) != 0 {
		t.Fatalf("validation did not accept profile without saving: %d %s", w.Code, w.Body)
	}
	w = do(t, s.Handler(), "PUT", "/api/config", string(raw), "secret", lan)
	if w.Code != http.StatusOK || len(d.cfg.Connections) != 1 || !reflect.DeepEqual(d.cfg.Connections[0].Outbound, out) {
		t.Fatalf("the kernel binding did not survive Apply: %d %s", w.Code, w.Body)
	}
}
