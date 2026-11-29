package netfilter

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestProtectedIPv4Routes(t *testing.T) {
	links := []netlink.Link{
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0", Index: 2}},
		&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "wg-home", Index: 3}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-guest", Index: 4}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "guest-port", Index: 5, MasterIndex: 4}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-isp", Index: 6}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "isp-port", Index: 7, MasterIndex: 6}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-other-isp", Index: 8}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "other-isp-port", Index: 9, MasterIndex: 8}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-overlay", Index: 10}},
		&netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "tap0", Index: 11, MasterIndex: 10}},
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"wg-home"}, WAN: "isp-port"}
	route := func(cidr string, link, kind int) netlink.Route {
		ip, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		dst.IP = ip // the snapshot must canonicalize the prefix
		return netlink.Route{Dst: dst, Type: kind, LinkIndex: link, Table: unix.RT_TABLE_MAIN}
	}
	policyOnly := route("198.20.0.0/24", 3, unix.RTN_UNICAST)
	policyOnly.Table = 1078
	local := route("192.0.2.131/32", 6, unix.RTN_LOCAL)
	local.Table = unix.RT_TABLE_LOCAL
	lowerPriority := route("192.0.2.128/25", 2, unix.RTN_UNICAST)
	lowerPriority.Priority = 10
	tosWAN := route("192.0.2.64/26", 6, unix.RTN_UNICAST)
	tosWAN.Tos = 16
	routes := []netlink.Route{
		route("192.0.2.17/24", 2, unix.RTN_UNICAST),
		route("192.0.2.128/25", 6, unix.RTN_UNICAST), // more-specific explicit WAN master
		lowerPriority,
		route("192.0.2.224/27", 0, unix.RTN_BLACKHOLE), // terminal wins inside the WAN hole
		route("192.0.2.32/28", 0, unix.RTN_THROW),
		route("198.18.0.0/24", 3, unix.RTN_UNICAST), // selected bare tunnel in main
		route("198.19.0.0/24", 4, unix.RTN_UNICAST), // positively LAN, not selected as ingress
		route("198.21.0.0/24", 8, unix.RTN_UNICAST),
		route("198.22.0.0/24", 10, unix.RTN_UNICAST), // tunnel-only bridge
		route("203.0.113.80/32", 0, unix.RTN_UNREACHABLE),
		route("203.0.113.81/32", 0, unix.RTN_PROHIBIT),
		route("2001:db8::/64", 2, unix.RTN_UNICAST),
		{Type: unix.RTN_UNICAST, LinkIndex: 9, Table: 1079}, // policy-table default via a bridge port
		{Type: unix.RTN_LOCAL, LinkIndex: 1, Table: 100},    // the TPROXY local default
		{Type: unix.RTN_UNICAST, LinkIndex: 2, Table: 1080}, // selected LAN remains protected
		// A selective default is not general uplink evidence.
		{Type: unix.RTN_UNICAST, LinkIndex: 4, Table: 1081, Tos: 16},
		tosWAN,
		policyOnly, local,
	}
	got, err := protectedPrefixes(links, routes, lan)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"192.0.2.10", true}, {"192.0.2.33", true}, {"192.0.2.65", true}, {"192.0.2.130", false},
		{"192.0.2.131", true}, {"192.0.2.225", false},
		{"198.18.0.10", true}, {"198.19.0.10", true}, {"198.20.0.10", false},
		{"198.21.0.10", false}, {"198.22.0.10", false},
		{"203.0.113.80", false}, {"203.0.113.81", false}, {"8.8.8.8", false},
	} {
		addr := netip.MustParseAddr(tc.ip)
		if contains := slices.ContainsFunc(got, func(p netip.Prefix) bool { return p.Contains(addr) }); contains != tc.want {
			t.Errorf("protection for %s = %t, want %t; prefixes = %v", addr, contains, tc.want, got)
		}
	}
	slices.Reverse(links)
	slices.Reverse(routes)
	reordered, err := protectedPrefixes(links, routes, lan)
	if err != nil || !slices.Equal(got, reordered) {
		t.Fatalf("dump reordering changed protection: %v → %v (%v)", got, reordered, err)
	}
	if _, err := protectedPrefixes(links, append(routes, netlink.Route{Type: unix.RTN_UNICAST, Table: 1090}), lan); err == nil {
		t.Fatal("accepted a route snapshot with unknown default-route egress")
	}
}

func testLink(kind string, index int, name string, master int) netlink.Link {
	attrs := netlink.LinkAttrs{Name: name, Index: index, MasterIndex: master}
	switch kind {
	case "bridge":
		return &netlink.Bridge{LinkAttrs: attrs}
	case "veth":
		return &netlink.Veth{LinkAttrs: attrs}
	default:
		return &netlink.Device{LinkAttrs: attrs}
	}
}

func testIPv4(prefix string) netlink.Addr {
	ip, network, err := net.ParseCIDR(prefix)
	if err != nil {
		panic(err)
	}
	return netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: network.Mask}}
}

func TestIngressSelectionSkipsUnnumberedAndProviderLinks(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "lan78", 0),
		testLink("veth", 4, "lan76", 0),
		testLink("veth", 5, "veth-w", 6),
		testLink("bridge", 6, "br-wan", 0),
		testLink("device", 7, "eth3", 8),
		testLink("bridge", 8, "br-isp", 0),
		testLink("veth", 9, "wanport", 8),
		testLink("veth", 10, "lan79", 0),
	}
	routes := []netlink.Route{{Type: unix.RTN_UNICAST, LinkIndex: 5, Table: unix.RT_TABLE_MAIN}}
	addrs := map[int][]netlink.Addr{
		2:  {testIPv4("192.168.77.1/24")},
		3:  {testIPv4("192.168.78.1/24")},
		5:  {testIPv4("198.51.100.1/24")},
		6:  {testIPv4("198.51.100.2/24")},
		7:  {testIPv4("198.51.100.3/24")},
		8:  {testIPv4("198.51.100.4/24")},
		9:  {testIPv4("198.51.100.5/24")},
		10: {testIPv4("192.168.79.1/24")},
	}
	lan := model.LAN{
		Interface: "br0",
		WAN:       "eth3",
		AdditionalInterfaces: []string{
			"lan78", "lan76", "veth-w", "br-wan", "missing0", "eth3", "wanport", "br-isp", "lan79",
		},
	}
	got := ingressSelection(links, routes, addrs, nil, lan)
	if want := []string{"br0", "lan78", "lan79"}; !slices.Equal(got.Interfaces, want) {
		t.Fatalf("eligible ingress = %v, want %v (skipped: %+v)", got.Interfaces, want, got.Skipped)
	}
	for name, reason := range map[string]string{
		"lan76":    "no IPv4 address",
		"veth-w":   "carries the default route",
		"br-wan":   "bridge with a default-route port",
		"missing0": "missing",
		"eth3":     "configured WAN",
		"wanport":  "port of the configured WAN",
		"br-isp":   "configured WAN bridge",
	} {
		if value := got.Reason(name); !strings.Contains(value, reason) {
			t.Errorf("reason for %s = %q, want %q", name, value, reason)
		}
	}
	slices.Reverse(links)
	slices.Reverse(routes)
	if again := ingressSelection(links, routes, addrs, nil, lan); !slices.Equal(again.Interfaces, got.Interfaces) {
		t.Fatalf("link dump ordering changed eligibility: %v", again.Interfaces)
	}
}

func TestIngressSelectionNeverFallsBackToPrimary(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "lan76", 0),
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan76"}}
	got := ingressSelection(links, nil, nil, nil, lan)
	if len(got.Interfaces) != 0 {
		t.Fatalf("unnumbered ingress must stay empty, got %v", got.Interfaces)
	}
	if len(got.Skipped) != 2 {
		t.Fatalf("expected a reason for every configured interface: %+v", got.Skipped)
	}
}

func TestIngressSelectionRejectsIncompleteUplinkSnapshot(t *testing.T) {
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan78"}}
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "lan78", 0),
	}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.168.77.1/24")}, 3: {testIPv4("192.168.78.1/24")}}
	routes := []netlink.Route{{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN}}
	got := ingressSelection(links, routes, addrs, nil, lan)
	if len(got.Interfaces) != 0 {
		t.Fatalf("incomplete default-route evidence must install nothing, got %v", got.Interfaces)
	}
}

func TestIngressSelectionTreatsTOSDefaultRouteAsUplink(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "veth-w", 4),
		testLink("bridge", 4, "br-wan", 0),
		testLink("veth", 5, "wanport", 4),
	}
	routes := []netlink.Route{{Type: unix.RTN_UNICAST, LinkIndex: 3, Table: 4242, Tos: 16}}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.168.77.1/24")},
		3: {testIPv4("198.51.100.1/24")},
		4: {testIPv4("198.51.100.2/24")},
		5: {testIPv4("198.51.100.3/24")},
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"veth-w", "br-wan", "wanport"}}
	got := ingressSelection(links, routes, addrs, nil, lan)
	if want := []string{"br0"}; !slices.Equal(got.Interfaces, want) {
		t.Fatalf("TOS default-route uplink entered ingress %v (skipped: %+v)", got.Interfaces, got.Skipped)
	}
	for _, name := range []string{"veth-w", "br-wan", "wanport"} {
		if reason := got.Reason(name); !strings.Contains(reason, "default") {
			t.Errorf("reason for %s = %q, want default-route evidence", name, reason)
		}
	}
}

func TestProtectedPrefixesRejectsAmbiguousEqualMetricRoutes(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 4, "veth-w", 0),
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan78"}}
	_, dst, err := net.ParseCIDR("203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	route := func(link, priority int) netlink.Route {
		return netlink.Route{
			Dst: dst, Type: unix.RTN_UNICAST, LinkIndex: link,
			Table: unix.RT_TABLE_MAIN, Priority: priority,
		}
	}
	for _, tc := range []struct {
		name   string
		routes []netlink.Route
		want   bool
	}{
		{name: "LAN then WAN", routes: []netlink.Route{route(2, 10), route(4, 10)}},
		{name: "WAN then LAN", routes: []netlink.Route{route(4, 10), route(2, 10)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := protectedPrefixes(links, tc.routes, lan)
			if err == nil || !strings.Contains(err.Error(), "203.0.113.0/24") || !strings.Contains(err.Error(), "equal-metric") {
				t.Fatalf("ambiguous equal-metric routes must be rejected, got %v", err)
			}
		})
	}
	// A better unambiguous route decides the FIB even if a worse route mixes.
	got, err := protectedPrefixes(links, []netlink.Route{route(2, 10), route(4, 20)}, lan)
	if err != nil || !slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("best LAN route must stay protected: %v, %v", got, err)
	}
	got, err = protectedPrefixes(links, []netlink.Route{route(4, 10), route(2, 20)}, lan)
	if err != nil || slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("best WAN route must stay unprotected: %v, %v", got, err)
	}
	// Equal best routes that agree are still unambiguous.
	got, err = protectedPrefixes(links, []netlink.Route{route(2, 10), route(2, 10)}, lan)
	if err != nil || !slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("agreeing equal-metric routes must stay protected: %v, %v", got, err)
	}
}

func TestProtectedPrefixesRejectsMixedMultipathNexthops(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 4, "veth-w", 0),
	}
	_, dst, err := net.ParseCIDR("203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	mixed := netlink.Route{
		Dst: dst, Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Priority: 10,
		MultiPath: []*netlink.NexthopInfo{{LinkIndex: 2}, {LinkIndex: 4}},
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan78"}}
	_, err = protectedPrefixes(links, []netlink.Route{mixed}, lan)
	if err == nil || !strings.Contains(err.Error(), "multipath") {
		t.Fatalf("mixed multipath nexthops must be rejected, got %v", err)
	}
	// A better single route makes a worse mixed multipath irrelevant.
	better := netlink.Route{Dst: dst, Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Priority: 5, LinkIndex: 2}
	mixed.Priority = 20
	got, err := protectedPrefixes(links, []netlink.Route{better, mixed}, lan)
	if err != nil || !slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("worse mixed route must not poison a better single route: %v, %v", got, err)
	}
}
