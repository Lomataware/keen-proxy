package netfilter

import (
	"net"
	"net/netip"
	"slices"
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
