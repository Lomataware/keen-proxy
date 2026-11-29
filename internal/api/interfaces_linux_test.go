package api

import (
	"net"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestRouterInterfaceKernelKinds(t *testing.T) {
	for _, tc := range []struct {
		link netlink.Link
		kind string
	}{
		{&netlink.Bridge{}, "bridge"},
		{&netlink.Wireguard{}, "wireguard"},
		{&netlink.Tuntap{Mode: netlink.TUNTAP_MODE_TUN}, "tun"},
		{&netlink.Tuntap{Mode: netlink.TUNTAP_MODE_TAP}, "tap"},
		{&netlink.Tuntap{}, "tuntap"},
		{&netlink.Veth{}, "veth"},
		{&netlink.Device{LinkAttrs: netlink.LinkAttrs{EncapType: "ether"}}, "ether"},
		{&netlink.Device{LinkAttrs: netlink.LinkAttrs{EncapType: "ppp"}}, "ppp"},
		{&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "nwg0", EncapType: "none"}}, ""},
	} {
		if got := kernelLinkKind(tc.link); got != tc.kind {
			t.Errorf("kernelLinkKind(%T) = %q, want %q", tc.link, got, tc.kind)
		}
	}
}

func TestRouterInterfaceDefaultNexthops(t *testing.T) {
	defaults := make(map[int]bool)
	if !collectDefaultInterfaces(defaults, netlink.Route{LinkIndex: 1}) || !collectDefaultInterfaces(defaults, netlink.Route{
		MultiPath: []*netlink.NexthopInfo{{LinkIndex: 2}, {LinkIndex: 3}},
	}) {
		t.Fatal("default routes with known nexthops were not recognized")
	}
	if collectDefaultInterfaces(defaults, netlink.Route{}) || collectDefaultInterfaces(defaults, netlink.Route{
		MultiPath: []*netlink.NexthopInfo{{LinkIndex: 4}, {}},
	}) {
		t.Fatal("a default route with unknown nexthops was treated as complete")
	}
	if want := map[int]bool{1: true, 2: true, 3: true, 4: true}; !reflect.DeepEqual(defaults, want) {
		t.Fatalf("default-route interfaces = %v, want %v", defaults, want)
	}
}

func TestRouterInterfacePolicyDefaultRoutes(t *testing.T) {
	var families []int
	defaults, complete := readDefaultInterfaces(func(family int, filter *netlink.Route, mask uint64, visit func(netlink.Route) bool) error {
		families = append(families, family)
		wantMask := netlink.RT_FILTER_TABLE | netlink.RT_FILTER_TYPE | netlink.RT_FILTER_DST
		if mask != wantMask || filter.Table != unix.RT_TABLE_UNSPEC || filter.Type != unix.RTN_UNICAST {
			t.Fatalf("route dump excludes policy table defaults: filter=%+v, mask=%#x", filter, mask)
		}
		visit(netlink.Route{Table: 500, LinkIndex: family})
		return nil
	})
	if !complete || !reflect.DeepEqual(families, []int{netlink.FAMILY_V4, netlink.FAMILY_V6}) ||
		!reflect.DeepEqual(defaults, map[int]bool{netlink.FAMILY_V4: true, netlink.FAMILY_V6: true}) {
		t.Fatalf("policy default routes = %v from families %v (complete = %t)", defaults, families, complete)
	}
}

func TestRouterInterfaceKernelAddressScope(t *testing.T) {
	local := &net.IPNet{IP: net.ParseIP("192.0.2.2"), Mask: net.CIDRMask(24, 32)}
	peer := &net.IPNet{IP: net.ParseIP("198.51.100.1"), Mask: net.CIDRMask(24, 32)}
	for _, tc := range []struct {
		name string
		addr netlink.Addr
		want bool
	}{
		{"direct local subnet", netlink.Addr{IPNet: local, Scope: unix.RT_SCOPE_UNIVERSE}, true},
		{"host scope", netlink.Addr{IPNet: local, Scope: unix.RT_SCOPE_HOST}, false},
		{"peer", netlink.Addr{IPNet: local, Peer: peer, Scope: unix.RT_SCOPE_UNIVERSE}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := kernelInterfaceAddress(tc.addr)
			if got.usableSubnet != tc.want || got.prefix.String() != "192.0.2.2/24" {
				t.Fatalf("interface address = %+v, want local address and usableSubnet=%t", got, tc.want)
			}
		})
	}
}
