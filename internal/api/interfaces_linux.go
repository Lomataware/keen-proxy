package api

import (
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func readInterfaceTopology() interfaceTopology {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return interfaceTopology{}
	}
	defer h.Close()
	if err := h.SetSocketTimeout(time.Second); err != nil {
		return interfaceTopology{}
	}
	links, err := h.LinkList()
	if err != nil {
		return interfaceTopology{}
	}
	result := interfaceTopology{links: make(map[int]kernelInterface, len(links))}
	for _, link := range links {
		attrs := link.Attrs()
		result.links[attrs.Index] = kernelInterface{name: attrs.Name, kind: kernelLinkKind(link), master: attrs.MasterIndex}
	}
	// Interface.Addrs dumps the full Linux address table for each link.
	// A single snapshot also distinguishes peer routes from local addresses.
	if addresses, err := h.AddrList(nil, netlink.FAMILY_V4); err == nil {
		result.ipv4Addrs = make(map[int][]interfaceAddress, len(links))
		for _, address := range addresses {
			if ip := kernelInterfaceAddress(address); ip.prefix.IsValid() {
				result.ipv4Addrs[address.LinkIndex] = append(result.ipv4Addrs[address.LinkIndex], ip)
			}
		}
	}
	result.defaults, result.routesKnown = readDefaultInterfaces(h.RouteListFilteredIter)
	return result
}

func kernelInterfaceAddress(address netlink.Addr) interfaceAddress {
	return interfaceAddress{
		prefix:       ipv4InterfacePrefix(address.IPNet),
		usableSubnet: address.Scope < unix.RT_SCOPE_HOST && address.Peer == nil,
	}
}

func readDefaultInterfaces(list func(int, *netlink.Route, uint64, func(netlink.Route) bool) error) (map[int]bool, bool) {
	defaults := make(map[int]bool)
	complete := true
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		// vishvananda/netlink otherwise discards non-main tables. An
		// explicit table filter with UNSPEC keeps policy routing tables.
		filter := netlink.Route{Table: unix.RT_TABLE_UNSPEC, Type: unix.RTN_UNICAST}
		err := list(family, &filter, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_TYPE|netlink.RT_FILTER_DST, func(route netlink.Route) bool {
			if !collectDefaultInterfaces(defaults, route) {
				complete = false
			}
			return true
		})
		if err != nil {
			complete = false
		}
	}
	return defaults, complete
}

func kernelLinkKind(link netlink.Link) string {
	switch link := link.(type) {
	case *netlink.Device:
		switch link.EncapType {
		case "ether", "ppp":
			return link.EncapType
		}
		return ""
	case *netlink.Tuntap:
		switch link.Mode {
		case netlink.TUNTAP_MODE_TUN:
			return "tun"
		case netlink.TUNTAP_MODE_TAP:
			return "tap"
		}
	}
	return link.Type()
}

// Missing nexthop details (e.g. an unrecognized nexthop group) mean a default
// route cannot safely exclude WAN on any particular bridge.
func collectDefaultInterfaces(defaults map[int]bool, route netlink.Route) bool {
	if route.LinkIndex > 0 {
		defaults[route.LinkIndex] = true
		return true
	}
	complete := len(route.MultiPath) > 0
	for _, nexthop := range route.MultiPath {
		if nexthop.LinkIndex <= 0 {
			complete = false
			continue
		}
		defaults[nexthop.LinkIndex] = true
	}
	return complete
}
