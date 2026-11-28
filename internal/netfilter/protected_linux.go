package netfilter

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// ReadProtectedPrefixes snapshots the default local/main IPv4 routing view.
// Policy-table defaults identify uplinks, but other policy-table routes
// don't establish a destination exception shared by all sources.
func ReadProtectedPrefixes(lan model.LAN) ([]netip.Prefix, error) {
	if len(lan.AdditionalInterfaces) == 0 {
		return nil, nil // Keep existing single-ingress routing unchanged.
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if err := h.SetSocketTimeout(time.Second); err != nil {
		return nil, err
	}
	links, err := h.LinkList()
	if err != nil {
		return nil, err
	}
	filter := netlink.Route{Table: unix.RT_TABLE_UNSPEC}
	var routes []netlink.Route
	err = h.RouteListFilteredIter(netlink.FAMILY_V4, &filter, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
		if route.Table == unix.RT_TABLE_LOCAL || route.Table == unix.RT_TABLE_MAIN ||
			route.Type == unix.RTN_UNICAST && isIPv4Default(route) {
			routes = append(routes, route)
		}
		return true
	})
	if err != nil {
		return nil, err
	}

	return protectedPrefixes(links, routes, lan)
}

func isIPv4Default(route netlink.Route) bool {
	if route.Dst == nil {
		return true
	}
	ones, bits := route.Dst.Mask.Size()
	return ones == 0 && bits == 32
}

// Select the configured ingress and identify other LAN destinations by actual
// Ethernet-facing bridges, never by names or by a default route's absence alone.
func protectedLinks(links []netlink.Link, routes []netlink.Route, lan model.LAN) (map[int]bool, error) {
	uplinks := make(map[int]bool)
	for _, route := range routes {
		if route.Type != unix.RTN_UNICAST || route.Tos != 0 || !isIPv4Default(route) {
			continue
		}
		identified := route.LinkIndex > 0
		if identified {
			uplinks[route.LinkIndex] = true
		}
		if len(route.MultiPath) > 0 {
			identified = true
			for _, hop := range route.MultiPath {
				if hop.LinkIndex <= 0 {
					identified = false
					continue
				}
				uplinks[hop.LinkIndex] = true
			}
		}
		if !identified {
			return nil, errors.New("incomplete IPv4 default route egress")
		}
	}
	uplinkMasters, wiredBridges := make(map[int]bool), make(map[int]bool)
	wanLinks := make(map[int]bool)
	for _, link := range links {
		a := link.Attrs()
		if a.Name == lan.WAN {
			wanLinks[a.Index] = true
			if a.MasterIndex > 0 {
				wanLinks[a.MasterIndex] = true
			}
		}
	}
	for _, link := range links {
		a := link.Attrs()
		if a.MasterIndex <= 0 {
			continue
		}
		if uplinks[a.Index] {
			uplinkMasters[a.MasterIndex] = true
		}
		switch link.Type() {
		case "device", "veth", "vlan", "bond":
			wiredBridges[a.MasterIndex] = true
		}
	}
	protected := make(map[int]bool)
	for _, link := range links {
		a := link.Attrs()
		if a.Flags&net.FlagLoopback != 0 || wanLinks[a.Index] || wanLinks[a.MasterIndex] {
			continue
		}
		configured := a.Name == lan.Interface || slices.Contains(lan.AdditionalInterfaces, a.Name)
		autoLAN := link.Type() == "bridge" && a.MasterIndex == 0 && wiredBridges[a.Index] &&
			!uplinks[a.Index] && !uplinkMasters[a.Index]
		if configured || autoLAN {
			protected[a.Index] = true
		}
	}
	return protected, nil
}

func ipv4RoutePrefix(route netlink.Route) netip.Prefix {
	if route.Dst == nil {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	ones, bits := route.Dst.Mask.Size()
	ip, _ := netip.AddrFromSlice(route.Dst.IP)
	ip = ip.Unmap()
	if bits != 32 || !ip.Is4() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(ip, ones).Masked()
}

func protectsDestination(route netlink.Route, p netip.Prefix, links map[int]bool) bool {
	switch route.Type {
	case unix.RTN_LOCAL, unix.RTN_BROADCAST:
		return p.Bits() > 0
	case unix.RTN_UNICAST:
		if p.Bits() == 0 {
			return false
		}
		return links[route.LinkIndex] && len(route.Gw) == 0 && route.Via == nil && route.Encap == nil ||
			slices.ContainsFunc(route.MultiPath, func(hop *netlink.NexthopInfo) bool {
				return links[hop.LinkIndex] && len(hop.Gw) == 0 && hop.Via == nil && hop.Encap == nil
			})
	default:
		// A native routing failure does not identify an attached LAN.
		return false
	}
}

func protectedPrefixes(links []netlink.Link, routes []netlink.Route, lan model.LAN) ([]netip.Prefix, error) {
	protected, err := protectedLinks(links, routes, lan)
	if err != nil {
		return nil, err
	}
	type choice struct {
		metric  int
		protect bool
	}
	main := make(map[netip.Prefix]choice)
	var local []netip.Prefix
	for _, route := range routes {
		p := ipv4RoutePrefix(route)
		if !p.IsValid() {
			continue
		}
		switch route.Table {
		case unix.RT_TABLE_LOCAL:
			if p.Bits() > 0 && protectsDestination(route, p, nil) {
				local = append(local, p)
			}
		case unix.RT_TABLE_MAIN:
			// A selective route cannot make a global exception or carve-out.
			if route.Tos != 0 || route.Type != unix.RTN_UNICAST {
				continue
			}
			protect := protectsDestination(route, p, protected)
			old, ok := main[p]
			if !ok || route.Priority < old.metric || route.Priority == old.metric && protect {
				main[p] = choice{metric: route.Priority, protect: protect}
			}
		}
	}

	// Layer from least to most specific. An overlapping unprotected route
	// carves a hole in the bypass, so a more-specific WAN route still proxies.
	var layers [33]struct{ add, remove []netip.Prefix }
	for prefix, route := range main {
		layer := &layers[prefix.Bits()]
		if route.protect {
			layer.add = append(layer.add, prefix)
		} else {
			layer.remove = append(layer.remove, prefix)
		}
	}
	var builder netipx.IPSetBuilder
	protectedAny := false
	for _, layer := range layers {
		for _, prefix := range layer.add {
			builder.AddPrefix(prefix)
			protectedAny = true
		}
		if protectedAny {
			for _, prefix := range layer.remove {
				builder.RemovePrefix(prefix)
			}
		}
	}
	for _, prefix := range local {
		builder.AddPrefix(prefix)
	}
	set, err := builder.IPSet()
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}
