package netfilter

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// ReadTopology snapshots the default local/main IPv4 routing view and the
// eligible configured ingress interfaces from the same link/route dump.
// Policy-table defaults identify uplinks, but other policy-table routes don't
// establish a destination exception shared by all sources. Single-ingress
// configurations keep their historical behavior and do not inspect the kernel.
func ReadTopology(lan model.LAN) (Topology, error) {
	if len(lan.AdditionalInterfaces) == 0 {
		return Topology{Ingress: IngressSelection{Interfaces: lan.IngressInterfaces()}}, nil
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return Topology{}, err
	}
	defer h.Close()
	if err := h.SetSocketTimeout(time.Second); err != nil {
		return Topology{}, err
	}
	links, err := h.LinkList()
	if err != nil {
		return Topology{}, err
	}
	addrs := make(map[int][]netlink.Addr, len(links))
	addrErr := make(map[int]error, len(links))
	for _, link := range links {
		index := link.Attrs().Index
		list, err := h.AddrList(link, netlink.FAMILY_V4)
		if err != nil {
			addrErr[index] = err
			continue
		}
		addrs[index] = list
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
		return Topology{}, err
	}
	protected, err := protectedPrefixes(links, routes, lan)
	if err != nil {
		return Topology{}, err
	}
	return Topology{
		ProtectedPrefixes: protected,
		Ingress:           ingressSelection(links, routes, addrs, addrErr, lan),
	}, nil
}

func isIPv4Default(route netlink.Route) bool {
	if route.Dst == nil {
		return true
	}
	ones, bits := route.Dst.Mask.Size()
	return ones == 0 && bits == 32
}

// uplinkView identifies links that carry provider traffic and must not receive
// client ingress rules. egress holds default-route links and multipath hops;
// bridges holds masters of those links; wan holds the configured WAN link and
// its bridge master.
type uplinkView struct {
	egress  map[int]bool
	bridges map[int]bool
	wan     map[int]bool
}

// classifyUplinks identifies links that carry provider traffic. allTOS selects
// every unicast IPv4 default route for ingress exclusion; destination
// protection keeps the historical TOS=0 filter.
func classifyUplinks(links []netlink.Link, routes []netlink.Route, lan model.LAN, allTOS bool) (uplinkView, error) {
	view := uplinkView{egress: map[int]bool{}, bridges: map[int]bool{}, wan: map[int]bool{}}
	for _, route := range routes {
		if route.Type != unix.RTN_UNICAST || !isIPv4Default(route) || (!allTOS && route.Tos != 0) {
			continue
		}
		identified := route.LinkIndex > 0
		if identified {
			view.egress[route.LinkIndex] = true
		}
		if len(route.MultiPath) > 0 {
			identified = true
			for _, hop := range route.MultiPath {
				if hop.LinkIndex <= 0 {
					identified = false
					continue
				}
				view.egress[hop.LinkIndex] = true
			}
		}
		if !identified {
			return uplinkView{}, errors.New("incomplete IPv4 default route egress")
		}
	}
	for _, link := range links {
		a := link.Attrs()
		if a.Name == lan.WAN {
			view.wan[a.Index] = true
			if a.MasterIndex > 0 {
				view.wan[a.MasterIndex] = true
			}
		}
	}
	for _, link := range links {
		a := link.Attrs()
		if a.MasterIndex > 0 && view.egress[a.Index] {
			view.bridges[a.MasterIndex] = true
		}
	}
	return view, nil
}

// Select the configured ingress and identify other LAN destinations by actual
// Ethernet-facing bridges, never by names or by a default route's absence alone.
func protectedLinks(links []netlink.Link, routes []netlink.Route, lan model.LAN) (map[int]bool, error) {
	view, err := classifyUplinks(links, routes, lan, false)
	if err != nil {
		return nil, err
	}
	wiredBridges := make(map[int]bool)
	for _, link := range links {
		a := link.Attrs()
		if a.MasterIndex <= 0 {
			continue
		}
		switch link.Type() {
		case "device", "veth", "vlan", "bond":
			wiredBridges[a.MasterIndex] = true
		}
	}
	protected := make(map[int]bool)
	for _, link := range links {
		a := link.Attrs()
		if a.Flags&net.FlagLoopback != 0 || view.wan[a.Index] || view.wan[a.MasterIndex] {
			continue
		}
		configured := a.Name == lan.Interface || slices.Contains(lan.AdditionalInterfaces, a.Name)
		autoLAN := link.Type() == "bridge" && a.MasterIndex == 0 && wiredBridges[a.Index] &&
			!view.egress[a.Index] && !view.bridges[a.Index]
		if configured || autoLAN {
			protected[a.Index] = true
		}
	}
	return protected, nil
}

// ingressSelection keeps configured order and omits interfaces that cannot
// receive REDIRECT/TPROXY rules or would expose a provider link to them.
func ingressSelection(links []netlink.Link, routes []netlink.Route, addrs map[int][]netlink.Addr, addrErr map[int]error, lan model.LAN) IngressSelection {
	out := IngressSelection{Interfaces: make([]string, 0, len(lan.AdditionalInterfaces)+1)}
	skip := func(name, reason string) {
		out.Skipped = append(out.Skipped, IngressSkip{Interface: name, Reason: reason})
	}
	view, err := classifyUplinks(links, routes, lan, true)
	if err != nil {
		for _, name := range lan.IngressInterfaces() {
			skip(name, err.Error())
		}
		return out
	}
	byName := make(map[string]netlink.Link, len(links))
	for _, link := range links {
		byName[link.Attrs().Name] = link
	}
	for _, name := range lan.IngressInterfaces() {
		link, ok := byName[name]
		if !ok {
			skip(name, "interface is missing")
			continue
		}
		a := link.Attrs()
		switch {
		case name == lan.WAN:
			skip(name, "configured WAN interface")
			continue
		case a.Flags&net.FlagLoopback != 0:
			skip(name, "loopback interface")
			continue
		case view.wan[a.Index]:
			skip(name, "configured WAN bridge")
			continue
		case a.MasterIndex > 0 && view.wan[a.MasterIndex]:
			skip(name, "port of the configured WAN")
			continue
		case view.egress[a.Index]:
			skip(name, "carries the default route")
			continue
		case a.MasterIndex > 0 && view.egress[a.MasterIndex]:
			skip(name, "port of a default-route uplink")
			continue
		case view.bridges[a.Index]:
			skip(name, "bridge with a default-route port")
			continue
		case a.MasterIndex > 0 && view.bridges[a.MasterIndex]:
			skip(name, "port of a bridge with a default-route port")
			continue
		}
		if err := addrErr[a.Index]; err != nil {
			skip(name, "IPv4 address unavailable: "+err.Error())
			continue
		}
		numbered := false
		for _, addr := range addrs[a.Index] {
			ip, ok := netip.AddrFromSlice(addr.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() {
				numbered = true
				break
			}
		}
		if !numbered {
			skip(name, "no IPv4 address")
			continue
		}
		out.Interfaces = append(out.Interfaces, name)
	}
	return out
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

// protectionVerdict classifies one route. Multipath nexthops at the same
// metric must agree; otherwise the FIB may pick either side and no static
// destination exception is safe.
func protectionVerdict(route netlink.Route, p netip.Prefix, links map[int]bool) (bool, error) {
	switch route.Type {
	case unix.RTN_LOCAL, unix.RTN_BROADCAST:
		return p.Bits() > 0, nil
	case unix.RTN_UNICAST:
		if p.Bits() == 0 {
			return false, nil
		}
		if len(route.MultiPath) == 0 {
			return links[route.LinkIndex] && len(route.Gw) == 0 && route.Via == nil && route.Encap == nil, nil
		}
		var lan, provider bool
		for _, hop := range route.MultiPath {
			if links[hop.LinkIndex] && len(hop.Gw) == 0 && hop.Via == nil && hop.Encap == nil {
				lan = true
			} else {
				provider = true
			}
		}
		if lan && provider {
			return false, fmt.Errorf("multipath nexthops disagree on LAN protection")
		}
		return lan, nil
	default:
		// A native routing failure does not identify an attached LAN.
		return false, nil
	}
}

func protectedPrefixes(links []netlink.Link, routes []netlink.Route, lan model.LAN) ([]netip.Prefix, error) {
	protected, err := protectedLinks(links, routes, lan)
	if err != nil {
		return nil, err
	}
	main := make(map[netip.Prefix][]netlink.Route)
	var local []netip.Prefix
	for _, route := range routes {
		p := ipv4RoutePrefix(route)
		if !p.IsValid() {
			continue
		}
		switch route.Table {
		case unix.RT_TABLE_LOCAL:
			protect, err := protectionVerdict(route, p, nil)
			if err != nil {
				return nil, fmt.Errorf("local route %s: %w", p, err)
			}
			if protect {
				local = append(local, p)
			}
		case unix.RT_TABLE_MAIN:
			// A selective route cannot make a global exception or carve-out.
			if route.Tos != 0 || route.Type != unix.RTN_UNICAST {
				continue
			}
			main[p] = append(main[p], route)
		}
	}

	chosen := make(map[netip.Prefix]bool, len(main))
	for prefix, candidates := range main {
		metric := candidates[0].Priority
		for _, route := range candidates[1:] {
			metric = min(metric, route.Priority)
		}
		// Only the best metric participates in the FIB decision. Equal best
		// routes must agree on protection or the snapshot is ambiguous.
		var protect bool
		decided := false
		for _, route := range candidates {
			if route.Priority != metric {
				continue
			}
			verdict, err := protectionVerdict(route, prefix, protected)
			if err != nil {
				return nil, fmt.Errorf("route %s at metric %d: %w", prefix, metric, err)
			}
			if decided && verdict != protect {
				return nil, fmt.Errorf("route %s has equal-metric best routes that disagree on LAN protection", prefix)
			}
			protect, decided = verdict, true
		}
		chosen[prefix] = protect
	}

	// Layer from least to most specific. An overlapping unprotected route
	// carves a hole in the bypass, so a more-specific WAN route still proxies.
	var layers [33]struct{ add, remove []netip.Prefix }
	for prefix, protect := range chosen {
		layer := &layers[prefix.Bits()]
		if protect {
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
