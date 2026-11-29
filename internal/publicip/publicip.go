// Package publicip classifies addresses for egress driven by remote feeds.
package publicip

import "net/netip"

var (
	globalIPv6 = netip.MustParsePrefix("2000::/3")
	specialIPs = [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // This network
		netip.MustParsePrefix("100.64.0.0/10"),   // Shared address space
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // Documentation
		netip.MustParsePrefix("192.88.99.0/24"),  // Deprecated 6to4 relay anycast
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // Documentation
		netip.MustParsePrefix("203.0.113.0/24"),  // Documentation
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved, including limited broadcast
		netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments, including Teredo
		netip.MustParsePrefix("2001:db8::/32"),   // Documentation
		netip.MustParsePrefix("2002::/16"),       // 6to4
		netip.MustParsePrefix("3fff::/20"),       // Documentation
	}
)

// Allowed reports whether an address is eligible for public feed egress.
func Allowed(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !globalIPv6.Contains(ip)) {
		return false
	}
	for _, prefix := range specialIPs {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
