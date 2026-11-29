// Package netfilter renders and applies kernel traffic interception rules.
//
// Rules use dedicated KEENPROXY_* chains loaded with iptables-restore --noflush
// atomically per table. Built-in chain jumps are installed idempotently, so
// Apply can restore rules after NDM rebuilds without touching unrelated rules.
package netfilter

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	ChainDNSGuard = "KEENPROXY_DNS_GUARD"
	ChainDNS      = "KEENPROXY_DNS"  // nat: LAN client DNS to the keenProxy frontend
	ChainTCP      = "KEENPROXY_TCP"  // nat: participating TCP to sing-box redirect inbound
	ChainUDP      = "KEENPROXY_UDP"  // mangle: participating UDP to sing-box TPROXY inbound
	ChainQUIC     = "KEENPROXY_QUIC" // filter: reject QUIC to encourage TCP fallback
)

// Plan contains interception inputs produced by internal/compile.
type Plan struct {
	BlockEncryptedDNS bool
	Mode              model.InterceptMode
	Interfaces        []string // eligible client ingress interfaces, primary first
	DNSPort           uint16
	TCPPort           uint16
	UDPPort           uint16
	FWMark            uint32
	// DNSBypassSources exempts only LAN TCP/UDP destination port 53.
	DNSBypassSources []netip.Addr
	// Sources lists participating global prefixes and SourcesIngress lists
	// participating learned hosts scoped to their observed ingress.
	Sources        []netip.Prefix
	SourcesIngress []IngressSource
	// Excluded bypasses individual devices inside Sources (off mode).
	Excluded []netip.Addr
	// ExcludedIngress bypasses application interception only for these ingress/IP
	// pairs. Clients sharing one IPv4 on the same interface cannot be distinguished.
	ExcludedIngress []IngressSource
	// Bypass lists IPv4 destinations excluded from TCP REDIRECT and UDP TPROXY.
	Bypass []netip.Prefix
	// ProtectedPrefixes also bypass QUIC rejection so the router's own
	// forwarding policy governs these destinations.
	ProtectedPrefixes []netip.Prefix
}

// IngressSource identifies a source address on one client-facing interface.
type IngressSource struct {
	IP        netip.Addr
	Interface string
}

// SourceCount counts global and ingress-scoped interception sources.
func (p Plan) SourceCount() int { return len(p.Sources) + len(p.SourcesIngress) }

// InterfaceRuleCount counts the ingress-interface-scoped rules Render emits,
// without rendering them. Compile uses it to enforce the multi-interface
// firewall rule budget after client addresses are resolved.
func (p Plan) InterfaceRuleCount() int {
	interfaces := len(p.Interfaces)
	n := interfaces * (2 + 2*len(p.DNSBypassSources)) // two DNS redirects and two returns per bypass address and interface
	if p.BlockEncryptedDNS {
		n += 4 * interfaces // port 853 rejections before and after conntrack
	}
	if p.SourceCount() == 0 {
		return n + len(p.ExcludedIngress) // only the unconditional QUIC source returns remain
	}
	chains := 2 // TCP and QUIC
	if p.Mode == model.InterceptTProxy {
		chains++ // UDP
	}
	n += (interfaces*len(p.Sources) + len(p.SourcesIngress)) * chains
	return n + len(p.ExcludedIngress)*chains
}

// Jump connects a built-in chain to an owned interception chain.
type Jump struct {
	Table, From, To string
}

// DefaultBypass returns private, special-purpose, and multicast IPv4 ranges.
func DefaultBypass() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Jumps returns installation order; each jump is inserted at the head of its chain.
func (p Plan) Jumps() []Jump {
	j := []Jump{
		{"nat", "PREROUTING", ChainTCP},
		{"nat", "PREROUTING", ChainDNS},
		{"filter", "FORWARD", ChainQUIC},
	}
	// Always present so toggling the guard cannot leave an orphan INPUT jump.
	j = append(j, Jump{"filter", "INPUT", ChainDNSGuard}, Jump{"filter", "FORWARD", ChainDNSGuard})
	if p.Mode == model.InterceptTProxy {
		j = append(j, Jump{"mangle", "PREROUTING", ChainUDP})
	}
	return j
}

// Render builds iptables-restore --noflush input. Declaring a chain
// (":NAME - [0:0]") creates or flushes it without altering other chains.
func (p Plan) Render() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	writeDestinationReturns := func(chain string, bypass []netip.Prefix) {
		for _, d := range bypass {
			w("-A %s -d %s -j RETURN", chain, d)
		}
		for _, d := range p.ProtectedPrefixes {
			if slices.ContainsFunc(bypass, func(b netip.Prefix) bool {
				return b.Bits() <= d.Bits() && b.Contains(d.Addr())
			}) {
				continue
			}
			w("-A %s -d %s -j RETURN", chain, d)
		}
	}
	writeSourceReturns := func(chain string) {
		for _, e := range p.Excluded {
			w("-A %s -s %s -j RETURN", chain, host(e))
		}
		for _, e := range p.ExcludedIngress {
			w("-A %s -i %s -s %s -j RETURN", chain, e.Interface, host(e.IP))
		}
	}
	forEachSource := func(write func(iface, cidr string)) {
		for _, s := range p.SourcesIngress {
			write(s.Interface, host(s.IP))
		}
		for _, in := range p.Interfaces {
			for _, s := range p.Sources {
				write(in, s.String())
			}
		}
	}
	hasSources := p.SourceCount() > 0

	w("*nat")
	w(":%s - [0:0]", ChainDNS)
	w(":%s - [0:0]", ChainTCP)
	for _, in := range p.Interfaces {
		for _, source := range p.DNSBypassSources {
			src := host(source)
			for _, proto := range []string{"udp", "tcp"} {
				w("-A %s -i %s -s %s -p %s -m %s --dport 53 -j RETURN", ChainDNS, in, src, proto, proto)
			}
		}
		for _, proto := range []string{"udp", "tcp"} {
			w("-A %s -i %s -p %s -m %s --dport 53 -j REDIRECT --to-ports %d", ChainDNS, in, proto, proto, p.DNSPort)
		}
	}
	if hasSources {
		writeDestinationReturns(ChainTCP, p.Bypass)
		writeSourceReturns(ChainTCP)
		// Port 53 belongs to the DNS chain even if TCP's PREROUTING jump comes first.
		w("-A %s -p tcp -m tcp --dport 53 -j RETURN", ChainTCP)
		forEachSource(func(in, source string) {
			w("-A %s -i %s -s %s -p tcp -j REDIRECT --to-ports %d", ChainTCP, in, source, p.TCPPort)
		})
	}
	w("COMMIT")

	if p.Mode == model.InterceptTProxy {
		mark := fmt.Sprintf("0x%x/0x%x", p.FWMark, p.FWMark)
		w("*mangle")
		w(":%s - [0:0]", ChainUDP)
		if hasSources {
			writeDestinationReturns(ChainUDP, p.Bypass)
			w("-A %s -p udp -m udp --dport 53 -j RETURN", ChainUDP)
			w("-A %s -p udp -m udp --dport 443 -j RETURN", ChainUDP) // QUIC is rejected in the filter table
			writeSourceReturns(ChainUDP)
			forEachSource(func(in, source string) {
				w("-A %s -i %s -s %s -p udp -j TPROXY --on-port %d --on-ip 127.0.0.1 --tproxy-mark %s",
					ChainUDP, in, source, p.UDPPort, mark)
			})
		}
		w("COMMIT")
	}

	w("*filter")
	w(":%s - [0:0]", ChainQUIC)
	w(":%s - [0:0]", ChainDNSGuard)
	if p.BlockEncryptedDNS {
		for _, in := range p.Interfaces {
			for _, proto := range []string{"tcp", "udp"} {
				w("-A %s -i %s -p %s --dport 853 -j REJECT", ChainDNSGuard, in, proto)
				w("-A %s -i %s -p %s -m conntrack --ctdir ORIGINAL --ctorigdstport 853 -j REJECT", ChainDNSGuard, in, proto)
			}
		}
	}
	if hasSources {
		writeDestinationReturns(ChainQUIC, nil)
	}
	writeSourceReturns(ChainQUIC)
	forEachSource(func(in, source string) {
		w("-A %s -i %s -s %s -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable", ChainQUIC, in, source)
	})
	w("COMMIT")
	return b.String()
}

func host(a netip.Addr) string {
	return netip.PrefixFrom(a, a.BitLen()).String()
}
