// Package devices discovers LAN addresses and optional published hostnames.
package devices

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
)

const arpComplete = "0x2" // ATF_COM: completed ARP entry.

// ARPBinding is an IPv4 neighbor and the selected interface on which it was learned.
type ARPBinding struct {
	IP        netip.Addr
	Interface string
}

// Neighbors is an immutable ARP snapshot. Unique supplies one address per
// MAC for single-IP consumers. In multi-LAN mode, Multiple retains all sorted
// bindings for MACs with more than one IPv4/ingress pair.
type Neighbors struct {
	Unique   map[string]ARPBinding
	Multiple map[string][]ARPBinding
}

// ReadARP reads completed MAC-to-IPv4 mappings for the selected ingress interfaces.
func ReadARP(path string, interfaces []string) (Neighbors, error) {
	f, err := os.Open(path)
	if err != nil {
		return Neighbors{}, err
	}
	defer f.Close()
	return ParseARP(f, interfaces), nil
}

// ParseARP extracts completed IPv4 neighbors on the selected interfaces.
// With one interface, the last completed row still wins. With multiple
// interfaces, conflicting addresses are kept separate from unique bindings.
func ParseARP(r io.Reader, interfaces []string) Neighbors {
	out := Neighbors{Unique: make(map[string]ARPBinding)}
	sc := bufio.NewScanner(r)
	sc.Scan() // Header.
	for sc.Scan() {
		// IP address  HW type  Flags  HW address  Mask  Device
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[2] != arpComplete {
			continue
		}
		idx := slices.Index(interfaces, f[5])
		if idx < 0 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil || !ip.Is4() {
			continue
		}
		mac, err := net.ParseMAC(f[3])
		if err != nil {
			continue
		}
		key := mac.String()
		binding := ARPBinding{IP: ip, Interface: interfaces[idx]}
		if len(interfaces) > 1 {
			if bindings := out.Multiple[key]; bindings != nil {
				out.Multiple[key] = append(bindings, binding)
				continue
			}
			if previous, ok := out.Unique[key]; ok && previous != binding {
				if out.Multiple == nil {
					out.Multiple = make(map[string][]ARPBinding)
				}
				out.Multiple[key] = []ARPBinding{previous, binding}
				delete(out.Unique, key)
				continue
			}
		}
		out.Unique[key] = binding
	}
	for mac, bindings := range out.Multiple {
		slices.SortFunc(bindings, func(a, b ARPBinding) int {
			if c := a.IP.Compare(b.IP); c != 0 {
				return c
			}
			return strings.Compare(a.Interface, b.Interface)
		})
		// The same IPv4 on more than one interface is still unambiguous.
		if bindings[0].IP == bindings[len(bindings)-1].IP {
			out.Unique[mac] = bindings[0]
		}
		out.Multiple[mac] = slices.Compact(bindings)
	}
	return out
}
