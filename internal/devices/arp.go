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

// ReadARP reads completed MAC-to-IPv4 mappings for the selected ingress
// interfaces. multiLAN keeps conflicting addresses separate even when only one
// configured interface is currently eligible.
func ReadARP(path string, interfaces []string, multiLAN bool) (Neighbors, error) {
	f, err := os.Open(path)
	if err != nil {
		return Neighbors{}, err
	}
	defer f.Close()
	return ParseARP(f, interfaces, multiLAN), nil
}

// IPv4Owners maps every observed IPv4 to its MAC. An empty owner marks an
// address claimed by more than one MAC, including multi-ingress bindings.
func IPv4Owners(neighbors Neighbors) map[netip.Addr]string {
	owners := make(map[netip.Addr]string, len(neighbors.Unique))
	add := func(ip netip.Addr, mac string) {
		if previous, present := owners[ip]; present && previous != mac {
			owners[ip] = ""
		} else {
			owners[ip] = mac
		}
	}
	for mac, binding := range neighbors.Unique {
		add(binding.IP, mac)
	}
	for mac, bindings := range neighbors.Multiple {
		for _, binding := range bindings {
			add(binding.IP, mac)
		}
	}
	return owners
}

// ParseARP extracts completed IPv4 neighbors on the selected interfaces.
// Ambiguity handling follows the configuration, never the number of currently
// eligible interfaces: multiLAN keeps conflicting bindings separate, while a
// single-LAN configuration keeps the last completed row per MAC.
func ParseARP(r io.Reader, interfaces []string, multiLAN bool) Neighbors {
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
		if multiLAN {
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
