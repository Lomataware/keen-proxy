package api

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// routerInterface identifies a kernel device. Label is optional display metadata;
// Up is the administrative link flag, not a reachability result.
type routerInterface struct {
	Name        string   `json:"name"`
	Label       string   `json:"label,omitempty"`
	Up          bool     `json:"up"`
	Kind        string   `json:"kind,omitempty"`         // positively identified link type
	Role        string   `json:"role,omitempty"`         // lan, wan, vpn-candidate or vpn-server
	IPv4Subnets []string `json:"ipv4_subnets,omitempty"` // canonical directly assigned prefixes
}

func (s *Server) interfaces(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if _, demo := s.D.(*Demo); demo {
		writeJSON(w, http.StatusOK, []routerInterface{
			{Name: "br0", Label: "LAN", Up: true, Kind: "bridge", Role: "lan", IPv4Subnets: []string{"192.168.7.0/24"}},
			{Name: "br-guest", Label: "Guest", Up: true, Kind: "bridge", Role: "lan", IPv4Subnets: []string{"192.168.50.0/24"}},
			{Name: "eth3", Label: "Internet", Up: true, Kind: "ether", Role: "wan", IPv4Subnets: []string{"198.51.100.0/24"}},
			{Name: "nwg0", Label: "Home WireGuard", Up: true, Kind: "wireguard", Role: "vpn-server", IPv4Subnets: []string{"10.20.0.0/24"}},
			{Name: "wg0", Kind: "wireguard", Role: "vpn-candidate"},
		})
		return
	}
	links, err := net.Interfaces()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "router interfaces unavailable")
		return
	}
	var lan model.LAN
	if cfg := s.D.Config(); cfg != nil {
		lan = cfg.LAN
	}
	topology := readInterfaceTopology()
	writeJSON(w, http.StatusOK, interfaceInventory(links, topology, readNDMInterfaces(r.Context()), lan, (*net.Interface).Addrs))
}

// readNDMInterfaces never runs a shell or consults PATH. Other firmware and
// unavailable NDM both leave the kernel inventory usable.
func readNDMInterfaces(ctx context.Context) map[netip.Addr]ndmInterface {
	if info, err := os.Stat("/var/run/ndm.core.socket"); err != nil || info.Mode()&os.ModeSocket == 0 {
		return nil
	}
	return ndmInterfacesFromCLI(ctx, exec.CommandContext)
}

const (
	ndmShowInterfaces      = "show interface"
	ndmShowWireGuardServer = "show wireguard-server"
)

func ndmInterfacesFromCLI(ctx context.Context, commandContext func(context.Context, string, ...string) *exec.Cmd) map[netip.Addr]ndmInterface {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ndm := ndmInterfaces(readNDM(ctx, ndmShowInterfaces, commandContext))
	for _, entry := range ndm {
		if entry.record > 0 && entry.wireguard {
			markNDMWireGuardServer(ndm, readNDM(ctx, ndmShowWireGuardServer, commandContext))
			break
		}
	}
	return ndm
}

func readNDM(ctx context.Context, command string, commandContext func(context.Context, string, ...string) *exec.Cmd) []byte {
	if ctx.Err() != nil || command != ndmShowInterfaces && command != ndmShowWireGuardServer {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := commandContext(ctx, "/bin/ndmc", "-c", command)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	// CLI status errors are possible on either stream regardless of exit code.
	cmd.Stderr = cmd.Stdout
	defer stdout.Close()
	// Closing our read end on cancellation also handles inherited stdout.
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()
	if cmd.Start() != nil {
		return nil
	}
	const maxOutput = 1 << 20
	raw, readErr := io.ReadAll(io.LimitReader(stdout, maxOutput+1))
	if readErr != nil || len(raw) > maxOutput {
		cancel()
	}
	if err := cmd.Wait(); err != nil || ctx.Err() != nil || readErr != nil || len(raw) > maxOutput {
		return nil
	}
	return raw
}

type ndmInterface struct {
	record        int
	id            string
	label         string
	wireguard     bool
	defaultGW     bool
	vpnServer     bool
	assignedAddrs []netip.Addr // includes any shared addresses omitted from positive matches
}

// ndmInterfaces reads top-level fields, not nested peer or link records.
// Keenetic interface IDs are not Linux device names. Duplicate addresses on
// the NDM side cannot identify a link, even if only one record has a label.
func ndmInterfaces(raw []byte) map[netip.Addr]ndmInterface {
	return parseNDMInterfaces(raw, false)
}

func parseNDMInterfaces(raw []byte, single bool) map[netip.Addr]ndmInterface {
	if len(raw) == 0 {
		return nil
	}
	records := make(map[netip.Addr]ndmInterface)
	var idRecords map[string]int
	if !single {
		idRecords = make(map[string]int)
	}
	duplicateID := false
	var addresses []netip.Addr
	var info ndmInterface
	column := -2 // No top-level record; -1 means the header is waiting for its id.
	inWireGuard := false
	if single {
		// The dedicated server command can return a single unheaded record.
		info.record, column = 1, -1
	}
	flush := func() {
		if !single && info.wireguard && len(addresses) > 1 {
			info.assignedAddrs = slices.Clone(addresses)
		}
		for _, address := range addresses {
			if previous, duplicate := records[address]; duplicate {
				// The match is unusable for enrichment, but neither record
				// can rule out that this address belongs to an uplink or VPN.
				records[address] = ndmInterface{
					record:    -1,
					wireguard: previous.wireguard || info.wireguard,
					defaultGW: previous.defaultGW || info.defaultGW,
				}
			} else {
				records[address] = info
			}
		}
		addresses = addresses[:0]
		info = ndmInterface{record: info.record + 1}
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		if ndmCLIError(line) {
			return nil
		}
		// Headers are unindented. Indented subrecords can also have their own
		// id fields, and the top-level alignment varies between interface types.
		if strings.HasPrefix(line, "Interface, name = ") {
			if single {
				if column != -1 || info.id != "" {
					return nil
				}
				continue
			}
			flush()
			column = -1
			continue
		}
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		key := strings.TrimSpace(line[:i])
		if column == -1 {
			if key == "id" && i > 0 {
				info.id = strings.TrimSpace(line[i+1:])
				if !single && info.id != "" {
					if _, exists := idRecords[info.id]; exists {
						duplicateID = true
						idRecords[info.id] = -1
					} else {
						idRecords[info.id] = info.record
					}
				}
				column = i
			} else {
				column = -2
			}
			continue
		}
		if key == "id" && i == column {
			if single {
				return nil
			}
			// An unexpected record boundary must not mix fields from two links.
			addresses = addresses[:0]
			column = -2
			continue
		}
		if i != column {
			if single && inWireGuard && i > column && key == "server-owned" && strings.TrimSpace(line[i+1:]) == "" {
				info.vpnServer = true
			}
			continue
		}
		value := strings.TrimSpace(line[i+1:])
		if single {
			inWireGuard = key == "wireguard" && value == ""
		}
		switch key {
		case "address":
			address, err := netip.ParseAddr(value)
			if err != nil {
				prefix, _ := netip.ParsePrefix(value)
				address = prefix.Addr()
			}
			if address.Is4() && !address.IsUnspecified() && !address.IsLoopback() && !slices.Contains(addresses, address) {
				addresses = append(addresses, address)
			}
		case "description":
			info.label = ""
			if len(value) <= 253 && strings.IndexFunc(value, unicode.IsControl) < 0 {
				info.label = value
			}
		case "type":
			info.wireguard = strings.EqualFold(value, "Wireguard")
		case "defaultgw":
			info.defaultGW = value == "yes"
		}
	}
	if scanner.Err() != nil {
		return nil
	}
	flush()
	if duplicateID {
		for addr, entry := range records {
			if idRecords[entry.id] == -1 {
				entry.id = ""
				records[addr] = entry
			}
		}
	}
	return records
}

// The KeeneticOS 5.0 CLI guide §2.2 shows a Configurator error[code]: message
// status outside the data fields. A complete-looking record can precede it.
func ndmCLIError(line string) bool {
	line = strings.TrimSpace(line)
	origin, rest, found := strings.Cut(line, " ")
	return found && !strings.HasSuffix(origin, ":") && strings.HasPrefix(strings.TrimLeft(rest, " \t"), "error[") ||
		strings.HasPrefix(line, "Error:") || strings.HasPrefix(line, "Command not found:") ||
		strings.HasPrefix(line, "Core::Configurator: not found:")
}

// The KeeneticOS 5.0 KN-3610 CLI guide §3.173.128 and 5.1 KN-3013 guide §3.154.112
// show a WireGuard server ID and local address. The reported peer endpoints
// are transport addresses, not VPN client addresses. No client IP is inferred.
func markNDMWireGuardServer(ndm map[netip.Addr]ndmInterface, raw []byte) {
	server := parseNDMInterfaces(raw, true)
	if len(server) != 1 {
		return
	}
	for addr, entry := range server {
		info := ndm[addr]
		if !entry.wireguard || !entry.vpnServer || !info.wireguard || info.record <= 0 || entry.id == "" || entry.id != info.id {
			return
		}
		info.vpnServer = true
		ndm[addr] = info
	}
}

type kernelInterface struct {
	name   string
	kind   string
	master int
}

type interfaceTopology struct {
	links       map[int]kernelInterface
	ipv4Addrs   map[int][]interfaceAddress
	defaults    map[int]bool // includes default routes in policy tables
	routesKnown bool         // both dumps succeeded; absence is usable evidence
}

type interfaceAddress struct {
	prefix       netip.Prefix // retains the local address, not the masked network
	usableSubnet bool
}

type ndmMatch struct {
	info          ndmInterface
	label         string
	labelConflict bool
	blockLAN      bool
}

// interfaceInventory enriches kernel names only when the same IPv4 address
// identifies exactly one NDM record and one kernel link. Ambiguous or missing
// metadata never hides a device, changes its name, or invents a binding.
func interfaceInventory(links []net.Interface, topology interfaceTopology, ndm map[netip.Addr]ndmInterface, lan model.LAN, fallbackAddrs func(*net.Interface) ([]net.Addr, error)) []routerInterface {
	result := make([]routerInterface, 0, len(links))
	var owners map[netip.Addr]string
	var matches map[string]ndmMatch
	needNDM := len(ndm) > 0
	complete := needNDM
	if needNDM {
		owners = make(map[netip.Addr]string)
		matches = make(map[string]ndmMatch)
	}
	tunnelBridges := tunnelOnlyBridges(topology.links)
	uplinkMasters := uplinkBridgeMasters(links, topology)
	var wanMaster int
	for i := range links {
		link := &links[i]
		if info := topology.links[link.Index]; link.Name == lan.WAN && info.name == link.Name {
			wanMaster = info.master
		}
		loopback := link.Flags&net.FlagLoopback != 0
		if loopback && !needNDM {
			continue
		}
		row := routerInterface{Name: link.Name, Up: link.Flags&net.FlagUp != 0}
		var ips []interfaceAddress
		if topology.ipv4Addrs != nil && topology.links[link.Index].name == link.Name {
			ips = topology.ipv4Addrs[link.Index]
		} else if needNDM {
			// The fallback may give the local host the peer's prefix length.
			// Use only exact local addresses for NDM matching, not subnets.
			fallback, err := fallbackAddrs(link)
			if err != nil {
				complete = false
			} else {
				for _, raw := range fallback {
					if ip, ok := raw.(*net.IPNet); ok {
						if prefix := ipv4InterfacePrefix(ip); prefix.IsValid() {
							ips = append(ips, interfaceAddress{prefix: prefix})
						}
					}
				}
			}
		}
		var subnets []netip.Prefix
		blockLAN := false
		for _, ip := range ips {
			addr := ip.prefix.Addr()
			if info := ndm[addr]; info.record != 0 {
				blockLAN = blockLAN || info.wireguard || info.defaultGW
				if owner, found := owners[addr]; found && owner != link.Name {
					owners[addr] = ""
				} else {
					owners[addr] = link.Name
				}
			}
			if !loopback && ip.usableSubnet {
				if p := usableInterfacePrefix(addr, ip.prefix.Bits()); p.IsValid() {
					subnets = append(subnets, p)
				}
			}
		}
		if blockLAN {
			matches[link.Name] = ndmMatch{blockLAN: true}
		}
		if loopback {
			continue
		}
		slices.SortFunc(subnets, func(a, b netip.Prefix) int {
			if cmpAddr := a.Addr().Compare(b.Addr()); cmpAddr != 0 {
				return cmpAddr
			}
			return cmp.Compare(a.Bits(), b.Bits())
		})
		if subnets = slices.Compact(subnets); len(subnets) > 0 {
			row.IPv4Subnets = make([]string, len(subnets))
			for i, prefix := range subnets {
				row.IPv4Subnets[i] = prefix.String()
			}
		}
		result = append(result, row)
	}
	if complete {
		var serverOwner string
		var serverRecord int
		for addr, name := range owners {
			info := ndm[addr]
			if name == "" || info.record <= 0 {
				continue
			}
			match := matches[name]
			if info.vpnServer {
				// Secondary addresses still count against a match even if NDM
				// reported them on more than one interface.
				if !slices.ContainsFunc(info.assignedAddrs, func(addr netip.Addr) bool {
					owner, seen := owners[addr]
					return seen && owner != name
				}) {
					serverOwner, serverRecord = name, info.record
				}
				info.vpnServer = false
			}
			if info.label != "" {
				switch {
				case match.label == "" && !match.labelConflict:
					match.label = info.label
				case match.label != info.label:
					match.label, match.labelConflict = "", true
				}
			}
			if match.info.record != 0 && match.info.record != info.record {
				// Do not combine role evidence from two records matched to
				// one link; their display labels can still agree.
				match.info = ndmInterface{record: -1}
			} else {
				match.info = info
			}
			matches[name] = match
		}
		if serverOwner != "" {
			match := matches[serverOwner]
			if match.info.record == serverRecord {
				match.info.vpnServer = true
				matches[serverOwner] = match
			}
		}
	}
	j := 0
	for _, raw := range links {
		if raw.Flags&net.FlagLoopback != 0 {
			continue
		}
		row := &result[j]
		j++
		link := topology.links[raw.Index]
		if link.name != raw.Name {
			link = kernelInterface{}
		}
		match := matches[raw.Name]
		row.Label = match.label
		uplink := uplinkMasters[raw.Index] || raw.Index > 0 && raw.Index == wanMaster
		blockLAN := match.blockLAN || tunnelBridges[raw.Index] || uplink
		classifyInterface(row, link, match.info, lan, topology.routesKnown, topology.defaults[raw.Index], blockLAN, uplink)
	}
	slices.SortFunc(result, func(a, b routerInterface) int { return strings.Compare(a.Name, b.Name) })
	return result
}

func classifyInterface(row *routerInterface, link kernelInterface, ndm ndmInterface, lan model.LAN, routesKnown, defaultRoute, blockLAN, uplink bool) {
	row.Kind = link.kind
	if row.Kind == "" && ndm.wireguard {
		row.Kind = "wireguard"
	}
	switch {
	case row.Name == lan.WAN:
		row.Role = "wan"
	case uplink:
		// A configured WAN port or a default-route port marks its bridge master
		// as an uplink. Expose that evidence so the picker cannot offer it as a
		// new LAN, while saved ingress stays removable.
		row.Role = "wan"
	case ndm.vpnServer:
		if row.Kind == "wireguard" && link.master == 0 {
			row.Role = "vpn-server"
		}
	case isVPNTunnelKind(row.Kind):
		// Neither the kernel kind nor NDM's Wireguard type says which way
		// traffic goes. Explicitly enrolled ingress isn't an outbound suggestion.
		if link.master == 0 && row.Name != lan.Interface && !slices.Contains(lan.AdditionalInterfaces, row.Name) {
			row.Role = "vpn-candidate"
		}
	case ndm.wireguard:
		// Contradictory evidence is not a safe LAN suggestion.
	default:
		switch row.Kind {
		case "ether", "bridge", "vlan", "bond":
			switch {
			case defaultRoute || ndm.defaultGW:
				row.Role = "wan"
			case routesKnown && !blockLAN && link.master == 0 && (row.Kind == "bridge" || row.Name == lan.Interface):
				row.Role = "lan"
			}
		}
	}
}

func isVPNTunnelKind(kind string) bool {
	return kind == "wireguard" || kind == "tun" || kind == "tap" || kind == "tuntap"
}

// A bridge with a default-route member faces an uplink. protectedLinks applies
// the same rule, so automatic LAN discovery must not offer that bridge. The
// member name must match the kernel snapshot; a stale index is not evidence.
func uplinkBridgeMasters(links []net.Interface, topology interfaceTopology) map[int]bool {
	names := make(map[int]string, len(links))
	for i := range links {
		names[links[i].Index] = links[i].Name
	}
	var masters map[int]bool
	for index, isDefault := range topology.defaults {
		member := topology.links[index]
		if !isDefault || member.master <= 0 || names[index] != member.name {
			continue
		}
		if masters == nil {
			masters = make(map[int]bool)
		}
		masters[member.master] = true
	}
	return masters
}

// A bridge is a tunnel endpoint only when it has at least one port and all its
// ports are known tunnels. Ordinary mixed-access bridges remain eligible.
func tunnelOnlyBridges(links map[int]kernelInterface) map[int]bool {
	var bridges map[int]bool
	for _, member := range links {
		if member.master <= 0 || links[member.master].kind != "bridge" {
			continue
		}
		if onlyTunnels, seen := bridges[member.master]; !seen || onlyTunnels {
			if bridges == nil {
				bridges = make(map[int]bool)
			}
			bridges[member.master] = isVPNTunnelKind(member.kind)
		}
	}
	return bridges
}

func ipv4InterfacePrefix(ip *net.IPNet) netip.Prefix {
	if ip == nil {
		return netip.Prefix{}
	}
	bits, size := ip.Mask.Size()
	addr, _ := netip.AddrFromSlice(ip.IP)
	if addr = addr.Unmap(); size != 32 || !addr.Is4() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(addr, bits)
}

var unusableInterfaceRanges = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func usableInterfacePrefix(addr netip.Addr, bits int) netip.Prefix {
	if bits == 0 || !addr.Is4() || !addr.IsGlobalUnicast() {
		return netip.Prefix{}
	}
	prefix := netip.PrefixFrom(addr, bits).Masked()
	for _, excluded := range unusableInterfaceRanges {
		if prefix.Overlaps(excluded) {
			return netip.Prefix{}
		}
	}
	return prefix
}
