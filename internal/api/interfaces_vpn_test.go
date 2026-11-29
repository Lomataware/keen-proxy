package api

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const ndmWireGuardInterfacesFixture = `Interface, name = Wireguard6
               id: Wireguard6
             type: Wireguard
      description: Home tunnel
          address: 172.16.6.1
`

// KeeneticOS 5.0 CLI Guide KN-3610 §3.173.128, with test-safe endpoint values.
const ndmWireGuardServerFixture = `               id: Wireguard6
            index: 6
   interface-name: Wireguard6
             type: Wireguard
          address: 172.16.6.1
             mask: 255.255.255.0
        wireguard:
                       server-owned:
                               peer:
              remote-endpoint-address: 203.0.113.77
`

func TestRouterInterfaceVPNServerEvidence(t *testing.T) {
	const interfaces = ndmWireGuardInterfacesFixture
	const report = ndmWireGuardServerFixture
	const secondaryAddress = "          address: 172.16.6.9\n"
	const second = `Interface, name = Wireguard7
               id: Wireguard7
             type: Wireguard
          address: 172.16.6.1
`
	otherSecondary := strings.Replace(second, "172.16.6.1", "172.16.6.9", 1)
	for _, tc := range []struct {
		name, inventory, report, want string
		otherIP                       string
		additional, wan, pointToPoint bool
	}{
		{name: "reported server", inventory: interfaces, report: report, want: "vpn-server"},
		{name: "headed server record", inventory: interfaces, report: "Interface, name = Wireguard6\n" + report, want: "vpn-server"},
		{name: "server already enrolled", inventory: interfaces, report: report, want: "vpn-server", additional: true},
		{name: "server without direct prefix", inventory: interfaces, report: report, want: "vpn-server", pointToPoint: true},
		{name: "unsupported firmware", inventory: interfaces, report: "Command not found: wireguard-server", want: "vpn-candidate"},
		{name: "complete-looking reply followed by an error", inventory: interfaces, report: report + "Configurator error[852002]: argument parse error.\n", want: "vpn-candidate"},
		{name: "no server-owned marker", inventory: interfaces, report: strings.Replace(report, "                       server-owned:\n", "", 1), want: "vpn-candidate"},
		{name: "unavailable firmware", want: "vpn-candidate"},
		{name: "not in the interface snapshot", report: report, want: "vpn-candidate"},
		{name: "wrong id", inventory: interfaces, report: strings.ReplaceAll(report, "Wireguard6", "Wireguard7"), want: "vpn-candidate"},
		{name: "wrong type", inventory: interfaces, report: strings.Replace(report, "type: Wireguard", "type: Ethernet", 1), want: "vpn-candidate"},
		{name: "nested address is not the interface address", inventory: interfaces, report: strings.Replace(report, "          address: 172.16.6.1\n", "", 1) + "                              address: 172.16.6.1\n", want: "vpn-candidate"},
		{name: "shared address in NDM", inventory: interfaces + second, report: report, want: "vpn-candidate"},
		{name: "reused NDM id", inventory: interfaces + strings.NewReplacer("Wireguard7", "Wireguard6", "172.16.6.1", "172.16.6.9").Replace(second), report: report, want: "vpn-candidate"},
		{name: "reused NDM id hidden by shared address", inventory: interfaces + otherSecondary + strings.ReplaceAll(otherSecondary, "Wireguard7", "Wireguard6"), report: report, want: "vpn-candidate"},
		{name: "shared address in kernel", inventory: interfaces, report: report, otherIP: "172.16.6.1/27", want: "vpn-candidate"},
		{name: "one NDM record points at two links", inventory: interfaces + secondaryAddress, report: report, otherIP: "172.16.6.9/27", want: "vpn-candidate"},
		{name: "shared secondary NDM address points at other link", inventory: interfaces + secondaryAddress + otherSecondary, report: report, otherIP: "172.16.6.9/27", want: "vpn-candidate"},
		{name: "shared secondary NDM address in reversed order", inventory: otherSecondary + interfaces + secondaryAddress, report: report, otherIP: "172.16.6.9/27", want: "vpn-candidate"},
		{name: "shared secondary NDM address absent from kernel", inventory: interfaces + secondaryAddress + otherSecondary, report: report, want: "vpn-server"},
		{name: "configured WAN takes precedence", inventory: interfaces, report: report, want: "wan", wan: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const name = "kernel-tunnel"
			links := []net.Interface{{Name: name, Index: 1, Flags: net.FlagUp}}
			topology := interfaceTopology{
				links:     map[int]kernelInterface{1: {name: name, kind: "wireguard"}},
				ipv4Addrs: map[int][]interfaceAddress{1: {{prefix: netip.MustParsePrefix("172.16.6.1/27"), usableSubnet: !tc.pointToPoint}}},
			}
			if tc.otherIP != "" {
				links = append(links, net.Interface{Name: "other", Index: 2})
				topology.links[2] = kernelInterface{name: "other", kind: "wireguard"}
				topology.ipv4Addrs[2] = []interfaceAddress{{prefix: netip.MustParsePrefix(tc.otherIP), usableSubnet: true}}
			}
			var lan model.LAN
			if tc.additional {
				lan.AdditionalInterfaces = []string{name}
			}
			if tc.wan {
				lan.WAN = name
			}
			ndm := ndmInterfaces([]byte(tc.inventory))
			markNDMWireGuardServer(ndm, []byte(tc.report))
			got := interfaceInventory(links, topology, ndm, lan, nil)
			wantPrefixes := []string{"172.16.6.0/27"}
			if tc.pointToPoint {
				wantPrefixes = nil
			}
			if got[0].Name != name || got[0].Role != tc.want || !reflect.DeepEqual(got[0].IPv4Subnets, wantPrefixes) {
				t.Fatalf("inventory = %+v, want %q with role %q and only the kernel prefixes %v", got, name, tc.want, wantPrefixes)
			}
			if len(got) > 1 && got[1].Role == "vpn-server" {
				t.Fatalf("unexpected server on second link: %+v", got)
			}
		})
	}
}

func TestNDMInterfacesCLIStatus(t *testing.T) {
	for _, mode := range []string{"ok", "exit", "stderr", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			if mode == "deadline" {
				deadline, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				ctx = deadline
			}
			var commands []string
			var sharedDeadline time.Time
			ndm := ndmInterfacesFromCLI(ctx, func(ctx context.Context, program string, args ...string) *exec.Cmd {
				if program != "/bin/ndmc" || len(args) != 2 || args[0] != "-c" {
					t.Fatalf("unexpected command: %q %v", program, args)
				}
				deadline, ok := ctx.Deadline()
				if !ok || (!sharedDeadline.IsZero() && !sharedDeadline.Equal(deadline)) {
					t.Fatal("NDM commands do not share one deadline")
				}
				sharedDeadline = deadline
				commands = append(commands, args[1])
				return exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNDMCommandFixture$", "--", "ndm-fixture", args[1], mode)
			})
			if !reflect.DeepEqual(commands, []string{ndmShowInterfaces, ndmShowWireGuardServer}) {
				t.Fatalf("commands = %v", commands)
			}
			found := ndm[netip.MustParseAddr("172.16.6.1")]
			if found.label != "Home tunnel" || found.vpnServer != (mode == "ok") {
				t.Fatalf("metadata after %s server command = %+v", mode, found)
			}
			if mode == "deadline" && ctx.Err() != context.DeadlineExceeded {
				t.Fatalf("server command did not use the request deadline: %v", ctx.Err())
			}
		})
	}
}

// Subprocess fixture for the command transport tests; never queries a router.
func TestNDMCommandFixture(t *testing.T) {
	if len(os.Args) != 6 || os.Args[2] != "--" || os.Args[3] != "ndm-fixture" {
		return
	}
	switch os.Args[4] {
	case ndmShowInterfaces:
		_, _ = io.WriteString(os.Stdout, ndmWireGuardInterfacesFixture)
	case ndmShowWireGuardServer:
		_, _ = io.WriteString(os.Stdout, ndmWireGuardServerFixture)
		switch os.Args[5] {
		case "exit":
			os.Exit(1)
		case "stderr":
			_, _ = io.WriteString(os.Stderr, "Configurator error[852002]: argument parse error.\n")
		case "deadline":
			time.Sleep(3 * time.Second)
		}
	default:
		os.Exit(1)
	}
	os.Exit(0)
}
