package devices

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestParseARP(t *testing.T) {
	const arp = `IP address       HW type     Flags       HW address            Mask     Device
192.168.7.104    0x1         0x2         02:00:00:00:00:10     *        br0
192.168.7.254    0x1         0x0         00:00:00:00:00:00     *        br0
10.1.30.5        0x1         0x2         aa:bb:cc:dd:ee:01     *        br1
`
	got := ParseARP(strings.NewReader(arp), []string{"br0"}, false)
	if len(got.Unique) != 1 || got.Unique["02:00:00:00:00:10"].IP.String() != "192.168.7.104" {
		t.Errorf("ParseARP(br0) = %v", got)
	}
	if got := ParseARP(strings.NewReader(arp), nil, false); len(got.Unique)+len(got.Multiple) != 0 {
		t.Errorf("without selected interfaces want no entries, got %v", got)
	}
	if got := ParseARP(strings.NewReader(arp), []string{"*"}, false); len(got.Unique)+len(got.Multiple) != 0 {
		t.Errorf("interface matching must be exact, got %v", got)
	}
}

func TestIPv4OwnersMarksConflictsAcrossUniqueAndMultiple(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br0
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br1
192.0.2.30 0x1 0x2 02:00:00:00:00:04 * br0
`
	neighbors := ParseARP(strings.NewReader(arp), []string{"br0", "br1"}, true)
	owners := IPv4Owners(neighbors)
	if owner, ok := owners[netip.MustParseAddr("192.0.2.10")]; !ok || owner != "" {
		t.Fatalf("shared IPv4 owner = %q, %t", owner, ok)
	}
	if owner := owners[netip.MustParseAddr("192.0.2.20")]; owner != "02:00:00:00:00:03" {
		t.Fatalf("multi-ingress owner of one MAC = %q", owner)
	}
	if owner := owners[netip.MustParseAddr("192.0.2.30")]; owner != "02:00:00:00:00:04" {
		t.Fatalf("unique owner = %q", owner)
	}
}

func TestParseARPMultiLANKeepsAmbiguityWithOneEligibleInterface(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.11 0x1 0x2 02:00:00:00:00:01 * br0
`
	neighbors := ParseARP(strings.NewReader(arp), []string{"br0"}, true)
	if _, ok := neighbors.Unique["02:00:00:00:00:01"]; ok {
		t.Fatalf("one eligible interface hid a configured multi-LAN ambiguity: %+v", neighbors)
	}
	if got := neighbors.Multiple["02:00:00:00:00:01"]; len(got) != 2 ||
		got[0].IP.String() != "192.0.2.10" || got[1].IP.String() != "192.0.2.11" {
		t.Fatalf("filtered multi-LAN bindings = %+v", got)
	}
	single := ParseARP(strings.NewReader(arp), []string{"br0"}, false)
	if got := single.Unique["02:00:00:00:00:01"].IP.String(); got != "192.0.2.11" {
		t.Fatalf("single-LAN last row = %s", got)
	}
}

func TestParseARPMultipleIngress(t *testing.T) {
	const header = "IP address HW type Flags HW address Mask Device\n"
	rows := []string{
		"192.0.2.10   0x1 0x2 AA:BB:CC:DD:EE:01 * br0",
		"192.0.2.20   0x1 0x2 aa:bb:cc:dd:ee:02 * br1",
		"192.0.2.20   0x1 0x2 aa:bb:cc:dd:ee:02 * br0",
		"192.0.2.30   0x1 0x2 aa:bb:cc:dd:ee:03 * br0",
		"192.0.2.30   0x1 0x2 aa:bb:cc:dd:ee:03 * br1",
		"192.0.2.31   0x1 0x2 AA:BB:CC:DD:EE:03 * br1",
		"192.0.2.30   0x1 0x2 aa:bb:cc:dd:ee:03 * br0",
		"192.0.2.32   0x1 0x2 aa:bb:cc:dd:ee:03 * br1",
		"192.0.2.33   0x1 0x2 aa:bb:cc:dd:ee:03 * wan0",
		"192.0.2.11   0x1 0x2 aa:bb:cc:dd:ee:01 * br10",
		"192.0.2.40   0x1 0x2 aa:bb:cc:dd:ee:04 * wan0",
		"192.0.2.41   0x1 0x2 aa:bb:cc:dd:ee:05 * lo",
		"192.0.2.42   0x1 0x0 00:00:00:00:00:00 * br1",
		"192.0.2.43   0x1 0x2 not-a-mac          * br1",
		"2001:db8::1  0x1 0x2 aa:bb:cc:dd:ee:06 * br1",
		"192.0.2.50   0x1 0x2 aa:bb:cc:dd:ee:07 * br0",
		"192.0.2.51   0x1 0x2 aa:bb:cc:dd:ee:07 * br0",
		"192.0.2.60   0x1 0x2 aa:bb:cc:dd:ee:08 * br1",
	}
	parse := func(interfaces []string) Neighbors {
		return ParseARP(strings.NewReader(header+strings.Join(rows, "\n")), interfaces, true)
	}
	if got := ParseARP(strings.NewReader(header+strings.Join(rows, "\n")), []string{"br0"}, false); got.Unique["aa:bb:cc:dd:ee:07"].IP.String() != "192.0.2.51" || len(got.Multiple) != 0 {
		t.Errorf("single LAN should keep the last entry, got %+v", got)
	}
	want := Neighbors{
		Unique: map[string]ARPBinding{
			"aa:bb:cc:dd:ee:01": {IP: netip.MustParseAddr("192.0.2.10"), Interface: "br0"},
			"aa:bb:cc:dd:ee:02": {IP: netip.MustParseAddr("192.0.2.20"), Interface: "br0"},
			"aa:bb:cc:dd:ee:08": {IP: netip.MustParseAddr("192.0.2.60"), Interface: "br1"},
		},
		Multiple: map[string][]ARPBinding{
			"aa:bb:cc:dd:ee:02": {
				{IP: netip.MustParseAddr("192.0.2.20"), Interface: "br0"},
				{IP: netip.MustParseAddr("192.0.2.20"), Interface: "br1"},
			},
			"aa:bb:cc:dd:ee:03": {
				{IP: netip.MustParseAddr("192.0.2.30"), Interface: "br0"},
				{IP: netip.MustParseAddr("192.0.2.30"), Interface: "br1"},
				{IP: netip.MustParseAddr("192.0.2.31"), Interface: "br1"},
				{IP: netip.MustParseAddr("192.0.2.32"), Interface: "br1"},
			},
			"aa:bb:cc:dd:ee:07": {
				{IP: netip.MustParseAddr("192.0.2.50"), Interface: "br0"},
				{IP: netip.MustParseAddr("192.0.2.51"), Interface: "br0"},
			},
		},
	}
	interfaces := []string{"br0", "br1", "absent"}
	if got := parse(interfaces); !reflect.DeepEqual(got, want) {
		t.Errorf("ParseARP(%v) = %v, want %v", interfaces, got, want)
	}
	slices.Reverse(rows)
	if got := parse(interfaces); !reflect.DeepEqual(got, want) {
		t.Errorf("ParseARP(%v) with reversed rows = %v, want %v", interfaces, got, want)
	}
}
