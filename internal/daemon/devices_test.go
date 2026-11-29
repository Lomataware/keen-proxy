package daemon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestDevicesMarksMultiLANBindingAmbiguity(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br0
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br1
192.0.2.30 0x1 0x2 02:00:00:00:00:04 * br0
198.51.100.30 0x1 0x2 02:00:00:00:00:04 * br1
`
	d := newMemoryDaemon(t, "", nil)
	cfg := &model.Config{
		LAN:     model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Clients: []model.Client{{Name: "Roaming laptop", MAC: "02:00:00:00:00:04", Mode: model.ModeFull, Target: "direct"}},
	}
	cfg.Defaults()
	d.cfg = cfg
	d.neighbors = devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)

	got := map[string]Device{}
	for _, device := range d.Devices() {
		got[device.MAC] = device
	}
	if count := d.Status(t.Context()).OnlineDevices; count != 4 {
		t.Fatalf("online device count = %d, want 4 distinct MACs", count)
	}
	if !got["02:00:00:00:00:01"].AddressConflict || !got["02:00:00:00:00:02"].AddressConflict {
		t.Fatalf("colliding MACs are not marked: %+v", got)
	}
	if got["02:00:00:00:00:03"].AddressConflict || got["02:00:00:00:00:03"].BindingUnresolved {
		t.Fatalf("one MAC on two ingress interfaces is not ambiguous: %+v", got["02:00:00:00:00:03"])
	}
	roaming, ok := got["02:00:00:00:00:04"]
	if !ok {
		t.Fatalf("MAC with several learned IPv4 addresses is missing: %+v", got)
	}
	if !roaming.BindingUnresolved || roaming.AddressConflict || roaming.IP != "" {
		t.Fatalf("several bindings must stay unresolved without a chosen address: %+v", roaming)
	}
	if roaming.Client != "Roaming laptop" || roaming.Mode != model.ModeFull {
		t.Fatalf("configured identity lost on unresolved MAC: %+v", roaming)
	}
	raw, err := json.Marshal(roaming)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"binding_unresolved":true`) || !strings.Contains(string(raw), `"ip":""`) {
		t.Fatalf("API device does not expose an unresolved binding without an address: %s", raw)
	}

	// The same snapshot in single-LAN mode must not report a conflict or an
	// unresolved MAC binding.
	single := cfg.Clone()
	single.LAN.AdditionalInterfaces = nil
	d.cfg = single
	if count := d.Status(t.Context()).OnlineDevices; count != 3 {
		t.Fatalf("single-LAN online device count = %d, want 3 resolved MACs", count)
	}
	singleDevices := map[string]Device{}
	for _, device := range d.Devices() {
		if device.AddressConflict || device.BindingUnresolved {
			t.Fatalf("single-LAN device reported an ambiguous binding: %+v", device)
		}
		singleDevices[device.MAC] = device
	}
	if _, ok := singleDevices["02:00:00:00:00:04"]; ok {
		t.Fatalf("multiple bindings leaked into single-LAN devices: %+v", singleDevices)
	}
}
