package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

func TestRuntimeIngressEligibilityTracksNumberedInterface(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		homeMAC  = "02:00:00:00:00:01"
		guestMAC = "02:00:00:00:00:02"
		arp      = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.0.0/16", Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}
	eligible := []string{"br0"}
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{Ingress: netfilter.IngressSelection{Interfaces: eligible}}, nil
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if got := d.plan.Interfaces; len(got) != 1 || got[0] != "br0" {
		t.Fatalf("startup ingress = %v, want [br0]", got)
	}
	if strings.Contains(runner.restoreInput, "-i br1 ") {
		t.Fatalf("unnumbered ingress received rules:\n%s", runner.restoreInput)
	}
	if _, ok := d.neighbors.Unique[guestMAC]; ok {
		t.Fatal("neighbor on an ineligible ingress entered the ARP snapshot")
	}
	if !strings.Contains(runner.restoreInput, "-i br0 -s 192.168.0.0/16") {
		t.Fatalf("numbered ingress lost its policy rules:\n%s", runner.restoreInput)
	}

	eligible = []string{"br0", "br1"}
	d.watch(ctx)
	if got := d.plan.Interfaces; len(got) != 2 || got[1] != "br1" {
		t.Fatalf("appeared ingress = %v, want [br0 br1]", got)
	}
	if !strings.Contains(runner.restoreInput, "-i br1 -s 192.168.0.0/16 -p tcp -j REDIRECT") {
		t.Fatalf("newly numbered ingress did not start intercepting:\n%s", runner.restoreInput)
	}
	if _, ok := d.neighbors.Unique[guestMAC]; !ok {
		t.Fatal("newly eligible ingress neighbor was not discovered")
	}
	if !d.Status(ctx).Firewall {
		t.Fatal("firewall is unhealthy after ingress gain")
	}

	eligible = []string{"br0"}
	d.watch(ctx)
	if got := d.plan.Interfaces; len(got) != 1 || got[0] != "br0" {
		t.Fatalf("removed ingress = %v, want [br0]", got)
	}
	if strings.Contains(runner.restoreInput, "-i br1 ") {
		t.Fatalf("removed ingress kept rules:\n%s", runner.restoreInput)
	}
	if !strings.Contains(runner.restoreInput, "-i br0 -s 192.168.0.0/16") {
		t.Fatalf("remaining ingress lost its rules:\n%s", runner.restoreInput)
	}
	if _, ok := d.neighbors.Unique[guestMAC]; ok {
		t.Fatal("neighbor on the removed ingress stayed in the ARP snapshot")
	}

	eligible = []string{}
	d.watch(ctx)
	if len(d.plan.Interfaces) != 0 {
		t.Fatalf("no eligible ingress must not fall back to the primary: %v", d.plan.Interfaces)
	}
	if strings.Contains(runner.restoreInput, "-i ") {
		t.Fatalf("no eligible ingress installed interface rules:\n%s", runner.restoreInput)
	}
	if !d.Status(ctx).Firewall {
		t.Fatal("firewall entry jumps must stay verifiable with no eligible ingress")
	}
}

func TestIngressChangeRefreshesDNSWithoutParticipatingSources(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	eligible := []string{"br0"}
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{Ingress: netfilter.IngressSelection{Interfaces: eligible}}, nil
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if d.plan.SourceCount() != 0 || strings.Contains(runner.restoreInput, "-i br1 ") {
		t.Fatalf("unexpected initial plan: %+v", d.plan)
	}
	eligible = []string{"br0", "br1"}
	d.watch(ctx)
	if d.plan.SourceCount() != 0 || len(d.plan.Interfaces) != 2 {
		t.Fatalf("DNS-only ingress update was not applied: %+v", d.plan)
	}
	if !strings.Contains(runner.restoreInput, "-A "+netfilter.ChainDNS+" -i br1 -p udp -m udp --dport 53 -j REDIRECT") {
		t.Fatalf("newly eligible ingress lost DNS interception:\n%s", runner.restoreInput)
	}
	if !strings.Contains(runner.restoreInput, "-A "+netfilter.ChainDNS+" -i br0 -p udp -m udp --dport 53 -j REDIRECT") {
		t.Fatalf("primary ingress lost DNS interception:\n%s", runner.restoreInput)
	}
}

func TestIneligibleIngressReasonIsLoggedOnce(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{Ingress: netfilter.IngressSelection{
			Interfaces: []string{"br0"},
			Skipped:    []netfilter.IngressSkip{{Interface: "br1", Reason: "no IPv4 address"}},
		}}, nil
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	if got := strings.Count(logs.String(), "br1: no IPv4 address"); got != 1 {
		t.Fatalf("skipped-ingress reason logged %d times:\n%s", got, logs.String())
	}
}

func TestStartupUsesOneTopologySnapshot(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		homeMAC  = "02:00:00:00:00:01"
		guestMAC = "02:00:00:00:00:02"
		arp      = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}
	reads := 0
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		reads++
		if reads > 1 {
			// A second snapshot would silently widen eligibility.
			return netfilter.Topology{Ingress: netfilter.IngressSelection{Interfaces: []string{"br0", "br1"}}}, nil
		}
		return netfilter.Topology{Ingress: netfilter.IngressSelection{Interfaces: []string{"br0"}}}, nil
	}
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t err=%v", blocked != nil, err)
	}
	if reads != 1 {
		t.Fatalf("startup read topology %d times, want 1", reads)
	}
	if got := d.plan.Interfaces; len(got) != 1 || got[0] != "br0" {
		t.Fatalf("startup plan widened to %v", got)
	}
	if _, ok := d.neighbors.Unique[guestMAC]; ok || d.neighbors.Unique[homeMAC].IP.String() != "192.168.77.10" {
		t.Fatalf("startup ARP snapshot disagrees with the activation snapshot: %+v", d.neighbors)
	}
}

func TestStartupTopologyErrorDoesNotUseConfiguredARP(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	const arp = `IP address HW type Flags HW address Mask Device
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{}, errors.New("route snapshot unavailable")
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil {
		t.Fatalf("startup: blocked=%t err=%v", blocked != nil, err)
	}
	if len(d.neighbors.Unique) != 0 {
		t.Fatalf("untrusted startup read fell back to configured ARP: %+v", d.neighbors)
	}
}

func TestTopologyChangeBuildsOnePlanWithARPAndProtection(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		guestMAC = "02:00:00:00:00:02"
		arp      = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.0.0/16", Mode: model.ModeSplit}}
	cfg.Clients = []model.Client{{MAC: guestMAC, Mode: model.ModeOff}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}
	eligible, protected := []string{"br0"}, []netip.Prefix(nil)
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{
			ProtectedPrefixes: protected,
			Ingress:           netfilter.IngressSelection{Interfaces: eligible},
		}, nil
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if len(d.plan.ExcludedIngress) != 0 || len(d.plan.ProtectedPrefixes) != 0 {
		t.Fatalf("initial plan unexpectedly had br1 state: %+v", d.plan)
	}
	eligible = []string{"br0", "br1"}
	protected = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	applies := runner.applyCalls
	d.checkFirewallEvent(ctx)
	if runner.applyCalls != applies+1 {
		t.Fatalf("topology update installed %d plans, want 1", runner.applyCalls-applies)
	}
	guest := netfilter.IngressSource{IP: netip.MustParseAddr("192.168.78.10"), Interface: "br1"}
	if len(d.plan.Interfaces) != 2 || !slices.Contains(d.plan.ProtectedPrefixes, protected[0]) ||
		!slices.Contains(d.plan.ExcludedIngress, guest) {
		t.Fatalf("event path installed a partial plan: %+v", d.plan)
	}
	if !strings.Contains(runner.restoreInput, "-i br1 -s 192.168.78.10/32 -j RETURN") ||
		!strings.Contains(runner.restoreInput, "-d 203.0.113.0/24 -j RETURN") {
		t.Fatalf("installed plan lacks ARP or protected state:\n%s", runner.restoreInput)
	}
}

func TestTopologyUpdateFailureDetachesStaleInterception(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	eligible := []string{"br0"}
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{Ingress: netfilter.IngressSelection{Interfaces: eligible}}, nil
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if !d.planOn {
		t.Fatal("initial plan is not active")
	}
	eligible = []string{"br0", "br1"}
	runner.applyErr = errors.New("reject unsafe topology update")
	runner.applyErrAt = runner.applyCalls + 1
	d.checkFirewallEvent(ctx)
	if d.planOn || !d.planPending || d.planDetachPending {
		t.Fatalf("failed topology update was not confirmed detached: planOn=%t pending=%t detachPending=%t", d.planOn, d.planPending, d.planDetachPending)
	}
}

func TestTopologyRevertWaitsForDependentRepublish(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		guestMAC = "02:00:00:00:00:02"
		arp      = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.0.0/16", Mode: model.ModeSplit}}
	cfg.Clients = []model.Client{{MAC: guestMAC, Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}
	eligible := []string{"br0"}
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{Ingress: netfilter.IngressSelection{Interfaces: eligible}}, nil
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(d.opt.RuleSetDir, "clients-split.json.tmp")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	eligible = []string{"br0", "br1"}
	d.checkFirewallEvent(ctx)
	if !d.dependenciesPending || d.planOn || !d.planPending {
		t.Fatalf("failed publish did not stay detached: dirty=%t planOn=%t pending=%t", d.dependenciesPending, d.planOn, d.planPending)
	}
	// Simulate a partially updated dependency file from the failed publish.
	split := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	if err := os.WriteFile(split, []byte(`{"stale":true}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// The snapshot reverts, but dirty dependencies must block reactivation.
	eligible = []string{"br0"}
	applies := runner.applyCalls
	d.checkFirewallEvent(ctx)
	if d.planOn || !d.dependenciesPending || runner.applyCalls != applies {
		t.Fatalf("reverted snapshot restored jumps with dirty dependencies: planOn=%t dirty=%t applies=%d", d.planOn, d.dependenciesPending, runner.applyCalls-applies)
	}
	d.checkFirewall(ctx, "watchdog")
	if runner.applyCalls != applies {
		t.Fatalf("firewall repair bypassed dirty dependencies: applies=%d", runner.applyCalls-applies)
	}

	// A successful dependent republish is required before install.
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	d.checkFirewallEvent(ctx)
	if d.dependenciesPending || !d.planOn || runner.applyCalls != applies+1 {
		t.Fatalf("successful republish did not restore interception: dirty=%t planOn=%t applies=%d", d.dependenciesPending, d.planOn, runner.applyCalls-applies)
	}
	raw, err := os.ReadFile(split)
	if err != nil || strings.Contains(string(raw), "stale") {
		t.Fatalf("partially updated rule-set was not republished: %q, %v", raw, err)
	}
}

func TestNeighborPublishFailureStaysDetachedUntilRepublish(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		clientMAC = "02:00:00:00:00:01"
		clientIP  = "192.168.77.10"
		arp       = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Clients = []model.Client{{MAC: clientMAC, Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	if err := os.WriteFile(d.opt.ARPPath, []byte("IP address HW type Flags HW address Mask Device\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if !d.planOn {
		t.Fatal("initial plan is not active")
	}
	applies := runner.applyCalls

	blocked := filepath.Join(d.opt.RuleSetDir, "clients-split.json.tmp")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	if _, ok := d.neighbors.Unique[clientMAC]; ok {
		t.Fatal("failed publication kept the unapplied neighbor snapshot")
	}
	if !d.dependenciesPending || d.planOn || !d.planPending || !runner.missing {
		t.Fatalf("partial publication did not stay detached: dirty=%t planOn=%t pending=%t detached=%t",
			d.dependenciesPending, d.planOn, d.planPending, runner.missing)
	}
	if d.Status(ctx).Firewall {
		t.Fatal("firewall reported healthy while rule-sets are partially published")
	}
	if runner.applyCalls != applies {
		t.Fatalf("partial publication installed firewall rules: applies=%d", runner.applyCalls-applies)
	}
	d.checkFirewall(ctx, "watchdog")
	if runner.applyCalls != applies {
		t.Fatalf("firewall repair bypassed dirty dependencies: applies=%d", runner.applyCalls-applies)
	}

	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	if d.dependenciesPending || !d.planOn || d.planPending {
		t.Fatalf("republish did not restore interception: dirty=%t planOn=%t pending=%t",
			d.dependenciesPending, d.planOn, d.planPending)
	}
	if runner.applyCalls != applies+1 {
		t.Fatalf("republish installed %d plans, want 1", runner.applyCalls-applies)
	}
	if _, ok := d.neighbors.Unique[clientMAC]; !ok {
		t.Fatal("republish did not adopt the new neighbor snapshot")
	}
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
	if err != nil || !bytes.Contains(raw, []byte(clientIP+"/32")) {
		t.Fatalf("partially published rule-set was not rewritten: %q, %v", raw, err)
	}
}

func TestApplyRejectsAmbiguousTopologyWithoutReplacingPlan(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.0.0/16", Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{Ingress: netfilter.IngressSelection{Interfaces: []string{"br0", "br1"}}}, nil
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	accepted, plan := d.cfg, d.plan.Render()

	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{}, context.DeadlineExceeded
	}
	draft := d.Config()
	draft.DNS.BypassSources = []string{"192.168.77.53"}
	if err := d.Apply(ctx, draft); err == nil || !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
		t.Fatalf("ambiguous topology was accepted: %v", err)
	}
	if d.cfg != accepted || d.plan.Render() != plan || !d.planOn {
		t.Fatal("rejected topology changed the working configuration or plan")
	}
}

func TestReadNeighborsUsesOnlyEligibleIngress(t *testing.T) {
	arp := filepath.Join(t.TempDir(), "arp")
	const rows = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	if err := os.WriteFile(arp, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	d := newMemoryDaemon(t, "", nil)
	d.opt.ARPPath = arp
	got := d.readNeighbors([]string{"br0"}, true)
	if _, ok := got.Unique["02:00:00:00:00:02"]; ok || got.Unique["02:00:00:00:00:01"].IP.String() != "192.168.77.10" {
		t.Fatalf("snapshot includes an ineligible ingress: %+v", got)
	}
}
