package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

func TestTopologyReadFailureQueuesSameIngressRollback(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.7.0/24", Mode: model.ModeSplit}}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)

	reads := 0
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		reads++
		switch reads {
		case 2:
			return netfilter.Topology{ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")}}, nil
		case 3:
			return netfilter.Topology{}, errors.New("rollback route dump interrupted")
		default:
			return netfilter.Topology{ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}, nil
		}
	}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	draft := d.Config()
	draft.DNS.BypassSources = []string{"192.168.7.53"}
	runner.applyErr, runner.applyErrAt = errors.New("reject draft firewall"), 2
	if err := d.Apply(ctx, draft); !errors.Is(err, runner.applyErr) {
		t.Fatalf("draft Apply returned %v", err)
	}
	if reads != 3 || d.rollbackPending == nil || d.planOn || d.planPending || !runner.missing || len(d.Config().DNS.BypassSources) != 0 {
		t.Fatal("failed rollback read did not retain the previous configuration with its hooks detached")
	}
	d.checkFirewallEvent(ctx)
	if runner.applyCalls != 2 {
		t.Fatal("firewall hook retried an unprepared draft")
	}
	d.watch(ctx)
	if d.rollbackPending != nil || !d.Status(ctx).Firewall || runner.applyCalls != 3 ||
		!strings.Contains(runner.restoreInput, "-d 192.0.2.0/24 -j RETURN") ||
		strings.Contains(runner.restoreInput, "198.18.0.0/24") {
		t.Fatal("watchdog did not install freshly observed protection for the previous configuration")
	}
}

func TestTopologyPreflightRetainsPendingPlan(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.planPending = true
	readErr := errors.New("route feed unavailable")
	d.readTopology = func(model.LAN) (netfilter.Topology, error) { return netfilter.Topology{}, readErr }
	if err := d.Apply(t.Context(), d.Config()); !errors.Is(err, readErr) {
		t.Fatalf("Apply returned %v, want route error", err)
	}
	if !d.planPending || !d.planOn || d.rollbackPending != nil || runner.applyCalls != 0 {
		t.Fatal("topology preflight disturbed the pending firewall plan")
	}
}

type topologyDetachRunner struct {
	*watchdogRunner
	denyDetach bool
	deletions  int
}

func (r *topologyDetachRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables" && len(args) > 3 && args[3] == "-D" {
		r.deletions++
		if r.denyDetach {
			return errors.New("xtables lock is busy")
		}
	}
	return r.watchdogRunner.Run(ctx, input, name, args...)
}

func TestTopologyFailureRetriesUnconfirmedDetach(t *testing.T) {
	ctx := t.Context()
	d, base := eventDaemon(t, time.Hour)
	base.missing = false
	runner := &topologyDetachRunner{watchdogRunner: base, denyDetach: true}
	d.opt.Firewall.Run = runner
	unavailable := true
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		if unavailable {
			return netfilter.Topology{}, errors.New("route feed unavailable")
		}
		return netfilter.Topology{}, nil
	}

	d.watch(ctx)
	if !d.planDetachPending || !d.planOn || !d.planPending || d.Status(ctx).Firewall || base.missing || runner.applyCalls != 0 {
		t.Fatal("failed detach hid residual jumps or exposed a stale plan as healthy")
	}
	runner.denyDetach = false
	d.checkFirewallEvent(ctx)
	if d.planDetachPending || d.planOn || !d.planPending || !base.missing || runner.applyCalls != 0 {
		t.Fatal("firewall hook did not finish detaching or reinstalled without fresh topology")
	}
	deletions := runner.deletions
	d.watch(ctx)
	if runner.deletions != deletions || runner.applyCalls != 0 {
		t.Fatal("watchdog mutated confirmed-detached rules without a topology snapshot")
	}
	unavailable = false
	d.watch(ctx)
	if !d.Status(ctx).Firewall || runner.applyCalls != 1 {
		t.Fatal("watchdog did not restore interception after fresh topology became available")
	}
}

func TestUnavailableTopologyDetachesResidualStartupJumps(t *testing.T) {
	holdMemoryLimit(t)
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, quietConfig(t)), runner)
	t.Cleanup(d.shutdown)
	d.readTopology = func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{}, errors.New("route feed unavailable")
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil || !runner.missing || runner.applyCalls != 0 || d.Status(t.Context()).Firewall {
		t.Fatalf("startup with unreadable topology did not detach residual rules and park interception: blocked=%t err=%v", blocked != nil, err)
	}
}

const budgetClientMAC = "02:00:00:00:00:01"

func oversizedIngressARP(t *testing.T) string {
	t.Helper()
	var arp strings.Builder
	arp.WriteString("IP address HW type Flags HW address Mask Device\n")
	for i := range 8300 {
		fmt.Fprintf(&arp, "198.18.%d.%d 0x1 0x2 %s * br0\n", i/256, i%256, budgetClientMAC)
	}
	path := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(path, []byte(arp.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestIngressBudgetKeepsManagementAvailableOnStartup(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.Clients = []model.Client{{MAC: budgetClientMAC, Mode: model.ModeOff}}
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	d.opt.ARPPath = oversizedIngressARP(t)
	d.readTopology = func(model.LAN) (netfilter.Topology, error) { return netfilter.Topology{}, nil }
	t.Cleanup(d.shutdown)

	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), func(ctx context.Context, cfg *model.Config) error {
		err := d.applyProtectedLocked(ctx, cfg, netfilter.Topology{})
		if !errors.Is(err, compile.ErrIngressRuleBudget) {
			t.Errorf("startup activation returned %v, want budget rejection", err)
		}
		return err
	})
	d.mu.Unlock()
	if err != nil || blocked == nil || !runner.missing || runner.applyCalls != 0 ||
		d.Status(t.Context()).Firewall || d.Config().LAN.Interface != "br0" {
		t.Fatalf("oversized plan did not detach residual rules and leave management available: blocked=%t err=%v", blocked != nil, err)
	}
}

func TestIngressBudgetWatchdogRepairsLastAcceptedPlan(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.cfg = quietConfig(t)
	d.cfg.LAN.Interface = "br0"
	d.cfg.LAN.AdditionalInterfaces = []string{"br1"}
	d.cfg.DNS.Listen = "0.0.0.0:0"
	d.cfg.Intercept.Mode = model.InterceptRedirect
	d.cfg.Clients = []model.Client{{MAC: budgetClientMAC, Mode: model.ModeOff}}
	d.cfg.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit}}
	d.opt.ARPPath = oversizedIngressARP(t)
	d.readTopology = func(model.LAN) (netfilter.Topology, error) { return netfilter.Topology{}, nil }
	d.plan.Interfaces = d.cfg.LAN.IngressInterfaces()
	accepted := d.plan.Render()

	d.watch(t.Context())
	if !d.neighborUpdatePending || runner.missing || runner.applyCalls != 1 || runner.restoreInput != accepted {
		t.Fatal("watchdog did not repair the last accepted firewall plan after rejecting the oversized neighbor snapshot")
	}

	// Apply with the same ingress must not accept the stale neighbor snapshot.
	draft := *d.cfg
	if err := d.Apply(t.Context(), &draft); !errors.Is(err, compile.ErrIngressRuleBudget) {
		t.Fatalf("same-ingress Apply returned %v, want budget rejection", err)
	}
	if runner.applyCalls != 1 || d.plan.Render() != accepted || !d.neighborUpdatePending {
		t.Fatal("rejected same-ingress Apply disturbed the last accepted firewall plan")
	}
}

func TestIngressBudgetRejectsApplyWithoutReplacingAcceptedPlan(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.readTopology = func(model.LAN) (netfilter.Topology, error) { return netfilter.Topology{}, nil }
	d.opt.ARPPath = oversizedIngressARP(t)
	draft := quietConfig(t)
	draft.LAN.Interface = "br0"
	draft.LAN.AdditionalInterfaces = []string{"br1"}
	draft.DNS.Listen = "0.0.0.0:0"
	draft.Intercept.Mode = model.InterceptRedirect
	draft.Clients = []model.Client{{MAC: budgetClientMAC, Mode: model.ModeOff}}
	draft.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit}}
	accepted, plan := d.cfg, d.plan.Render()

	if err := d.Apply(t.Context(), draft); !errors.Is(err, compile.ErrIngressRuleBudget) {
		t.Fatalf("Apply returned %v, want budget rejection", err)
	}
	if d.cfg != accepted || d.plan.Render() != plan || !d.planOn || runner.applyCalls != 0 {
		t.Fatal("rejected draft changed the accepted configuration or firewall plan")
	}
}
