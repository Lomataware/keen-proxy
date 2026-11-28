package daemon

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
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
	d.readProtectedPrefixes = func(model.LAN) ([]netip.Prefix, error) {
		reads++
		switch reads {
		case 2:
			return []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")}, nil
		case 3:
			return nil, errors.New("rollback route dump interrupted")
		default:
			return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil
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
	d.readProtectedPrefixes = func(model.LAN) ([]netip.Prefix, error) { return nil, readErr }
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
	d.readProtectedPrefixes = func(model.LAN) ([]netip.Prefix, error) {
		if unavailable {
			return nil, errors.New("route feed unavailable")
		}
		return nil, nil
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
	d.readProtectedPrefixes = func(model.LAN) ([]netip.Prefix, error) { return nil, errors.New("route feed unavailable") }
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil || !runner.missing || runner.applyCalls != 0 || d.Status(t.Context()).Firewall {
		t.Fatalf("startup with unreadable topology did not detach residual rules and park interception: blocked=%t err=%v", blocked != nil, err)
	}
}
