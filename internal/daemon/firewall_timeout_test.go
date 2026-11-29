package daemon

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// deadlineRunner records the deadline of every firewall command context and
// reports owned entry jumps as already absent so Detach terminates.
type deadlineRunner struct {
	deadlines []time.Time
}

func (r *deadlineRunner) Run(ctx context.Context, _ string, _ string, args ...string) error {
	if deadline, ok := ctx.Deadline(); ok {
		r.deadlines = append(r.deadlines, deadline)
	}
	if len(args) > 3 && args[3] == "-D" {
		return &exec.ExitError{Stderr: []byte("iptables: Bad rule (does a matching rule exist in that chain?).")}
	}
	return nil
}

func budgetDaemon(t *testing.T) (*Daemon, *deadlineRunner) {
	t.Helper()
	runner := &deadlineRunner{}
	d := New(Options{Firewall: &netfilter.Firewall{Run: runner, IPTables: "iptables", Restore: "iptables-restore"}})
	d.plan = netfilter.Plan{Mode: model.InterceptTProxy}
	d.planOn = true
	return d, runner
}

func assertDeadlineWithin(t *testing.T, deadlines []time.Time, started time.Time, min, max time.Duration) {
	t.Helper()
	if len(deadlines) == 0 {
		t.Fatal("no firewall commands ran")
	}
	for _, deadline := range deadlines {
		remaining := deadline.Sub(started)
		if remaining < min || remaining > max {
			t.Fatalf("firewall command deadline %v outside [%v, %v]", remaining, min, max)
		}
	}
}

// TestRemoveFirewallUsesShutdownBudget keeps the previous 10s full Remove
// budget so shutdown cannot strand redirects into a dead DNS listener or engine.
func TestRemoveFirewallUsesShutdownBudget(t *testing.T) {
	d, runner := budgetDaemon(t)
	started := time.Now()
	if err := d.removeFirewall(); err != nil {
		t.Fatalf("removeFirewall: %v", err)
	}
	assertDeadlineWithin(t, runner.deadlines, started, 9*time.Second, 11*time.Second)
	if d.planOn || d.planPending || d.planDetachPending {
		t.Fatal("removeFirewall left plan flags set")
	}
}

// TestDetachFirewallKeepsWatchdogBudget pins the short watchdog/apply budget so
// a stuck detach cannot stall a live reconciliation.
func TestDetachFirewallKeepsWatchdogBudget(t *testing.T) {
	d, runner := budgetDaemon(t)
	started := time.Now()
	if err := d.detachFirewallLocked(context.Background(), firewallDetachTimeout); err != nil {
		t.Fatalf("detachFirewallLocked: %v", err)
	}
	assertDeadlineWithin(t, runner.deadlines, started, 500*time.Millisecond, 2*time.Second)
}

// TestStartupDetachPrecedesManagementOnly proves the startup path itself uses
// the long budget before publishing management-only state.
func TestStartupDetachPrecedesManagementOnly(t *testing.T) {
	holdMemoryLimit(t)
	d, runner := func() (*Daemon, *deadlineRunner) {
		runner := &deadlineRunner{}
		cfg := quietConfig(t)
		d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
		d.readTopology = func(model.LAN) (netfilter.Topology, error) {
			return netfilter.Topology{}, errors.New("route snapshot unavailable")
		}
		return d, runner
	}()
	t.Cleanup(d.shutdown)
	started := time.Now()
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil {
		t.Fatalf("startup: blocked=%t err=%v", blocked != nil, err)
	}
	assertDeadlineWithin(t, runner.deadlines, started, 9*time.Second, 11*time.Second)
}
