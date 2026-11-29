package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// watchdogRunner models a disappearing TCP jump at the command boundary.
type watchdogRunner struct {
	missing, sticky bool
	dropAfterInsert bool
	dropNextCheck   bool
	applyCalls      int
	restoreInput    string
	onRestore       func(context.Context)
	applyErr        error
	applyErrAt      int
	applyDelay      time.Duration
}

func (r *watchdogRunner) Run(ctx context.Context, input string, name string, args ...string) error {
	if name == "iptables-restore" {
		r.applyCalls++
		r.restoreInput = input
		if r.onRestore != nil {
			r.onRestore(ctx)
		}
		time.Sleep(r.applyDelay)
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.applyErrAt == 0 || r.applyCalls == r.applyErrAt {
			return r.applyErr
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if args[3] == "-D" {
		if args[len(args)-1] == netfilter.ChainTCP && !r.missing {
			r.missing = true
			return nil
		}
		return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
	}
	if args[len(args)-1] != netfilter.ChainTCP {
		return nil
	}
	switch args[3] {
	case "-C":
		if r.dropNextCheck {
			r.missing = true
			r.dropNextCheck = false
		}
		if r.missing {
			return errors.New("synthetic check failure")
		}
	case "-I":
		r.missing = r.sticky
		r.dropNextCheck = r.dropAfterInsert
		r.dropAfterInsert = false
	}
	return nil
}

func TestWatchdogVerifiesAndRecordsRecovery(t *testing.T) {
	for _, tc := range []struct {
		name            string
		missing, sticky bool
		applyErr        error
		wantCount       int
		wantOutcome     string
	}{
		{name: "healthy"},
		{name: "restored", missing: true, wantCount: 1, wantOutcome: "restored"},
		{name: "verification failed", missing: true, sticky: true, wantOutcome: "verify_failed"},
		{name: "apply failed", missing: true, applyErr: errors.New("synthetic apply failure"), wantOutcome: "apply_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arp := filepath.Join(t.TempDir(), "arp")
			if err := os.WriteFile(arp, []byte("IP address HW type Flags HW address Mask Device\n"), 0600); err != nil {
				t.Fatal(err)
			}
			runner := &watchdogRunner{missing: tc.missing, sticky: tc.sticky, applyErr: tc.applyErr}
			var logs bytes.Buffer
			d := New(Options{Log: slog.New(slog.NewTextHandler(&logs, nil)), ARPPath: arp, Firewall: &netfilter.Firewall{Run: runner, IPTables: "iptables", Restore: "iptables-restore"}})
			d.cfg = &model.Config{}
			d.cfg.Defaults()
			d.plan = netfilter.Plan{Mode: model.InterceptTProxy}
			d.planOn = true
			d.watch(context.Background())
			if d.restored != tc.wantCount {
				t.Fatalf("restorations = %d, want %d", d.restored, tc.wantCount)
			}
			if tc.sticky && runner.applyCalls != 2 {
				t.Fatalf("persistent verification failure should attempt exactly two repairs, got %d", runner.applyCalls)
			}
			if tc.wantOutcome == "apply_failed" || tc.wantOutcome == "verify_failed" {
				if !strings.Contains(logs.String(), "rule restoration failed") || !strings.Contains(logs.String(), "trigger=watchdog") {
					t.Fatalf("missing system error: %s", logs.String())
				}
			} else if logs.Len() != 0 {
				t.Fatalf("routine repair duplicated into system log: %s", logs.String())
			}
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			if tc.wantOutcome == "" {
				if len(entries) != 0 {
					t.Fatalf("healthy firewall produced audit entries: %+v", entries)
				}
				return
			}
			if len(entries) != 1 {
				t.Fatalf("audit entries = %+v", entries)
			}
			raw, err := json.Marshal(entries[0])
			if err != nil {
				t.Fatal(err)
			}
			var event struct {
				Firewall *struct {
					Outcome    string
					Trigger    string
					DurationMS *int64 `json:"duration_ms"`
					Before     *struct {
						Table, Chain, Target, Error string
						ExitCode                    int `json:"exit_code"`
					}
					After      *struct{ Target string }
					ApplyError string `json:"apply_error"`
				}
			}
			if err := json.Unmarshal(raw, &event); err != nil {
				t.Fatal(err)
			}
			if event.Firewall == nil {
				t.Fatalf("missing firewall evidence: %s", raw)
			}
			f := event.Firewall
			if f.Trigger != "watchdog" || f.DurationMS == nil || *f.DurationMS < 0 {
				t.Fatalf("recovery source or duration missing: %s", raw)
			}
			if f.Outcome != tc.wantOutcome || f.Before == nil {
				t.Fatalf("unexpected evidence: %s", raw)
			}
			b := f.Before
			if b.Table != "nat" || b.Chain != "PREROUTING" || b.Target != "KEENPROXY_TCP" || b.ExitCode != -1 || !strings.Contains(b.Error, "synthetic check failure") {
				t.Fatalf("check failure context lost: %s", raw)
			}
			if (f.After != nil) != tc.sticky || (f.ApplyError != "") != (tc.applyErr != nil) {
				t.Fatalf("incorrect recovery evidence: %s", raw)
			}
			if !strings.Contains(entries[0].Details, "KEENPROXY_TCP") || !strings.Contains(entries[0].Details, "synthetic check failure") {
				t.Fatalf("missing readable details: %+v", entries[0])
			}
			if tc.applyErr != nil && !strings.Contains(entries[0].Details, tc.applyErr.Error()) {
				t.Fatalf("Apply failure missing from readable audit details: %+v", entries[0])
			}
			if tc.wantCount == 1 && entries[0].Action != "Interception rules restored" {
				t.Fatalf("unexpected success action: %+v", entries[0])
			}
			if tc.wantCount == 0 && entries[0].Action != "Interception rules not restored" {
				t.Fatalf("unexpected failure action: %+v", entries[0])
			}
		})
	}
}

type interruptedFirewallRunner struct {
	cancel                    context.CancelFunc
	cancelAt, calls, restores int
}

func (r *interruptedFirewallRunner) Run(ctx context.Context, _ string, name string, _ ...string) error {
	r.calls++
	if name == "iptables-restore" {
		r.restores++
	}
	if r.calls == r.cancelAt {
		r.cancel()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if r.calls == 1 {
		return errors.New("synthetic missing jump")
	}
	return nil
}

func TestFirewallRecoveryIgnoresShutdown(t *testing.T) {
	for _, trigger := range []string{"watchdog", "netfilter_hook"} {
		for _, phase := range []string{"before check", "during check", "during apply", "during verification"} {
			t.Run(trigger+"/"+phase, func(t *testing.T) {
				d, _ := eventDaemon(t, time.Hour)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				runner := &interruptedFirewallRunner{cancel: cancel}
				wantRestores := 0
				switch phase {
				case "before check":
					cancel()
				case "during check":
					runner.cancelAt = 1
				case "during apply":
					runner.cancelAt, wantRestores = 2, 1
				case "during verification":
					runner.cancelAt, wantRestores = 3+len(d.plan.Jumps()), 1
				}
				d.opt.Firewall.Run = runner
				var logs bytes.Buffer
				d.log = slog.New(slog.NewTextHandler(&logs, nil))
				if trigger == "watchdog" {
					d.watch(ctx)
				} else {
					d.checkFirewallEvent(ctx)
				}
				entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
				if d.restored != 0 || len(entries) != 0 || logs.Len() != 0 {
					t.Fatalf("shutdown recorded recovery: count=%d entries=%+v logs=%s", d.restored, entries, logs.String())
				}
				if runner.restores != wantRestores || (phase == "before check" && runner.calls != 0) {
					t.Fatalf("commands after shutdown: calls=%d restores=%d, want restores=%d", runner.calls, runner.restores, wantRestores)
				}
			})
		}
	}
}

func TestWatchdogLeavesStoppedInterceptionAlone(t *testing.T) {
	for _, changedNeighbors := range []bool{false, true} {
		t.Run(fmt.Sprint(changedNeighbors), func(t *testing.T) {
			d, runner := eventDaemon(t, time.Hour)
			d.opt.RuleSetDir = t.TempDir()
			d.planOn = false
			if changedNeighbors {
				d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{"00:11:22:33:44:55": {IP: netip.MustParseAddr("192.0.2.10")}}}
			}
			d.watch(context.Background())
			if d.restored != 0 || !runner.missing || len(d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries) != 0 {
				t.Fatal("watchdog modified intentionally stopped interception")
			}
		})
	}
}

func TestWatchdogRecoversAfterFailedApplyAndRollback(t *testing.T) {
	for _, trigger := range []string{"watchdog", "netfilter_hook"} {
		t.Run(trigger, func(t *testing.T) {
			ctx := context.Background()
			d, runner := eventDaemon(t, time.Hour)
			d.opt.RuleSetDir = t.TempDir()
			d.opt.ConfigPath = filepath.Join(t.TempDir(), "config.yaml")
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			cfg := &model.Config{}
			cfg.Defaults()
			cfg.DNS.Listen = "127.0.0.1:0"
			cfg.DNS.BypassSources = []string{"192.0.2.53"}
			if trigger == "netfilter_hook" {
				cfg.Groups = []model.Group{{Name: "Country route", Target: model.TargetDirect, Countries: []string{"RU"}}}
			}
			cfg.Intercept.TCPPort = uint16(listener.Addr().(*net.TCPAddr).Port)
			listener.Close()

			d.planOn = false
			if err := d.Apply(ctx, cfg); err != nil {
				t.Fatalf("initial apply: %v", err)
			}
			stopped := false
			t.Cleanup(func() {
				if !stopped {
					d.shutdown()
				}
			})

			listening := d.dns
			next := d.Config()
			// Match the panel's normalization of omitted groups or entries.
			if len(next.Groups) == 0 {
				next.Groups = []model.Group{}
			} else {
				next.Groups[0].Entries = []string{}
			}
			next.LAN.Interface = "lan-test"
			next.DNS.BypassSources = []string{"192.0.2.54"}
			runner.applyErr = &exec.ExitError{Stderr: []byte("iptables-restore: line 4 failed\n")}
			if err := d.Apply(ctx, next); !errors.Is(err, runner.applyErr) {
				t.Fatalf("failed apply returned %v", err)
			}
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			latest := entries[0]
			diag := latest.FirewallApply
			if diag == nil || diag.Restore == nil || diag.RollbackRestore == nil ||
				diag.Restore.Line != 4 || diag.Restore.Table != "nat" || diag.Restore.Chain != netfilter.ChainDNS ||
				diag.RollbackRestore.Line != 4 {
				t.Fatalf("apply and rollback diagnostics were not retained: %+v", latest)
			}
			if runner.applyCalls != 3 || d.planOn || d.Config().LAN.Interface != cfg.LAN.Interface {
				t.Fatalf("expected failed rollback to leave the previous plan pending: calls=%d on=%v", runner.applyCalls, d.planOn)
			}
			if d.dns != listening {
				t.Fatal("changing DNS interception exceptions restarted the DNS listener")
			}
			runner.applyErr = nil
			if trigger == "watchdog" {
				// Neighbor discovery must continue even while the previous plan is pending.
				d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{"00:11:22:33:44:55": {IP: netip.MustParseAddr("192.0.2.10")}}}
				d.watch(ctx)
				if len(d.neighbors.Unique) != 0 {
					t.Fatal("watchdog left stale neighbors")
				}
			} else {
				// Residual jumps do not prove the pending rules were installed.
				runner.missing = false
				d.checkFirewallEvent(ctx)
			}
			if !d.Status(ctx).Firewall || d.restored != 1 || runner.applyCalls != 4 {
				t.Fatalf("previous plan did not recover: on=%v restorations=%d applies=%d", d.planOn, d.restored, runner.applyCalls)
			}
			if !strings.Contains(runner.restoreInput, "-s 192.0.2.53/32") || strings.Contains(runner.restoreInput, "-s 192.0.2.54/32") {
				t.Fatalf("recovered firewall did not use previous DNS bypass sources:\n%s", runner.restoreInput)
			}
			d.shutdown()
			stopped = true
			if !runner.missing {
				t.Fatal("shutdown left the recovered interception rules installed")
			}
		})
	}
}

func TestCanceledApplyRestoresPreviousFirewall(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, path, runner)
	d.runCtx = t.Context()
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(d.runCtx, d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
	}
	oldPlan := runner.restoreInput

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner.onRestore = func(ctx context.Context) {
		switch runner.applyCalls {
		case 2:
			if runner.restoreInput == oldPlan {
				t.Error("draft did not change the firewall plan")
			}
			cancel()
		case 3:
			if _, ok := ctx.Deadline(); !ok {
				t.Error("firewall rollback has no deadline")
			}
		}
	}
	next := d.Config()
	next.LAN.Interface = "lan-test"
	if err := d.Apply(ctx, next); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled apply returned %v", err)
	}
	if runner.applyCalls != 3 || runner.restoreInput != oldPlan || d.planPending || !d.Status(d.runCtx).Firewall {
		t.Fatalf("previous firewall not restored before Apply returned: applies=%d pending=%t missing=%t", runner.applyCalls, d.planPending, runner.missing)
	}
	if got := d.Config().LAN.Interface; got != cfg.LAN.Interface {
		t.Fatalf("active LAN = %q, want %q", got, cfg.LAN.Interface)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, saved) {
		t.Fatalf("canceled apply changed saved configuration: %v", err)
	}
}

func TestApplyRefreshesNeighborsOnIngressChange(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		mac     = "02:00:00:00:00:01"
		oldIP   = "192.0.2.10"
		staleIP = "192.0.2.11"
		newIP   = "198.51.100.20"
		movedIP = "198.51.100.21"
		oldLAN  = "lan-old"
		newLAN  = "lan-new"
	)
	cfg := quietConfig(t)
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.LAN.AdditionalInterfaces = []string{oldLAN}
	cfg.Clients = []model.Client{{MAC: mac, Mode: model.ModeSplit}}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	writeARP := func(old, next string) {
		t.Helper()
		arp := fmt.Sprintf("IP address HW type Flags HW address Mask Device\n%s 0x1 0x2 %s * %s\n%s 0x1 0x2 %s * %s\n",
			old, mac, oldLAN, next, mac, newLAN)
		if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(phase, want string) {
		t.Helper()
		binding := d.neighbors.Unique[mac]
		if got := binding.IP.String(); got != want || len(d.neighbors.Unique) != 1 {
			t.Fatalf("%s: neighbors = %+v, want %s at %s", phase, d.neighbors, mac, want)
		}
		rules, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, ip := range []string{oldIP, staleIP, newIP, movedIP} {
			inRules := bytes.Contains(rules, []byte(ip+"/32"))
			inFirewall := strings.Contains(runner.restoreInput, "-s "+ip+"/32")
			if inRules != (ip == want) || inFirewall != (ip == want) {
				t.Fatalf("%s: ip %s: in rules=%t, in firewall=%t, want %t", phase, ip, inRules, inFirewall, ip == want)
			}
			for _, iface := range []string{cfg.LAN.Interface, oldLAN, newLAN} {
				match := " -i " + iface + " -s " + ip + "/32 "
				if strings.Contains(runner.restoreInput, match) != (ip == want && iface == binding.Interface) {
					t.Fatalf("%s: unexpected scope for %s on %s:\n%s", phase, ip, iface, runner.restoreInput)
				}
			}
		}
	}
	writeARP(oldIP, newIP)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
	}
	check("startup", oldIP)

	writeARP(staleIP, newIP) // A rollback rescan would pick staleIP instead of the prior snapshot.
	next := d.Config()
	next.LAN.AdditionalInterfaces = []string{newLAN}
	runner.applyErr = errors.New("reject draft firewall plan")
	runner.applyErrAt = 2
	runner.onRestore = func(context.Context) {
		if runner.applyCalls == 2 {
			check("draft before failure", newIP)
		}
	}
	if err := d.Apply(ctx, next); !errors.Is(err, runner.applyErr) {
		t.Fatalf("failed apply returned %v", err)
	}
	if lan := d.Config().LAN; runner.applyCalls != 3 || len(lan.AdditionalInterfaces) != 1 || lan.AdditionalInterfaces[0] != oldLAN {
		t.Fatalf("old ingress was not rolled back: restore attempts=%d, LAN=%+v", runner.applyCalls, lan)
	}
	check("rollback", oldIP)

	// Reject another draft after its dependencies were installed, then block
	// restoring the previous client rule-set before its plan can be installed.
	next.DNS.FirefoxCanary = !cfg.DNS.FirefoxCanary
	blockedWrite := filepath.Join(d.opt.RuleSetDir, "clients-split.json.tmp")
	runner.applyErrAt = 4
	runner.onRestore = func(context.Context) {
		if runner.applyCalls == 4 {
			check("draft before incomplete rollback", newIP)
			if err := os.Mkdir(blockedWrite, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := d.Apply(ctx, next); !errors.Is(err, runner.applyErr) {
		t.Fatalf("apply with incomplete rollback returned %v", err)
	}
	if d.planOn || d.planPending || d.rollbackPending == nil || d.Status(ctx).DNS != "" ||
		d.Config().DNS.FirefoxCanary != cfg.DNS.FirefoxCanary ||
		d.neighbors.Unique[mac].IP.String() != oldIP {
		t.Fatal("incomplete rollback did not retain the previous config and snapshot with interception disabled")
	}
	d.checkFirewallEvent(ctx)
	d.watch(ctx)
	if runner.applyCalls != 4 || d.planOn {
		t.Fatalf("attempted to install a plan before restoring dependencies: restores=%d", runner.applyCalls)
	}
	if err := os.Remove(blockedWrite); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	if runner.applyCalls != 5 || !d.planOn || d.rollbackPending != nil || d.Status(ctx).DNS == "" {
		t.Fatalf("watchdog did not restore the previous plan and DNS: restores=%d", runner.applyCalls)
	}
	check("watchdog rollback", oldIP)

	if err := d.Apply(ctx, next); err != nil {
		t.Fatalf("apply changed ingress: %v", err)
	}
	check("successful apply", newIP)
	if details := lastAudit(t, d, "Apply configuration"); !strings.Contains(details, "LAN interfaces changed") {
		t.Fatalf("ingress change missing from audit: %s", details)
	}

	writeARP(staleIP, movedIP)
	unrelated := d.Config()
	unrelated.DNS.BypassSources = []string{"203.0.113.53"}
	if err := d.Apply(ctx, unrelated); err != nil {
		t.Fatalf("apply unrelated change: %v", err)
	}
	check("unrelated apply", newIP)
	d.watch(ctx)
	check("watchdog", movedIP)
}

func TestApplyAndWatchdogPreserveAmbiguousOff(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		mac     = "02:00:00:00:00:01"
		peerMAC = "02:00:00:00:00:02"
		homeIP  = "192.0.2.10"
		staleIP = "192.0.2.11"
		guestIP = "198.51.100.20"
		movedIP = "198.51.100.21"
	)
	cfg := quietConfig(t)
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.LAN = model.LAN{Interface: "lan0", WAN: "wan0"}
	cfg.Networks = []model.Network{
		{CIDR: "192.0.2.0/24", Mode: model.ModeSplit},
		{CIDR: "198.51.100.0/24", Mode: model.ModeSplit},
	}
	cfg.Clients = []model.Client{
		{MAC: mac, Mode: model.ModeOff},
		{MAC: peerMAC, IP: homeIP, Mode: model.ModeSplit},
	}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	row := func(ip, device string) string {
		return fmt.Sprintf("%s 0x1 0x2 %s * %s\n", ip, mac, device)
	}
	peer := fmt.Sprintf("%s 0x1 0x2 %s * lan1\n", homeIP, peerMAC)
	writeARP := func(rows ...string) {
		t.Helper()
		const header = "IP address HW type Flags HW address Mask Device\n"
		if err := os.WriteFile(d.opt.ARPPath, []byte(header+strings.Join(rows, "")+peer), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	source := func(ip, device string) netfilter.IngressSource {
		return netfilter.IngressSource{IP: netip.MustParseAddr(ip), Interface: device}
	}
	check := func(phase, global string, scoped ...netfilter.IngressSource) {
		t.Helper()
		var wantGlobal []netip.Addr
		if global != "" {
			wantGlobal = []netip.Addr{netip.MustParseAddr(global)}
			if !strings.Contains(runner.restoreInput, "-A "+netfilter.ChainTCP+" -s "+global+"/32 -j RETURN") {
				t.Fatalf("%s: expected global bypass for %s:\n%s", phase, global, runner.restoreInput)
			}
		}
		if !slices.Equal(d.plan.Excluded, wantGlobal) || !slices.Equal(d.plan.ExcludedIngress, scoped) {
			t.Fatalf("%s: exclusions = %v, %v; want %v, %v", phase, d.plan.Excluded, d.plan.ExcludedIngress, wantGlobal, scoped)
		}
		for _, e := range scoped {
			rule := "-A " + netfilter.ChainTCP + " -i " + e.Interface + " -s " + e.IP.String() + "/32 -j RETURN"
			if !strings.Contains(runner.restoreInput, rule) {
				t.Fatalf("%s: expected scoped bypass for %v:\n%s", phase, e, runner.restoreInput)
			}
		}
	}
	home, guest := row(homeIP, "lan0"), row(guestIP, "lan1")
	wan := row("192.0.2.200", "wan0") // Same MAC inside a participating source subnet, but not on an ingress interface.
	writeARP(home, guest, wan)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
	}
	check("startup", homeIP)

	next := d.Config()
	next.LAN.AdditionalInterfaces = []string{"lan1"}
	if err := d.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	check("apply", "", source(homeIP, "lan0"), source(guestIP, "lan1"))
	devicesByMAC := map[string]Device{}
	for _, device := range d.Devices() {
		devicesByMAC[device.MAC] = device
	}
	ambiguous, ok := devicesByMAC[mac]
	if !ok || !ambiguous.BindingUnresolved || ambiguous.IP != "" {
		t.Fatalf("ambiguous MAC not reported without a chosen address: %+v", devicesByMAC)
	}
	if _, ok := devicesByMAC[peerMAC]; !ok {
		t.Fatalf("resolved peer missing: %+v", devicesByMAC)
	}
	applies := runner.applyCalls
	writeARP(wan, guest, home)
	d.watch(ctx)
	if runner.applyCalls != applies {
		t.Fatal("reordered ARP rows reinstalled unchanged rules")
	}
	writeARP(wan, row(guestIP, "lan0"), home)
	d.watch(ctx)
	check("watchdog interface change", "", source(homeIP, "lan0"), source(guestIP, "lan0"))
	guest = row(movedIP, "lan1")
	writeARP(wan, guest, home)
	d.watch(ctx)
	check("watchdog address change", "", source(homeIP, "lan0"), source(movedIP, "lan1"))

	// Fail a draft, then interrupt rollback before it can install the old
	// plan. The watchdog must restore the saved ambiguous snapshot, not
	// use the changed primary address in the ARP file.
	writeARP(row(staleIP, "lan0"), guest, wan)
	next = d.Config()
	next.LAN.AdditionalInterfaces = nil
	blockedWrite := filepath.Join(d.opt.RuleSetDir, "clients-off.json.tmp")
	runner.applyErr = errors.New("reject draft firewall plan")
	runner.applyErrAt = runner.applyCalls + 1
	runner.onRestore = func(context.Context) {
		if runner.applyCalls == runner.applyErrAt {
			check("draft before failure", staleIP)
			if err := os.Mkdir(blockedWrite, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := d.Apply(ctx, next); !errors.Is(err, runner.applyErr) {
		t.Fatalf("failed apply returned %v", err)
	}
	if d.rollbackPending == nil || d.planOn {
		t.Fatal("failed rollback did not leave interception disabled pending repair")
	}
	if err := os.Remove(blockedWrite); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	if d.rollbackPending != nil || !d.planOn {
		t.Fatal("watchdog did not complete rollback")
	}
	check("watchdog rollback", "", source(homeIP, "lan0"), source(movedIP, "lan1"))

	// When the second binding expires, the remaining address still belongs
	// to different clients on lan0 and lan1. The exception must stay scoped.
	writeARP(home, wan)
	d.watch(ctx)
	check("watchdog resolved MAC", "", source(homeIP, "lan0"))
	guestRule := "-A " + netfilter.ChainTCP + " -i lan1 -s " + homeIP + "/32"
	if !strings.Contains(runner.restoreInput, guestRule+" -p tcp -j REDIRECT") ||
		strings.Contains(runner.restoreInput, guestRule+" -j RETURN") {
		t.Fatalf("resolving the MAC disabled interception for another ingress:\n%s", runner.restoreInput)
	}
	offRules, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-off.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(offRules, []byte(homeIP+"/32")) {
		t.Fatalf("resolving the MAC put another client in the global Off class:\n%s", offRules)
	}
}

func TestFirewallUsesBoundDNSPort(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t) // Explicitly requests an ephemeral DNS port.
	const mac = "02:00:00:00:00:01"
	cfg.Clients = []model.Client{{MAC: mac, Mode: model.ModeSplit}}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
	}
	bound, err := netip.ParseAddrPort(d.Status(ctx).DNS)
	if err != nil || bound.Port() == 0 {
		t.Fatalf("invalid DNS listener address: %v (%v)", bound, err)
	}
	checkPort := func(phase string, attempts int) {
		t.Helper()
		if runner.applyCalls != attempts {
			t.Fatalf("%s: %d restores, want %d", phase, runner.applyCalls, attempts)
		}
		for _, proto := range []string{"udp", "tcp"} {
			rule := fmt.Sprintf("-A %s -i %s -p %s -m %s --dport 53 -j REDIRECT --to-ports %d\n",
				netfilter.ChainDNS, cfg.LAN.Interface, proto, proto, bound.Port())
			if !strings.Contains(runner.restoreInput, rule) {
				t.Fatalf("%s: missing DNS redirect %q in:\n%s", phase, rule, runner.restoreInput)
			}
		}
	}
	checkPort("startup", 1)

	next := d.Config()
	next.DNS.BypassSources = []string{"192.0.2.53"}
	if err := d.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	checkPort("apply", 2)

	const ip = "192.0.2.10"
	arp := fmt.Sprintf("IP address HW type Flags HW address Mask Device\n%s 0x1 0x2 %s * %s\n", ip, mac, cfg.LAN.Interface)
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	checkPort("watchdog", 3)
	if !strings.Contains(runner.restoreInput, "-s "+ip+"/32") {
		t.Fatalf("watchdog did not rebuild the plan with the discovered client:\n%s", runner.restoreInput)
	}
}

func TestFirewallRecoveryRetriesWhenRulesDisappearDuringVerification(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.dropAfterInsert = true
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.checkFirewallEvent(context.Background())

	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if runner.applyCalls != 2 || len(entries) != 1 || entries[0].Action != "Interception rules restored" || logs.Len() != 0 {
		t.Fatalf("transient rebuild reported failure: applies=%d audit=%+v logs=%s", runner.applyCalls, entries, logs.String())
	}
}

func TestFirewallRetryApplyFailureHasNoStaleVerification(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	runner.dropAfterInsert = true
	runner.applyErrAt = 2
	runner.applyErr = errors.New("synthetic retry contention")
	d.checkFirewallEvent(context.Background())

	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(entries) != 1 || entries[0].Firewall == nil {
		t.Fatalf("missing recovery evidence: %+v", entries)
	}
	event := entries[0].Firewall
	if event.Outcome != "apply_failed" || event.ApplyError != runner.applyErr.Error() || event.After != nil || d.restored != 0 {
		t.Fatalf("retry mixed evidence from different attempts: %+v", event)
	}
}

func TestWatchdogRetriesFailedNeighborUpdate(t *testing.T) {
	ctx := context.Background()
	d, runner := eventDaemon(t, time.Hour)
	d.opt.RuleSetDir = t.TempDir()
	d.opt.ConfigPath = filepath.Join(t.TempDir(), "config.yaml")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.DNS.Listen = "127.0.0.1:0"
	cfg.Intercept.TCPPort = uint16(listener.Addr().(*net.TCPAddr).Port)
	listener.Close()
	d.planOn = false
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.shutdown)

	// Address discovery changes the plan, but old entry jumps remain healthy.
	d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{"00:11:22:33:44:55": {IP: netip.MustParseAddr("192.0.2.10")}}}
	runner.applyErr = errors.New("synthetic update contention")
	d.watch(ctx)
	if runner.applyCalls != 2 || runner.missing {
		t.Fatalf("failed update must leave old entry jumps present: %+v", runner)
	}
	runner.applyErr = nil
	d.watch(ctx)
	entries := d.Journal(journal.Audit).Find(journal.Query{Filters: map[string]string{"target": "firewall"}}, nil).Entries
	if runner.applyCalls != 3 || len(entries) != 1 || entries[0].Firewall == nil || entries[0].Firewall.Outcome != "restored" {
		t.Fatalf("unchanged neighbors prevented retry: applies=%d events=%+v", runner.applyCalls, entries)
	}
}

func TestWatchdogRetriesClientRuleSetWrite(t *testing.T) {
	ctx := context.Background()
	d, runner := eventDaemon(t, time.Hour)
	d.opt.RuleSetDir = t.TempDir()
	d.cfg.LAN.Interface = "lan0"
	d.cfg.Clients = []model.Client{{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}}
	if _, err := d.compileLocked(nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	blocked := path + ".tmp"
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	const ip = "192.0.2.10"
	arp := "IP address HW type Flags HW address Mask Device\n" + ip + " 0x1 0x2 02:00:00:00:00:01 * lan0\n"
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0600); err != nil {
		t.Fatal(err)
	}
	runner.missing = false
	d.watch(ctx)
	if runner.applyCalls != 0 {
		t.Fatal("installed firewall before writing client rule-set")
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte(ip+"/32")) {
		t.Fatalf("client rule-set did not converge after write failure: %s (%v)", data, err)
	}
	if runner.applyCalls != 1 || !strings.Contains(runner.restoreInput, ip) {
		t.Fatalf("firewall did not install the new client address: %+v", runner)
	}
	d.watch(ctx)
	if runner.applyCalls != 1 {
		t.Fatal("reapplied firewall for unchanged neighbors")
	}
}
