// Package daemon coordinates configuration, compilation, sing-box, DNS, and
// firewall lifecycle. Its watchdog restores runtime state, while Apply updates
// configuration and restarts only components whose inputs changed.
package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/filterlist"
	"github.com/ordo-systems/keen-proxy/internal/geoip"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/lists"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/stats"
)

var errPolicyRouteAcquisition = errors.New("acquire TPROXY policy route")
var errProtectionPreflight = errors.New("prepare runtime topology snapshot")

// Options supplies local paths, runtime dependencies, and watchdog settings.
type Options struct {
	ConfigPath    string
	ARPPath       string        // /proc/net/arp
	RuleSetDir    string        // local sing-box client address rule-sets
	WatchInterval time.Duration // watchdog interval for firewall and neighbor checks
	Firewall      *netfilter.Firewall
	Log           *slog.Logger
	Journals      journal.Set                                                          // nil creates in-memory journals
	SingBoxLog    string                                                               // sing-box log destination (see engine.LogOutput)
	DeviceNames   func(context.Context, map[string]netip.Addr) map[string]devices.Name // optional local name source
	// OnStartupBlocked runs under the daemon lock once management-only startup
	// is initialized. It must return promptly without calling daemon methods.
	OnStartupBlocked func()
	// OnStartupActive runs under the daemon lock after the initial apply in Run,
	// not after a later Apply or recovery. It must return promptly without calling daemon methods.
	OnStartupActive func()
}

// Daemon owns runtime components and coordinates serialized configuration changes.
type Daemon struct {
	domainGeneration  atomic.Pointer[domainGeneration]
	filters           *filterlist.Manager
	featureMu         sync.Mutex
	dnsInfo           DNSInfo
	domains           *domaincache.Cache
	domainSlots       chan struct{}
	domainWake        chan struct{}
	domainUrgent      chan struct{}
	domainUrgentMu    sync.Mutex
	domainUrgentAt    time.Time     // earliest requested write deadline; zero means no deadline
	domainPublished   atomic.Uint64 // cache revision last written to the rule files
	domainMu          sync.Mutex
	domainError       string
	domainWritten     time.Time
	domainFingerprint []byte
	opt               Options
	log               *slog.Logger
	tproxyProbe       func(context.Context) netfilter.TProxyReadiness
	moduleDiagnostics func(context.Context) netfilter.KernelModules
	moduleAutoload    func(context.Context, string) (bool, error)

	readTopology func(model.LAN) (netfilter.Topology, error)
	// startupTopology is the single snapshot consumed by the first activation.
	startupTopology *netfilter.Topology

	// startupBlocked is protected by mu and closed on first successful activation.
	startupBlocked chan struct{}

	mu     sync.Mutex // serializes apply and protects runtime state below, except atomic live
	runCtx context.Context
	closed bool
	cfg    *model.Config
	// Revisions for config snapshots and staged feed updates are unique across
	// the daemon lifetime and must not repeat on restart.
	revisionEpoch string
	revisionSeq   uint64
	// unsaved keeps an applied configuration whose YAML write failed, for
	// persistence retries without another engine restart.
	unsaved *model.Config
	// retiredTags lists removed connection IDs whose tracker history and
	// rule-set files are dropped once their last flow closes.
	retiredTags  map[string]bool
	eng          engine.Engine
	dns          *dnsfront.Server
	route        netfilter.TProxyRoute
	routeRelease func() error // non-nil while a TPROXY policy route is acquired

	plan        netfilter.Plan
	planOn      bool // entry jumps may be installed (also after a partial install)
	planPending bool // installation failed after the plan and its dependencies were prepared
	// dependenciesPending marks rule-set files or engine state that may be
	// partially updated. Jumps stay detached until a full republish succeeds.
	dependenciesPending bool
	// topology is the accepted runtime snapshot used by later recompiles.
	topology netfilter.Topology
	// ingressNotice deduplicates operator logs about skipped ingress.
	ingressNotice string

	planDetachPending bool // stale jumps not yet confirmed detached; never repair them

	neighbors   devices.Neighbors
	deviceNames map[string]cachedDeviceName
	started     time.Time
	restored    int // number of watchdog firewall restorations
	stats       *stats.Tracker
	geo         geoState

	neighborUpdatePending bool // a rejected neighbor compile requires a fresh ARP read

	// rollbackPending keeps the previous configuration until its plan dependencies are ready.
	rollbackPending *model.Config

	// geoStore owns downloaded IP databases; geoWake triggers a check.
	geoStore *geoip.Store
	geoWake  chan struct{}
	// firewallWake coalesces external checks; the watchdog remains the sole consumer.
	firewallWake chan struct{}
	// serverHosts maps connection IDs to server hosts from the latest compilation.
	serverHosts map[string]string
	journals    journal.Set
	// live publishes the current configuration to route logging without d.mu.
	live atomic.Pointer[model.Config]
	// coreRestarted records whether the latest applyLocked restarted the engine.
	coreRestarted bool
	// memoryBaseline is the process limit captured before configuration is applied.
	memoryBaseline int64
	// memoryDefault honors the startup limit, falling back to 768 MiB when unset.
	memoryDefault int64
	// memoryActive is the limit from the last successful activation.
	memoryActive int64
	// Fallback chains, selected members, and probe results from the latest
	// compilation (see failover.go).
	chains  []compile.FailoverChain
	active  map[string]string
	health  map[string]*health
	allDown map[string]bool
	// Subscription selectors and feed state (see subscriptions.go).
	subChains []compile.SubscriptionChain
	subs      map[string]*subState
	subWake   chan struct{}
}

// New creates a daemon with default paths and in-memory journals when omitted.
// It captures the current process memory limit and does not start listeners
// or install interception rules.
func New(opt Options) *Daemon {
	baseline := debug.SetMemoryLimit(-1)
	memoryDefault := baseline
	if baseline == math.MaxInt64 && os.Getenv("GOMEMLIMIT") == "" {
		memoryDefault = 768 * 1024 * 1024
	}
	if opt.DeviceNames == nil {
		opt.DeviceNames = devices.NewNameLookup()
	}
	if opt.WatchInterval == 0 {
		opt.WatchInterval = 30 * time.Second
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.RuleSetDir == "" {
		opt.RuleSetDir = "/opt/var/lib/keenproxy/rule-sets"
	}
	if opt.Journals == nil {
		opt.Journals = journal.NewSet("")
	}
	d := &Daemon{
		domains: domaincache.New(time.Now), domainSlots: make(chan struct{}, 4), domainWake: make(chan struct{}, 1), domainUrgent: make(chan struct{}, 1), opt: opt, log: opt.Log, stats: stats.NewTracker(), journals: opt.Journals,
		active: map[string]string{}, health: map[string]*health{}, allDown: map[string]bool{},
		subs: map[string]*subState{}, subWake: make(chan struct{}, 1),
		revisionEpoch: rand.Text(),
	}
	d.tproxyProbe = opt.Firewall.TProxyReadiness
	d.moduleDiagnostics = opt.Firewall.KernelModuleDiagnostics
	d.moduleAutoload = opt.Firewall.AutoloadKernelModule
	d.readTopology = netfilter.ReadTopology
	d.memoryBaseline = baseline
	d.memoryDefault = memoryDefault
	d.memoryActive = baseline
	d.filters = filterlist.New(filepath.Join(filepath.Dir(opt.RuleSetDir), "filters"), nil)
	d.geoStore = geoip.NewStore(filepath.Join(filepath.Dir(opt.RuleSetDir), "geoip"))
	d.geoWake = make(chan struct{}, 1)
	d.firewallWake = make(chan struct{}, 1)
	d.resetDomainGeneration()
	d.stats.OnRoute = d.onRoute
	d.eng.Tracker = d.stats
	d.eng.LogOutput = opt.SingBoxLog
	return d
}

// Run serves until ctx is canceled. Interception starts last and stops first
// so clients retain access to a DNS resolver during lifecycle transitions.
func (d *Daemon) Run(ctx context.Context) error {
	d.mu.Lock()
	if d.runCtx != nil || d.closed {
		d.mu.Unlock()
		return errors.New("daemon cannot run more than once")
	}
	d.runCtx = ctx
	defer d.shutdown()
	activated, err := func() (<-chan struct{}, error) {
		defer d.mu.Unlock()
		activated, err := d.startLocked(ctx, d.applyLocked)
		if err != nil {
			d.closed = true
		}
		return activated, err
	}()
	if err != nil {
		d.audit("system", "Start keenProxy", "core", "error", err.Error())
		return err
	}
	go d.stats.Run(ctx)
	if activated != nil {
		// The API can activate interception by applying a configuration while Run waits.
		select {
		case <-activated:
		case <-ctx.Done():
		}
	}
	if ctx.Err() == nil {
		go d.runGeoUpdates(ctx)
		go d.runFailover(ctx)
		go d.runSubscriptions(ctx)
		go d.runDomains(ctx)
		go d.runFilterUpdates(ctx)
		go d.runDeviceNames(ctx)
		d.runWatchdog(ctx)
	}
	d.log.Info("stopping keenProxy")
	d.audit("system", "Stop keenProxy", "core", "info", "interception rules removed, network uses direct routing")
	return nil
}

func (d *Daemon) startLocked(ctx context.Context, activate func(context.Context, *model.Config) error) (<-chan struct{}, error) {
	if ctx.Err() != nil {
		return nil, nil
	}
	cfg, err := model.Load(d.opt.ConfigPath)
	if err != nil {
		return nil, err
	}
	catalog.AutoUpdate(cfg)
	cfg.Revision = d.nextRevisionLocked()
	d.started = time.Now()
	tproxyEnrolled, autoloadErr := d.autoloadKernelModulesLocked(ctx, cfg.Intercept.Mode == model.InterceptTProxy)
	blocked := d.tproxyPreflight(ctx, cfg, autoloadErr)
	if ctx.Err() != nil {
		return nil, nil
	}
	// Apply the saved recommendation before geo databases and the embedded core start.
	if blocked == nil {
		if err := d.stageMemoryLimit(cfg); err != nil {
			return nil, err
		}
	}
	d.adoptLegacyGeo(cfg)
	d.reloadGeoLocked(cfg)
	multiLAN := len(cfg.LAN.AdditionalInterfaces) != 0
	topology, topologyErr := d.readTopology(cfg.LAN)
	if topologyErr != nil {
		// Never substitute all configured interfaces when the snapshot that
		// decides eligibility is unavailable.
		d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{}}
		if blocked == nil {
			blocked = fmt.Errorf("%w: %w", errProtectionPreflight, topologyErr)
		}
	} else {
		d.normalizeTopology(&topology, cfg.LAN)
		d.logIngress(topology.Ingress)
		d.neighbors = d.readNeighbors(topology.Ingress.Interfaces, multiLAN)
		if blocked == nil {
			// Activation consumes this exact snapshot instead of reading a
			// second topology that could disagree with the ARP set.
			d.startupTopology = &topology
		}
	}
	if blocked == nil {
		if err := activate(ctx, cfg); err != nil {
			// A rejected plan must not leave old jumps in place, but
			// management remains available for recovery.
			if !errors.Is(err, errProtectionPreflight) &&
				!errors.Is(err, compile.ErrIngressRuleBudget) &&
				!errors.Is(err, compile.ErrSubscriptionProfile) &&
				(!tproxyEnrolled || (!d.planPending && !errors.Is(err, errPolicyRouteAcquisition))) {
				d.startupTopology = nil
				return nil, err
			}
			blocked = err
		}
	}
	d.startupTopology = nil
	if blocked != nil {
		d.stopInterceptionLocked()
		if err := d.detachFirewallLocked(context.Background(), firewallStartupDetachTimeout); err != nil {
			return nil, fmt.Errorf("detach residual interception rules: %w", err)
		}
		d.planPending = false
		if ctx.Err() != nil {
			return nil, nil
		}
		d.startupBlocked = make(chan struct{})
		d.cfg = cfg
		d.live.Store(cfg)
		d.log.Warn("keenProxy started without interception", "err", blocked)
		d.audit("system", "Start keenProxy without interception", "core", "warn", blocked.Error())
		if d.opt.OnStartupBlocked != nil {
			d.opt.OnStartupBlocked()
		}
		return d.startupBlocked, nil
	}
	d.live.Store(cfg)
	d.log.Info("keenProxy started", "mode", cfg.Intercept.Mode, "sources", d.plan.SourceCount(), "dns", d.dns.Addr())
	d.audit("system", "Start keenProxy", "core", "ok",
		fmt.Sprintf("interception %s, sources %d, DNS %s", cfg.Intercept.Mode, d.plan.SourceCount(), d.dns.Addr()))
	if ctx.Err() == nil && d.opt.OnStartupActive != nil {
		d.opt.OnStartupActive()
	}
	return nil, nil
}

// ErrStaleConfig reports a PUT whose base revision no longer matches the
// applied configuration, so a draft saved over a background rotation is
// rejected instead of restoring old server credentials.
var ErrStaleConfig = errors.New("configuration revision is stale")

// ErrConfigNotSaved means the configuration committed and only its disk write failed.
var ErrConfigNotSaved = errors.New("configuration applied but not saved")

func (d *Daemon) nextRevisionLocked() string {
	d.revisionSeq++
	return d.revisionToken(d.revisionSeq)
}

func (d *Daemon) revisionToken(seq uint64) string {
	return d.revisionEpoch + ":" + strconv.FormatUint(seq, 36)
}

// Apply validates, applies, and persists configuration. A live commit stamps
// cfg with its new revision, even when an active daemon fails to save it.
// Recovery from blocked startup commits only after saving.
func (d *Daemon) Apply(ctx context.Context, cfg *model.Config) error {
	by, from := applyActor(ctx)
	cfg.Defaults()
	catalog.AutoUpdate(cfg)
	d.mu.Lock()
	defer d.mu.Unlock()
	if cfg.Revision != "" && (d.cfg == nil || cfg.Revision != d.cfg.Revision) {
		d.audit(by, "Configuration rejected", "config", "error", "stale configuration revision"+from)
		return fmt.Errorf("%w: reload the panel and reapply your edits", ErrStaleConfig)
	}
	prepareSubscriptionChanges(d.cfg, cfg)
	if err := cfg.Validate(); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	// Compile first so protocol errors do not disturb the running configuration.
	if _, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: d.opt.RuleSetDir}); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	return d.applyConfigLocked(ctx, cfg, true)
}

func applyActor(ctx context.Context) (by, from string) {
	who := actorOf(ctx)
	if who.From != "" {
		from = " (from " + who.From + ")"
	}
	return who.Who, from
}

func (d *Daemon) applyAdmissionLocked(ctx context.Context) error {
	if d.closed || (d.runCtx != nil && d.runCtx.Err() != nil) {
		return errors.New("daemon is stopping")
	}
	return ctx.Err()
}

// applyConfigLocked is shared by draft Apply and saved recovery.
func (d *Daemon) applyConfigLocked(ctx context.Context, cfg *model.Config, save bool) error {
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	if cfg == d.cfg {
		// Saved recovery can reuse the current config; do not restamp an
		// already published snapshot in place.
		candidate := *cfg
		cfg = &candidate
	}
	by, from := applyActor(ctx)
	if err := d.tproxyPreflight(ctx, cfg, nil); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	topology, err := d.prepareTopologyLocked(ctx, cfg.LAN)
	if err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	prev := d.cfg
	changes := configChanges(prev, cfg)
	activation := d.startupBlocked
	neighbors := d.neighbors
	ingressChanged := prev != nil && lanIngressChanged(prev.LAN, cfg.LAN)
	runtimeIngressChanged := prev == nil || !slices.Equal(topology.Ingress.Interfaces, d.plan.Interfaces)
	// First activation, a rejected neighbor update, or any ingress change
	// needs a fresh snapshot.
	if activation != nil || prev == nil || ingressChanged || runtimeIngressChanged || d.neighborUpdatePending {
		d.neighbors = d.readNeighbors(topology.Ingress.Interfaces, len(cfg.LAN.AdditionalInterfaces) != 0)
	}
	if err := d.applyProtectedLocked(ctx, cfg, topology); err != nil {
		// Rollback must compile from the previous snapshot, not from draft ingress
		// or a second ARP scan.
		d.neighbors = neighbors
		if errors.Is(err, compile.ErrIngressRuleBudget) || errors.Is(err, compile.ErrSubscriptionProfile) {
			d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
			return err
		}
		if errors.Is(err, engine.ErrRestartDeferred) {
			// The engine rejected the swap before dependency publication.
			return err
		}
		details := err.Error()
		restore := journalRestoreFailure(err)
		var rollbackRestore *journal.RestoreDiagnostic
		if activation != nil {
			d.log.Error("configuration failed to activate, interception remains inactive", "err", err)
			d.restoreInactiveLocked(prev)
			details += "; interception remains inactive"
		} else if prev != nil {
			d.log.Error("new configuration failed to apply, restoring previous configuration", "err", err)
			// The request may have been canceled after changing interception.
			parent := d.runCtx
			if parent == nil {
				parent = context.Background()
			}
			rollbackCtx, cancel := context.WithTimeout(parent, 10*time.Second)
			rbErr := d.applyLocked(rollbackCtx, prev)
			cancel()
			if rbErr != nil {
				d.log.Error("rollback also failed", "err", rbErr)
				details += "; rollback also failed: " + rbErr.Error()
				rollbackRestore = journalRestoreFailure(rbErr)
				if errors.Is(rbErr, errProtectionPreflight) || !d.planPending {
					// The previous plan is not prepared even if ingress did not
					// change. Never allow a firewall-only retry of the draft.
					if d.planOn && !d.planDetachPending {
						if detachErr := d.detachFirewallLocked(context.Background(), firewallDetachTimeout); detachErr != nil {
							d.log.Warn("detach unready interception", "err", detachErr)
							details += "; detach failed: " + detachErr.Error()
						}
					}
					// The draft may have opened a wider DNS listener.
					if d.dns != nil {
						d.dns.Close()
						d.dns = nil
					}
					d.plan = netfilter.Plan{Mode: d.plan.Mode} // retain only what is needed to clean up owned chains
					d.planPending = false
					d.cfg = prev
					d.live.Store(prev)
					d.rollbackPending = prev
				}
			} else {
				details += "; previous configuration restored"
			}
		}
		entry := journal.Entry{Actor: by, Action: "Configuration apply failed", Target: "config", Result: "error", Details: details + from}
		if restore != nil || rollbackRestore != nil {
			entry.FirewallApply = &journal.FirewallApplyDiagnostic{Restore: restore, RollbackRestore: rollbackRestore}
		}
		d.auditEntry(entry)
		return err
	}
	d.neighborUpdatePending = false
	var saveErr error
	if activation != nil {
		err := d.applyAdmissionLocked(ctx)
		if err == nil && save {
			err = d.persistConfig(cfg, true)
		}
		if err != nil {
			d.neighbors = neighbors
			d.restoreInactiveLocked(prev)
			d.audit(by, "Configuration apply failed", "config", "error", err.Error()+"; interception remains inactive"+from)
			return err
		}
		d.commitMemoryLimit(cfg)
	} else if save {
		saveErr = d.persistConfig(cfg, false)
	}
	d.unsaved = nil
	if saveErr != nil {
		d.unsaved = cfg
	}
	cfg.Revision = d.nextRevisionLocked()
	d.syncSubscriptionSourcesLocked(prev, cfg)
	d.trackRemovedConnectionsLocked(prev, cfg)
	d.live.Store(cfg)
	if activation != nil {
		d.startupBlocked = nil
		close(activation)
	}
	if prev == nil || !reflect.DeepEqual(prev.GeoIP, cfg.GeoIP) {
		// New or re-enabled databases download without waiting for the next check.
		d.wakeGeo()
	}
	d.wakeSubs()
	go d.refreshConnCountries(context.Background())
	if saveErr != nil {
		d.audit(by, "Configuration applied but not saved", "config", "warn", saveErr.Error()+from)
		return fmt.Errorf("%w: %w", ErrConfigNotSaved, saveErr)
	}
	action := "Apply configuration"
	if save {
		d.log.Info("configuration applied and saved")
	} else {
		action = "Activate saved configuration"
		d.log.Info("saved configuration activated")
	}
	core := "core not restarted"
	if d.coreRestarted {
		core = "core restarted"
	}
	d.audit(by, action, "config", "ok", changes+"; "+core+from)
	return nil
}

func (d *Daemon) persistConfig(cfg *model.Config, recovery bool) error {
	raw, err := cfg.Marshal()
	if err != nil {
		return err
	}
	if previous, err := os.ReadFile(d.opt.ConfigPath); err == nil {
		if recovery {
			return persistRecoveryConfig(d.opt.ConfigPath, previous, raw)
		}
		if err := writeFile(d.opt.ConfigPath+".previous", previous, 0o600); err != nil {
			return fmt.Errorf("previous configuration was not saved: %w", err)
		}
	} else if recovery {
		return fmt.Errorf("previous configuration could not be read: %w", err)
	}
	if err := writeFile(d.opt.ConfigPath, raw, 0o600); err != nil {
		return fmt.Errorf("configuration was not saved: %w", err)
	}
	return nil
}

// persistRecoveryConfig stages the main YAML before publishing its backup.
// If the final rename fails, the original rollback snapshot can be restored
// without allocating disk space. Ordinary active applies keep their best-effort
// persistence behavior.
func persistRecoveryConfig(path string, original, next []byte) error {
	mainChanged := !bytes.Equal(original, next)
	var mainTemp string
	if mainChanged {
		var err error
		mainTemp, err = stageRecoveryFile(path, next)
		if err != nil {
			return fmt.Errorf("configuration was not saved: %w", err)
		}
		defer os.Remove(mainTemp)
	}

	previousPath := path + ".previous"
	previous, err := os.ReadFile(previousPath)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return fmt.Errorf("rollback snapshot could not be read: %w", err)
	}
	previousChanged := missing || !bytes.Equal(previous, original)
	var rollbackTemp string
	if previousChanged {
		if mainChanged && !missing {
			rollbackTemp, err = stageRecoveryFile(previousPath+".recovery", previous)
			if err != nil {
				return fmt.Errorf("rollback snapshot was not saved: %w", err)
			}
			defer func() {
				if rollbackTemp != "" {
					os.Remove(rollbackTemp)
				}
			}()
		}
		previousTemp, err := stageRecoveryFile(previousPath, original)
		if err != nil {
			return fmt.Errorf("previous configuration was not saved: %w", err)
		}
		defer os.Remove(previousTemp)
		if err := os.Rename(previousTemp, previousPath); err != nil {
			return fmt.Errorf("previous configuration was not saved: %w", err)
		}
	}

	if !mainChanged {
		return nil
	}
	if err := os.Rename(mainTemp, path); err != nil {
		saveErr := fmt.Errorf("configuration was not saved: %w", err)
		if previousChanged {
			if missing {
				if err := os.Remove(previousPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					return errors.Join(saveErr, fmt.Errorf("rollback snapshot could not be removed: %w", err))
				}
			} else if err := os.Rename(rollbackTemp, previousPath); err != nil {
				preserved := rollbackTemp
				rollbackTemp = "" // Keep the distinct snapshot available for manual recovery.
				return errors.Join(saveErr, fmt.Errorf("could not restore rollback snapshot from %s: %w", preserved, err))
			}
		}
		return saveErr
	}
	return nil
}

func stageRecoveryFile(path string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return "", err
	}
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// prepareTopologyLocked reads one runtime snapshot before replacing the active
// or pending plan. A failed snapshot must not be papered over with a stale view.
func (d *Daemon) prepareTopologyLocked(ctx context.Context, lan model.LAN) (netfilter.Topology, error) {
	if err := ctx.Err(); err != nil {
		return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
	}
	if d.planDetachPending {
		if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
			return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
		}
	}
	if d.startupTopology != nil {
		topology := *d.startupTopology
		d.startupTopology = nil
		return topology, nil
	}
	topology, err := d.readTopology(lan)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
	}
	d.normalizeTopology(&topology, lan)
	d.logIngress(topology.Ingress)
	return topology, nil
}

// normalizeTopology keeps compile-only stubs on the configured interface list
// while preserving an explicitly empty eligible set from the real snapshot.
func (d *Daemon) normalizeTopology(topology *netfilter.Topology, lan model.LAN) {
	if topology.Ingress.Interfaces == nil {
		topology.Ingress.Interfaces = lan.IngressInterfaces()
	}
}

// logIngress reports why configured interfaces are not intercepted and warns
// when no eligible interface remains. Repeated snapshots stay quiet.
func (d *Daemon) logIngress(selection netfilter.IngressSelection) {
	var skipped []string
	for _, item := range selection.Skipped {
		skipped = append(skipped, item.Interface+": "+item.Reason)
	}
	notice := strings.Join(skipped, "; ")
	if notice == d.ingressNotice {
		return
	}
	d.ingressNotice = notice
	if notice != "" {
		d.log.Warn("configured LAN ingress not intercepted", "skipped", notice)
	}
	if len(selection.Interfaces) == 0 {
		d.log.Warn("no eligible LAN ingress; interception rules will not match traffic")
	}
}

// applyLocked reconciles runtime state with cfg while d.mu is held.
func (d *Daemon) applyLocked(ctx context.Context, cfg *model.Config) error {
	topology, err := d.prepareTopologyLocked(ctx, cfg.LAN)
	if err != nil {
		return err
	}
	return d.applyProtectedLocked(ctx, cfg, topology)
}

func (d *Daemon) applyProtectedLocked(ctx context.Context, cfg *model.Config, topology netfilter.Topology) error {
	out, err := d.compileConfigLocked(cfg, topology)
	if err != nil {
		return err
	}
	prev := d.cfg
	prepared := false
	applied := false
	defer func() {
		if prepared && !applied {
			debug.SetMemoryLimit(d.memoryActive)
		}
	}()
	prepare := func() error {
		if err := d.stageMemoryLimit(cfg); err != nil {
			return err
		}
		prepared = true
		// Publishing can change the old plan's dependencies before iptables.
		d.planPending = false
		d.resetDomainGeneration()
		if prev != nil && (d.rollbackPending != nil || !reflect.DeepEqual(prev.GeoIP, cfg.GeoIP)) {
			d.reloadGeoLocked(cfg)
		}
		d.cfg = cfg
		d.coreRestarted = false
		return d.publishCompiledLocked(out)
	}
	coreCtx := engine.WithPostStartHook(ctx, d.reselectWith)
	if restarted, err := d.eng.ApplyPrepared(coreCtx, out.SingBox, prepare); err != nil {
		if prepared {
			d.dependenciesPending = true
		}
		return err
	} else if restarted && prev != nil && d.startupBlocked == nil {
		d.coreRestarted = true
		d.log.Info("sing-box core restarted with new configuration")
	} else if !restarted {
		// A manual pick may change even when the compiled bytes do not.
		d.reselectLocked()
	}
	d.dependenciesPending = false
	d.filters.Configure(cfg.Filters)

	if d.dns == nil || prev == nil || d.rollbackPending != nil ||
		(len(prev.LAN.AdditionalInterfaces) != 0) != (len(cfg.LAN.AdditionalInterfaces) != 0) ||
		dnsFrontendChanged(prev.DNS, cfg.DNS) || dnsGroupsChanged(prev.Groups, cfg.Groups) ||
		(cfg.DNS.Route == "connection" && dnsOutboundPrefix(prev, cfg.DNS.Connection) != dnsOutboundPrefix(cfg, cfg.DNS.Connection)) {
		if d.dns != nil {
			d.dns.Close()
			d.dns = nil
		}
		if err := d.startDNS(); err != nil {
			return fmt.Errorf("DNS: %w", err)
		}
	}

	// Detach the old mode before changing the routing it depends on.
	if d.plan.Mode != "" && d.plan.Mode != out.Plan.Mode {
		if err := d.removeFirewall(); err != nil {
			return fmt.Errorf("remove previous interception: %w", err)
		}
	}

	newRoute := netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable}
	wantRoute := cfg.Intercept.Mode == model.InterceptTProxy
	if d.routeRelease != nil && (!wantRoute || newRoute != d.route) {
		d.removeRouteLocked()
	}
	if wantRoute && d.routeRelease == nil {
		release, err := newRoute.Acquire()
		if err != nil {
			return fmt.Errorf("%w: %w", errPolicyRouteAcquisition, err)
		}
		d.route, d.routeRelease = newRoute, release
	}

	d.plan = out.Plan
	d.topology = topology
	d.rollbackPending = nil // The plan and dependencies are ready; firewall-only retries are safe.
	if err := d.installFirewall(ctx); err != nil {
		if d.startupBlocked == nil {
			if cleanupErr := d.removeFirewall(); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("remove failed interception: %w", cleanupErr))
			}
			d.planPending = true
		}
		return fmt.Errorf("interception rules: %w", err)
	}
	if d.startupBlocked == nil {
		d.commitMemoryLimit(cfg)
	}
	applied = true
	return nil
}

// Every core start, including recovery and watchdog updates, must seed runtime
// selections before admitting traffic. The caller holds d.mu.
func (d *Daemon) applyCoreLocked(ctx context.Context, raw []byte) (bool, error) {
	return d.eng.ApplyCtx(engine.WithPostStartHook(ctx, d.reselectWith), raw)
}

// dnsFrontendChanged ignores the firewall-only source exemptions.
func dnsFrontendChanged(prev, next model.DNS) bool {
	prev.BypassSources, next.BypassSources = nil, nil
	// The serialized config can contain an empty list for omitted upstreams.
	if len(prev.Upstreams) == 0 && len(next.Upstreams) == 0 {
		prev.Upstreams, next.Upstreams = nil, nil
	}
	return !reflect.DeepEqual(prev, next)
}

// dnsGroupsChanged treats the empty lists inserted by the panel as omissions.
func dnsGroupsChanged(prev, next []model.Group) bool {
	return !slices.EqualFunc(prev, next, func(a, b model.Group) bool {
		if len(a.Entries) == 0 && len(b.Entries) == 0 {
			a.Entries, b.Entries = nil, nil
		}
		return reflect.DeepEqual(a, b)
	})
}

// shutdown removes interception before stopping the services it depends on
// and restores the process memory limit captured at initialization.
func (d *Daemon) shutdown() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if g := d.domainGeneration.Load(); g != nil {
		g.cancel()
	}
	d.stopInterceptionLocked()
	d.geo.set.Close()
	d.geo.cats.Close()
	d.geo.set, d.geo.cats = nil, nil
	debug.SetMemoryLimit(d.memoryBaseline)
	d.memoryActive = d.memoryBaseline
}

// stopInterceptionLocked detaches firewall and routing state before closing listeners.
func (d *Daemon) stopInterceptionLocked() {
	if d.planOn || d.planPending || d.planDetachPending || d.rollbackPending != nil {
		if err := d.removeFirewall(); err != nil {
			d.log.Warn("remove rules", "err", err)
		}
	}
	d.removeRouteLocked()
	if d.dns != nil {
		d.dns.Close()
		d.dns = nil
	}
	d.eng.Close()
}

func (d *Daemon) removeRouteLocked() {
	if d.routeRelease == nil {
		return
	}
	if err := d.routeRelease(); err != nil {
		d.log.Warn("remove TPROXY route", "err", err)
	}
	d.routeRelease = nil
}

// restoreInactiveLocked tears down a failed first activation without activating
// the saved configuration that was intentionally skipped at startup.
func (d *Daemon) restoreInactiveLocked(cfg *model.Config) {
	d.stopInterceptionLocked()
	debug.SetMemoryLimit(d.memoryActive)
	d.plan = netfilter.Plan{}
	if !reflect.DeepEqual(d.cfg.GeoIP, cfg.GeoIP) {
		d.reloadGeoLocked(cfg)
	}
	d.cfg = cfg
	d.chains, d.subChains, d.serverHosts = nil, nil, nil
	d.reselectLocked()
	d.filters.Configure(cfg.Filters)
	d.resetDomainGeneration()
}

// stageMemoryLimit applies cfg's recommendation, or the selected startup/default budget when unset.
// A rejected value is not forwarded to the runtime. Success is recorded only by commitMemoryLimit.
func (d *Daemon) stageMemoryLimit(cfg *model.Config) error {
	limit, ok := model.MemoryLimitBytes(cfg, d.memoryDefault)
	if !ok {
		return fmt.Errorf("system.memory_limit_mib: value cannot be applied")
	}
	debug.SetMemoryLimit(limit)
	return nil
}

// commitMemoryLimit records the recommendation after activation succeeds.
func (d *Daemon) commitMemoryLimit(cfg *model.Config) {
	if limit, ok := model.MemoryLimitBytes(cfg, d.memoryDefault); ok {
		d.memoryActive = limit
	}
}

// startDNS installs runtime matchers and opens both DNS transports before interception.
func (d *Daemon) startDNS() error {
	var blocks []model.Group
	for _, g := range d.cfg.Groups {
		if !g.Disabled && g.Target == model.TargetBlock {
			blocks = append(blocks, g)
		}
	}
	m := lists.New(blocks)
	cfg := d.dnsConfig(d.cfg.DNS, d.cfg)
	cfg.IPv4Only = len(d.cfg.LAN.AdditionalInterfaces) != 0
	cfg.Observe = d.observeDomain
	cfg.DropAAAA = true
	cfg.Blocked = func(name string) bool { return m.Domain(name) != lists.NoMatch }
	canary := d.cfg.DNS.FirefoxCanary
	cfg.BlockReason = func(name string) string {
		if canary && strings.EqualFold(strings.TrimSuffix(name, "."), "use-application-dns.net") {
			return "firefox-canary"
		}
		return d.filters.Match(name)
	}
	cfg.OnRoute = d.recordDNSRoute
	cfg.OnBlock = d.recordDNSBlock
	s := dnsfront.New(cfg)
	if err := s.Start(); err != nil {
		s.Close()
		return err
	}
	d.dns = s
	return nil
}

// watch refreshes topology and neighbor addresses and restores missing interception rules.
func (d *Daemon) watch(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if prev := d.rollbackPending; prev != nil {
		// Restore the previous snapshot before allowing neighbor refresh
		// or firewall-only repair to update the plan.
		retryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := d.applyLocked(retryCtx, prev); err != nil {
			d.log.Error("retry previous configuration", "err", err)
		}
		return
	}
	topology, ok := d.refreshTopologyLocked(ctx)
	if !ok {
		return
	}
	n := d.readNeighbors(topology.Ingress.Interfaces, len(d.cfg.LAN.AdditionalInterfaces) != 0)
	uniqueChanged := !maps.Equal(n.Unique, d.neighbors.Unique)
	if d.neighborUpdatePending || uniqueChanged || !maps.EqualFunc(n.Multiple, d.neighbors.Multiple, slices.Equal) {
		previous := d.neighbors
		d.neighbors = n
		// Compile and publish separately: a rejected compile leaves the
		// accepted artifacts untouched, while a partial publication must stay
		// detached until every rule-set is rewritten.
		out, err := d.compileConfigLocked(d.cfg, topology)
		if err != nil {
			d.neighbors = previous
			d.neighborUpdatePending = true
			d.log.Error("recompile", "err", err)
			if errors.Is(err, compile.ErrIngressRuleBudget) {
				// No files changed; the last accepted plan can still be repaired.
				d.checkFirewall(ctx, "watchdog")
			}
			return
		}
		d.neighborUpdatePending = false
		if err := d.publishCompiledLocked(out); err != nil {
			d.neighbors = previous
			d.dependenciesPending = true
			d.log.Error("publish address update", "err", err)
			d.discardUnsafePlanLocked(ctx)
			return
		}
		if uniqueChanged {
			if details := neighborsChange(previous.Unique, n.Unique); details != "" {
				d.audit("watchdog", "Device addresses updated", "clients", "info", details)
			}
		}
		// Client addresses live in watched rule-set files, so sing-box can
		// pick up changes without restarting.
		if restarted, err := d.applyCoreLocked(ctx, out.SingBox); err != nil {
			d.log.Error("restart sing-box", "err", err)
		} else if restarted {
			d.log.Warn("sing-box configuration changed after address updates, core restarted")
		}
		d.plan = out.Plan
		if !d.planPending {
			if err := d.installFirewall(ctx); err != nil && ctx.Err() == nil {
				d.log.Error("rule update", "err", err)
			}
			return
		}
	}
	d.checkFirewall(ctx, "watchdog")
}

// refreshTopologyLocked reads one runtime snapshot and reconciles protected
// destinations, eligible ingress interfaces, and pending detaches. An ingress
// change recompiles rules even when no source policy or protected prefix moved,
// because DNS interception is enabled independently of source count.
func (d *Daemon) refreshTopologyLocked(ctx context.Context) (netfilter.Topology, bool) {
	if ctx.Err() != nil {
		return netfilter.Topology{}, false
	}
	if d.planDetachPending {
		if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
			d.log.Warn("retry stale interception detach", "err", err)
			return netfilter.Topology{}, false
		}
	}
	if d.rollbackPending != nil || d.cfg == nil || (!d.planOn && !d.planPending && !d.dependenciesPending) {
		return netfilter.Topology{}, false
	}
	topology, err := d.readTopology(d.cfg.LAN)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		d.log.Warn("refresh LAN topology", "err", err)
		d.planPending = true
		if d.planOn {
			if detachErr := d.detachFirewallLocked(ctx, firewallDetachTimeout); detachErr != nil {
				d.log.Warn("detach stale interception", "err", detachErr)
			}
		}
		return netfilter.Topology{}, false
	}
	d.normalizeTopology(&topology, d.cfg.LAN)
	d.logIngress(topology.Ingress)
	protectedChanged := !slices.Equal(topology.ProtectedPrefixes, d.plan.ProtectedPrefixes)
	// Single-ingress keeps its historical behavior and does not depend on the
	// runtime interface snapshot.
	multiLAN := len(d.cfg.LAN.AdditionalInterfaces) != 0
	ingressChanged := multiLAN && !slices.Equal(topology.Ingress.Interfaces, d.plan.Interfaces)
	if !d.dependenciesPending && !protectedChanged && !ingressChanged {
		d.topology = topology
		return topology, true
	}
	previousNeighbors := d.neighbors
	d.neighbors = d.readNeighbors(topology.Ingress.Interfaces, multiLAN)
	out, err := d.compileConfigLocked(d.cfg, topology)
	if err != nil {
		d.neighbors = previousNeighbors
		d.log.Error("recompile topology change", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	if err := d.publishCompiledLocked(out); err != nil {
		d.neighbors = previousNeighbors
		d.dependenciesPending = true
		d.log.Error("publish topology change", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	if restarted, err := d.applyCoreLocked(ctx, out.SingBox); err != nil {
		d.neighbors = previousNeighbors
		d.dependenciesPending = true
		d.log.Error("restart sing-box after topology change", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	} else if restarted {
		d.log.Warn("sing-box configuration changed after topology update, core restarted")
	}
	d.dependenciesPending = false
	d.plan = out.Plan
	d.topology = topology
	if err := d.installFirewall(ctx); err != nil {
		if ctx.Err() == nil {
			d.log.Error("rule update", "err", err)
		}
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	return topology, true
}

// discardUnsafePlanLocked confirms removal of entry jumps after a failed
// topology-driven update. Rules built from the previous snapshot may still
// intercept traffic that is no longer eligible.
func (d *Daemon) discardUnsafePlanLocked(ctx context.Context) {
	d.planPending = true
	if !d.planOn && !d.planDetachPending {
		return
	}
	if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
		d.log.Warn("detach stale interception", "err", err)
	}
}

// compileLocked compiles configuration and writes local rule-sets while d.mu
// is held. sing-box loads the files at startup and watches subsequent changes.
func (d *Daemon) compileLocked(protected []netip.Prefix) (compile.Output, error) {
	topology := d.topology
	topology.ProtectedPrefixes = protected
	out, err := d.compileConfigLocked(d.cfg, topology)
	if err != nil {
		return out, err
	}
	return out, d.publishCompiledLocked(out)
}

func (d *Daemon) compileConfigLocked(cfg *model.Config, topology netfilter.Topology) (compile.Output, error) {
	return compile.Compile(compile.Input{
		Config: cfg, Neighbors: d.neighbors, RuleSetDir: d.opt.RuleSetDir,
		ProtectedPrefixes: topology.ProtectedPrefixes, IngressInterfaces: topology.Ingress.Interfaces,
	})
}

func (d *Daemon) publishCompiledLocked(out compile.Output) error {
	if err := os.MkdirAll(d.opt.RuleSetDir, 0o755); err != nil {
		return err
	}
	for name, raw := range out.RuleSets {
		if strings.HasPrefix(name, "dns-") {
			continue
		}
		if err := writeFile(filepath.Join(d.opt.RuleSetDir, name), raw, 0o644); err != nil {
			return err
		}
	}
	if err := d.writeCountrySetsLocked(out.Countries); err != nil {
		return err
	}
	if err := d.writeCategorySetsLocked(out.Categories); err != nil {
		return err
	}
	d.writeDNSLocked()
	if d.domainError != "" {
		return fmt.Errorf("DNS rule-sets: %s", d.domainError)
	}
	d.serverHosts = out.ServerHosts
	d.chains = out.Failover
	d.subChains = out.Subscriptions
	d.pruneClientClassFiles(out.RuleSets)
	return nil
}

// writeFile atomically replaces a file through a temporary file and rename.
// Identical contents are left untouched to avoid unnecessary watcher reloads.
func writeFile(path string, data []byte, perm os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readNeighbors builds the ARP snapshot for the eligible LAN interfaces.
func (d *Daemon) readNeighbors(ingress []string, multiLAN bool) devices.Neighbors {
	n, err := devices.ReadARP(d.opt.ARPPath, ingress, multiLAN)
	if err != nil {
		d.log.Warn("ARP unavailable, clients without static IP are excluded", "err", err)
		return devices.Neighbors{Unique: map[string]devices.ARPBinding{}}
	}
	return n
}

func lanIngressChanged(prev, next model.LAN) bool {
	return prev.Interface != next.Interface || !slices.Equal(prev.AdditionalInterfaces, next.AdditionalInterfaces)
}

// removeFirewall removes active interception rules using a fresh bounded context.
func (d *Daemon) removeFirewall() error {
	// Cleanup must also run after the serving context is canceled. A full
	// Remove flushes and deletes owned chains, so it needs more than the short
	// watchdog detach budget to leave clients fail-open.
	ctx, cancel := context.WithTimeout(context.Background(), firewallRemoveTimeout)
	defer cancel()
	plan := d.plan
	if d.planDetachPending {
		plan.Mode = model.InterceptTProxy
	}
	if err := d.opt.Firewall.Remove(ctx, plan); err != nil {
		d.planDetachPending = true
		return err
	}
	d.planOn, d.planPending, d.planDetachPending = false, false, false
	return nil
}

// NoTokenFrom returns trusted dashboard networks from the atomic configuration
// snapshot, avoiding locks and configuration copies on every API request.
func (d *Daemon) NoTokenFrom() []netip.Prefix {
	if cfg := d.live.Load(); cfg != nil {
		return cfg.API.NoTokenPrefixes()
	}
	return nil
}

// Config returns a deep copy of the current configuration and its revision.
func (d *Daemon) Config() *model.Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil {
		return nil
	}
	clone := d.cfg.Clone()
	clone.Revision = d.cfg.Revision
	return clone
}

// Status summarizes daemon, engine, interception, and connection health for the API.
type Status struct {
	Started       time.Time `json:"started"`
	Mode          string    `json:"mode"`
	Sources       int       `json:"sources"`
	Connections   int       `json:"connections"`
	Groups        int       `json:"groups"`
	Entries       int       `json:"entries"`
	Clients       int       `json:"clients"`
	OnlineDevices int       `json:"online_devices"`
	DNS           string    `json:"dns"`
	Firewall      bool      `json:"firewall"`
	Restored      int       `json:"restored"`
	GeoIP         GeoInfo   `json:"geoip"`
	// ConnCountries maps connection IDs to server country codes for flags.
	ConnCountries map[string]string `json:"conn_countries"`
	// Failover maps fallback-enabled connection IDs to their selected members.
	Failover map[string]FailoverInfo `json:"failover"`
	// Health maps connection IDs to their latest probe results.
	Health map[string]ConnHealth `json:"health"`
	// Subscriptions maps subscription IDs to feed state and runtime selection.
	Subscriptions map[string]SubscriptionInfo `json:"subscriptions,omitempty"`
	// ConfigRevision identifies the applied snapshot that owns the feed status.
	ConfigRevision string `json:"config_revision,omitempty"`
	// SavePending marks a live configuration whose YAML write failed and is
	// being retried; a restart before it succeeds would restore older state.
	SavePending bool `json:"save_pending,omitempty"`
}

// Status snapshots runtime health under d.mu and checks active firewall entry jumps.
func (d *Daemon) Status(ctx context.Context) Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := Status{Started: d.started, Restored: d.restored, OnlineDevices: len(d.neighbors.Unique)}
	if d.cfg == nil {
		return st
	}
	if len(d.cfg.LAN.AdditionalInterfaces) != 0 {
		for mac := range d.neighbors.Multiple {
			if _, known := d.neighbors.Unique[mac]; !known {
				st.OnlineDevices++
			}
		}
	}
	st.Mode = string(d.cfg.Intercept.Mode)
	st.Sources = d.plan.SourceCount()
	st.Connections = len(d.cfg.Connections)
	st.Groups = len(d.cfg.Groups)
	st.Clients = len(d.cfg.Clients)
	for _, g := range d.cfg.Groups {
		st.Entries += len(g.Entries)
	}
	if d.dns != nil {
		st.DNS = d.dns.Addr()
	}
	st.Firewall = d.planOn && !d.planPending && !d.planDetachPending && !d.dependenciesPending && d.opt.Firewall.Healthy(ctx, d.plan)
	st.SavePending = d.unsaved != nil
	st.ConfigRevision = d.cfg.Revision
	st.GeoIP = d.geoInfoLocked()
	st.ConnCountries = d.geo.conns
	st.Failover, st.Health = d.failoverInfoLocked()
	st.Subscriptions = d.subscriptionInfoLocked()
	return st
}

// Stats returns connection traffic history and summaries.
func (d *Daemon) Stats(withSeries bool) stats.Snapshot { return d.stats.Snapshot(withSeries) }

// Hosts returns per-host traffic for one connection.
func (d *Daemon) Hosts(tag, query string, limit int) ([]stats.Host, int) {
	return d.stats.Hosts(tag, query, limit)
}

// Device combines an ARP neighbor, configured client identity, and observed hostname.
type Device struct {
	MAC            string     `json:"mac"`
	IP             string     `json:"ip"`
	Client         string     `json:"client,omitempty"` // configured client name
	Mode           model.Mode `json:"mode,omitempty"`
	Hostname       string     `json:"hostname,omitempty"`
	HostnameSource string     `json:"hostname_source,omitempty"`
	// AddressConflict marks an IPv4 observed on more than one MAC in multi-LAN
	// mode. The compiler suppresses positive learned-MAC policies there.
	AddressConflict bool `json:"address_conflict,omitempty"`
	// BindingUnresolved marks a multi-LAN MAC with no single learned IPv4.
	// It suppresses positive learned-MAC policies, not Off or pinned IPs.
	BindingUnresolved bool `json:"binding_unresolved,omitempty"`
}

// Devices merges current LAN neighbors with configured client names and identities.
func (d *Daemon) Devices() []Device {
	d.mu.Lock()
	defer d.mu.Unlock()
	known := map[string]model.Client{}
	if d.cfg != nil {
		for _, c := range d.cfg.Clients {
			if mac, err := net.ParseMAC(c.MAC); err == nil {
				known[mac.String()] = c
			}
		}
	}
	multiLAN := d.cfg != nil && len(d.cfg.LAN.AdditionalInterfaces) != 0
	var owners map[netip.Addr]string
	if multiLAN {
		owners = devices.IPv4Owners(d.neighbors)
	}
	var out []Device
	for mac, binding := range d.neighbors.Unique {
		ip := binding.IP
		dev := Device{MAC: mac, IP: ip.String()}
		if owner, observed := owners[ip]; observed && owner == "" {
			dev.AddressConflict = true
		}
		if cached, ok := d.deviceNames[mac]; ok && cached.ip == ip && time.Now().Before(cached.expires) {
			dev.Hostname, dev.HostnameSource = cached.name.Hostname, cached.name.Source
		}
		if c, ok := known[mac]; ok {
			dev.Client, dev.Mode = c.Name, c.Mode
		}
		out = append(out, dev)
	}
	if multiLAN {
		for mac := range d.neighbors.Multiple {
			if _, ok := d.neighbors.Unique[mac]; ok {
				continue // The same IPv4 on several interfaces is still one binding.
			}
			// Leave IP empty: an arbitrary address would imply the wrong
			// network policy or suggest that the address can be pinned.
			dev := Device{MAC: mac, BindingUnresolved: true}
			if c, ok := known[mac]; ok {
				dev.Client, dev.Mode = c.Name, c.Mode
			}
			out = append(out, dev)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := netip.ParseAddr(out[i].IP)
		b, _ := netip.ParseAddr(out[j].IP)
		if a.IsValid() != b.IsValid() {
			return a.IsValid()
		}
		if a != b {
			return a.Less(b)
		}
		return out[i].MAC < out[j].MAC
	})
	return out
}
