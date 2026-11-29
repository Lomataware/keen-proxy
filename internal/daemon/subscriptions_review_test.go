package daemon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func TestSourceChangeDiscardsInFlightFetch(t *testing.T) {
	holdMemoryLimit(t)
	started, resume := make(chan struct{}, 1), make(chan struct{}, 1)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-resume
		_, _ = w.Write([]byte(linkA))
	}))
	t.Cleanup(feed.Close)
	defer close(resume)

	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: feed.URL}}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- d.RefreshSubscription(t.Context(), "feed") }()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("fetch ended before contacting the provider: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("fetch did not contact the provider")
	}
	// Change away and back: URL comparison alone would accept the old fetch.
	for _, url := range []string{"https://new.example/sub", feed.URL} {
		next := d.Config()
		next.Subscriptions[0].URL = url
		if err := d.Apply(t.Context(), next); err != nil {
			t.Fatal(err)
		}
	}
	resume <- struct{}{}
	if err := <-result; !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("old source refresh must fail as stale: %v", err)
	}
	if cfg := d.Config(); len(cfg.SubscriptionMembers("feed")) != 0 {
		t.Fatal("a fetch from a previous source generation installed members")
	}
	if st := d.subs["feed"]; st != nil {
		t.Fatalf("an old response repopulated refresh state: %+v", st)
	}
}

// A successful fetch that confirms the live list clears a superseded staged
// revision, so a withdrawn update cannot apply on a later idle tick.
func TestUnchangedFetchClearsSupersededPending(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(linkA + "\n" + linkB))
	}))
	t.Cleanup(feed.Close)
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := stageConfig()
	cfg.Subscriptions[0].URL = feed.URL
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	d.cfg = cfg
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), since: time.Now(), reason: "periodic", revision: "withdrawn"}
	if err := d.refreshSubscription(context.Background(), "feed", "periodic"); err != nil {
		t.Fatal(err)
	}
	if st.pending != nil {
		t.Fatal("a fetch confirming the live list must clear the superseded pending update")
	}
}

// A PUT whose base revision predates a background rotation is rejected, while
// the current revision and legacy revision-less writes still apply.
func TestStaleConfigRevisionRejected(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	stale := d.Config()
	stale.Revision += "-stale"
	if err := d.Apply(t.Context(), stale); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("stale draft must be a conflict, got %v", err)
	}
	if d.Config().Revision != cfg.Revision {
		t.Error("rejected draft changed the revision")
	}

	current := d.Config()
	if err := d.Apply(t.Context(), current); err != nil {
		t.Fatalf("current revision must apply: %v", err)
	}
	if got := d.Config().Revision; got == "" || got == cfg.Revision || got != current.Revision {
		t.Fatalf("GET and the committed PUT must share the new revision: %q", got)
	}

	legacy := d.Config()
	legacy.Revision = ""
	if err := d.Apply(t.Context(), legacy); err != nil {
		t.Fatalf("revision-less write must stay allowed: %v", err)
	}
}

// An applied configuration whose YAML write failed stays live, is reported as
// unsaved, and is persisted by a later retry without another engine restart.
func TestAppliedButUnsavedRetriesPersistence(t *testing.T) {
	holdMemoryLimit(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	// Block the write: the config path is a directory.
	if err := os.Mkdir(cfgPath, 0o700); err != nil {
		t.Fatal(err)
	}
	d := newMemoryDaemon(t, cfgPath, &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkB))
	cfg.Revision = d.nextRevisionLocked()
	d.cfg = cfg
	oldMember := cfg.SubscriptionMembers("feed")[0]
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), reason: "manual", revision: "pending"}
	stale := d.Config()
	if err := d.ApplyPendingSubscription(t.Context(), "feed", stale.Revision, "pending"); !errors.Is(err, ErrConfigNotSaved) {
		t.Fatalf("YAML write failure must surface after committing the update: %v", err)
	}
	applied := d.Config()
	if applied.Revision == "" || applied.Revision == stale.Revision || d.live.Load().Revision != applied.Revision {
		t.Fatalf("the unsaved runtime configuration still carries the old revision: %q", applied.Revision)
	}
	if st.pending != nil || st.lastUpdated.IsZero() || !d.retiredTags[oldMember] {
		t.Fatal("the applied list was not recorded as live")
	}
	if err := d.Apply(t.Context(), stale); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("draft loaded before an unsaved rotation was accepted: %v", err)
	}
	if st := d.Status(t.Context()); !st.SavePending {
		t.Error("status must report the pending save")
	}

	// Unblock the path; the retry persists without touching the engine again.
	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	d.retryPersistLocked()
	persisted, err := model.Load(cfgPath)
	if err != nil {
		t.Fatalf("retry did not persist a valid config: %v", err)
	}
	if persisted.Revision != "" || len(persisted.Connections) != 1 || persisted.Connections[0].Link != linkA {
		t.Fatalf("retry did not save just the new runtime list: %+v", persisted)
	}
	if d.Config().Revision != applied.Revision {
		t.Fatal("writing an already live configuration changed its revision")
	}
	if st := d.Status(t.Context()); st.SavePending {
		t.Error("status must clear the pending save after the retry")
	}
}

// Removed connection IDs retire their tracker history and rule-set files once
// the last flow closes, so credential rotations do not grow without bound.
func TestRetireRemovedConnections(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir})
	cfg := stageConfig()
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	d.cfg = cfg
	memberID := cfg.SubscriptionMembers("feed")[0]
	classFile := filepath.Join(dir, "clients-full-"+memberID+".json")
	if err := os.WriteFile(classFile, []byte(`{"version":1,"rules":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	client, inbound := net.Pipe()
	defer client.Close()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
	flow := d.stats.RoutedConnection(context.Background(), inbound, meta, nil, tagOutbound{tag: memberID})

	next := cfg.Clone()
	var kept []model.Connection
	for _, cn := range next.Connections {
		if cn.ID != memberID {
			kept = append(kept, cn)
		}
	}
	next.Connections = kept
	d.trackRemovedConnectionsLocked(cfg, next)
	d.retireRemovedLocked()
	if !d.retiredTags[memberID] {
		t.Fatal("a removed tag with live flows must stay tracked")
	}
	if _, err := os.Stat(classFile); err != nil {
		t.Error("class file removed while flows are live")
	}

	flow.Close()
	d.retireRemovedLocked()
	if d.retiredTags[memberID] {
		t.Fatal("tag must retire after its last flow closes")
	}
	if _, err := os.Stat(classFile); !os.IsNotExist(err) {
		t.Error("retired class file not removed")
	}

	// Retirement must forget unused tags and keep class files of reintroduced
	// connections, even if their old flow just closed.
	d.trackRemovedConnectionsLocked(cfg, next)
	if err := os.WriteFile(classFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	d.trackRemovedConnectionsLocked(next, &model.Config{Connections: []model.Connection{{ID: memberID}}})
	d.retireRemovedLocked()
	if len(d.retiredTags) != 0 {
		t.Fatalf("retirement should be complete: %v", d.retiredTags)
	}
	if _, err := os.Stat(classFile); err != nil {
		t.Errorf("retirement removed a reintroduced class: %v", err)
	}
}

func startSubscriptionTestDaemon(t *testing.T, path string) *Daemon {
	t.Helper()
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t err=%v", blocked != nil, err)
	}
	return d
}

func TestStartupIssuesDistinctRevisions(t *testing.T) {
	holdMemoryLimit(t)
	path := writeSavedConfig(t, quietConfig(t))
	d := startSubscriptionTestDaemon(t, path)
	stale := d.Config()
	if stale.Revision == "" || d.live.Load().Revision != stale.Revision {
		t.Fatal("startup must publish a stamped snapshot")
	}
	changed := d.Config()
	changed.API.NoTokenFrom = []string{"192.0.2.0/24"}
	if err := d.Apply(t.Context(), changed); err != nil {
		t.Fatal(err)
	}
	d.shutdown()
	d = startSubscriptionTestDaemon(t, path)
	if got := d.Config(); got.Revision == "" || got.Revision == stale.Revision || got.Revision == changed.Revision {
		t.Fatalf("restart reused a previous runtime revision: %q", got.Revision)
	}
	if err := d.Apply(t.Context(), stale); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("a draft from before the restart was accepted: %v", err)
	}
	if len(d.Config().API.NoTokenFrom) != 1 {
		t.Fatal("the rejected draft overwrote the persisted configuration")
	}
}

// A credential rotation changes the fingerprint ID; the operator's disabled
// intent must follow a unique endpoint match instead of re-enabling the server.
func TestRotationCarriesDisabledIntent(t *testing.T) {
	cfg := stageConfig()
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	var disabledID string
	for i := range cfg.Connections {
		if cfg.Connections[i].Subscription == "feed" {
			cfg.Connections[i].Disabled = true
			disabledID = cfg.Connections[i].ID
			break
		}
	}
	// Rotate credentials on the same endpoint: the ID changes, disabled stays.
	rotated := "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls#A2"
	next, changed := stageRefreshedConfig(cfg, "feed", parseServers(t, rotated, linkB))
	if !changed {
		t.Fatal("rotation must change the config")
	}
	found := false
	for _, cn := range next.Connections {
		if cn.Subscription == "feed" && cn.Link == rotated {
			found = true
			if !cn.Disabled {
				t.Error("disabled intent lost across credential rotation")
			}
			if cn.ID == disabledID {
				t.Error("fixture did not rotate the ID")
			}
		}
	}
	if !found {
		t.Fatal("rotated member missing")
	}
}

// A manual selection remaps only on a unique endpoint match, and a disabled
// replacement keeps the route blocked rather than silently flowing.
func TestManualRemapUniqueKeepsBlocked(t *testing.T) {
	cfg := stageConfig()
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	cfg.Subscriptions[0].Mode = model.SubscriptionManual
	var selected string
	for _, cn := range cfg.Connections {
		if cn.Subscription == "feed" && cn.Link == linkA {
			selected = cn.ID
		}
	}
	cfg.Subscriptions[0].Selected = selected
	for i := range cfg.Connections {
		if cfg.Connections[i].ID == selected {
			cfg.Connections[i].Disabled = true
		}
	}
	rotated := "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls#A2"
	next, _ := stageRefreshedConfig(cfg, "feed", parseServers(t, rotated, linkB))
	s := next.Subscriptions[0]
	if s.Mode != model.SubscriptionManual || s.Selected == "" || s.Selected == selected {
		t.Fatalf("manual selection not remapped uniquely: %+v", s)
	}
	for _, cn := range next.Connections {
		if cn.ID == s.Selected && !cn.Disabled {
			t.Error("remapped manual selection must stay disabled (blocked)")
		}
	}
}

func TestPruneClientClassFiles(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir})
	for _, name := range []string{"clients-full-keep.json", "clients-full-gone.json", "dns-keep.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d.pruneClientClassFiles(map[string][]byte{"clients-full-keep.json": {}})
	if _, err := os.Stat(filepath.Join(dir, "clients-full-gone.json")); !os.IsNotExist(err) {
		t.Error("unreferenced class file not pruned")
	}
	if _, err := os.Stat(filepath.Join(dir, "clients-full-keep.json")); err != nil {
		t.Error("referenced class file pruned")
	}
	if _, err := os.Stat(filepath.Join(dir, "dns-keep.json")); err != nil {
		t.Error("dns rule-set files must not be touched")
	}
}

func TestPendingRevisionChangesWithSourceAndRestaging(t *testing.T) {
	holdMemoryLimit(t)
	var body atomic.Pointer[string]
	initial := linkA
	body.Store(&initial)
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(*body.Load()))
	}))
	t.Cleanup(old.Close)
	replacement := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(linkA))
	}))
	t.Cleanup(replacement.Close)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	d := newMemoryDaemon(t, cfgPath, &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: old.URL, Mode: model.SubscriptionAuto}}
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkB))
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfgPath, 0o700); err != nil {
		t.Fatal(err)
	}
	client, inbound := net.Pipe()
	defer client.Close()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
	flow := d.stats.RoutedConnection(t.Context(), inbound, meta, nil, tagOutbound{tag: model.TargetDirect})
	defer flow.Close()

	fetch := func() string {
		t.Helper()
		if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
			t.Fatal(err)
		}
		st := d.subs["feed"]
		if st.pending == nil {
			return ""
		}
		return st.pending.revision
	}
	first := fetch()
	if first == "" || fetch() != first {
		t.Fatal("identical downloads should keep the still-pending token")
	}
	unchanged := linkB
	body.Store(&unchanged)
	if fetch() != "" {
		t.Fatal("provider withdrawal did not clear the staged list")
	}
	body.Store(&initial)
	second := fetch()
	if second == "" || second == first {
		t.Fatal("withdrawn and restaged content reused a token")
	}
	d.subs["feed"].nextRetry = time.Now().Add(time.Hour)
	next := d.Config()
	next.Subscriptions[0].URL = replacement.URL
	if err := d.Apply(t.Context(), next); !errors.Is(err, ErrConfigNotSaved) {
		t.Fatalf("bad path should leave the new source live but unsaved: %v", err)
	}
	if st := d.subs["feed"]; st != nil {
		t.Fatalf("old source state retained after the live commit: %+v", st)
	}
	if members := d.Config().SubscriptionMembers("feed"); len(members) != 0 {
		t.Fatalf("old members remain live under the new URL: %v", members)
	}
	d.subscriptionTick(t.Context())
	pending := d.Status(t.Context()).Subscriptions["feed"].PendingRevision
	if pending == "" || pending == second {
		t.Fatalf("replacement source should stage a new token, got %q", pending)
	}
	if err := d.ApplyPendingSubscription(t.Context(), "feed", next.Revision, second); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("old source token authorized the new source: %v", err)
	}
}

func TestForceConfirmationRejectsUnrelatedConfigChange(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkB))
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), reason: "manual", revision: d.nextRevisionLocked()}
	confirmed := d.Status(t.Context())
	pending := confirmed.Subscriptions["feed"].PendingRevision
	if confirmed.ConfigRevision == "" || pending == "" {
		t.Fatal("missing confirmation revisions")
	}

	next := d.Config()
	next.API.NoTokenFrom = []string{"192.0.2.0/24"}
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	if current := d.Status(t.Context()); current.ConfigRevision == confirmed.ConfigRevision || current.Subscriptions["feed"].PendingRevision != pending {
		t.Fatal("unrelated edit must change only the config token")
	}
	if err := d.ApplyPendingSubscription(t.Context(), "feed", confirmed.ConfigRevision, pending); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("old config authorized a forced apply: %v", err)
	}
	if len(d.cfg.Connections) != 1 || d.cfg.Connections[0].Link != linkB || st.pending == nil {
		t.Fatal("stale confirmation changed the working or pending list")
	}
	if err := d.ApplyPendingSubscription(t.Context(), "feed", next.Revision, pending); err != nil {
		t.Fatalf("fresh confirmation rejected: %v", err)
	}
	if len(d.cfg.Connections) != 1 || d.cfg.Connections[0].Link != linkA || st.pending != nil || len(d.cfg.API.NoTokenFrom) != 1 {
		t.Fatal("forced apply did not preserve the unrelated configuration change")
	}
}

func TestURLChangeFetchesAfterRestartWithoutAutoUpdate(t *testing.T) {
	holdMemoryLimit(t)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(linkB))
	}))
	t.Cleanup(feed.Close)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://old.example/sub", Mode: model.SubscriptionManual}}
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkA))
	path := writeSavedConfig(t, cfg)
	d := startSubscriptionTestDaemon(t, path)
	next := d.Config()
	next.Subscriptions[0].URL = feed.URL
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	d.shutdown()
	d = startSubscriptionTestDaemon(t, path)
	before := d.Config()
	if sub := before.SubscriptionByID("feed"); sub.URL != feed.URL || sub.AutoUpdate || !sub.SelectionRequired || sub.Selected != "" {
		t.Fatalf("replacement source settings did not persist: %+v", sub)
	}
	if members := before.SubscriptionMembers("feed"); len(members) != 0 {
		t.Fatalf("restart resurrected members from the old source: %v", members)
	}
	d.subscriptionTick(t.Context())
	after := d.Config()
	if len(after.Connections) != 1 || after.Connections[0].Link != linkB {
		t.Fatalf("replacement source did not fetch without auto-update: %+v", after.Connections)
	}
	if got := d.Status(t.Context()).Subscriptions["feed"].Active; got != model.TargetBlock {
		t.Fatalf("replacing the source silently released the manual pin: %q", got)
	}
}

func TestManualRotationRequiresUnambiguousUnchangedProfile(t *testing.T) {
	const rotated = "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls#A2"
	const another = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@a.example:443?security=tls#A3"
	const otherTLS = "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls&sni=other.example#A2"
	for _, tt := range []struct {
		name string
		old  []string
		next []string
	}{
		{"multiple old profiles", []string{linkA, rotated}, []string{another}},
		{"multiple new profiles", []string{linkA}, []string{rotated, another}},
		{"different TLS identity", []string{linkA}, []string{otherTLS}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _ := stageRefreshedConfig(stageConfig(), "feed", parseServers(t, tt.old...))
			sub := cfg.SubscriptionByID("feed")
			sub.Mode = model.SubscriptionManual
			for i := range cfg.Connections {
				if cn := &cfg.Connections[i]; cn.Link == linkA {
					sub.Selected = cn.ID
					cn.Disabled = true
					break
				}
			}
			next, changed := stageRefreshedConfig(cfg, "feed", parseServers(t, tt.next...))
			if s := next.SubscriptionByID("feed"); !changed || s.Mode != model.SubscriptionManual || !s.SelectionRequired || s.Selected != "" {
				t.Fatalf("non-unique or changed profile must not get the old pin: %+v", s)
			}
			for _, cn := range next.Connections {
				if cn.Disabled {
					t.Errorf("ambiguous rotation transferred disabled state to %q", cn.ID)
				}
			}
		})
	}
}

func TestIdenticalFetchHonorsApplyBackoff(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(linkA))
	}))
	t.Cleanup(feed.Close)
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := stageConfig()
	cfg.Subscriptions[0].URL = feed.URL
	cfg.Intercept.Mode = model.InterceptTProxy
	d.cfg = cfg
	d.tproxyProbe = func(context.Context) netfilter.TProxyReadiness {
		return netfilter.TProxyReadiness{State: netfilter.TProxyUnavailable}
	}
	if err := d.RefreshSubscription(t.Context(), "feed"); err == nil {
		t.Fatal("fixture should fail the activation preflight")
	}
	st := d.subs["feed"]
	retry := st.nextApplyRetry
	pending := st.pending
	if pending == nil || !time.Now().Before(retry) {
		t.Fatal("transient failure must keep the staged list and set backoff")
	}
	if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatalf("an identical re-fetch must not retry activation yet: %v", err)
	}
	if st.nextApplyRetry != retry || st.pending != pending || st.applyFailures != 1 {
		t.Fatal("re-fetching identical content consumed an extra apply attempt")
	}
}

func TestFirstListStagedWithoutAutoUpdateDoesNotRefetch(t *testing.T) {
	holdMemoryLimit(t)
	var fetches atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = w.Write([]byte(linkA))
	}))
	t.Cleanup(feed.Close)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: feed.URL, Mode: model.SubscriptionAuto}}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	client, inbound := net.Pipe()
	defer client.Close()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
	flow := d.stats.RoutedConnection(t.Context(), inbound, meta, nil, tagOutbound{tag: model.TargetDirect})
	defer flow.Close()

	d.subscriptionTick(t.Context())
	pending := d.Status(t.Context()).Subscriptions["feed"].PendingRevision
	if pending == "" || fetches.Load() != 1 {
		t.Fatal("first fetch must stage the initial list while traffic is active")
	}
	d.subscriptionTick(t.Context())
	if got := d.Status(t.Context()).Subscriptions["feed"].PendingRevision; got != pending || fetches.Load() != 1 {
		t.Fatal("the staged first list was fetched again without auto-update")
	}
	_ = flow.Close()
	d.subscriptionTick(t.Context())
	if st := d.Status(t.Context()).Subscriptions["feed"]; st.Pending || st.Error != "" || fetches.Load() != 1 || len(d.cfg.SubscriptionMembers("feed")) != 1 {
		t.Fatalf("idle retry must apply the first list without refetching: %+v", st)
	}
}

func TestUnsafeSavedSubscriptionLeavesManagementAvailable(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://feed.example/sub", Mode: model.SubscriptionAuto}}
	cfg.Connections = []model.Connection{{
		ID: "feed-member", Type: model.ConnSingBox, Subscription: "feed",
		Outbound: map[string]any{
			"type": "hysteria2", "server": "proxy.example", "server_port": 443,
			"server_ports": []string{"20000:30000"}, "password": "fixture",
			"tls": map[string]any{"enabled": true},
		},
	}}
	path := writeSavedConfig(t, cfg)
	stale := [3]string{"nat", "PREROUTING", netfilter.ChainTCP}
	runner := &recoveryFirewall{
		jumps:  map[[3]string]bool{stale: true},
		chains: make(map[[2]string]bool),
	}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil {
		t.Fatalf("expected management-only startup, blocked=%t error=%v", blocked != nil, err)
	}
	if runner.jumps[stale] || d.Status(t.Context()).Firewall {
		t.Fatal("unsafe saved profile left interception active")
	}
	draft := d.Config()
	if draft == nil || draft.Revision == "" || len(draft.Connections) != 1 {
		t.Fatal("management did not receive the original configuration and revision")
	}
	draft.Subscriptions[0].Disabled = true
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatalf("could not recover by disabling the subscription: %v", err)
	}
	select {
	case <-blocked:
	default:
		t.Fatal("successful Apply did not release management-only startup")
	}
	if !d.Status(t.Context()).Firewall || !d.Config().Subscriptions[0].Disabled {
		t.Fatal("recovery did not activate the corrected configuration")
	}
}
