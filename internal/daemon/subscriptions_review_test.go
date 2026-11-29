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
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// A staged list fetched under an old source generation must never apply after
// the feed URL or enabled state changed, and the change bumps the generation.
func TestSourceGenerationInvalidatesStagedList(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := stageConfig()
	d.cfg = cfg
	st := d.subStateLocked("feed")
	st.generation = 3
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), since: time.Now(), reason: "periodic", revision: "r", generation: 2}
	d.applyPendingLocked(context.Background(), "feed", false)
	if st.pending != nil {
		t.Fatal("a list from an old source generation must be discarded")
	}
	if d.cfg != cfg {
		t.Error("discarded list changed the live config")
	}

	next := cfg.Clone()
	next.Subscriptions[0].URL = "https://new.example/sub"
	d.syncSubGenerationsLocked(cfg, next)
	if st.generation != 4 {
		t.Fatalf("URL change must bump the generation: %d", st.generation)
	}
	disabled := next.Clone()
	disabled.Subscriptions[0].Disabled = true
	d.syncSubGenerationsLocked(next, disabled)
	if st.generation != 5 {
		t.Fatalf("enabled-state change must bump the generation: %d", st.generation)
	}
	unchanged := disabled.Clone()
	d.syncSubGenerationsLocked(disabled, unchanged)
	if st.generation != 5 {
		t.Error("an unrelated edit must not bump the generation")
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
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), since: time.Now(), reason: "periodic", revision: "withdrawn", generation: st.generation}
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
	dir := t.TempDir()
	d := newMemoryDaemon(t, filepath.Join(dir, "config.yaml"), &gateRunner{})
	t.Cleanup(func() { _ = d.eng.Close() })
	cfg := quietConfig(t)
	d.cfg = cfg
	d.cfgRev = 7

	stale := cfg.Clone()
	stale.Revision = 6
	if err := d.Apply(context.Background(), stale); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("stale draft must be a conflict, got %v", err)
	}
	if d.cfgRev != 7 {
		t.Error("rejected draft bumped the revision")
	}

	current := cfg.Clone()
	current.Revision = 7
	if err := d.Apply(context.Background(), current); err != nil {
		t.Fatalf("current revision must apply: %v", err)
	}
	if d.cfgRev != 8 {
		t.Fatalf("successful apply must bump the revision: %d", d.cfgRev)
	}
	if got := d.Config().Revision; got != 8 {
		t.Fatalf("GET must stamp the current revision: %d", got)
	}

	legacy := cfg.Clone()
	legacy.Revision = 0
	if err := d.Apply(context.Background(), legacy); err != nil {
		t.Fatalf("revision-less write must stay allowed: %v", err)
	}
}

// An applied configuration whose YAML write failed stays live, is reported as
// unsaved, and is persisted by a later retry without another engine restart.
func TestAppliedButUnsavedRetriesPersistence(t *testing.T) {
	holdMemoryLimit(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	// Block the write: the config path is a directory.
	if err := os.MkdirAll(cfgPath, 0o755); err != nil {
		t.Fatal(err)
	}
	d := newMemoryDaemon(t, cfgPath, &gateRunner{})
	t.Cleanup(func() { _ = d.eng.Close() })
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	d.cfg = cfg
	next, changed := stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	if !changed {
		t.Fatal("fixture must materialize members")
	}
	err := d.applySubscriptionConfigLocked(context.Background(), next, "feed", "periodic", nil)
	if err == nil {
		t.Fatal("YAML write failure must surface")
	}
	if d.unsaved == nil {
		t.Fatal("applied-but-unsaved state not tracked")
	}
	if d.cfg != next {
		t.Fatal("the configuration must stay live despite the failed save")
	}
	if st := d.Status(context.Background()); !st.SavePending {
		t.Error("status must report the pending save")
	}

	// Unblock the path; the retry persists without touching the engine again.
	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	d.retryPersistLocked()
	if d.unsaved != nil {
		t.Fatal("successful retry must clear the unsaved state")
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("retry did not persist the config: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("persisted config is empty")
	}
	if st := d.Status(context.Background()); st.SavePending {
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