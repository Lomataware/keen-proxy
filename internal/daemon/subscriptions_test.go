package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type tagOutbound struct {
	adapter.Outbound
	tag string
}

func (o tagOutbound) Tag() string { return o.tag }

func TestPickSubscriptionManual(t *testing.T) {
	sc := compile.SubscriptionChain{ID: "feed", Mode: model.SubscriptionManual, Selected: "feed-b", Members: []string{"feed-a", "feed-b"}}
	if got := pickSubscription(sc, "feed-a", map[string]*health{}, time.Now(), time.Minute); got != "feed-b" {
		t.Errorf("manual must honor selected: %s", got)
	}
	sc.Selected = "gone"
	if got := pickSubscription(sc, "feed-a", map[string]*health{}, time.Now(), time.Minute); got != model.TargetBlock {
		t.Errorf("missing manual selection must block: %s", got)
	}
}

func TestPickSubscriptionAuto(t *testing.T) {
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	now := t0.Add(10 * time.Minute)
	sc := compile.SubscriptionChain{ID: "feed", Mode: model.SubscriptionAuto, Members: []string{"a", "b", "c"}}
	hs := map[string]*health{}
	set := func(id string, ok bool, lat time.Duration) {
		if hs[id] == nil {
			hs[id] = &health{}
		}
		hs[id].record(ok, lat, "", now)
	}
	const down = time.Minute

	// Close latencies must not flap.
	set("a", true, 100*time.Millisecond)
	set("b", true, 80*time.Millisecond)
	set("c", true, 90*time.Millisecond)
	if got := pickSubscription(sc, "a", hs, now, down); got != "a" {
		t.Errorf("small improvement must keep current: %s", got)
	}
	// A clearly faster server wins.
	set("b", true, 30*time.Millisecond)
	if got := pickSubscription(sc, "a", hs, now, down); got != "b" {
		t.Errorf("2x improvement must switch: %s", got)
	}
	// Current down beyond hysteresis moves to the best responsive member.
	set("b", false, 0)
	hs["b"].since = now.Add(-2 * time.Minute)
	if got := pickSubscription(sc, "b", hs, now, down); got != "c" {
		t.Errorf("down member must fail over: %s", got)
	}
	// All down keeps the current member.
	set("a", false, 0)
	set("c", false, 0)
	hs["a"].since = now.Add(-2 * time.Minute)
	hs["c"].since = now.Add(-2 * time.Minute)
	if got := pickSubscription(sc, "b", hs, now, down); got != "b" {
		t.Errorf("all down must keep current: %s", got)
	}
	// Untested members keep the current selection.
	if got := pickSubscription(sc, "a", map[string]*health{}, now, down); got != "a" {
		t.Errorf("before probes: %s", got)
	}
	// Block-only chains stay blocked.
	blocked := compile.SubscriptionChain{ID: "feed", Members: []string{model.TargetBlock}}
	if got := pickSubscription(blocked, "", hs, now, down); got != model.TargetBlock {
		t.Errorf("blocked: %s", got)
	}
}

func stageConfig() *model.Config {
	c := &model.Config{}
	c.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	c.Connections = []model.Connection{
		{ID: "plain", Name: "Plain", Type: model.ConnLink, Link: "trojan://pw@plain.example:443#Plain"},
	}
	c.Defaults()
	return c
}

func parseServers(t *testing.T, links ...string) []subscription.Server {
	t.Helper()
	body := ""
	for _, l := range links {
		body += l + "\n"
	}
	servers, err := subscription.Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return servers
}

const linkA = "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A"
const linkB = "trojan://pw@b.example:443#B"

func TestStageRefreshedConfigMaterializes(t *testing.T) {
	cfg := stageConfig()
	next, changed := stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	if !changed {
		t.Fatal("first materialization must report a change")
	}
	if len(next.Connections) != 3 {
		t.Fatalf("connections: %d", len(next.Connections))
	}
	members := next.SubscriptionMembers("feed")
	if len(members) != 2 {
		t.Fatalf("members: %v", members)
	}
	for _, cn := range next.Connections {
		if cn.Subscription == "feed" && cn.Name == "" {
			t.Error("member without a display name")
		}
	}
	if err := next.Validate(); err != nil {
		t.Fatalf("refreshed config invalid: %v", err)
	}
	// Same feed again: no change.
	_, changedAgain := stageRefreshedConfig(next, "feed", parseServers(t, linkA, linkB))
	if changedAgain {
		t.Error("identical feed reported as changed")
	}
}

func TestStageRefreshedConfigStableOrder(t *testing.T) {
	cfg := stageConfig()
	next, _ := stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	reordered, changed := stageRefreshedConfig(next, "feed", parseServers(t, linkB, linkA))
	if changed {
		t.Error("provider reshuffle must not change the config")
	}
	for i, cn := range next.Connections {
		if reordered.Connections[i].ID != cn.ID {
			t.Error("member order is not stable")
		}
	}
}

func TestStageRefreshedConfigPreservesDisabled(t *testing.T) {
	cfg := stageConfig()
	next, _ := stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	for i := range next.Connections {
		if next.Connections[i].Subscription == "feed" {
			next.Connections[i].Disabled = true
			break
		}
	}
	again, _ := stageRefreshedConfig(next, "feed", parseServers(t, linkA, linkB))
	found := false
	for _, cn := range again.Connections {
		if cn.Subscription == "feed" && cn.Disabled {
			found = true
		}
	}
	if !found {
		t.Error("disabled flag lost across refresh")
	}
}

func TestStageRefreshedConfigRemapsManualSelection(t *testing.T) {
	cfg := stageConfig()
	next, _ := stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	next.Subscriptions[0].Mode = model.SubscriptionManual
	var selected string
	for _, cn := range next.Connections {
		if cn.Subscription == "feed" && cn.Link == linkA {
			selected = cn.ID
		}
	}
	next.Subscriptions[0].Selected = selected
	// Rotate credentials on the same endpoint: the ID changes, selection follows.
	rotated := "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls#A2"
	refreshed, changed := stageRefreshedConfig(next, "feed", parseServers(t, rotated, linkB))
	if !changed {
		t.Fatal("credential rotation must change the config")
	}
	s := refreshed.Subscriptions[0]
	if s.Mode != model.SubscriptionManual || s.Selected == "" || s.Selected == selected {
		t.Fatalf("selection not remapped: %+v", s)
	}
	for _, cn := range refreshed.Connections {
		if cn.ID == s.Selected && cn.Link != rotated {
			t.Error("remapped selection points at the wrong server")
		}
	}
	// Losing the pin must not authorize automatic routing, even after restart.
	dropped, _ := stageRefreshedConfig(refreshed, "feed", parseServers(t, linkB))
	raw, err := dropped.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := model.Parse(raw)
	if err != nil {
		t.Fatalf("lost pin must survive a restart: %v", err)
	}
	// Even if the formerly selected server returns, only the operator can
	// release a lost selection.
	returned, _ := stageRefreshedConfig(reloaded, "feed", parseServers(t, rotated, linkB))
	for _, cfg := range []*model.Config{dropped, reloaded, returned} {
		s := cfg.Subscriptions[0]
		if s.Mode != model.SubscriptionManual || s.Selected != "" || !s.SelectionRequired {
			t.Fatalf("lost pin must require explicit selection: %+v", s)
		}
	}
}

func TestStageRefreshedConfigManualInitialSelection(t *testing.T) {
	cfg := stageConfig()
	cfg.Subscriptions[0].Mode = model.SubscriptionManual
	cfg.Subscriptions[0].Selected = ""
	next, changed := stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	if !changed {
		t.Fatal("first materialization must report a change")
	}
	s := next.Subscriptions[0]
	if s.Mode != model.SubscriptionManual || s.Selected == "" {
		t.Fatalf("manual feed must auto-select the first server: %+v", s)
	}
	if s.Selected != next.SubscriptionMembers("feed")[0] {
		t.Errorf("selected %q is not the first member", s.Selected)
	}
	if err := next.Validate(); err != nil {
		t.Fatalf("materialized manual config invalid: %v", err)
	}
}

func TestStageRefreshedConfigNameOnly(t *testing.T) {
	cfg := stageConfig()
	next, _ := stageRefreshedConfig(cfg, "feed", parseServers(t, linkA))
	renamed := "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#NewName"
	refreshed, changed := stageRefreshedConfig(next, "feed", parseServers(t, renamed))
	if !changed {
		t.Fatal("rename must persist")
	}
	if refreshed.Connections[len(refreshed.Connections)-1].Name != "NewName" {
		t.Error("name not updated")
	}
}

func TestFetchBackoff(t *testing.T) {
	prev := time.Duration(0)
	for i := 1; i <= 10; i++ {
		d := fetchBackoff(i)
		if d < prev {
			t.Fatalf("backoff decreased at %d", i)
		}
		if d > 10*time.Minute {
			t.Fatalf("backoff exceeds cap: %v", d)
		}
		prev = d
	}
	if fetchBackoff(1) != 30*time.Second {
		t.Errorf("first backoff: %v", fetchBackoff(1))
	}
}

// selectorNow reports the member the live engine currently routes through.
func selectorNow(t *testing.T, d *Daemon, tag string) string {
	t.Helper()
	o, _, ok := d.eng.Outbound(tag)
	if !ok {
		t.Fatalf("selector %q not running", tag)
	}
	g, ok := o.(adapter.OutboundGroup)
	if !ok {
		t.Fatalf("%q is not an outbound group", tag)
	}
	sel := g.Selected("tcp")
	if sel == nil {
		return ""
	}
	return sel.Tag()
}

func TestManualSelectionSwitchesBackToFirstMember(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := stageConfig()
	cfg.Subscriptions[0].Mode = model.SubscriptionManual
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	members := cfg.SubscriptionMembers("feed")
	if len(members) != 2 {
		t.Fatalf("members: %v", members)
	}
	first, second := members[0], members[1]
	cfg.Subscriptions[0].Selected = second
	d.cfg = cfg

	// Apply only the outbounds, like the other live-engine tests.
	applyOutbounds := func() bool {
		t.Helper()
		out, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: d.opt.RuleSetDir})
		if err != nil {
			t.Fatal(err)
		}
		var compiled map[string]json.RawMessage
		if err := json.Unmarshal(out.SingBox, &compiled); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]json.RawMessage{"outbounds": compiled["outbounds"]})
		if err != nil {
			t.Fatal(err)
		}
		restarted, err := d.eng.Apply(raw)
		if err != nil {
			t.Fatal(err)
		}
		d.subChains = out.Subscriptions
		return restarted
	}
	applyOutbounds()
	defer d.eng.Close()
	d.reselectLocked()
	if got := selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"); got != second {
		t.Fatalf("initial manual selection: engine routes via %q, want %q", got, second)
	}

	// Selecting the first member again changes no engine bytes; the live
	// selector must still move back from second to first.
	cfg.Subscriptions[0].Selected = first
	if restarted := applyOutbounds(); restarted {
		t.Fatal("manual selection must not restart the engine")
	}
	d.reselectLocked()
	if got := selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"); got != first {
		t.Errorf("B -> A without restart: engine still routes via %q, want %q", got, first)
	}
	if d.active["feed"] != first {
		t.Errorf("status active = %q, want %q", d.active["feed"], first)
	}
}

func TestRefreshRejectedByValidationKeepsConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	d := New(Options{RuleSetDir: dir, ConfigPath: cfgPath})
	cfg := stageConfig()
	cfg.DNS.Route = "connection"
	cfg.DNS.Connection = "feed"
	cfg.DNS.Failure = "strict"
	cfg.DNS.Upstreams = []string{"https://dns.example/dns-query"}
	cfg.DNS.Bootstrap = map[string]string{"dns.example": "127.0.0.1"}
	cfg.Defaults()
	// An empty feed is a valid strict-DNS target today.
	if err := cfg.Validate(); err != nil {
		t.Fatalf("empty feed must be valid for strict DNS: %v", err)
	}
	d.cfg = cfg
	before, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// The feed then materializes an engine-valid outbound that strict DNS
	// forbids; applying it must fail before any runtime or disk change.
	next, changed := stageRefreshedConfig(cfg, "feed", []subscription.Server{{
		Name: "st", Outbound: map[string]any{"type": "shadowtls", "server": "st.example", "server_port": 443, "version": 3, "password": "pw"},
	}})
	if !changed {
		t.Fatal("materialization must report a change")
	}
	if err := d.applySubscriptionConfigLocked(context.Background(), next, "feed", "periodic", true); !errors.Is(err, errInvalidRevision) {
		t.Fatalf("validation must reject the shadowtls member for strict DNS, got %v", err)
	}
	if d.cfg != cfg {
		t.Error("rejected refresh replaced the live config")
	}
	after, err := d.cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("rejected refresh changed the config")
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Error("rejected refresh persisted a config")
	}
}

func TestOversizedRefreshKeepsWorkingConfigAndRetries(t *testing.T) {
	holdMemoryLimit(t)
	var body atomic.Pointer[string]
	// A small, valid link list fits comfortably within the per-feed limit.
	const privateName = "private-provider-label"
	oversized := strings.TrimSuffix(linkA, "#A") + "#" + privateName + strings.Repeat("n", 16<<10)
	body.Store(&oversized)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(*body.Load()))
	}))
	t.Cleanup(feed.Close)

	path := filepath.Join(t.TempDir(), "config.yaml")
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: feed.URL, Mode: model.SubscriptionAuto, AutoUpdate: true, RefreshInterval: 600}}
	// JSON's HTML escapes fill the budget without a large YAML fixture.
	cfg.Groups = []model.Group{{Name: strings.Repeat("<", (MaxConfigJSONBytes-(8<<10))/6), Target: model.TargetDirect, Disabled: true}}
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkB))
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(raw) + 1; n > MaxConfigJSONBytes || n+len(oversized)-len(linkB) <= MaxConfigJSONBytes {
		t.Fatalf("fixture did not fit before refresh or will not exceed the JSON budget after it: %d bytes", n)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	oldMember := cfg.SubscriptionMembers("feed")[0]
	err = d.RefreshSubscription(t.Context(), "feed")
	if !errors.Is(err, errInvalidRevision) || !strings.Contains(err.Error(), "use a smaller feed") {
		t.Fatalf("expected actionable oversized config rejection, got %v", err)
	}
	if strings.Contains(err.Error(), privateName) {
		t.Fatal("oversized refresh exposed feed details")
	}
	st := d.Status(t.Context()).Subscriptions["feed"]
	if st.Pending || st.Error != err.Error() || !time.Now().Before(d.subs["feed"].nextRetry) {
		t.Fatalf("oversized revision was not discarded with a visible error and backoff: %+v", st)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if d.cfg != cfg || d.live.Load() != cfg || !bytes.Equal(before, after) || selectorNow(t, d, compile.SubscriptionTagPrefix+"feed") != oldMember {
		t.Fatal("oversized refresh changed working configuration, routing, or disk")
	}

	recovered := linkA
	body.Store(&recovered)
	d.subs["feed"].nextRetry = time.Now().Add(-time.Second)
	d.subs["feed"].lastCheck = time.Now().Add(-time.Hour)
	d.subscriptionTick(t.Context())
	if st = d.Status(t.Context()).Subscriptions["feed"]; st.Error != "" || st.Pending ||
		len(d.cfg.Connections) != 1 || d.cfg.Connections[0].Link != linkA {
		t.Fatalf("valid follow-up did not clear the rejection and activate: %+v", st)
	}
}

func TestRefreshedConfigSizeIncludesCommittedRevisionAndNewline(t *testing.T) {
	d := New(Options{})
	d.revisionSeq = 35 // The commit advances to "10" in base 36.
	cfg := stageConfig()
	cfg.Revision = d.revisionEpoch + ":10"
	cfg.Groups = []model.Group{{Name: "<", Target: model.TargetDirect}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	left := MaxConfigJSONBytes - len(raw) - 1
	// Each '<' occupies six bytes on the wire with default JSON escaping.
	cfg.Groups[0].Name += strings.Repeat("<", left/6) + strings.Repeat("x", left%6)
	cfg.Revision = ""
	if err := d.checkRefreshedConfigSizeLocked(cfg); err != nil {
		t.Fatalf("configuration exactly at the PUT limit was rejected: %v", err)
	}
	cfg.Groups[0].Name += "x"
	if err := d.checkRefreshedConfigSizeLocked(cfg); !errors.Is(err, errInvalidRevision) {
		t.Fatalf("configuration one byte over the PUT limit was accepted: %v", err)
	}
}

func TestApplyPendingSubscription(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir, ConfigPath: filepath.Join(dir, "config.yaml")})
	cfg := stageConfig()
	cfg.DNS.Route = "connection"
	cfg.DNS.Connection = "feed"
	cfg.DNS.Failure = "strict"
	cfg.DNS.Upstreams = []string{"https://dns.example/dns-query"}
	cfg.DNS.Bootstrap = map[string]string{"dns.example": "127.0.0.1"}
	cfg.Defaults()
	d.cfg = cfg
	cfg.Revision = d.nextRevisionLocked()
	ctx := context.Background()
	if err := d.ApplyPendingSubscription(ctx, "missing", cfg.Revision, "rev"); err == nil {
		t.Error("unknown subscription accepted")
	}
	if err := d.ApplyPendingSubscription(ctx, "feed", cfg.Revision, "rev"); !errors.Is(err, ErrStaleRevision) {
		t.Error("apply without a staged update accepted")
	}
	// Stage a candidate that validation rejects: the override must return the
	// real failure and discard the revision with backoff, so a deterministically
	// invalid feed cannot block future fetches; the live config stays untouched.
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{
		servers:  []subscription.Server{{Name: "st", Outbound: map[string]any{"type": "shadowtls", "server": "st.example", "server_port": 443, "version": 3, "password": "pw"}}},
		since:    time.Now(),
		reason:   "manual",
		revision: "rev-invalid",
	}
	if err := d.ApplyPendingSubscription(ctx, "feed", cfg.Revision, "rev-other"); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("stale revision must be a conflict, got %v", err)
	}
	if st.pending == nil {
		t.Fatal("stale revision must not discard the staged list")
	}
	if err := d.ApplyPendingSubscription(ctx, "feed", cfg.Revision, "rev-invalid"); !errors.Is(err, errInvalidRevision) {
		t.Fatal("invalid staged candidate must fail")
	}
	if st.pending != nil {
		t.Fatal("deterministically invalid revision must be discarded, not retried forever")
	}
	if st.err == "" {
		t.Error("rejection must stay observable in status")
	}
	if !time.Now().Before(st.nextRetry) {
		t.Error("rejection must back off the next fetch")
	}
	if d.cfg != cfg {
		t.Error("failed apply replaced the live config")
	}
	// A transient failure keeps the staged list and backs off activation
	// without starving later downloads of the same feed.
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA, linkB), since: time.Now(), reason: "manual", revision: "rev-2"}
	d.closed = true
	if err := d.applyPendingLocked(ctx, "feed", true); err == nil {
		t.Fatal("stopping daemon must fail the apply")
	}
	d.closed = false
	if st.pending == nil {
		t.Fatal("transient failure dropped the staged list")
	}
	if !time.Now().Before(st.nextApplyRetry) {
		t.Error("transient failure must back off the next apply attempt")
	}
	if d.cfg != cfg {
		t.Error("failed apply replaced the live config")
	}
}

func TestSubscriptionInUseAndDown(t *testing.T) {
	d := New(Options{})
	cfg := stageConfig()
	cfg.Groups = []model.Group{{Name: "G", Target: "feed", Entries: []string{"x.com"}}}
	cfg.Connections = append(cfg.Connections,
		model.Connection{ID: "feed-a", Type: model.ConnLink, Link: linkA, Subscription: "feed"},
		model.Connection{ID: "feed-b", Type: model.ConnLink, Link: linkB, Subscription: "feed"},
	)
	cfg.Defaults()
	d.cfg = cfg
	if !d.subscriptionInUseLocked("feed") {
		t.Error("group target must mark the subscription in use")
	}
	now := time.Now()
	if d.subscriptionDownLocked("feed", now) {
		t.Error("unprobed members are not down")
	}
	d.health["feed-a"] = &health{}
	d.health["feed-b"] = &health{}
	d.health["feed-a"].record(false, 0, "timeout", now.Add(-2*time.Minute))
	d.health["feed-b"].record(false, 0, "timeout", now.Add(-2*time.Minute))
	if !d.subscriptionDownLocked("feed", now) {
		t.Error("sustained failure of all members must report down")
	}
	d.health["feed-b"].record(true, 10*time.Millisecond, "", now)
	if d.subscriptionDownLocked("feed", now) {
		t.Error("one responsive member means not down")
	}
}

func TestInvalidRevisionRecoveryViaTick(t *testing.T) {
	var body atomic.Pointer[string]
	invalid := `{"outbounds":[{"type":"shadowtls","tag":"st","server":"st.example","server_port":443,"version":3,"password":"pw"}]}`
	body.Store(&invalid)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(*body.Load()))
	}))
	t.Cleanup(feed.Close)

	dir := t.TempDir()
	d := newMemoryDaemon(t, filepath.Join(dir, "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: feed.URL, Mode: model.SubscriptionAuto, AutoUpdate: true, RefreshInterval: 600}}
	cfg.DNS.Route = "connection"
	cfg.DNS.Connection = "feed"
	cfg.DNS.Failure = "strict"
	cfg.DNS.Upstreams = []string{"https://dns.example/dns-query"}
	cfg.DNS.Bootstrap = map[string]string{"dns.example": "127.0.0.1"}
	d.cfg = cfg
	ctx := context.Background()

	// The first tick downloads the invalid revision: validation rejects it,
	// and the tick discards it with backoff, keeping the last good config.
	d.subscriptionTick(ctx)
	st := d.subStateLocked("feed")
	if st.pending != nil {
		t.Fatal("invalid revision must be discarded by the tick")
	}
	if st.err == "" || !time.Now().Before(st.nextRetry) {
		t.Fatalf("rejection must be observable and backed off: err=%q retry=%v", st.err, st.nextRetry)
	}
	if d.cfg != cfg {
		t.Fatal("rejected revision replaced the live config")
	}

	// The provider fixes the feed; once the backoff expires, the scheduler
	// must download and apply the valid revision on its own.
	valid := linkA + "\n" + linkB
	body.Store(&valid)
	st.nextRetry = time.Now().Add(-time.Second)
	d.subscriptionTick(ctx)
	if st.pending != nil {
		t.Fatalf("valid revision must apply after recovery: err=%q", st.err)
	}
	if st.err != "" {
		t.Errorf("recovery left an error: %q", st.err)
	}
	if len(d.cfg.SubscriptionMembers("feed")) != 2 {
		t.Errorf("recovered config members: %v", d.cfg.SubscriptionMembers("feed"))
	}
	if _, err := os.Stat(filepath.Join(dir, "config.yaml")); err != nil {
		t.Errorf("recovered config not persisted: %v", err)
	}
}

func TestLateFlowDefersSubscriptionWithoutPublishing(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "config.yaml")
	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	// Reserve the same port on both DNS transports while choosing the
	// redirect port so an independent UDP :0 cannot select a TCP port in use.
	var cfg *model.Config
	for range 8 {
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := udp.LocalAddr().String()
		tcp, err := net.Listen("tcp4", addr)
		if err == nil {
			cfg = quietConfig(t)
			cfg.DNS.Listen = addr
			tcp.Close()
		}
		udp.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if cfg == nil {
		t.Fatal("could not reserve a port for both DNS transports")
	}
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://feed.example/sub", Mode: model.SubscriptionAuto}}
	cfg, _ = stageRefreshedConfig(cfg, "feed", parseServers(t, linkA, linkB))
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	member := cfg.SubscriptionMembers("feed")[0]
	for _, id := range cfg.SubscriptionMembers("feed") {
		d.health[id] = &health{}
		d.health[id].record(false, 0, "timeout", time.Now().Add(-2*time.Minute))
	}
	if !d.subscriptionDownLocked("feed", time.Now()) {
		t.Fatal("fixture did not mark all members down")
	}
	_, oldCore, ok := d.eng.Outbound(member)
	if !ok {
		t.Fatal("old member is not running")
	}
	file := filepath.Join(d.opt.RuleSetDir, "clients-full-obsolete.json")
	if err := os.WriteFile(file, []byte("fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	generation, attempts := d.domainGeneration.Load(), runner.attempts
	st := d.subStateLocked("feed")
	pending := &pendingSubscriptionUpdate{servers: parseServers(t, linkB), since: time.Now(), reason: "periodic", revision: "rev"}
	st.pending = pending
	client, inbound := net.Pipe()
	defer client.Close()
	defer inbound.Close()
	var flow net.Conn
	readTopology := d.readTopology
	d.readTopology = func(lan model.LAN) (netfilter.Topology, error) {
		if flow == nil {
			meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
			flow = d.stats.RoutedConnection(ctx, inbound, meta, nil, tagOutbound{tag: member})
		}
		return readTopology(lan)
	}
	if err := d.applyPendingLocked(ctx, "feed", false); err != nil {
		t.Fatal(err)
	}
	if flow == nil {
		t.Fatal("the attempt never reached topology preparation")
	}
	defer flow.Close()
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) || st.pending != pending || d.live.Load() != cfg || oldCore.Err() != nil {
		t.Fatal("late flow did not preserve the active configuration, core, and staged list")
	}
	if d.domainGeneration.Load() != generation || runner.attempts != attempts {
		t.Fatal("deferral republished dependencies or reinstalled interception")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("deferral pruned an existing rule file: %v", err)
	}
	flow.Close()
	if err := d.applyPendingLocked(ctx, "feed", false); err != nil || st.pending != nil || oldCore.Err() == nil {
		t.Fatalf("idle retry did not activate the staged replacement: %v", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful apply did not prune obsolete rule file: %v", err)
	}
}
