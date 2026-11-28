package daemon

import (
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

func TestPickSubscriptionManual(t *testing.T) {
	sc := compile.SubscriptionChain{ID: "feed", Mode: model.SubscriptionManual, Selected: "feed-b", Members: []string{"feed-a", "feed-b"}}
	if got := pickSubscription(sc, "feed-a", map[string]*health{}, time.Now(), time.Minute); got != "feed-b" {
		t.Errorf("manual must honor selected: %s", got)
	}
	sc.Selected = "gone"
	if got := pickSubscription(sc, "feed-a", map[string]*health{}, time.Now(), time.Minute); got != "feed-a" {
		t.Errorf("missing selection falls back to first member: %s", got)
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
	// Endpoint removed entirely: fall back to auto rather than an invalid config.
	dropped, _ := stageRefreshedConfig(refreshed, "feed", parseServers(t, linkB))
	if dropped.Subscriptions[0].Mode != model.SubscriptionAuto || dropped.Subscriptions[0].Selected != "" {
		t.Fatalf("lost endpoint must switch to auto: %+v", dropped.Subscriptions[0])
	}
	if err := dropped.Validate(); err != nil {
		t.Fatalf("fallback config invalid: %v", err)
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