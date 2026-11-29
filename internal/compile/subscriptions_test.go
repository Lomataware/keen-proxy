package compile

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func subscriptionCompileConfig() *model.Config {
	c := &model.Config{}
	c.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	c.Connections = []model.Connection{
		{ID: "feed-aaa", Name: "A", Type: model.ConnLink, Link: "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A", Subscription: "feed"},
		{ID: "feed-bbb", Name: "B", Type: model.ConnLink, Link: "trojan://pw@b.example:443#B", Subscription: "feed"},
	}
	c.Defaults()
	return c
}

func compiledOutbounds(t *testing.T, out Output) []map[string]any {
	t.Helper()
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(out.SingBox, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Outbounds
}

// A subscription-only configuration must serve full-mode devices: the client
// class targets the subscription selector, and no per-member classes exist.
func TestSubscriptionOnlyFullMode(t *testing.T) {
	c := subscriptionCompileConfig()
	c.Clients = []model.Client{{Name: "Phone", MAC: "02:00:00:00:00:10", Mode: model.ModeFull, Target: "feed"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: c, RuleSetDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.RuleSets["clients-full-feed.json"]; !ok {
		t.Fatal("subscription client class missing")
	}
	for name := range out.RuleSets {
		if name == "clients-full-feed-aaa.json" || name == "clients-full-feed-bbb.json" {
			t.Errorf("member client class must not exist: %s", name)
		}
	}
	var doc struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(out.SingBox, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rule := range doc.Route.Rules {
		sets, _ := rule["rule_set"].([]any)
		if len(sets) == 1 && sets[0] == "clients-full-feed" && rule["outbound"] == "subscription-feed" {
			found = true
		}
	}
	if !found {
		t.Error("full-mode client does not route through the subscription selector")
	}
}

// Members of a disabled feed compile to block stubs: no transport starts and
// the selector blocks instead of silently using another exit.
func TestDisabledFeedMembersBlock(t *testing.T) {
	c := subscriptionCompileConfig()
	c.Subscriptions[0].Disabled = true
	out, err := Compile(Input{Config: c, RuleSetDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range compiledOutbounds(t, out) {
		if o["tag"] == "feed-aaa" && o["type"] != "selector" {
			t.Errorf("disabled feed member compiled as %v", o["type"])
		}
	}
	if len(out.Subscriptions) != 1 || !slices.Equal(out.Subscriptions[0].Members, []string{model.TargetBlock}) {
		t.Errorf("disabled feed must block: %+v", out.Subscriptions)
	}
}

// A disabled manual selection blocks until another server is chosen.
func TestDisabledManualSelectionBlocks(t *testing.T) {
	c := subscriptionCompileConfig()
	c.Subscriptions[0].Mode = model.SubscriptionManual
	c.Subscriptions[0].Selected = "feed-aaa"
	c.Connections[0].Disabled = true
	out, err := Compile(Input{Config: c, RuleSetDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	sc := out.Subscriptions[0]
	if !slices.Equal(sc.Members, []string{model.TargetBlock}) {
		t.Fatalf("disabled manual selection must block: %+v", sc)
	}
	if sc.DefaultMember() != model.TargetBlock {
		t.Errorf("default member: %s", sc.DefaultMember())
	}
	for _, o := range compiledOutbounds(t, out) {
		if o["tag"] == "subscription-feed" {
			obs, _ := o["outbounds"].([]any)
			if len(obs) != 1 || obs[0] != model.TargetBlock {
				t.Errorf("selector must offer only block: %v", o)
			}
			if o["default"] != model.TargetBlock {
				t.Errorf("selector default: %v", o["default"])
			}
		}
	}
}

func TestLostManualPinBlocksUntilExplicitSelection(t *testing.T) {
	cfg := subscriptionCompileConfig()
	sub := &cfg.Subscriptions[0]
	sub.Mode, sub.SelectionRequired = model.SubscriptionManual, true
	dir := t.TempDir()
	for _, want := range []string{model.TargetBlock, "feed-bbb"} {
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		out, err := Compile(Input{Config: cfg, RuleSetDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		sc := out.Subscriptions[0]
		if got := sc.DefaultMember(); got != want {
			t.Fatalf("runtime default = %q, want %q", got, want)
		}
		if want == model.TargetBlock && !slices.Equal(sc.Members, []string{model.TargetBlock}) {
			t.Fatalf("lost manual pin allows another exit: %v", sc.Members)
		}
		sub.Selected, sub.SelectionRequired = "feed-bbb", false
	}
}
