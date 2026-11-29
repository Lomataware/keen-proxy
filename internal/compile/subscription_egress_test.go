package compile

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestSubscriptionMemberUsesRestrictedDetour(t *testing.T) {
	cfg, err := model.Parse([]byte(subscriptionYAML("auto")))
	if err != nil {
		t.Fatal(err)
	}
	member := model.Connection{
		ID: "feed-member", Type: model.ConnSingBox, Subscription: "feed",
		Outbound: obj{
			"type": "vless", "server": "8.8.8.8", "server_port": 443,
			"uuid":   "11111111-2222-4444-8888-555555555555",
			"detour": "direct", "connect_timeout": "3s",
			"tls": obj{"enabled": true, "server_name": "sni.example"},
		},
	}
	standalone := model.Connection{
		ID: "keenproxy-subscription-egress-feed-member", Type: model.ConnLink,
		Link: "socks5://192.168.77.5:1080",
	}
	cfg.Connections = []model.Connection{member, standalone}
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	if err != nil {
		t.Fatal(err)
	}
	var doc obj
	if err := json.Unmarshal(out.SingBox, &doc); err != nil {
		t.Fatal(err)
	}
	o := outboundByTag(t, doc, member.ID)
	tag, ok := o["detour"].(string)
	if !ok || tag == "" || tag == "direct" || tag == standalone.ID {
		t.Fatalf("expected compiler-owned detour, got %q", tag)
	}
	if o["server"] != "8.8.8.8" || o["tls"].(obj)["server_name"] != "sni.example" {
		t.Fatalf("member server or TLS settings changed: %v", o)
	}
	egress := outboundByTag(t, doc, tag)
	if egress["type"] != "subscription-egress" || egress["connect_timeout"] != "3s" || egress["detour"] != nil {
		t.Fatalf("unexpected egress: %v", egress)
	}
	if local := outboundByTag(t, doc, standalone.ID); local["detour"] != nil || local["server"] != "192.168.77.5" {
		t.Fatalf("standalone proxy unexpectedly changed: %v", local)
	}
	if slices.Contains(out.Plan.Bypass, netip.MustParsePrefix("8.8.8.8/32")) || out.ServerHosts[member.ID] != "8.8.8.8" {
		t.Fatalf("subscription host affected firewall policy or was lost from inventory: %v", out.ServerHosts)
	}
	raw, err := ConnectionValidationConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Validate(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
}

func TestSubscriptionMemberRejectsUnrestrictedOutbound(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{
		ID: "feed-member", Type: model.ConnSingBox, Subscription: "feed",
		Outbound: obj{"type": "direct"},
	}}}
	if _, err := ConnectionValidationConfig(cfg); err == nil {
		t.Fatal("unrestricted subscription proxy accepted")
	}
}

func TestSubscriptionMemberRejectsPersistedPortRangesOverBudget(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{
		ID: "feed-member", Type: model.ConnSingBox, Subscription: "feed",
		Outbound: obj{"type": "hysteria2", "server": "a.example", "server_ports": []string{"20000:20256"}},
	}}}
	if _, err := ConnectionValidationConfig(cfg); err == nil {
		t.Fatal("oversized hopping profile reached the engine")
	}
}
