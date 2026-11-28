package model

import (
	"strings"
	"testing"
)

func subscriptionConfig() *Config {
	c := &Config{}
	c.Subscriptions = []Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: SubscriptionAuto, AutoUpdate: true}}
	c.Connections = []Connection{
		{ID: "feed-aaa", Name: "A", Type: ConnLink, Link: "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A", Subscription: "feed"},
		{ID: "feed-bbb", Name: "B", Type: ConnLink, Link: "trojan://pw@b.example:443#B", Subscription: "feed"},
	}
	c.Defaults()
	return c
}

func TestSubscriptionDefaults(t *testing.T) {
	c := subscriptionConfig()
	c.Subscriptions[0].Mode = ""
	c.Subscriptions[0].RefreshInterval = 0
	c.Defaults()
	s := c.Subscriptions[0]
	if s.Mode != SubscriptionAuto {
		t.Errorf("mode default: %q", s.Mode)
	}
	if s.RefreshInterval != DefaultSubscriptionInterval {
		t.Errorf("interval default: %d", s.RefreshInterval)
	}
}

func TestSubscriptionValid(t *testing.T) {
	c := subscriptionConfig()
	c.Groups = []Group{{Name: "Foreign", Target: "feed", Entries: []string{"youtube.com"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSubscriptionManualSelection(t *testing.T) {
	c := subscriptionConfig()
	c.Subscriptions[0].Mode = SubscriptionManual
	if err := c.Validate(); err == nil {
		t.Error("manual mode without selected accepted")
	}
	c.Subscriptions[0].Selected = "feed-aaa"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Subscriptions[0].Selected = "outsider"
	c.Connections = append(c.Connections, Connection{ID: "outsider", Type: ConnLink, Link: "trojan://pw@c.example:443#C"})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "must be a member") {
		t.Errorf("non-member selected: %v", err)
	}
	c.Subscriptions[0].Mode = SubscriptionAuto
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "selected is only used in manual mode") {
		t.Errorf("auto mode with selected: %v", err)
	}
}

func TestSubscriptionValidationErrors(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"bad url":       func(c *Config) { c.Subscriptions[0].URL = "ftp://x" },
		"bad mode":      func(c *Config) { c.Subscriptions[0].Mode = "random" },
		"short interval": func(c *Config) { c.Subscriptions[0].RefreshInterval = 10 },
		"dup id": func(c *Config) {
			c.Subscriptions = append(c.Subscriptions, c.Subscriptions[0])
		},
		"collision": func(c *Config) { c.Connections[0].ID = "feed" },
		"orphan member": func(c *Config) { c.Connections[0].Subscription = "missing" },
		"member fallback": func(c *Config) { c.Connections[0].Fallback = "feed-bbb" },
		"fallback to member": func(c *Config) {
			c.Connections = append(c.Connections, Connection{ID: "plain", Type: ConnLink, Link: "trojan://pw@c.example:443#C", Fallback: "feed-aaa"})
		},
	} {
		c := subscriptionConfig()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSubscriptionTargetNamespace(t *testing.T) {
	c := subscriptionConfig()
	c.Groups = []Group{{Name: "G", Target: "feed", Entries: []string{"x.com"}}}
	c.Networks = []Network{{Name: "N", CIDR: "192.168.7.0/24", Mode: ModeFull, Target: "feed"}}
	c.Clients = []Client{{Name: "C", MAC: "02:00:00:00:00:10", Mode: ModeFull, Target: "feed"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Groups[0].Target = "unknown-feed"
	if err := c.Validate(); err == nil {
		t.Error("unknown subscription target accepted")
	}
}

func TestSubscriptionYAMLRoundTrip(t *testing.T) {
	c := subscriptionConfig()
	raw, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Subscriptions) != 1 || back.Subscriptions[0].URL != c.Subscriptions[0].URL {
		t.Fatalf("subscriptions lost: %+v", back.Subscriptions)
	}
	if back.Connections[0].Subscription != "feed" {
		t.Error("connection subscription marker lost")
	}
}

func TestSubscriptionManualWithoutMembers(t *testing.T) {
	c := subscriptionConfig()
	c.Connections = nil
	c.Subscriptions[0].Mode = SubscriptionManual
	c.Subscriptions[0].Selected = ""
	// A fresh feed may be created in manual mode before servers materialize.
	if err := c.Validate(); err != nil {
		t.Fatalf("fresh manual subscription rejected: %v", err)
	}
	c.Connections = []Connection{{ID: "feed-aaa", Type: ConnLink, Link: "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A", Subscription: "feed"}}
	if err := c.Validate(); err == nil {
		t.Error("manual mode with members but no selection accepted")
	}
	c.Subscriptions[0].Selected = "feed-aaa"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSubscriptionMembers(t *testing.T) {
	c := subscriptionConfig()
	c.Connections[1].Disabled = true
	if got := c.SubscriptionMembers("feed"); len(got) != 2 {
		t.Errorf("members: %v", got)
	}
	if got := c.ActiveSubscriptionMembers("feed"); len(got) != 1 || got[0] != "feed-aaa" {
		t.Errorf("active members: %v", got)
	}
}