package model

import (
	"fmt"
	"net/url"
)

// Subscription selection modes.
const (
	// SubscriptionAuto selects the member with the best probe latency.
	SubscriptionAuto = "auto"
	// SubscriptionManual routes through the Selected member only.
	SubscriptionManual = "manual"
)

// DefaultSubscriptionInterval is the periodic refresh cadence in seconds.
const DefaultSubscriptionInterval = 600

// Subscription is a remote server feed. Its servers are materialized as
// connections carrying Connection.Subscription, and routing targets the
// subscription ID itself; the daemon selects the active member at runtime.
type Subscription struct {
	ID       string `yaml:"id" json:"id"`
	Name     string `yaml:"name" json:"name"`
	URL      string `yaml:"url" json:"url"`
	Disabled bool   `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	// Mode is auto (best latency) or manual (Selected member).
	Mode string `yaml:"mode" json:"mode"`
	// Selected names a member connection for manual mode.
	Selected string `yaml:"selected,omitempty" json:"selected,omitempty"`
	// SelectionRequired distinguishes a lost manual pin from a new feed.
	// The route stays blocked until the operator changes the selection or mode.
	SelectionRequired bool `yaml:"selection_required,omitempty" json:"selection_required,omitempty"`
	// AutoUpdate refreshes the feed periodically and when its tunnel fails.
	AutoUpdate bool `yaml:"auto_update" json:"auto_update"`
	// RefreshInterval is the periodic cadence in seconds; zero uses the default.
	RefreshInterval int `yaml:"refresh_interval,omitempty" json:"refresh_interval,omitempty"`
}

// SubscriptionByID returns the subscription with the given ID, or nil.
func (c *Config) SubscriptionByID(id string) *Subscription {
	for i := range c.Subscriptions {
		if c.Subscriptions[i].ID == id {
			return &c.Subscriptions[i]
		}
	}
	return nil
}

// SubscriptionMembers lists connection IDs owned by a subscription in
// configuration order, including disabled members.
func (c *Config) SubscriptionMembers(id string) []string {
	var out []string
	for _, cn := range c.Connections {
		if cn.Subscription == id {
			out = append(out, cn.ID)
		}
	}
	return out
}

// FeedDisabled reports whether a subscription is switched off. Members of a
// disabled feed are inactive even when their own disabled flag is clear: they
// must not compile, probe, or carry traffic until the feed is enabled again.
func (c *Config) FeedDisabled(subID string) bool {
	if subID == "" {
		return false
	}
	s := c.SubscriptionByID(subID)
	return s != nil && s.Disabled
}

// ActiveSubscriptionMembers lists enabled member IDs. An empty result means
// the subscription has no usable exit and must block, never fall through.
func (c *Config) ActiveSubscriptionMembers(id string) []string {
	var out []string
	for _, cn := range c.Connections {
		if cn.Subscription == id && !cn.Disabled {
			out = append(out, cn.ID)
		}
	}
	return out
}

func (c *Config) defaultsSubscriptions() {
	for i := range c.Subscriptions {
		s := &c.Subscriptions[i]
		if s.Mode == "" {
			s.Mode = SubscriptionAuto
		}
		if s.AutoUpdate && s.RefreshInterval == 0 {
			s.RefreshInterval = DefaultSubscriptionInterval
		}
	}
}

func (c *Config) validateSubscriptions(add func(string, ...any), conns map[string]bool) {
	subs := map[string]bool{}
	for i, s := range c.Subscriptions {
		where := fmt.Sprintf("subscriptions[%d] %q", i, s.ID)
		switch {
		case s.ID == "":
			add("subscriptions[%d]: empty id", i)
		case s.ID == TargetDirect || s.ID == TargetBlock:
			add("%s: id %q is reserved", where, s.ID)
		case subs[s.ID]:
			add("%s: duplicate id", where)
		case conns[s.ID]:
			add("%s: id collides with a connection; targets share one namespace", where)
		}
		subs[s.ID] = true
		if u, err := url.Parse(s.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("%s: url must be http:// or https://", where)
		}
		switch s.Mode {
		case SubscriptionAuto:
			if s.Selected != "" {
				add("%s: selected is only used in manual mode", where)
			}
			if s.SelectionRequired {
				add("%s: selection_required is only used in manual mode", where)
			}
		case SubscriptionManual:
			switch {
			case s.SelectionRequired && s.Selected != "":
				add("%s: selection_required and selected are mutually exclusive", where)
			case !s.SelectionRequired && s.Selected == "" && len(c.SubscriptionMembers(s.ID)) > 0:
				add("%s: manual mode requires selected", where)
			}
		default:
			add("%s: unknown mode %q (auto or manual)", where, s.Mode)
		}
		if s.AutoUpdate && s.RefreshInterval < 60 {
			add("%s: refresh_interval must be at least 60 s", where)
		}
	}
	for i, cn := range c.Connections {
		if cn.Subscription == "" {
			continue
		}
		where := fmt.Sprintf("connections[%d] %q", i, cn.ID)
		if !subs[cn.Subscription] {
			add("%s: unknown subscription %q", where, cn.Subscription)
		}
		if cn.Fallback != "" {
			add("%s: subscription members cannot have a fallback; the subscription selects the exit", where)
		}
	}
	// The compiler names each subscription selector subscription-<id>; a
	// standalone connection with that exact ID would duplicate the engine tag.
	for i, s := range c.Subscriptions {
		generated := "subscription-" + s.ID
		for _, cn := range c.Connections {
			if cn.ID == generated {
				add("subscriptions[%d] %q: selector tag %q collides with a connection id", i, s.ID, generated)
			}
		}
	}
	for i, cn := range c.Connections {
		if cn.Fallback == "" {
			continue
		}
		for _, member := range c.Connections {
			if member.ID == cn.Fallback && member.Subscription != "" {
				add("connections[%d] %q: fallback cannot target subscription member %q; target the subscription instead", i, cn.ID, cn.Fallback)
			}
		}
	}
	for i, s := range c.Subscriptions {
		if s.Mode != SubscriptionManual || s.Selected == "" {
			continue
		}
		found := false
		for _, cn := range c.Connections {
			if cn.ID == s.Selected && cn.Subscription == s.ID {
				found = true
			}
		}
		if !found {
			add("subscriptions[%d] %q: selected %q must be a member connection", i, s.ID, s.Selected)
		}
	}
}

// subscriptionTarget reports whether id names a configured subscription.
func (c *Config) subscriptionTarget(id string) bool {
	return c.SubscriptionByID(id) != nil
}

// dnsChainIDs expands a DNS connection target into the connection IDs whose
// raw types must guarantee a tunnel. Subscriptions expand to their members.
func (c *Config) dnsChainIDs(id string) []string {
	if c.subscriptionTarget(id) {
		return c.SubscriptionMembers(id)
	}
	return c.Chain(id)
}
