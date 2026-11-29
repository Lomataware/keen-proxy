package api

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// RefreshSubscription simulates a feed refresh without network access.
func (d *Demo) RefreshSubscription(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg.SubscriptionByID(id) == nil {
		return fmt.Errorf("unknown subscription %q", id)
	}
	d.journals[journal.Audit].Add(journal.Entry{Actor: "subscription", Action: "Subscription updated", Target: id, Result: "ok", Details: "demo: refresh simulated in memory"})
	return nil
}

// ApplyPendingSubscription reports that the demo never stages feed updates.
func (d *Demo) ApplyPendingSubscription(_ context.Context, id, _ string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg.SubscriptionByID(id) == nil {
		return fmt.Errorf("unknown subscription %q", id)
	}
	return fmt.Errorf("subscription %q has no pending update", id)
}

// demoSubscriptions synthesizes feed state for the configured subscriptions.
func (d *Demo) demoSubscriptions() map[string]daemon.SubscriptionInfo {
	if len(d.cfg.Subscriptions) == 0 {
		return nil
	}
	out := map[string]daemon.SubscriptionInfo{}
	for _, s := range d.cfg.Subscriptions {
		members := d.cfg.ActiveSubscriptionMembers(s.ID)
		if s.Disabled {
			members = nil
		}
		if s.Mode == model.SubscriptionManual && !slices.Contains(members, s.Selected) {
			members = nil
		}
		info := daemon.SubscriptionInfo{
			Members: members, LastCheck: d.started, LastUpdated: d.started,
			Userinfo: &subscription.Userinfo{
				Upload: 12 << 30, Download: 47 << 30, Total: 200 << 30,
				Expire: time.Now().AddDate(0, 1, 0).Unix(),
			},
		}
		if len(members) == 0 {
			info.Members = []string{model.TargetBlock}
			info.Active = model.TargetBlock
		} else {
			info.Active = members[0]
			if s.Mode == model.SubscriptionManual {
				info.Active = s.Selected
			}
		}
		if s.AutoUpdate && !s.Disabled {
			info.NextCheck = d.started.Add(time.Duration(s.RefreshInterval) * time.Second)
		}
		out[s.ID] = info
	}
	return out
}
