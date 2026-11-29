package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// errInvalidRevision marks a staged feed that cannot apply against the
// current config. Retrying it every tick would block all future fetches, so
// it is discarded with backoff instead.
var errInvalidRevision = errors.New("invalid subscription revision")

// ErrStaleRevision reports an Apply-now request whose revision no longer
// matches the staged update, so a second client cannot authorize interrupting
// traffic for a list the operator never saw.
var ErrStaleRevision = errors.New("subscription revision is stale")

// subState tracks fetch outcomes and a staged update for one subscription.
type subState struct {
	lastCheck   time.Time
	lastUpdated time.Time
	err         string
	userinfo    *subscription.Userinfo
	pending     *pendingSubscriptionUpdate
	fetching    bool
	failures    int
	nextRetry   time.Time
	healthFetch time.Time
	// generation identifies the feed source (URL and enabled state). It is
	// bumped whenever either changes so downloads and staged lists from an
	// old source can never apply under a new one.
	generation uint64
	// applyFailures backs off transient activation failures without starving
	// later downloads: a stuck revision must not stop the feed refreshing.
	applyFailures int
	nextApplyRetry time.Time
}

// pendingSubscriptionUpdate is a fetched server list waiting for an idle
// window so the engine restart does not drop live calls and streams. It keeps
// servers, not a full config: applying rebases them onto the current config so
// user edits made while waiting are never overwritten.
type pendingSubscriptionUpdate struct {
	servers    []subscription.Server
	since      time.Time
	reason     string // periodic, health, manual, initial
	revision   string // opaque content identity shown to the operator
	generation uint64 // source generation the list was fetched under
}

// subscriptionTickInterval bounds how often due checks and idle retries run.
const subscriptionTickInterval = 15 * time.Second

// healthFetchCooldown separates failure-triggered fetches of one subscription.
const healthFetchCooldown = time.Minute

func (d *Daemon) wakeSubs() {
	select {
	case d.subWake <- struct{}{}:
	default:
	}
}

// runSubscriptions refreshes feeds and applies staged updates until ctx ends.
func (d *Daemon) runSubscriptions(ctx context.Context) {
	d.subscriptionTick(ctx)
	tick := time.NewTicker(subscriptionTickInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-d.subWake:
		}
		d.subscriptionTick(ctx)
	}
}

// subscriptionTick applies staged updates and fetches feeds that are due.
func (d *Daemon) subscriptionTick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	d.mu.Lock()
	if d.cfg == nil || d.startupBlocked != nil || d.closed {
		d.mu.Unlock()
		return
	}
	d.retryPersistLocked()
	d.retireRemovedLocked()
	now := time.Now()
	var due []string
	for _, s := range d.cfg.Subscriptions {
		if s.Disabled {
			continue
		}
		st := d.subStateLocked(s.ID)
		if st.pending != nil && !now.Before(st.nextApplyRetry) {
			d.applyPendingLocked(ctx, s.ID, false)
		}
		// Downloads stay eligible while a revision is stuck in apply backoff:
		// the provider may publish a list the current config accepts.
		if st.fetching || now.Before(st.nextRetry) {
			continue
		}
		switch {
		case len(d.cfg.SubscriptionMembers(s.ID)) == 0:
			due = append(due, s.ID)
		case s.AutoUpdate && (st.lastCheck.IsZero() || now.Sub(st.lastCheck) >= time.Duration(s.RefreshInterval)*time.Second):
			due = append(due, s.ID)
		case s.AutoUpdate && d.subscriptionInUseLocked(s.ID) && d.subscriptionDownLocked(s.ID, now) && now.Sub(st.healthFetch) >= healthFetchCooldown:
			st.healthFetch = now
			due = append(due, s.ID)
		}
	}
	d.mu.Unlock()

	for _, id := range due {
		if ctx.Err() != nil {
			return
		}
		d.refreshSubscription(ctx, id, "periodic")
	}
}

func (d *Daemon) subStateLocked(id string) *subState {
	st := d.subs[id]
	if st == nil {
		st = &subState{}
		d.subs[id] = st
	}
	return st
}

// subscriptionInUseLocked reports whether routing currently targets the
// subscription, so failure-triggered refreshes only watch feeds that matter.
func (d *Daemon) subscriptionInUseLocked(id string) bool {
	cfg := d.cfg
	for _, g := range cfg.Groups {
		if !g.Disabled && g.Target == id {
			return true
		}
	}
	for _, n := range cfg.Networks {
		if n.Target == id {
			return true
		}
	}
	for _, cl := range cfg.Clients {
		if cl.Target == id {
			return true
		}
	}
	return cfg.DNS.Route == "connection" && cfg.DNS.Connection == id
}

// subscriptionDownLocked reports sustained failure of every enabled member.
func (d *Daemon) subscriptionDownLocked(id string, now time.Time) bool {
	members := d.cfg.ActiveSubscriptionMembers(id)
	if len(members) == 0 {
		return false
	}
	downAfter := time.Duration(d.cfg.Failover.DownAfter) * time.Second
	for _, m := range members {
		h := d.health[m]
		if h == nil || !h.down(now, downAfter) {
			return false
		}
	}
	return true
}

// RefreshSubscription fetches one feed now. A changed list waits for an idle
// window; only the revision-checked ApplyPendingSubscription may interrupt
// live traffic.
func (d *Daemon) RefreshSubscription(ctx context.Context, id string) error {
	return d.refreshSubscription(ctx, id, "manual")
}

// refreshSubscription fetches and stages one feed. The fetch runs without the
// daemon lock; staging re-checks that the subscription still exists with the
// same source and enabled state.
func (d *Daemon) refreshSubscription(ctx context.Context, id, reason string) error {
	d.mu.Lock()
	if d.cfg == nil || d.closed {
		d.mu.Unlock()
		return fmt.Errorf("daemon is not running")
	}
	sub := d.cfg.SubscriptionByID(id)
	if sub == nil {
		d.mu.Unlock()
		return fmt.Errorf("unknown subscription %q", id)
	}
	if sub.Disabled {
		d.mu.Unlock()
		return fmt.Errorf("subscription %q is disabled", id)
	}
	st := d.subStateLocked(id)
	if st.fetching {
		d.mu.Unlock()
		return fmt.Errorf("subscription %q is already refreshing", id)
	}
	st.fetching = true
	url := sub.URL
	gen := st.generation
	d.mu.Unlock()

	body, userinfo, err := subscription.Fetch(ctx, url)
	var servers []subscription.Server
	if err == nil {
		servers, err = subscription.Parse(body)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	st.fetching = false
	sub = d.cfg.SubscriptionByID(id)
	if sub == nil || sub.URL != url || sub.Disabled || st.generation != gen {
		return nil // removed, reconfigured or disabled while downloading
	}
	st.lastCheck = time.Now()
	if err != nil {
		st.err = err.Error()
		st.failures++
		st.nextRetry = time.Now().Add(fetchBackoff(st.failures))
		d.audit("subscription", "Subscription refresh failed", id, "error", err.Error())
		return err
	}
	st.err = ""
	st.failures = 0
	st.nextRetry = time.Time{}
	st.userinfo = userinfo
	if _, changed := stageRefreshedConfig(d.cfg, id, servers); !changed {
		// The feed confirms the live list: a superseded staged revision was
		// withdrawn by the provider and must not apply on a later idle tick.
		st.pending = nil
		return nil
	}
	if reason == "periodic" && len(d.cfg.SubscriptionMembers(id)) == 0 {
		reason = "initial"
	}
	revision := pendingRevision(servers)
	if st.pending != nil && st.pending.revision == revision && st.pending.generation == gen {
		// Identical content re-fetched while waiting: keep the staged revision
		// the panel already shows instead of resetting its identity.
		return d.applyPendingLocked(ctx, id, false)
	}
	st.pending = &pendingSubscriptionUpdate{servers: servers, since: time.Now(), reason: reason, revision: revision, generation: gen}
	st.applyFailures = 0
	st.nextApplyRetry = time.Time{}
	return d.applyPendingLocked(ctx, id, false)
}

// pendingRevision is an opaque content identity for one fetched list, stable
// across re-fetches of identical servers so the panel can bind Apply-now to
// exactly the revision it displayed.
func pendingRevision(servers []subscription.Server) string {
	h := sha256.New()
	for _, s := range servers {
		h.Write([]byte(s.Fingerprint()))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// fetchBackoff spaces repeated download failures from 30 s up to 10 min.
func fetchBackoff(failures int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < failures && d < 10*time.Minute; i++ {
		d *= 2
	}
	return min(d, 10*time.Minute)
}

// applyBackoff spaces repeated transient activation failures from 30 s up to
// 5 min. Unlike fetch backoff it never blocks downloads of the same feed.
func applyBackoff(failures int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < failures && d < 5*time.Minute; i++ {
		d *= 2
	}
	return min(d, 5*time.Minute)
}

// applyPendingLocked applies a staged update once no live connection would be
// dropped, or immediately when force carries the operator's revision-checked
// confirmation. Metadata-only updates compile to identical engine input and
// apply immediately. When every member is down, only members without live
// flows are excluded: a failed probe does not prove an established call is
// dead.
func (d *Daemon) applyPendingLocked(ctx context.Context, id string, force bool) error {
	st := d.subs[id]
	if st == nil || st.pending == nil {
		return nil
	}
	p := st.pending
	sub := d.cfg.SubscriptionByID(id)
	if sub == nil || sub.Disabled || p.generation != st.generation {
		// The source changed under the staged list; drop it instead of
		// applying credentials from an old URL or a disabled feed.
		st.pending = nil
		return nil
	}
	// Rebase onto the current config so concurrent user edits survive.
	next, changed := stageRefreshedConfig(d.cfg, id, p.servers)
	if !changed {
		st.pending = nil
		return nil
	}
	var gate func() bool
	if !force && d.engineInputChangedLocked(next) {
		var downMembers []string
		if d.subscriptionDownLocked(id, time.Now()) {
			downMembers = d.cfg.ActiveSubscriptionMembers(id)
		}
		// Exclusion and count share one tracker lock, and the engine pauses
		// admission and drains in-flight flows before the final check, so a
		// connection arriving during the swap cannot be torn down by it.
		if d.stats.IdleCountExcluding(downMembers) > 0 {
			return nil
		}
		gate = func() bool { return d.stats.IdleCountExcluding(downMembers) == 0 }
	}
	st.pending = nil
	if err := d.applySubscriptionConfigLocked(ctx, next, id, p.reason, gate); err != nil {
		if errors.Is(err, engine.ErrRestartDeferred) {
			// The old core kept running; retry the same revision next tick.
			st.pending = p
			return nil
		}
		st.err = err.Error()
		if errors.Is(err, errInvalidRevision) {
			// Keep the last good config and leave the next fetch eligible;
			// retrying a deterministically invalid revision would jam the
			// scheduler even after the provider publishes a valid list.
			st.failures++
			st.nextRetry = time.Now().Add(fetchBackoff(st.failures))
			d.audit("subscription", "Subscription update rejected", id, "error", err.Error())
			return err
		}
		// A transient environment failure backs off activation but keeps
		// downloads eligible, and never carries permission to interrupt live
		// traffic into later automatic retries.
		st.applyFailures++
		st.nextApplyRetry = time.Now().Add(applyBackoff(st.applyFailures))
		st.pending = p
		return err
	}
	st.applyFailures = 0
	st.nextApplyRetry = time.Time{}
	return nil
}

// ApplyPendingSubscription applies the staged server list now, bypassing the
// idle gate for this one attempt. The revision must match the staged update
// the panel displayed; a stale revision is rejected so a concurrent refresh
// cannot slip a different list under the operator's confirmation. It never
// re-downloads the feed, so the override works even when the provider has
// become unreachable.
func (d *Daemon) ApplyPendingSubscription(ctx context.Context, id, revision string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil || d.closed {
		return fmt.Errorf("daemon is not running")
	}
	if d.cfg.SubscriptionByID(id) == nil {
		return fmt.Errorf("unknown subscription %q", id)
	}
	st := d.subs[id]
	if st == nil || st.pending == nil {
		return fmt.Errorf("subscription %q has no pending update", id)
	}
	if revision == "" || st.pending.revision != revision {
		return fmt.Errorf("%w: refresh the panel and review the current pending list", ErrStaleRevision)
	}
	if err := d.applyPendingLocked(ctx, id, true); err != nil {
		return err
	}
	if st.pending != nil {
		return fmt.Errorf("subscription %q update is still pending", id)
	}
	return nil
}

// engineInputChangedLocked reports whether applying next would restart the
// sing-box core, using the same byte comparison the engine applies.
func (d *Daemon) engineInputChangedLocked(next *model.Config) bool {
	prevOut, err := compile.Compile(compile.Input{Config: d.cfg, Neighbors: d.neighbors, RuleSetDir: d.opt.RuleSetDir})
	if err != nil {
		return true
	}
	nextOut, err := compile.Compile(compile.Input{Config: next, Neighbors: d.neighbors, RuleSetDir: d.opt.RuleSetDir})
	if err != nil {
		return true
	}
	return !bytes.Equal(prevOut.SingBox, nextOut.SingBox)
}

// applySubscriptionConfigLocked applies and saves a refreshed configuration.
// gate, when set, is re-checked by the engine after it pauses admission and
// drains in-flight flows, right before the core swap.
func (d *Daemon) applySubscriptionConfigLocked(ctx context.Context, cfg *model.Config, id, reason string, gate func() bool) error {
	// Compile assumes Validate already ran; a feed can materialize members
	// that are engine-valid but forbidden for the current routing targets,
	// and persisting those would break the next startup.
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("%w: %v", errInvalidRevision, err)
	}
	if _, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: d.opt.RuleSetDir}); err != nil {
		return fmt.Errorf("%w: the refreshed server list does not compile", errInvalidRevision)
	}
	parent := d.runCtx
	if parent == nil {
		parent = context.Background()
	}
	actx, cancel := context.WithTimeout(parent, time.Minute)
	defer cancel()
	// Constructor-level validation against the active build: a lite core has
	// no VMess constructor, and staging such a feed would otherwise fail at
	// activation and jam every later download behind the rejected revision.
	// Validate profiles only: the full compiled config references rule-set
	// files that are not published until the apply below.
	validationRaw, err := compile.ConnectionValidationConfig(cfg)
	if err != nil {
		return fmt.Errorf("%w: the refreshed server list does not compile", errInvalidRevision)
	}
	if err := engine.Validate(actx, validationRaw); err != nil {
		return fmt.Errorf("%w: the core rejected the refreshed server list", errInvalidRevision)
	}
	if gate != nil {
		actx = engine.WithRestartGate(actx, gate)
	}
	actx = WithActor(actx, Actor{Who: "subscription", From: id})
	if err := d.applyConfigLocked(actx, cfg, true); err != nil {
		return err
	}
	st := d.subStateLocked(id)
	st.lastUpdated = time.Now()
	st.err = ""
	d.audit("subscription", "Subscription updated", id, "ok", "server list refreshed ("+reason+")")
	d.wakeSubs()
	return nil
}

// stageRefreshedConfig materializes parsed servers as member connections,
// preserving disabled flags and remapping a manual selection by endpoint.
// changed reports any persisted difference; whether the engine restarts is
// decided later from the compiled input bytes.
func stageRefreshedConfig(cfg *model.Config, subID string, servers []subscription.Server) (next *model.Config, changed bool) {
	next = cfg.Clone()
	sub := next.SubscriptionByID(subID)
	old := map[string]model.Connection{}
	var kept []model.Connection
	for _, cn := range next.Connections {
		if cn.Subscription == subID {
			old[cn.ID] = cn
			continue
		}
		kept = append(kept, cn)
	}
	used := map[string]bool{}
	for _, cn := range kept {
		used[cn.ID] = true
	}
	// Index old members by endpoint so a credential rotation (which changes
	// the fingerprint ID) carries the operator's disabled intent across a
	// unique match instead of silently re-enabling a disabled server.
	oldByKey := map[string][]model.Connection{}
	for _, cn := range old {
		if k := connectionServerKey(cn); k != "" {
			oldByKey[k] = append(oldByKey[k], cn)
		}
	}
	var fresh []model.Connection
	for _, s := range servers {
		fp := s.Fingerprint()
		id := subID + "-" + fp
		for n := 2; used[id]; n++ {
			id = fmt.Sprintf("%s-%s-%d", subID, fp, n)
		}
		used[id] = true
		cn := model.Connection{ID: id, Name: s.Name, Subscription: subID}
		if s.Link != "" {
			cn.Type, cn.Link = model.ConnLink, s.Link
		} else {
			cn.Type, cn.Outbound = model.ConnSingBox, s.Outbound
		}
		if prev, ok := old[id]; ok {
			cn.Disabled = prev.Disabled
		} else if k := connectionServerKey(cn); k != "" {
			if matches := oldByKey[k]; len(matches) == 1 {
				cn.Disabled = matches[0].Disabled
			}
		}
		if cn.Name == "" {
			cn.Name = subscriptionServerName(s, id)
		}
		fresh = append(fresh, cn)
	}
	// Stable order keeps provider reshuffles from restarting the engine.
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].ID < fresh[j].ID })

	if sub.Mode == model.SubscriptionManual {
		// A fresh feed has no selection yet: start with the first server.
		if sub.Selected == "" && len(fresh) > 0 {
			sub.Selected = fresh[0].ID
		}
		if sub.Selected != "" {
			found := false
			for _, cn := range fresh {
				if cn.ID == sub.Selected {
					found = true
				}
			}
			if !found {
				if prev, ok := old[sub.Selected]; ok {
					key := connectionServerKey(prev)
					// Remap only on a unique endpoint match: several profiles
					// sharing a CDN address must not transfer the selection to
					// an arbitrary one. The matched member carries its disabled
					// state, so a blocked manual route stays blocked.
					var match string
					matches := 0
					for _, cn := range fresh {
						if key != "" && connectionServerKey(cn) == key {
							match = cn.ID
							matches++
						}
					}
					if matches == 1 {
						sub.Selected = match
						found = true
					}
				}
				if !found {
					sub.Mode, sub.Selected = model.SubscriptionAuto, ""
				}
			}
		}
	}

	// Keep members where the feed lived before, for readable YAML.
	insert := len(kept)
	if first := firstMemberIndex(cfg, subID); first >= 0 && first < insert {
		insert = first
	}
	conns := make([]model.Connection, 0, len(kept)+len(fresh))
	conns = append(conns, kept[:insert]...)
	conns = append(conns, fresh...)
	conns = append(conns, kept[insert:]...)
	next.Connections = conns
	changed = len(cfg.Connections) != len(next.Connections) || !slices.EqualFunc(cfg.Connections, next.Connections, func(a, b model.Connection) bool {
		return a.ID == b.ID && a.Name == b.Name && a.Disabled == b.Disabled && a.Subscription == b.Subscription
	})
	return next, changed
}

func firstMemberIndex(cfg *model.Config, subID string) int {
	for i, cn := range cfg.Connections {
		if cn.Subscription == subID {
			return i
		}
	}
	return -1
}

func subscriptionServerName(s subscription.Server, fallback string) string {
	if o, err := s.ParseOutbound(); err == nil {
		if host, _ := o["server"].(string); host != "" {
			return host
		}
	}
	return fallback
}

// connectionServerKey identifies an endpoint across credential rotations.
func connectionServerKey(cn model.Connection) string {
	s := subscription.Server{Link: cn.Link, Outbound: cn.Outbound}
	o, err := s.ParseOutbound()
	if err != nil {
		return ""
	}
	typ, _ := o["type"].(string)
	host, _ := o["server"].(string)
	return fmt.Sprintf("%s|%s|%v", typ, host, o["server_port"])
}

// pickSubscription chooses the active member. Manual mode honors the selected
// server and blocks when it is disabled; auto mode keeps a healthy current
// member unless another is clearly faster, and moves to the best responsive
// member once the current is down.
func pickSubscription(sc compile.SubscriptionChain, cur string, hs map[string]*health, now time.Time, downAfter time.Duration) string {
	if len(sc.Members) == 0 {
		return ""
	}
	if sc.Members[0] == model.TargetBlock {
		return model.TargetBlock
	}
	if sc.Mode == model.SubscriptionManual {
		if slices.Contains(sc.Members, sc.Selected) {
			return sc.Selected
		}
		return sc.Members[0]
	}
	if !slices.Contains(sc.Members, cur) {
		cur = sc.Members[0]
	}
	best := ""
	var bestLatency time.Duration
	for _, m := range sc.Members {
		h := hs[m]
		if h == nil || !h.known || !h.ok {
			continue
		}
		if best == "" || h.latency < bestLatency {
			best, bestLatency = m, h.latency
		}
	}
	h := hs[cur]
	if h != nil && h.known && h.ok {
		// A substantial margin avoids flapping between close servers.
		if best != "" && best != cur && bestLatency*2 < h.latency && h.latency-bestLatency > 50*time.Millisecond {
			return best
		}
		return cur
	}
	if h != nil && h.down(now, downAfter) && best != "" {
		return best
	}
	return cur
}

// switchSubscriptionsLocked selects each subscription's active member.
func (d *Daemon) switchSubscriptionsLocked(now time.Time) {
	downAfter := time.Duration(d.cfg.Failover.DownAfter) * time.Second
	for _, sc := range d.subChains {
		cur := d.active[sc.ID]
		next := pickSubscription(sc, cur, d.health, now, downAfter)
		if next == "" || next == cur {
			continue
		}
		if !d.eng.Select(sc.Tag, next) {
			d.log.Error("subscription selector did not switch", "subscription", sc.ID, "to", next)
			continue
		}
		d.active[sc.ID] = next
		d.log.Info("subscription switched server", "subscription", sc.ID, "from", cur, "to", next)
		d.audit("subscription", "Subscription server selected", sc.ID, "ok",
			fmt.Sprintf("«%s» now routes via «%s»", d.subscriptionName(sc.ID), d.connName(next)))
	}
}

func (d *Daemon) subscriptionName(id string) string {
	if s := d.cfg.SubscriptionByID(id); s != nil && s.Name != "" {
		return s.Name
	}
	return id
}

// SubscriptionInfo exposes feed state and runtime selection to the panel.
type SubscriptionInfo struct {
	Active        string                 `json:"active"`
	Members       []string               `json:"members"`
	LastCheck     time.Time              `json:"last_check,omitempty"`
	LastUpdated   time.Time              `json:"last_updated,omitempty"`
	Error         string                 `json:"error,omitempty"`
	Userinfo      *subscription.Userinfo `json:"userinfo,omitempty"`
	Pending       bool                   `json:"pending"`
	PendingSince  time.Time              `json:"pending_since,omitempty"`
	PendingReason string                 `json:"pending_reason,omitempty"`
	// PendingRevision binds Apply-now to the exact staged list the panel shows.
	PendingRevision string    `json:"pending_revision,omitempty"`
	NextCheck       time.Time `json:"next_check,omitempty"`
}

// subscriptionInfoLocked snapshots feed state while d.mu is held.
func (d *Daemon) subscriptionInfoLocked() map[string]SubscriptionInfo {
	if len(d.subChains) == 0 {
		return nil
	}
	out := map[string]SubscriptionInfo{}
	for _, sc := range d.subChains {
		info := SubscriptionInfo{Active: d.active[sc.ID], Members: sc.Members}
		if info.Active == "" {
			info.Active = sc.DefaultMember()
		}
		if st := d.subs[sc.ID]; st != nil {
			info.LastCheck, info.LastUpdated, info.Error, info.Userinfo = st.lastCheck, st.lastUpdated, st.err, st.userinfo
			if st.pending != nil {
				info.Pending, info.PendingSince, info.PendingReason = true, st.pending.since, st.pending.reason
				info.PendingRevision = st.pending.revision
			}
		}
		if s := d.cfg.SubscriptionByID(sc.ID); s != nil && s.AutoUpdate && !s.Disabled {
			base := info.LastCheck
			if base.IsZero() {
				base = d.started
			}
			info.NextCheck = base.Add(time.Duration(s.RefreshInterval) * time.Second)
		}
		out[sc.ID] = info
	}
	return out
}

// pruneSubsLocked discards state for subscriptions removed from the config.
func (d *Daemon) pruneSubsLocked() {
	for id := range d.subs {
		if d.cfg.SubscriptionByID(id) == nil {
			delete(d.subs, id)
		}
	}
}

// syncSubGenerationsLocked invalidates staged work when a feed's URL or
// enabled state changes, so a download started under the old source can never
// stage or apply under the new one.
func (d *Daemon) syncSubGenerationsLocked(prev, next *model.Config) {
	if prev == nil {
		return
	}
	for _, s := range next.Subscriptions {
		st := d.subs[s.ID]
		if st == nil {
			continue
		}
		old := prev.SubscriptionByID(s.ID)
		if old == nil || old.URL != s.URL || old.Disabled != s.Disabled {
			st.generation++
			st.pending = nil
		}
	}
}

// retryPersistLocked retries an applied-but-unsaved configuration without
// another engine restart, so a transient YAML write failure cannot leave the
// router running credentials a reload would lose.
func (d *Daemon) retryPersistLocked() {
	if d.unsaved == nil {
		return
	}
	if d.unsaved != d.cfg {
		// A rollback or a newer apply superseded the unsaved draft.
		d.unsaved = nil
		return
	}
	if err := d.persistConfig(d.unsaved, false); err != nil {
		d.log.Debug("configuration still not saved", "err", err)
		return
	}
	d.unsaved = nil
	d.audit("system", "Configuration saved", "config", "ok", "deferred persistence succeeded")
}

// retireRemovedLocked drops tracker history and rule-set files for connection
// IDs removed from the config once their last flow closes, so repeated
// credential rotations do not grow router memory and disk without bound.
func (d *Daemon) retireRemovedLocked() {
	for tag := range d.retiredTags {
		if !d.stats.Retire(tag) {
			continue
		}
		delete(d.retiredTags, tag)
		name := "clients-full-" + tag + ".json"
		if err := os.Remove(filepath.Join(d.opt.RuleSetDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			d.log.Warn("retired rule-set file not removed", "file", name, "err", err)
		}
	}
}

// trackRemovedConnectionsLocked records IDs dropped by a successful apply for
// later retirement.
func (d *Daemon) trackRemovedConnectionsLocked(prev, next *model.Config) {
	if prev == nil {
		return
	}
	kept := make(map[string]bool, len(next.Connections))
	for _, cn := range next.Connections {
		kept[cn.ID] = true
	}
	for _, cn := range prev.Connections {
		if !kept[cn.ID] {
			if d.retiredTags == nil {
				d.retiredTags = map[string]bool{}
			}
			d.retiredTags[cn.ID] = true
		}
	}
}

// pruneClientClassFiles removes clients-full-*.json files the current compile
// no longer references (retired members and deleted connections).
func (d *Daemon) pruneClientClassFiles(ruleSets map[string][]byte) {
	entries, err := os.ReadDir(d.opt.RuleSetDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "clients-full-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		if _, ok := ruleSets[name]; ok {
			continue
		}
		os.Remove(filepath.Join(d.opt.RuleSetDir, name))
	}
}