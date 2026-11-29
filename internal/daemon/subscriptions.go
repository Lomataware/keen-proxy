package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// MaxConfigJSONBytes is the JSON request limit for a complete operator
// configuration. Feed updates must leave that configuration API-editable.
const MaxConfigJSONBytes = 8 << 20

// errInvalidRevision marks a staged feed that cannot apply against the
// current config. Retrying it every tick would block all future fetches, so
// it is discarded with backoff instead.
var errInvalidRevision = errors.New("invalid subscription revision")

// ErrStaleRevision reports a refresh or Apply-now request whose source,
// configuration, or staged list is no longer current.
var ErrStaleRevision = errors.New("subscription revision is stale")

// subState tracks one applied source generation. An in-flight fetch holds the
// pointer, so replacing the state invalidates it even if the URL changes back.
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
	// applyFailures backs off transient activation failures without starving
	// later downloads: a stuck revision must not stop the feed refreshing.
	applyFailures  int
	nextApplyRetry time.Time
}

// pendingSubscriptionUpdate is a fetched server list waiting for an idle
// window so the engine restart does not drop live calls and streams. It keeps
// servers, not a full config: applying rebases them onto the current config so
// user edits made while waiting are never overwritten.
type pendingSubscriptionUpdate struct {
	servers  []subscription.Server
	since    time.Time
	reason   string // periodic, health, manual, initial
	revision string // unique to this staging, not a content hash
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
		if st.pending != nil {
			d.applyPendingLocked(ctx, s.ID, false)
		}
		// Downloads stay eligible while a revision is stuck in apply backoff:
		// the provider may publish a list the current config accepts.
		if st.fetching || now.Before(st.nextRetry) {
			continue
		}
		switch {
		case st.pending == nil && len(d.cfg.SubscriptionMembers(s.ID)) == 0:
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
	d.mu.Unlock()

	body, userinfo, err := subscription.Fetch(ctx, url)
	var servers []subscription.Server
	if err == nil {
		servers, err = subscription.Parse(body)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.subs[id] != st {
		return fmt.Errorf("%w: subscription source changed while downloading", ErrStaleRevision)
	}
	st.fetching = false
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
	if st.pending != nil && reflect.DeepEqual(st.pending.servers, servers) {
		// Keep the token and apply backoff of the same still-pending update.
		return d.applyPendingLocked(ctx, id, false)
	}
	st.pending = &pendingSubscriptionUpdate{servers: servers, since: time.Now(), reason: reason, revision: d.nextRevisionLocked()}
	st.applyFailures = 0
	st.nextApplyRetry = time.Time{}
	return d.applyPendingLocked(ctx, id, false)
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
	if st == nil || st.pending == nil || (!force && time.Now().Before(st.nextApplyRetry)) {
		return nil
	}
	p := st.pending
	// Rebase onto the current config so concurrent user edits survive.
	next, changed := stageRefreshedConfig(d.cfg, id, p.servers)
	if !changed {
		st.pending = nil
		return nil
	}
	st.pending = nil
	err := d.applySubscriptionConfigLocked(ctx, next, id, p.reason, force)
	if err != nil && !errors.Is(err, errConfigNotSaved) {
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
	// Once the list is live, even if unsaved, only the YAML write can retry.
	st.applyFailures = 0
	st.nextApplyRetry = time.Time{}
	return err
}

// ApplyPendingSubscription applies the staged server list now, bypassing the
// idle gate for this one attempt. Both the config and staged list must match
// what the operator confirmed. It never re-downloads the feed, so the override
// works even when the provider has become unreachable.
func (d *Daemon) ApplyPendingSubscription(ctx context.Context, id, configRevision, pendingRevision string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil || d.closed {
		return fmt.Errorf("daemon is not running")
	}
	if configRevision == "" || configRevision != d.cfg.Revision {
		return fmt.Errorf("%w: reload the panel and review the current configuration", ErrStaleRevision)
	}
	if d.cfg.SubscriptionByID(id) == nil {
		return fmt.Errorf("unknown subscription %q", id)
	}
	st := d.subs[id]
	if st == nil || st.pending == nil || pendingRevision == "" || st.pending.revision != pendingRevision {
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

// applySubscriptionConfigLocked validates and activates a refreshed configuration.
func (d *Daemon) applySubscriptionConfigLocked(ctx context.Context, cfg *model.Config, id, reason string, force bool) error {
	// Compile assumes Validate already ran; a feed can materialize members
	// that are engine-valid but forbidden for the current routing targets,
	// and persisting those would break the next startup.
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("%w: %v", errInvalidRevision, err)
	}
	if err := d.checkRefreshedConfigSizeLocked(cfg); err != nil {
		return err
	}
	var gate func() bool
	if !force && d.engineInputChangedLocked(cfg) {
		var downMembers []string
		if d.subscriptionDownLocked(id, time.Now()) {
			downMembers = d.cfg.ActiveSubscriptionMembers(id)
		}
		// The engine pauses admission and drains in-flight flows before
		// repeating the check. A new flow cannot slip into the core swap.
		if d.stats.IdleCountExcluding(downMembers) > 0 {
			return engine.ErrRestartDeferred
		}
		gate = func() bool { return d.stats.IdleCountExcluding(downMembers) == 0 }
	}
	// The real apply compiles with the current network topology. Do not
	// classify failures from a topology-free preview as feed rejection.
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
	err = d.applyConfigLocked(actx, cfg, true)
	if err != nil && !errors.Is(err, errConfigNotSaved) {
		return err
	}
	st := d.subStateLocked(id)
	st.lastUpdated = time.Now()
	st.err = ""
	if errors.Is(err, errConfigNotSaved) {
		d.audit("subscription", "Subscription updated", id, "warn", "server list refreshed ("+reason+"); configuration save pending")
		return err
	}
	d.audit("subscription", "Subscription updated", id, "ok", "server list refreshed ("+reason+")")
	return err
}

var errConfigJSONTooLarge = errors.New("configuration JSON too large")

type configJSONBudget int

func (b *configJSONBudget) Write(p []byte) (int, error) {
	if len(p) > int(*b) {
		return 0, errConfigJSONTooLarge
	}
	*b -= configJSONBudget(len(p))
	return len(p), nil
}

func (d *Daemon) checkRefreshedConfigSizeLocked(cfg *model.Config) error {
	snapshot := *cfg
	snapshot.Revision = d.revisionToken(d.revisionSeq + 1)
	// Match GET /api/config's v1 encoding, including the committed revision
	// and trailing newline. Stream into a bounded counter, not a second copy.
	budget := configJSONBudget(MaxConfigJSONBytes - 1)
	err := jsonv2.MarshalWrite(&budget, &snapshot, json.DefaultOptionsV1())
	switch {
	case errors.Is(err, errConfigJSONTooLarge):
		return fmt.Errorf("%w: the refreshed list would make the configuration exceed %d bytes; use a smaller feed or remove unused configuration and refresh again", errInvalidRevision, MaxConfigJSONBytes)
	case err != nil:
		return fmt.Errorf("%w: the refreshed list cannot be saved as JSON; check the feed format and refresh again", errInvalidRevision)
	default:
		return nil
	}
}

// stageRefreshedConfig materializes parsed servers as member connections,
// preserving disabled flags and remapping a manual pin only on a safe rotation.
// changed reports any persisted difference; whether the engine restarts is
// decided later from the compiled input bytes.
func stageRefreshedConfig(cfg *model.Config, subID string, servers []subscription.Server) (next *model.Config, changed bool) {
	next = cfg.Clone()
	sub := next.SubscriptionByID(subID)
	old := map[string]model.Connection{}
	var hasIntent bool
	var kept []model.Connection
	for _, cn := range next.Connections {
		if cn.Subscription == subID {
			old[cn.ID] = cn
			hasIntent = hasIntent || cn.Disabled || cn.ID == sub.Selected
			continue
		}
		kept = append(kept, cn)
	}
	used := map[string]bool{}
	for _, cn := range kept {
		used[cn.ID] = true
	}
	var rotated bool
	fresh := make([]model.Connection, 0, len(servers))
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
		} else {
			rotated = true
		}
		if cn.Name == "" {
			cn.Name = subscriptionServerName(s, id)
		}
		fresh = append(fresh, cn)
	}
	if rotated && hasIntent {
		carryRotationIntent(old, fresh, sub)
	}
	// Stable order keeps provider reshuffles from restarting the engine.
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].ID < fresh[j].ID })

	if sub.Mode == model.SubscriptionManual && !sub.SelectionRequired {
		switch {
		case sub.Selected == "" && len(fresh) > 0:
			// Only first materialization is allowed to make a manual choice.
			sub.Selected = fresh[0].ID
		case sub.Selected != "" && !slices.ContainsFunc(fresh, func(cn model.Connection) bool { return cn.ID == sub.Selected }):
			sub.Selected, sub.SelectionRequired = "", true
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
	changed = *sub != *cfg.SubscriptionByID(subID) || !slices.EqualFunc(cfg.Connections, next.Connections, func(a, b model.Connection) bool {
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

// carryRotationIntent matches credentials changed on an otherwise identical
// profile, and only when that profile is unique on both sides. Exact ID
// matches already retain their own intent and take precedence.
func carryRotationIntent(old map[string]model.Connection, fresh []model.Connection, sub *model.Subscription) {
	oldIDs := make(map[string]string, len(old))
	for id, cn := range old {
		if key := connectionRotationKey(cn); key != "" {
			if _, duplicate := oldIDs[key]; duplicate {
				oldIDs[key] = ""
			} else {
				oldIDs[key] = id
			}
		}
	}
	newIndices := make(map[string]int, len(fresh))
	for i, cn := range fresh {
		if key := connectionRotationKey(cn); oldIDs[key] != "" {
			if _, duplicate := newIndices[key]; duplicate {
				newIndices[key] = -1
			} else {
				newIndices[key] = i
			}
		}
	}
	for key, i := range newIndices {
		if i < 0 {
			continue
		}
		cn := &fresh[i]
		if _, exact := old[cn.ID]; exact {
			continue
		}
		prev := old[oldIDs[key]]
		cn.Disabled = prev.Disabled
		if sub.Selected == prev.ID {
			sub.Selected = cn.ID
		}
	}
}

func connectionRotationKey(cn model.Connection) string {
	s := subscription.Server{Link: cn.Link, Outbound: cn.Outbound}
	o, err := s.ParseOutbound()
	host, _ := o["server"].(string)
	if err != nil || host == "" || (o["server_port"] == nil && o["server_ports"] == nil) {
		return ""
	}
	identity := make(map[string]any, len(o))
	for k, v := range o {
		switch k {
		case "tag", "uuid", "username", "password", "auth", "auth_str", "obfs_password":
			// Keep TLS and transport identity, not client credentials.
		case "obfs":
			if fields, ok := v.(map[string]any); ok {
				if _, hasPassword := fields["password"]; hasPassword {
					fields = maps.Clone(fields)
					delete(fields, "password")
				}
				v = fields
			}
			identity[k] = v
		default:
			identity[k] = v
		}
	}
	raw, err := json.Marshal(identity)
	if err != nil {
		return ""
	}
	return string(raw)
}

// pickSubscription chooses the active member. Manual mode honors the selected
// server and blocks when it is disabled; auto mode keeps a healthy current
// member unless another is clearly faster, and moves to the best responsive
// member once the current is down.
func pickSubscription(sc compile.SubscriptionChain, cur string, hs map[string]*health, now time.Time, downAfter time.Duration) string {
	if sc.Mode == model.SubscriptionManual || len(sc.Members) == 0 || sc.Members[0] == model.TargetBlock {
		return sc.DefaultMember()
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

// prepareSubscriptionChanges removes old-source members before validation
// when a URL is changed. Persisting the replacement as an empty feed both
// blocks old credentials and schedules the first download after a restart.
func prepareSubscriptionChanges(prev, next *model.Config) {
	if prev == nil {
		return
	}
	var changed map[string]bool
	for i := range next.Subscriptions {
		s := &next.Subscriptions[i]
		old := prev.SubscriptionByID(s.ID)
		if old == nil {
			continue
		}
		if s.Mode == model.SubscriptionManual && s.Selected == "" && old.SelectionRequired {
			s.SelectionRequired = true
		}
		if old.URL != s.URL {
			if changed == nil {
				changed = make(map[string]bool)
			}
			changed[s.ID] = true
			if s.Mode == model.SubscriptionManual && (s.Selected != "" || old.Selected != "" || old.SelectionRequired) {
				s.Selected, s.SelectionRequired = "", true
			}
		}
	}
	if len(changed) > 0 {
		next.Connections = slices.DeleteFunc(next.Connections, func(cn model.Connection) bool { return changed[cn.Subscription] })
	}
}

// syncSubscriptionSourcesLocked invalidates state only on commit, after the
// new configuration is known to be live (even if its save is still pending).
func (d *Daemon) syncSubscriptionSourcesLocked(prev, next *model.Config) {
	if prev == nil {
		return
	}
	for id := range d.subs {
		old, s := prev.SubscriptionByID(id), next.SubscriptionByID(id)
		if old == nil || s == nil || old.URL != s.URL || old.Disabled != s.Disabled {
			delete(d.subs, id)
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
		if d.cfg.SubscriptionByID(tag) != nil {
			continue // a subscription may reuse this connection's class name
		}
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
		delete(d.retiredTags, cn.ID)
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
