package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// DomainStatus reports cached DNS routes and file-write status, without certifying
// that the engine has reloaded those files.
type DomainStatus struct {
	Records     []domaincache.Record `json:"records"`
	Conflicts   map[string][]string  `json:"conflicts"`
	Limited     bool                 `json:"limited"`
	Error       string               `json:"error,omitempty"`
	WrittenAt   time.Time            `json:"written_at"`
	Application string               `json:"application"`
	Demo        bool                 `json:"demo,omitempty"`
}

// observeDomain retains device DNS answers only for currently configured
// domains. The frontend supplies the wire receipt time, so a reply delayed
// behind the cache lock cannot look newer than a service answer that already
// committed. Short-lived visible addresses advance the rule-file publication
// and carry their own deadline so a window shorter than the coalescing pause is
// not missed.
func (d *Daemon) observeDomain(name string, m *dns.Msg, receivedAt time.Time) {
	cfg := d.live.Load()
	name = domaincache.Normalize(name)
	if cfg != nil && compile.MatchesDomain(cfg, name) {
		pub := d.domains.ObserveAtState(name, m, "observed", receivedAt)
		now := time.Now()
		if pub.Revision > d.domainPublished.Load() && publicationUrgent(m, receivedAt, pub, now) {
			d.requestDomainPublication(pub.Deadline)
		}
		if shortTTL(m, receivedAt, now) {
			d.wakeDomains()
		}
	}
}

// publicationUrgent reports whether a visible change needs a write before the
// next ordinary scan: either an address it just made visible expires within the
// short-lifetime window, or the answer itself has little life left.
func publicationUrgent(m *dns.Msg, receivedAt time.Time, pub domaincache.Publication, now time.Time) bool {
	if !pub.Deadline.IsZero() && !pub.Deadline.After(now.Add(domainShortLifetime)) {
		return true
	}
	return shortTTL(m, receivedAt, now)
}

// shortTTL reports an answer whose original TTL is already short, or whose
// remaining lifetime from the wire receipt is shorter than one scheduler scan.
// The second check uses the receipt, so a long original TTL delayed behind
// route journaling or the observer still counts as short and wakes the
// publisher before the address expires. The original clause also covers clock
// skew between a test's cache clock and the wall clock.
func shortTTL(m *dns.Msg, receivedAt, now time.Time) bool {
	if m == nil {
		return false
	}
	for _, rr := range m.Answer {
		var ttl uint32
		switch rr := rr.(type) {
		case *dns.A:
			ttl = rr.Hdr.Ttl
		case *dns.CNAME:
			ttl = rr.Hdr.Ttl
		default:
			continue
		}
		if ttl == 0 {
			continue
		}
		if ttl <= 2 {
			return true
		}
		if !receivedAt.Add(time.Duration(ttl) * time.Second).After(now.Add(domainShortLifetime)) {
			return true
		}
	}
	return false
}

// wakeDomains asks the scheduler to re-evaluate without waiting for its next scan.
func (d *Daemon) wakeDomains() {
	select {
	case d.domainWake <- struct{}{}:
	default:
	}
}

// requestDomainPublication asks the scheduler to rewrite changed rule sets and
// carries the earliest expiry that makes the write urgent. The one-slot channel
// wakes the loop; the deadline is merged under domainUrgentMu so a burst cannot
// drop an earlier window. The scheduler bypasses its coalescing floor only when
// that deadline falls inside the pause.
func (d *Daemon) requestDomainPublication(deadline time.Time) {
	d.domainUrgentMu.Lock()
	if !deadline.IsZero() && (d.domainUrgentAt.IsZero() || deadline.Before(d.domainUrgentAt)) {
		d.domainUrgentAt = deadline
	}
	d.domainUrgentMu.Unlock()
	select {
	case d.domainUrgent <- struct{}{}:
	default:
	}
}

// domainRecords filters fresh cache records against the current configuration.
func (d *Daemon) domainRecords() []domaincache.Record {
	records, _ := d.domainSnapshot()
	return records
}

func (d *Daemon) domainSnapshot() ([]domaincache.Record, uint64) {
	view := d.domainView()
	return view.records, view.revision
}

// domainView is one pruned cache projection filtered to the live configuration,
// with the publication counters and deadlines observed under the same locks.
type domainView struct {
	records           []domaincache.Record
	revision          uint64
	promotions        uint64
	promotionDeadline time.Time
	openingAt         time.Time
	openingUntil      time.Time
}

func (d *Daemon) domainView() domainView {
	cfg := d.live.Load()
	if cfg == nil {
		return domainView{}
	}
	return d.domainViewWith(compile.NewDomainMatcher(cfg))
}

// domainViewWith projects the cache through an already-built matcher, so a
// scheduler pass that first read deadlines does not index the configuration
// twice.
func (d *Daemon) domainViewWith(matcher *compile.DomainMatcher) domainView {
	projection := d.domains.Projection(nil)
	records := projection.Records
	out := records[:0]
	view := domainView{revision: projection.Revision, promotions: projection.Promotions, promotionDeadline: projection.PromotionDeadline}
	for _, r := range records {
		if !matcher.Match(r.Name) {
			continue
		}
		out = append(out, r)
		if r.OpeningAt.IsZero() {
			continue
		}
		if view.openingAt.IsZero() || r.OpeningAt.Before(view.openingAt) {
			view.openingAt = r.OpeningAt
		}
		if view.openingUntil.IsZero() || r.OpeningUntil.Before(view.openingUntil) {
			view.openingUntil = r.OpeningUntil
		}
	}
	view.records = out
	return view
}

// Domains returns cache records, shared-IP conflicts, and the latest write status.
func (d *Daemon) Domains() DomainStatus {
	records := d.domainRecords()
	st := DomainStatus{Records: records, Conflicts: map[string][]string{}, Limited: d.domains.Limited(), Application: "files_written_reload_pending"}
	st.Conflicts = domainConflicts(d.live.Load(), records)
	for _, r := range records {
		st.Limited = st.Limited || r.Limited
	}
	d.domainMu.Lock()
	st.WrittenAt = d.domainWritten
	st.Error = d.domainError
	d.domainMu.Unlock()
	return st
}
func recordsMap(records []domaincache.Record) map[string][]string {
	out := map[string][]string{}
	for _, r := range records {
		for _, a := range r.Addresses {
			out[r.Name] = append(out[r.Name], a.IP)
		}
	}
	return out
}

// flushDomains serializes with Apply, preventing stale writes after group edits.
// It reports whether the rule files reflect the projection; a false result
// leaves revision and promotion watermarks unconfirmed for a retry.
func (d *Daemon) flushDomains() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil {
		return false
	}
	ok := d.writeDNSLocked()
	if ok && d.domainError == "" {
		d.cleanDNSFilesLocked()
	}
	return ok
}

// writeDNSLocked writes changed DNS fallback sets while d.mu is held, and records
// write progress under domainMu. Promotion deadlines are acknowledged only
// after the files reflect them; a failed write leaves them pending.
func (d *Daemon) writeDNSLocked() bool {
	view := d.domainView()
	sets := compile.DNSRuleSets(d.cfg, recordsMap(view.records))
	fingerprint, _ := json.Marshal(sets)
	d.domainMu.Lock()
	if bytes.Equal(fingerprint, d.domainFingerprint) && d.domainError == "" {
		d.domainPublished.Store(view.revision)
		d.domainMu.Unlock()
		d.domains.AcknowledgePromotions(view.promotions)
		return true
	}
	for name, raw := range sets {
		if err := writeFile(filepath.Join(d.opt.RuleSetDir, name), raw, 0o644); err != nil {
			d.domainError = err.Error()
			d.domainMu.Unlock()
			return false
		}
	}
	d.domainFingerprint = fingerprint
	d.domainWritten = time.Now()
	d.domainError = ""
	d.domainPublished.Store(view.revision)
	d.domainMu.Unlock()
	d.domains.AcknowledgePromotions(view.promotions)
	return true
}

// domainGeneration cancels in-flight refreshes when the applied configuration changes.
type domainGeneration struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// resetDomainGeneration publishes a fresh refresh lifetime and cancels the previous one.
func (d *Daemon) resetDomainGeneration() {
	ctx, cancel := context.WithCancel(context.Background())
	old := d.domainGeneration.Swap(&domainGeneration{ctx, cancel})
	if old != nil {
		old.cancel()
	}
}

const (
	// maxDomainsPerRefresh bounds one API refresh request; the background
	// scheduler dispatches at most one name per free resolver slot.
	maxDomainsPerRefresh = 100
	// domainRetryFloor spaces retries after a failed or empty answer.
	domainRetryFloor = 30 * time.Second
	// domainFlushInterval is the ordinary rule-set publication cadence.
	domainFlushInterval = time.Second
	// domainUrgentFlushInterval spaces urgent rebuilds so short-TTL answers
	// can advance publication without rebuilding on each completion.
	domainUrgentFlushInterval = 100 * time.Millisecond
	// domainShortLifetime is the remaining lifetime below which an answer must
	// wake the publisher before the ordinary scan.
	domainShortLifetime = 2 * time.Second
	// domainProbeInterval spaces background admission of an unknown name once
	// the cache has no free slot. It is measured from the last capacity-taking
	// admission, so a just-filled free slot or replacement cannot immediately
	// start an eviction/refresh loop.
	domainProbeInterval = 30 * time.Second
	// domainObservedWindow keeps a device-observed subdomain warm after its
	// last observation even when the configuration only matches its parent.
	domainObservedWindow = 10 * time.Minute
)

// domainQueryContext cancels one query when its configuration generation is replaced.
func (d *Daemon) domainQueryContext(ctx context.Context, g *domainGeneration) (context.Context, context.CancelFunc) {
	if g == nil {
		return ctx, func() {}
	}
	cctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(g.ctx, cancel)
	return cctx, func() {
		stop()
		cancel()
	}
}

// queryDomain performs one lookup without touching the cache. The receipt time
// is the winning upstream exchange time, captured before any caller lock, so a
// reply held behind d.mu keeps the lifetime measured from the wire; synthetic
// failures use the local failure time. DNS failures are returned for the
// caller to record; cancellation is not a DNS failure.
func queryDomain(ctx context.Context, resolver *dnsfront.Server, name string) (*dns.Msg, string, time.Time) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, receivedAt := resolver.ResolveRaw(qctx, q)
	if receivedAt.IsZero() {
		receivedAt = time.Now()
	}
	if qctx.Err() != nil {
		if ctx.Err() != nil {
			return nil, "", receivedAt
		}
		return nil, "DNS: timeout", receivedAt
	}
	if resp.Rcode != dns.RcodeSuccess || resp.Truncated {
		return nil, "DNS: " + dns.RcodeToString[resp.Rcode], receivedAt
	}
	return resp, "", receivedAt
}

// commitDomain records an answer only while its configuration generation is
// still current, so an in-flight lookup cannot overwrite a newer generation.
// TTLs are committed against the receipt time, not the time the lock was won.
// Applied short-TTL answers can request publication before a batch completes.
// This is the explicit-refresh path: a new name takes priority admission.
func (d *Daemon) commitDomain(g *domainGeneration, cache *domaincache.Cache, name string, msg *dns.Msg, errText string, receivedAt time.Time) {
	if msg == nil && errText == "" {
		return
	}
	if g == nil {
		if msg != nil {
			cache.ObserveAt(name, msg, "resolved", receivedAt)
			return
		}
		cache.SetErrorAt(name, errText, receivedAt)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.domainGeneration.Load() != g {
		return
	}
	if msg != nil {
		pub := cache.ObserveAtState(name, msg, "resolved", receivedAt)
		now := time.Now()
		if pub.Revision > d.domainPublished.Load() && publicationUrgent(msg, receivedAt, pub, now) {
			d.requestDomainPublication(pub.Deadline)
		}
		return
	}
	cache.SetErrorAt(name, errText, receivedAt)
}

// commitScheduledDomain stores one admitted background attempt. The
// reservation replaces an evicted victim only after re-checking that it is
// still eligible; an observation that took the place first wins and the stale
// result is dropped rather than evicting again.
func (d *Daemon) commitScheduledDomain(g *domainGeneration, res domaincache.Reservation, msg *dns.Msg, errText string, receivedAt time.Time) {
	if msg == nil && errText == "" {
		d.domains.Release(res)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.domainGeneration.Load() != g {
		d.domains.Release(res)
		return
	}
	pub, stored := d.domains.CommitAttempt(res, msg, errText, receivedAt)
	if stored && msg != nil && pub.Revision > d.domainPublished.Load() && publicationUrgent(msg, receivedAt, pub, time.Now()) {
		d.requestDomainPublication(pub.Deadline)
	}
}

// domainState reads the applied configuration and its generation under the
// Apply lock, so a resolver is never paired with a different refresh lifetime.
func (d *Daemon) domainState() (*model.Config, *domainGeneration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.live.Load(), d.domainGeneration.Load()
}

// RefreshDomains resolves up to maxDomainsPerRefresh names with bounded
// concurrency. Preview uses an isolated cache; applied refreshes require names
// in the live configuration.
func (d *Daemon) RefreshDomains(ctx context.Context, names []string, preview bool) (DomainStatus, error) {
	if len(names) == 0 || len(names) > maxDomainsPerRefresh {
		return DomainStatus{}, fmt.Errorf("between 1 and %d domains required", maxDomainsPerRefresh)
	}
	cfg, g := d.domainState()
	if cfg == nil {
		return DomainStatus{}, fmt.Errorf("daemon is not running")
	}
	ctx, cancel := d.domainQueryContext(ctx, g)
	defer cancel()
	matcher := compile.NewDomainMatcher(cfg)
	clean := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		e, err := model.ParseEntry(name)
		if err != nil || e.Kind != model.EntryDomain {
			return DomainStatus{}, fmt.Errorf("invalid domain: %s", name)
		}
		if !preview && !matcher.Match(e.Domain) {
			return DomainStatus{}, fmt.Errorf("domain is not in the applied list: %s", e.Domain)
		}
		if !seen[e.Domain] {
			clean = append(clean, e.Domain)
			seen[e.Domain] = true
		}
	}
	cache := d.domains
	commitGen := g
	if preview {
		cache = domaincache.New(time.Now)
		commitGen = nil
	}
	dnsCfg := d.dnsConfig(cfg.DNS, cfg)
	dnsCfg.Timeout = 3 * time.Second
	resolver := dnsfront.New(dnsCfg)
	defer resolver.CloseIdle()
	var wg sync.WaitGroup
	for _, name := range clean {
		if d.live.Load() != cfg {
			wg.Wait()
			return DomainStatus{}, fmt.Errorf("configuration changed")
		}
		select {
		case d.domainSlots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return DomainStatus{}, ctx.Err()
		}
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			defer func() {
				<-d.domainSlots
				d.wakeDomains()
			}()
			msg, errText, receivedAt := queryDomain(ctx, resolver, name)
			d.commitDomain(commitGen, cache, name, msg, errText, receivedAt)
		}(name)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return DomainStatus{}, ctx.Err()
	}
	if preview {
		return DomainStatus{Records: cache.Snapshot(nil), Conflicts: map[string][]string{}, Application: "preview"}, nil
	}
	d.flushDomains()
	d.wakeDomains()
	return d.Domains(), nil
}

// runDomains renews due names in free resolver slots and rebuilds the DNS rule
// sets on a fixed cadence. Completions wake the loop so a freed slot is reused
// at once, but a changed short-TTL answer requests an urgent rebuild that is
// coalesced to at most one per domainUrgentFlushInterval. The loop also wakes
// when a visible address is about to expire while a reserve address is still
// live, so the promoted route can be written before either lifetime ends; that
// publication check precedes the free-slot branch because a file write does not
// occupy a resolver slot. Background admits reserve cache capacity before a
// query leaves, so concurrency cannot promise one slot to several names.
func (d *Daemon) runDomains(ctx context.Context) {
	var wg sync.WaitGroup
	var resolver *dnsfront.Server
	var generation *domainGeneration
	defer func() {
		wg.Wait()
		if resolver != nil {
			resolver.CloseIdle()
		}
	}()
	inflight := map[string]bool{}
	retriesInFlight := 0
	done := make(chan string, cap(d.domainSlots))
	var nextFlush, lastFlush, urgentAt time.Time
	var openingAt, openingUntil time.Time
	var retryAt time.Time
	var lastAdmit, nextReclaim time.Time
	wait := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.domainUrgent:
			d.domainUrgentMu.Lock()
			deadline := d.domainUrgentAt
			d.domainUrgentAt = time.Time{}
			d.domainUrgentMu.Unlock()
			at := capWriteAt(urgentWriteAt(lastFlush, deadline, time.Now()), retryAt)
			if urgentAt.IsZero() || at.Before(urgentAt) {
				urgentAt = at
			}
		case <-d.domainWake:
		case name := <-done:
			if inflight[name] {
				retriesInFlight--
			}
			delete(inflight, name)
		case <-time.After(wait):
		}
		// Absorb completions that arrived while the previous scan was running.
		for drained := false; !drained; {
			select {
			case name := <-done:
				if inflight[name] {
					retriesInFlight--
				}
				delete(inflight, name)
			default:
				drained = true
			}
		}

		now := time.Now()
		cfg, gen := d.domainState()
		free := cap(d.domainSlots) - len(d.domainSlots)
		var deadlines domaincache.Deadlines
		var view domainView
		var haveView bool
		var matcher *compile.DomainMatcher
		if cfg == nil {
			openingAt, openingUntil = time.Time{}, time.Time{}
			urgentAt = time.Time{}
			retryAt = time.Time{}
			nextFlush = now.Add(domainFlushInterval)
		} else {
			if resolver == nil || gen != generation {
				if resolver != nil {
					resolver.CloseIdle()
				}
				dnsCfg := d.dnsConfig(cfg.DNS, cfg)
				dnsCfg.Timeout = 3 * time.Second
				resolver = dnsfront.New(dnsCfg)
				generation = gen
				nextReclaim = time.Time{}
				openingAt, openingUntil = time.Time{}, time.Time{}
			}
			matcher = compile.NewDomainMatcher(cfg)
			if free > 0 {
				view = d.domainViewWith(matcher)
				haveView = true
				deadlines = domaincache.Deadlines{
					PromotionDeadline: view.promotionDeadline,
					OpeningAt:         view.openingAt,
					OpeningUntil:      view.openingUntil,
				}
			} else {
				deadlines = d.domains.DeadlineMetadata(matcher.Match)
			}
			if !nextFlush.IsZero() {
				if at := promotionUrgentAt(nextFlush, lastFlush, deadlines.PromotionDeadline, now); !at.IsZero() {
					at = capWriteAt(at, retryAt)
					if urgentAt.IsZero() || at.Before(urgentAt) {
						urgentAt = at
					}
				}
			}
		}
		// Keep the opening whose computed write is earliest. A fresh record
		// may share the opening time but have a shorter publication window.
		openingAt, openingUntil = selectOpening(openingAt, openingUntil, deadlines.OpeningAt, deadlines.OpeningUntil, lastFlush, now)
		// Only the ordinary cadence, a coalesced urgent request, an armed
		// slot-opening deadline, or a promotion whose deadline the cadence would
		// miss rebuilds the files. Routine completions and ordinary membership
		// changes must not: with thousands of names that would turn each lookup
		// into a full rule-set rebuild.
		urgentDue := !urgentAt.IsZero() && !now.Before(urgentAt)
		openingFlush := openingFlushAt(openingAt, openingUntil, lastFlush, now)
		if !openingFlush.IsZero() {
			openingFlush = capWriteAt(openingFlush, retryAt)
		}
		openingDue := !openingFlush.IsZero() && !now.Before(openingFlush)
		periodicDue := !now.Before(nextFlush)
		if cfg != nil && (periodicDue || urgentDue || openingDue) {
			now = time.Now()
			ok := d.flushDomains()
			lastFlush = now
			urgentAt = time.Time{}
			nextFlush = lastFlush.Add(domainFlushInterval)
			if ok {
				retryAt = time.Time{}
				openingAt, openingUntil = deadlines.OpeningAt, deadlines.OpeningUntil
			} else {
				// Pace every later attempt from a failed write. Do not keep a
				// due opening armed: fresh metadata re-arms the next deadline.
				retryAt = lastFlush.Add(domainUrgentFlushInterval)
				openingAt, openingUntil = time.Time{}, time.Time{}
				urgentAt = retryAt
			}
		}
		openingFlush = openingFlushAt(openingAt, openingUntil, lastFlush, time.Now())
		if !openingFlush.IsZero() {
			openingFlush = capWriteAt(openingFlush, retryAt)
		}
		wait = time.Until(nextFlush)
		if !urgentAt.IsZero() {
			wait = min(wait, time.Until(urgentAt))
		}
		if !openingFlush.IsZero() {
			wait = min(wait, time.Until(openingFlush))
		}
		if wait < 0 {
			wait = 0
		}
		if cfg == nil {
			continue
		}
		// A slot may have freed since the top of the pass, for example while a
		// write was running. A free pass uses the projection already built for
		// deadlines; without one, build it now.
		free = cap(d.domainSlots) - len(d.domainSlots)
		if free == 0 {
			// The completion channel wakes this loop when a slot frees, so a
			// full dispatch wave never scans the cache and configuration in vain.
			continue
		}
		if !haveView {
			view = d.domainViewWith(matcher)
		}
		records := view.records
		now = time.Now()
		names := refreshDomainNames(cfg, records, now)
		existing := make(map[string]domaincache.Record, len(records))
		for _, r := range records {
			existing[r.Name] = r
		}
		// A full cache can be dominated by records from an earlier
		// configuration or by matching children the scheduler no longer
		// renews. Reclaim those under the current generation before admission
		// throttling, so a replacement list does not queue behind stale slots.
		if !d.domains.HasCapacity() && !now.Before(nextReclaim) {
			active := 0
			for _, name := range names {
				if _, ok := existing[name]; ok {
					active++
				}
			}
			if active < d.domains.Size() {
				if !d.retainScheduled(gen, cfg) {
					continue
				}
				nextReclaim = time.Now().Add(domainFlushInterval)
				view = d.domainViewWith(matcher)
				records = view.records
				openingAt, openingUntil = view.openingAt, view.openingUntil
				existing = make(map[string]domaincache.Record, len(records))
				for _, r := range records {
					existing[r.Name] = r
				}
				now = time.Now()
				openingFlush = openingFlushAt(openingAt, openingUntil, lastFlush, now)
				if !openingFlush.IsZero() {
					openingFlush = capWriteAt(openingFlush, retryAt)
					wait = min(wait, time.Until(openingFlush))
				}
				if wait < 0 {
					wait = 0
				}
			}
		}
		queue := domainRefreshQueue(names, existing, inflight, now)
		var picked []string
		probed := false
		// Only names the scheduler can renew compete for the cache limit.
		// A free slot admits unknown names without pacing; a full cache admits
		// retained renewals and at most one paced replacement probe.
		if d.domains.HasCapacity() {
			picked = pickDomainRefreshes(queue, existing, free, retriesInFlight > 0)
		} else {
			picked, probed = pickSaturatedRefreshes(queue, existing, free, retriesInFlight > 0, now.Sub(lastAdmit) >= domainProbeInterval)
		}
		for _, name := range picked {
			allowEviction := probed && name == picked[len(picked)-1]
			res, ok := d.domains.Reserve(name, allowEviction)
			if !ok {
				continue
			}
			select {
			case d.domainSlots <- struct{}{}:
			default:
				d.domains.Release(res)
				continue
			}
			if res.TakesSlot() {
				lastAdmit = now
			}
			qctx, cancel := d.domainQueryContext(ctx, gen)
			inflight[name] = domainRefreshRetry(existing[name])
			if inflight[name] {
				retriesInFlight++
			}
			wg.Add(1)
			go func(name string, res domaincache.Reservation, resolver *dnsfront.Server, gen *domainGeneration, qctx context.Context, cancel context.CancelFunc) {
				defer wg.Done()
				defer cancel()
				defer func() {
					<-d.domainSlots
					select {
					case done <- name:
					case <-ctx.Done():
					}
				}()
				msg, errText, receivedAt := queryDomain(qctx, resolver, name)
				d.commitScheduledDomain(gen, res, msg, errText, receivedAt)
			}(name, res, resolver, gen, qctx, cancel)
		}
		for _, name := range names {
			if _, busy := inflight[name]; busy {
				continue
			}
			if at := domainRefreshAt(existing[name]); at.After(now) {
				wait = min(wait, at.Sub(now))
			}
		}
		// The scan above can outlast a deadline, so refresh the wait before
		// blocking; otherwise an urgent publication could slip past its floor.
		openingFlush = capWriteAt(openingFlushAt(openingAt, openingUntil, lastFlush, time.Now()), retryAt)
		wait = min(wait, time.Until(nextFlush))
		if !urgentAt.IsZero() {
			wait = min(wait, time.Until(urgentAt))
		}
		if !openingFlush.IsZero() {
			wait = min(wait, time.Until(openingFlush))
		}
		if wait < 0 {
			wait = 0
		}
	}
}

// urgentFloor is the earliest coalesced write time after the last flush.
func urgentFloor(lastFlush, now time.Time) time.Time {
	if lastFlush.IsZero() {
		return now
	}
	return lastFlush.Add(domainUrgentFlushInterval)
}

// urgentWriteAt returns when an urgent request may write. A publication
// deadline inside the coalescing pause, including one that expired after it
// was enqueued, bypasses the pause for one attempt that covers every live
// request merged into the notification. A failed write is paced separately by
// the scheduler's retry floor.
func urgentWriteAt(lastFlush, deadline, now time.Time) time.Time {
	floor := urgentFloor(lastFlush, now)
	if !deadline.IsZero() && !deadline.After(floor) {
		return now
	}
	return floor
}

// capWriteAt delays an urgent attempt until the last failed-write retry floor.
func capWriteAt(at, retryAt time.Time) time.Time {
	if !retryAt.IsZero() && at.Before(retryAt) {
		return retryAt
	}
	return at
}

// openingFlushAt coalesces an opening to the floor while the reserve it would
// publish is still live at that floor.
func openingFlushAt(openingAt, openingUntil, lastFlush, now time.Time) time.Time {
	if openingAt.IsZero() {
		return time.Time{}
	}
	floor := urgentFloor(lastFlush, now)
	if openingAt.Before(floor) && floor.Before(openingUntil) {
		return floor
	}
	return openingAt
}

// selectOpening keeps the opening whose computed write is earliest. Comparing
// only timestamps would drop a fresher record that shares the opening time but
// has a shorter publication window.
func selectOpening(armedAt, armedUntil, freshAt, freshUntil, lastFlush, now time.Time) (time.Time, time.Time) {
	switch {
	case armedAt.IsZero():
		return freshAt, freshUntil
	case freshAt.IsZero():
		return armedAt, armedUntil
	case openingFlushAt(freshAt, freshUntil, lastFlush, now).Before(openingFlushAt(armedAt, armedUntil, lastFlush, now)):
		return freshAt, freshUntil
	default:
		return armedAt, armedUntil
	}
}

// promotionUrgentAt returns a coalesced write time when the periodic cadence
// would miss the promotion deadline; zero means the cadence is early enough.
func promotionUrgentAt(nextFlush, lastFlush, deadline, now time.Time) time.Time {
	if deadline.IsZero() || nextFlush.Before(deadline) {
		return time.Time{}
	}
	return urgentWriteAt(lastFlush, deadline, now)
}

// retainScheduled reclaims inactive cache slots without dropping live client
// routes. It re-checks the generation and tests client eligibility from the
// current records under the cache lock, not from the scheduler snapshot.
func (d *Daemon) retainScheduled(gen *domainGeneration, cfg *model.Config) bool {
	configured := compile.DomainNames(cfg)
	keep := make(map[string]bool, len(configured))
	for _, name := range configured {
		keep[domaincache.Normalize(name)] = true
	}
	matcher := compile.NewDomainMatcher(cfg)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.domainGeneration.Load() != gen {
		return false
	}
	now := time.Now()
	d.domains.Retain(func(name string, observedAt time.Time, liveClient bool) bool {
		if keep[name] {
			return true
		}
		return (liveClient || domainRecentlyObserved(observedAt, now)) && matcher.Match(name)
	})
	return true
}

// pickSaturatedRefreshes fills free slots with retained renewals first, then
// admits at most one missing name when the probe interval has elapsed. A full
// cache therefore keeps renewing what it admitted and cannot cycle evicted
// names on every completion; a configuration change still warms one new name
// per probe interval. Missing names otherwise enter through device
// observations or an explicit RefreshDomains call. The cache re-checks the
// promised victim at commit and refuses the insert if it became protected.
func pickSaturatedRefreshes(due []string, existing map[string]domaincache.Record, free int, retryRunning, probeDue bool) ([]string, bool) {
	retained := make([]string, 0, len(due))
	for _, name := range due {
		if _, ok := existing[name]; ok {
			retained = append(retained, name)
		}
	}
	picked := pickDomainRefreshes(retained, existing, free, retryRunning)
	if !probeDue || len(picked) >= free {
		return picked, false
	}
	for _, name := range due {
		if _, ok := existing[name]; !ok {
			return append(picked, name), true
		}
	}
	return picked, false
}

// domainRefreshQueue orders due renewals by expiry, ahead of ordinary retries.
func domainRefreshQueue(names []string, existing map[string]domaincache.Record, inflight map[string]bool, now time.Time) []string {
	type dueName struct {
		name  string
		at    time.Time
		retry bool
	}
	due := make([]dueName, 0, len(names))
	for _, name := range names {
		if _, busy := inflight[name]; busy {
			continue
		}
		r := existing[name]
		if !domainRefreshDue(r, now) {
			continue
		}
		retry := domainRefreshRetry(r)
		at := r.AnswerExpiresAt
		if retry {
			at = domainRefreshAt(r)
		}
		if at.IsZero() {
			at = now // no attempt history: due, but without historical priority
		}
		due = append(due, dueName{name: name, at: at, retry: retry})
	}
	sort.Slice(due, func(i, j int) bool {
		if due[i].retry != due[j].retry {
			return !due[i].retry
		}
		if !due[i].at.Equal(due[j].at) {
			return due[i].at.Before(due[j].at)
		}
		return due[i].name < due[j].name
	})
	out := make([]string, len(due))
	for i, d := range due {
		out[i] = d.name
	}
	return out
}

// domainRefreshAt is when a name should be resolved again. A failed or empty
// answer waits at least 30 seconds even while cached addresses remain routable.
// A known positive answer uses the latest answer's renewal deadline; a missing
// or zero deadline means the name is due now.
func domainRefreshAt(r domaincache.Record) time.Time {
	if r.Error != "" || !r.HadAddresses {
		if r.AttemptedAt.IsZero() {
			return time.Time{}
		}
		return r.AttemptedAt.Add(domainRetryFloor)
	}
	return r.RenewAt
}

// domainRefreshDue reports whether a name has reached its renewal deadline.
func domainRefreshDue(r domaincache.Record, now time.Time) bool {
	return !now.Before(domainRefreshAt(r))
}

// pickDomainRefreshes limits a dispatch wave to free slots and keeps one slot for
// a due retry when live records fill it, so short TTLs cannot starve error retries.
func pickDomainRefreshes(due []string, existing map[string]domaincache.Record, free int, retryRunning bool) []string {
	if free <= 0 || len(due) == 0 {
		return nil
	}
	if free > len(due) {
		free = len(due)
	}
	if retryRunning {
		return due[:free]
	}
	picked := append([]string(nil), due[:free]...)
	for _, name := range picked {
		if domainRefreshRetry(existing[name]) {
			return picked
		}
	}
	for _, name := range due[free:] {
		if domainRefreshRetry(existing[name]) {
			picked[free-1] = name
			break
		}
	}
	return picked
}

// domainRefreshRetry reports a record whose last attempt did not produce addresses.
func domainRefreshRetry(r domaincache.Record) bool {
	return r.Error != "" || !r.HadAddresses
}

func containsName(names []string, name string) bool {
	for _, n := range names {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// domainRecentlyObserved reports a device observation young enough for the
// scheduler to keep renewing its name without a configured match.
func domainRecentlyObserved(observedAt, now time.Time) bool {
	return !observedAt.IsZero() && now.Sub(observedAt) < domainObservedWindow
}

// refreshDomainNames keeps configured roots and recently observed subdomains warm;
// service refreshes do not count as device use.
func refreshDomainNames(cfg *model.Config, records []domaincache.Record, now time.Time) []string {
	names := compile.DomainNames(cfg)
	matcher := compile.NewDomainMatcher(cfg)
	seen := map[string]bool{}
	for _, n := range names {
		seen[n] = true
	}
	for _, r := range records {
		if matcher.Match(r.Name) && !seen[r.Name] && domainRecentlyObserved(r.ObservedAt, now) {
			names = append(names, r.Name)
			seen[r.Name] = true
		}
	}
	return names
}

// domainConflicts identifies cached IPs shared by distinct group rule-sets.
func domainConflicts(cfg *model.Config, records []domaincache.Record) map[string][]string {
	out := map[string][]string{}
	if cfg == nil {
		return out
	}
	groups := map[string]map[string]bool{}
	for _, g := range cfg.Groups {
		if g.Disabled {
			continue
		}
		if g.IsGeo() {
			continue
		}
		m := compile.NewDomainMatcher(&model.Config{Groups: []model.Group{g}})
		for _, r := range records {
			if !m.Match(r.Name) {
				continue
			}
			for _, a := range r.Addresses {
				if groups[a.IP] == nil {
					groups[a.IP] = map[string]bool{}
				}
				groups[a.IP][compile.DomainTag(g)] = true
				out[a.IP] = appendUnique(out[a.IP], g.Name+" · "+r.Name)
			}
		}
	}
	for ip := range out {
		if len(groups[ip]) < 2 {
			delete(out, ip)
		}
	}
	return out
}
func appendUnique(ss []string, s string) []string {
	for _, x := range ss {
		if x == s {
			return ss
		}
	}
	return append(ss, s)
}

// dnsRouteNote explains potential DNS-derived routing for connection journal entries.
func dnsRouteNote(cfg *model.Config, records []domaincache.Record, raw, ip string) string {
	if cfg == nil || !strings.Contains(raw, "dns-") {
		return ""
	}
	names := []string{}
	for _, g := range cfg.Groups {
		if g.Disabled {
			continue
		}
		if !strings.Contains(raw, compile.DomainTag(g)) {
			continue
		}
		m := compile.NewDomainMatcher(&model.Config{Groups: []model.Group{g}})
		for _, r := range records {
			if !m.Match(r.Name) {
				continue
			}
			for _, a := range r.Addresses {
				if a.IP == ip {
					names = appendUnique(names, r.Name)
				}
			}
		}
	}
	sort.Strings(names)
	if len(names) > 4 {
		names = append(names[:4], "…")
	}
	note := " · DNS: " + strings.Join(names, ", ")
	if len(domainConflicts(cfg, records)[ip]) > 1 {
		note += " · ambiguous IP, using group order"
	}
	return note
}

// Called after Apply/rollback is finished, never while the old engine still uses its files.
func (d *Daemon) cleanDNSFilesLocked() {
	keep := compile.DNSRuleSets(d.cfg, nil)
	entries, err := os.ReadDir(d.opt.RuleSetDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() && strings.HasPrefix(name, "dns-") && strings.HasSuffix(name, ".json") {
			if _, ok := keep[name]; !ok {
				if err := os.Remove(filepath.Join(d.opt.RuleSetDir, name)); err != nil && !os.IsNotExist(err) {
					d.log.Warn("failed to remove stale DNS rule set", "err", err)
				}
			}
		}
	}
}
