// Package domaincache stores bounded, expiring DNS observations. It never
// decides which groups participate in routing; that remains the compiler's job.
package domaincache

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const maxAddresses = 32

// MaxRecords bounds the number of names the cache retains; the oldest attempt
// is evicted when a new name arrives at the limit.
const MaxRecords = 4096

// Address stores one IPv4 answer and its effective chain TTL expiration.
type Address struct {
	IP        string    `json:"ip"`
	ExpiresAt time.Time `json:"expires_at"`
	// observedUntil is the original client-observed expiry and the horizon for
	// preserving the IP across answers that no longer repeat it. ExpiresAt may
	// extend past it only while a current answer repeats the same IP.
	observedUntil time.Time
}

// Record keeps successful answers, latest attempt status, and device-observation time.
type Record struct {
	ObservedAt  time.Time `json:"observed_at"`
	Name        string    `json:"name"`
	Addresses   []Address `json:"addresses"`
	CheckedAt   time.Time `json:"checked_at"`
	AttemptedAt time.Time `json:"attempted_at"`
	Error       string    `json:"error,omitempty"`
	Source      string    `json:"source"`
	Limited     bool      `json:"limited,omitempty"`
	// HadAddresses describes the last successful answer even after pruning.
	// It is serialized only once a successful answer is known, so explicit
	// false distinguishes an empty answer from a name that never resolved.
	HadAddresses bool `json:"-"`
	// RenewAt is when the latest nonempty answer should be refreshed: its
	// earliest expiry minus min(5s, TTL/2). Preserved client addresses are
	// excluded so an old address cannot drive a tight refresh loop, while
	// Addresses remains the routing union. Routing ignores this field.
	RenewAt time.Time `json:"-"`
	// AnswerExpiresAt is the earliest expiry in the latest answer, not in the routing union.
	AnswerExpiresAt time.Time `json:"-"`
	// overflow keeps addresses the routing union dropped at the address bound.
	// Live client-observed entries come first and survive fresh answers until
	// a slot opens; current-answer entries after them are replaced by the next
	// answer. pruneLocked fills freed slots from here while they remain live,
	// so a healthy answer stays routable without another resolver query. It is
	// never serialized and never exceeds maxAddresses.
	overflow []Address
	// OpeningAt is the earliest expiry of a published address that would free
	// a slot for a still-live reserve address. It is computed on snapshot and
	// lets the scheduler publish the reserve before either address expires.
	OpeningAt time.Time `json:"-"`
	// OpeningUntil is the last instant a reserve address justified by
	// OpeningAt is still live. An opening write may be coalesced only while it
	// remains before this deadline.
	OpeningUntil time.Time `json:"-"`
}

// MarshalJSON emits had_addresses for known successful answers, including an
// explicit false for an empty one, and omits it for names never resolved.
func (r Record) MarshalJSON() ([]byte, error) {
	type plain Record
	out := struct {
		plain
		HadAddresses *bool `json:"had_addresses,omitempty"`
	}{plain: plain(r)}
	if !r.CheckedAt.IsZero() {
		had := r.HadAddresses
		out.HadAddresses = &had
	}
	return json.Marshal(out)
}

// Reservation promises cache capacity for one background lookup. A positive
// reservation must be committed or released; the zero id means the name was
// already known and needs no capacity.
type Reservation struct {
	Name   string
	id     uint64
	victim string // record promised to this reservation when every slot was taken
}

// TakesSlot reports whether the reservation consumes capacity for an unknown name.
func (r Reservation) TakesSlot() bool { return r.id != 0 }

// reservation is the cache-side half of a Reservation.
type reservation struct {
	id     uint64
	name   string
	victim string // empty when a free slot is reserved
}

// Cache synchronizes a bounded set of DNS observations using an injected clock.
type Cache struct {
	mu       sync.Mutex
	now      func() time.Time
	records  map[string]Record
	limited  bool
	revision uint64 // advances under mu whenever the routable IP projection changes

	// reservations bound in-flight background lookups: records plus reserved
	// free slots never exceed MaxRecords, and one victim is promised to at most
	// one lookup. A live observation or explicit refresh takes priority and
	// revokes the promise it consumes.
	reservations map[string]*reservation
	victims      map[string]uint64 // victim name -> reservation id
	freeSlots    int
	nextID       uint64
	// promotions counts reserve addresses that expiry moved into the visible
	// set, one sequence number per promoting snapshot. It is a publication
	// signal separate from ordinary membership changes: the scheduler must
	// write these before either address expires, but an unrelated successful
	// answer must not force a full rule rebuild.
	promotions uint64
	// promotionLog records the earliest expiry for each unacknowledged
	// promotion batch. The daemon acknowledges a sequence after a successful
	// write so a status read cannot consume the deadline.
	promotionLog []promotion
	acknowledged uint64
}

// promotion is one batch of reserve addresses made visible by expiry.
type promotion struct {
	seq uint64
	at  time.Time // earliest expiry that needs publication
}

// Publication describes the visible IP change produced by one answer.
type Publication struct {
	Revision uint64
	// Deadline is the earliest expiry of an address this answer made newly
	// visible. It is zero when no address became visible, for example on a
	// failure or a lifetime-only refresh.
	Deadline time.Time
}

// New creates an empty cache whose expiration decisions use now.
func New(now func() time.Time) *Cache {
	return &Cache{now: now, records: map[string]Record{}, reservations: map[string]*reservation{}, victims: map[string]uint64{}}
}

// Normalize trims whitespace and one trailing dot, then lowercases the DNS name.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// put replaces a record. Callers admit a new name before storing it; the
// defensive branches keep the name bound if one ever skips admission.
func (c *Cache) put(r Record) {
	if _, ok := c.records[r.Name]; !ok {
		for len(c.records)+c.freeSlots >= MaxRecords && c.freeSlots > 0 {
			if !c.dropOldestFreeLocked() {
				break
			}
		}
		if len(c.records) >= MaxRecords {
			if oldest := c.oldestAttemptLocked(); oldest != "" {
				c.evictLocked(oldest)
			}
		}
	}
	c.records[r.Name] = r
}

// Reserve admits one background lookup. A known name needs no capacity. An
// unknown name claims an unreserved free slot, or, when every slot is taken and
// allowEviction is set, promises one deterministic victim that no live client
// observation protects. A name is never promised twice.
func (c *Cache) Reserve(name string, allowEviction bool) (Reservation, bool) {
	name = Normalize(name)
	if name == "" {
		return Reservation{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.records[name]; ok {
		return Reservation{Name: name}, true
	}
	if _, ok := c.reservations[name]; ok {
		return Reservation{}, false
	}
	if len(c.records)+c.freeSlots < MaxRecords {
		p := c.newReservationLocked(name, "")
		c.freeSlots++
		return Reservation{Name: name, id: p.id}, true
	}
	if !allowEviction {
		return Reservation{}, false
	}
	victim := c.pickVictimLocked(c.now(), 0)
	if victim == "" {
		return Reservation{}, false
	}
	p := c.newReservationLocked(name, victim)
	c.victims[victim] = p.id
	return Reservation{Name: name, id: p.id, victim: victim}, true
}

// Release returns an unused promise. It is a no-op when the reservation was
// already consumed, revoked, or belongs to an older generation.
func (c *Cache) Release(res Reservation) {
	if res.Name == "" || res.id == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.reservations[res.Name]
	if !ok || p.id != res.id {
		return
	}
	c.dropReservationLocked(p)
}

// HasCapacity reports whether a new name can be stored without eviction.
func (c *Cache) HasCapacity() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.records)+c.freeSlots < MaxRecords
}

func (c *Cache) newReservationLocked(name, victim string) *reservation {
	c.nextID++
	p := &reservation{id: c.nextID, name: name, victim: victim}
	c.reservations[name] = p
	return p
}

// dropReservationLocked forgets a promise without touching records.
func (c *Cache) dropReservationLocked(p *reservation) {
	delete(c.reservations, p.name)
	if p.victim == "" {
		c.freeSlots--
		return
	}
	if c.victims[p.victim] == p.id {
		delete(c.victims, p.victim)
	}
}

func (c *Cache) dropOldestFreeLocked() bool {
	var oldest *reservation
	for _, p := range c.reservations {
		if p.victim == "" && (oldest == nil || p.id < oldest.id) {
			oldest = p
		}
	}
	if oldest == nil {
		return false
	}
	c.dropReservationLocked(oldest)
	return true
}

// consumeReservationLocked turns a promise into room for one new record. A
// slot that opened while the query was in flight is used before evicting the
// promised victim; a victim that became protected or disappeared is replaced
// by another eligible record; if none remains the promise is dropped and the
// attempt is refused.
func (c *Cache) consumeReservationLocked(res Reservation, now time.Time) bool {
	if res.id == 0 {
		return false
	}
	p, ok := c.reservations[res.Name]
	if !ok || p.id != res.id {
		return false
	}
	if p.victim == "" {
		delete(c.reservations, p.name)
		c.freeSlots--
		return true
	}
	// Retain or a priority insert may have opened an unreserved slot after the
	// probe started. Keep the promised victim and use that slot instead.
	if len(c.records)+c.freeSlots < MaxRecords {
		delete(c.victims, p.victim)
		delete(c.reservations, p.name)
		return true
	}
	victim := p.victim
	if !c.evictableLocked(victim, now, p.id) {
		victim = c.pickVictimLocked(now, p.id)
		if victim == "" {
			c.dropReservationLocked(p)
			return false
		}
	}
	if c.victims[p.victim] == p.id {
		delete(c.victims, p.victim)
	}
	delete(c.reservations, p.name)
	c.limited = true
	c.removeRecordLocked(victim)
	return true
}

// evictableLocked reports whether a background probe may replace name: the
// record must still exist, carry no live client address in either half, and
// not be promised to another reservation.
func (c *Cache) evictableLocked(name string, now time.Time, allowID uint64) bool {
	r, ok := c.records[name]
	if !ok {
		return false
	}
	if id := c.victims[name]; id != 0 && id != allowID {
		return false
	}
	return !liveClientAddress(r.Addresses, now) && !liveClientAddress(r.overflow, now)
}

// pickVictimLocked chooses the oldest eligible attempt deterministically by
// (AttemptedAt, name), skipping live client routes and promised records.
func (c *Cache) pickVictimLocked(now time.Time, allowID uint64) string {
	best := ""
	var bestAt time.Time
	for name, r := range c.records {
		if id := c.victims[name]; id != 0 && id != allowID {
			continue
		}
		if liveClientAddress(r.Addresses, now) || liveClientAddress(r.overflow, now) {
			continue
		}
		if best == "" || r.AttemptedAt.Before(bestAt) || (r.AttemptedAt.Equal(bestAt) && name < best) {
			best, bestAt = name, r.AttemptedAt
		}
	}
	return best
}

// admitPriorityLocked makes room for a live observation or explicit refresh.
// The insert must succeed, so it prefers an unpromised, unprotected victim,
// then any unpromised record, then revokes a promise and takes that victim.
func (c *Cache) admitPriorityLocked(name string, now time.Time) {
	if p, ok := c.reservations[name]; ok {
		c.dropReservationLocked(p)
	}
	if _, ok := c.records[name]; ok {
		return
	}
	for len(c.records)+c.freeSlots >= MaxRecords && c.freeSlots > 0 {
		if !c.dropOldestFreeLocked() {
			break
		}
	}
	if len(c.records) < MaxRecords {
		return
	}
	if victim := c.pickForcedVictimLocked(now); victim != "" {
		c.evictLocked(victim)
	}
}

// pickForcedVictimLocked returns the best record to drop when an insert cannot
// be refused. It orders: unpromised and unprotected, promised but unprotected
// (revoking the background promise), unpromised protected, then any. A live
// client route is displaced only when no non-protected record exists.
func (c *Cache) pickForcedVictimLocked(now time.Time) string {
	type candidate struct {
		name string
		at   time.Time
	}
	pick := func(best *candidate, name string, at time.Time) {
		if best.name == "" || at.Before(best.at) || (at.Equal(best.at) && name < best.name) {
			*best = candidate{name, at}
		}
	}
	var (
		free, promisedFree, unpromised, fallback candidate
	)
	for name, r := range c.records {
		pick(&fallback, name, r.AttemptedAt)
		promised := c.victims[name] != 0
		protected := liveClientAddress(r.Addresses, now) || liveClientAddress(r.overflow, now)
		if !promised {
			pick(&unpromised, name, r.AttemptedAt)
			if !protected {
				pick(&free, name, r.AttemptedAt)
			}
		} else if !protected {
			pick(&promisedFree, name, r.AttemptedAt)
		}
	}
	if free.name != "" {
		return free.name
	}
	if promisedFree.name != "" {
		return promisedFree.name
	}
	if unpromised.name != "" {
		return unpromised.name
	}
	return fallback.name
}

func (c *Cache) oldestAttemptLocked() string {
	best := ""
	var bestAt time.Time
	for name, r := range c.records {
		if best == "" || r.AttemptedAt.Before(bestAt) || (r.AttemptedAt.Equal(bestAt) && name < best) {
			best, bestAt = name, r.AttemptedAt
		}
	}
	return best
}

// evictLocked drops a record for capacity and revokes the promise it backed.
func (c *Cache) evictLocked(name string) {
	if _, ok := c.records[name]; !ok {
		return
	}
	c.removeRecordLocked(name)
	c.limited = true
}

// removeRecordLocked drops a record and revokes any reservation that promised
// it, so a late background result cannot evict a second record.
func (c *Cache) removeRecordLocked(name string) {
	r, ok := c.records[name]
	if !ok {
		return
	}
	if len(r.Addresses) != 0 {
		c.revision++
	}
	delete(c.records, name)
	id, promised := c.victims[name]
	if !promised {
		return
	}
	delete(c.victims, name)
	for rn, p := range c.reservations {
		if p.id == id {
			delete(c.reservations, rn)
			break
		}
	}
}

// Observe records an answer received now.
func (c *Cache) Observe(name string, m *dns.Msg, source string) {
	c.ObserveAt(name, m, source, c.now())
}

// ObserveAt retains only the question's A/CNAME chain, bounded by 32 IPs and
// the shortest chain TTL. TTLs expire from receivedAt, so a reply delayed
// behind a lock cannot be granted a fresh lifetime, and addresses already
// expired at commit are not published. Client-observed addresses stay routable
// until their own expiry when a later answer no longer repeats them. Only
// device observations advance ObservedAt. The returned revision identifies the
// resulting routable IP projection; lifetime-only refreshes do not advance it.
func (c *Cache) ObserveAt(name string, m *dns.Msg, source string, receivedAt time.Time) uint64 {
	return c.ObserveAtState(name, m, source, receivedAt).Revision
}

// ObserveAtState is ObserveAt plus the earliest expiry of an address this
// answer made newly visible, so a caller can publish it before that window
// closes. A live observation or explicit refresh takes priority over a
// promised background slot.
func (c *Cache) ObserveAtState(name string, m *dns.Msg, source string, receivedAt time.Time) Publication {
	if m == nil || m.Rcode != dns.RcodeSuccess {
		return Publication{}
	}
	name = Normalize(name)
	if name == "" {
		return Publication{}
	}
	r := answerRecord(name, m, source, receivedAt, c.now())
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.records[name]; !ok {
		c.admitPriorityLocked(name, c.now())
	}
	if r.Error != "" {
		return Publication{Revision: c.setErrorLocked(r)}
	}
	return c.observeLocked(r)
}

// answerRecord parses one successful reply into a detached attempt record. A
// chain that cannot be followed becomes an attempt error without addresses.
// A zero-TTL link anywhere in the chain makes the association from the queried
// alias transaction-only: the terminal A may be cached under its own owner,
// never under the alias, while a zero-TTL A itself stays uncacheable.
func answerRecord(name string, m *dns.Msg, source string, receivedAt, now time.Time) Record {
	r := Record{Name: name, Source: source, CheckedAt: receivedAt, AttemptedAt: receivedAt, Addresses: []Address{}}
	// Follow only the answer chain belonging to the question, regardless of RR order.
	current := name
	var chain uint32
	chainSet := false
	var cnames map[string]*dns.CNAME
	for _, rr := range m.Answer {
		cn, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		if cnames == nil {
			cnames = make(map[string]*dns.CNAME)
		}
		owner := Normalize(cn.Hdr.Name)
		if _, ok := cnames[owner]; !ok {
			cnames[owner] = cn
		}
	}
	terminal := cnames == nil
	if cnames != nil {
		for range len(cnames) + 1 { // one visit per owner, plus the terminal lookup
			cn := cnames[current]
			if cn == nil {
				terminal = true
				break
			}
			next := Normalize(cn.Target)
			if !chainSet || cn.Hdr.Ttl < chain {
				chain, chainSet = cn.Hdr.Ttl, true
			}
			if next == "" {
				terminal = true
				break
			}
			current = next
		}
	}
	if !terminal {
		r.Error = "CNAME chain is cyclic"
		return r
	}
	unique := map[string]bool{}
	fresh := make([]Address, 0, maxAddresses)
	hadAnswer := false
	for _, rr := range m.Answer {
		a, ok := rr.(*dns.A)
		if !ok || Normalize(a.Hdr.Name) != current {
			continue
		}
		life := a.Hdr.Ttl
		if chainSet && chain < life {
			life = chain
		}
		if life == 0 {
			continue
		}
		ip := a.A.To4()
		if ip == nil {
			continue
		}
		text := ip.String()
		if unique[text] {
			continue
		}
		unique[text] = true
		hadAnswer = true
		expires := receivedAt.Add(time.Duration(life) * time.Second)
		if len(fresh) >= maxAddresses {
			r.Limited = r.Limited || expires.After(now)
			continue
		}
		if r.AnswerExpiresAt.IsZero() || expires.Before(r.AnswerExpiresAt) {
			r.AnswerExpiresAt = expires
		}
		renew := expires.Add(-min(5*time.Second, time.Duration(life)*time.Second/2))
		if r.RenewAt.IsZero() || renew.Before(r.RenewAt) {
			r.RenewAt = renew
		}
		if !expires.After(now) {
			continue
		}
		address := Address{IP: text, ExpiresAt: expires}
		if source == "observed" {
			address.observedUntil = expires
		}
		fresh = append(fresh, address)
	}
	r.Addresses = fresh
	r.HadAddresses = hadAnswer
	return r
}

// observeLocked merges a parsed answer into the current record; the caller
// holds mu and has already admitted a new name.
func (c *Cache) observeLocked(r Record) Publication {
	name := r.Name
	existing := c.records[name]
	late := r.CheckedAt.Before(existing.CheckedAt)
	if late && r.Source != "observed" {
		return Publication{Revision: c.revision}
	}
	now := c.now()
	changed, promotedAt := pruneRecord(&existing, now)
	if changed {
		c.revision++
	}
	c.recordPromotionsLocked(promotedAt)
	preserved := []Address{}
	for _, a := range existing.Addresses {
		if a.observedUntil.After(now) {
			preserved = append(preserved, Address{IP: a.IP, ExpiresAt: a.observedUntil, observedUntil: a.observedUntil})
		}
	}
	// Client addresses stranded in the reserve keep their original horizon so
	// successive fresh answers cannot crowd them out before a slot opens.
	for _, a := range existing.overflow {
		if a.observedUntil.After(now) {
			preserved = append(preserved, Address{IP: a.IP, ExpiresAt: a.observedUntil, observedUntil: a.observedUntil})
		}
	}
	before := existing.Addresses
	if late {
		// The client received these addresses even though another lookup
		// committed a newer answer first. Keep that answer's metadata.
		for _, a := range r.Addresses {
			if a.ExpiresAt.After(now) {
				preserved = append(preserved, a)
			}
		}
		latest := existing.Addresses
		if len(existing.overflow) != 0 {
			latest = slices.Concat(latest, existing.overflow)
		}
		var limited bool
		existing.Addresses, existing.overflow, limited = mergeAnswers(preserved, latest)
		existing.Limited = existing.Limited || r.Limited || limited
		if r.CheckedAt.After(existing.ObservedAt) {
			existing.ObservedAt = r.CheckedAt
		}
		return c.putAnswer(existing, before)
	}
	// A later failure wins attempt status, but does not invalidate a
	// successful answer that arrived before it.
	if r.CheckedAt.Before(existing.AttemptedAt) {
		r.AttemptedAt = existing.AttemptedAt
		r.Error = existing.Error
	}
	var limited bool
	r.Addresses, r.overflow, limited = mergeAnswers(preserved, r.Addresses)
	r.Limited = r.Limited || limited
	if r.Source == "observed" {
		r.ObservedAt = r.CheckedAt
	} else {
		r.ObservedAt = existing.ObservedAt
	}
	_, promotedAt = pruneRecord(&r, now)
	c.recordPromotionsLocked(promotedAt)
	return c.putAnswer(r, before)
}

// CommitAttempt stores the outcome of one background lookup admitted by res.
// Success, an empty answer, and a failure share this single admission path:
// a known name merges without taking capacity, an unknown name consumes its
// promised slot or victim, and a promise that a live observation already
// consumed is dropped instead of evicting again. The returned deadline is the
// earliest expiry of an address this answer made newly visible.
func (c *Cache) CommitAttempt(res Reservation, m *dns.Msg, errText string, receivedAt time.Time) (Publication, bool) {
	name := res.Name
	if name == "" {
		return Publication{}, false
	}
	var r Record
	if m != nil && m.Rcode == dns.RcodeSuccess {
		r = answerRecord(name, m, "resolved", receivedAt, c.now())
	} else {
		if errText == "" && m != nil {
			errText = dns.RcodeToString[m.Rcode]
		}
		r = Record{Name: name, Source: "resolved", AttemptedAt: receivedAt, Error: errText, Addresses: []Address{}}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.records[name]; ok {
		if p, ok := c.reservations[name]; ok && p.id == res.id {
			c.dropReservationLocked(p)
		}
	} else if !c.consumeReservationLocked(res, c.now()) {
		return Publication{Revision: c.revision}, false
	}
	if r.Error != "" {
		return Publication{Revision: c.setErrorLocked(r)}, true
	}
	return c.observeLocked(r), true
}

// putAnswer records the address change before releasing the cache lock and
// reports the earliest expiry among addresses that just became visible.
func (c *Cache) putAnswer(r Record, before []Address) Publication {
	deadline := newVisibilityDeadline(before, r.Addresses)
	if membershipChanged(before, r.Addresses) {
		c.revision++
	}
	c.put(r)
	return Publication{Revision: c.revision, Deadline: deadline}
}

// newVisibilityDeadline is the earliest expiry among addresses present after
// an answer but absent before it. The bounded address list makes the direct
// scan cheaper than allocating a set on every DNS answer.
func newVisibilityDeadline(before, after []Address) time.Time {
	var at time.Time
	for _, a := range after {
		seen := false
		for _, b := range before {
			if b.IP == a.IP {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		if at.IsZero() || a.ExpiresAt.Before(at) {
			at = a.ExpiresAt
		}
	}
	return at
}

// membershipChanged reports whether the published routable IPv4 set differs,
// ignoring lifetime-only changes for the same IPs.
func membershipChanged(before, after []Address) bool {
	return !slices.EqualFunc(before, after, func(a, b Address) bool { return a.IP == b.IP })
}

// mergeAnswers unions live client addresses with the latest answer, keeping the
// longer rendered expiry and client horizon per IP. Preserved entries fill the
// routing union before the answer, and entries beyond the bound share a
// 32-entry reserve with preserved entries first, so a stranded client address
// outranks replaceable current-answer spill. Duplicate IPs collapse before the
// split, including two reserve-only copies. Overflow is capped and only the
// live observed reserve plus the current answer is passed in, so resolved spill
// is replaced by the next answer instead of accumulating.
func mergeAnswers(preserved, fresh []Address) (out, overflow []Address, limited bool) {
	byIP := make(map[string]Address, len(preserved)+len(fresh))
	order := make([]string, 0, len(preserved)+len(fresh))
	for _, entries := range [][]Address{preserved, fresh} {
		for _, a := range entries {
			old, ok := byIP[a.IP]
			if !ok {
				order = append(order, a.IP)
				byIP[a.IP] = a
				continue
			}
			if a.ExpiresAt.After(old.ExpiresAt) {
				old.ExpiresAt = a.ExpiresAt
			}
			if a.observedUntil.After(old.observedUntil) {
				old.observedUntil = a.observedUntil
			}
			byIP[a.IP] = old
		}
	}
	out = make([]Address, 0, min(len(order), maxAddresses))
	for _, ip := range order {
		a := byIP[ip]
		if len(out) < maxAddresses {
			out = append(out, a)
			continue
		}
		if len(overflow) < maxAddresses {
			overflow = append(overflow, a)
		}
	}
	limited = len(order) > len(out)
	slices.SortFunc(out, compareAddressIP)
	return out, overflow, limited
}

func compareAddressIP(a, b Address) int { return strings.Compare(a.IP, b.IP) }

// SetError records a failed attempt while retaining still-valid answers.
func (c *Cache) SetError(name, message string) {
	c.SetErrorAt(name, message, c.now())
}

// SetErrorAt records a failed lookup unless a newer result has already landed.
// A failure for an unknown name takes the same priority admission as a live
// observation, because an explicitly requested attempt is still an attempt.
func (c *Cache) SetErrorAt(name, message string, receivedAt time.Time) {
	name = Normalize(name)
	if name == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.records[name]; !ok {
		c.admitPriorityLocked(name, c.now())
	}
	c.setErrorLocked(Record{Name: name, Error: message, AttemptedAt: receivedAt})
}

// setErrorLocked applies a failed attempt; the caller holds mu and has made
// room for a new name.
func (c *Cache) setErrorLocked(a Record) uint64 {
	name := a.Name
	r := c.records[name]
	if a.AttemptedAt.Before(r.AttemptedAt) {
		return c.revision
	}
	r.Name = name
	r.Error = a.Error
	r.AttemptedAt = a.AttemptedAt
	if r.Addresses == nil {
		r.Addresses = []Address{}
	}
	c.put(r)
	return c.revision
}

// pruneRecord drops expired addresses and fills slots from the latest answer.
// The published and overflow slices are disjoint. promoted is the earliest
// expiry among reserve addresses that moved into the visible set; zero means
// nothing was promoted. Such an address needs publication before it expires.
func pruneRecord(r *Record, now time.Time) (changed bool, promoted time.Time) {
	live := r.Addresses[:0]
	for _, a := range r.Addresses {
		if a.ExpiresAt.After(now) {
			live = append(live, a)
		}
	}
	pruned := len(live)
	kept := r.overflow[:0]
	for _, a := range r.overflow {
		if !a.ExpiresAt.After(now) {
			continue
		}
		if len(live) < maxAddresses {
			live = append(live, a)
			if promoted.IsZero() || a.ExpiresAt.Before(promoted) {
				promoted = a.ExpiresAt
			}
		} else {
			kept = append(kept, a)
		}
	}
	if len(kept) == 0 {
		kept = nil
	}
	if len(live) != pruned {
		slices.SortFunc(live, compareAddressIP)
	}
	changed = pruned != len(r.Addresses) || len(live) != pruned
	r.Addresses = live
	r.overflow = kept
	return changed, promoted
}

func (c *Cache) pruneLocked(now time.Time) {
	var promoted time.Time
	for name, r := range c.records {
		changed, at := pruneRecord(&r, now)
		if changed {
			c.revision++
		}
		if !at.IsZero() && (promoted.IsZero() || at.Before(promoted)) {
			promoted = at
		}
		c.records[name] = r
	}
	c.recordPromotionsLocked(promoted)
}

// recordPromotionsLocked remembers one unacknowledged promotion batch. The
// daemon acknowledges the sequence after a successful write, so an external
// snapshot cannot consume the publication deadline.
func (c *Cache) recordPromotionsLocked(at time.Time) {
	if at.IsZero() {
		return
	}
	c.promotions++
	c.promotionLog = append(c.promotionLog, promotion{seq: c.promotions, at: at})
	if len(c.promotionLog) > 64 {
		merged := c.promotionLog[0]
		for _, p := range c.promotionLog[1:33] {
			if p.at.Before(merged.at) {
				merged.at = p.at
			}
			merged.seq = p.seq
		}
		c.promotionLog = append([]promotion{merged}, c.promotionLog[33:]...)
	}
}

// AcknowledgePromotions drops deadlines for promotions written by the rule
// files. It is called after a successful write or an equal fingerprint; a
// failed write must not acknowledge them.
func (c *Cache) AcknowledgePromotions(seq uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if seq <= c.acknowledged {
		return
	}
	c.acknowledged = seq
	live := c.promotionLog[:0]
	for _, p := range c.promotionLog {
		if p.seq > seq {
			live = append(live, p)
		}
	}
	if len(live) == 0 {
		c.promotionLog = nil
		return
	}
	c.promotionLog = live
}

// Prune removes expired addresses while retaining name and attempt history.
func (c *Cache) Prune() { c.mu.Lock(); defer c.mu.Unlock(); c.pruneLocked(c.now()) }

// Limited reports whether name-capacity eviction has occurred.
func (c *Cache) Limited() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.limited }

// Size reports the number of retained names, including names any caller-side
// filter would omit from Snapshot results.
func (c *Cache) Size() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.records) }

// Retain drops records for which keep returns false. The predicate can protect
// names with unexpired client addresses, including ones still in reserve.
// It runs under the cache lock and must not call back into the cache.
func (c *Cache) Retain(keep func(name string, observedAt time.Time, liveClient bool) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for name, r := range c.records {
		if !keep(name, r.ObservedAt, liveClientAddress(r.Addresses, now) || liveClientAddress(r.overflow, now)) {
			c.removeRecordLocked(name)
		}
	}
}

func liveClientAddress(addresses []Address, now time.Time) bool {
	for _, a := range addresses {
		if a.observedUntil.After(now) {
			return true
		}
	}
	return false
}

// Snapshot returns detached, sorted records with expired addresses removed; no names means all.
func (c *Cache) Snapshot(names []string) []Record {
	records, _ := c.SnapshotWithRevision(names)
	return records
}

// Projection is a pruned cache view with its routable revision and the
// publication deadlines for reserve promotions.
type Projection struct {
	Records    []Record
	Revision   uint64
	Promotions uint64
	// PromotionDeadline is the earliest expiry among promoted addresses whose
	// sequence the daemon has not acknowledged yet.
	PromotionDeadline time.Time
}

// SnapshotWithRevision pairs the pruned records with their routable IP revision.
// Each record also reports when its next visible expiry could publish a live
// reserve address, so the caller can publish before either side expires.
func (c *Cache) SnapshotWithRevision(names []string) ([]Record, uint64) {
	p := c.Projection(names)
	return p.Records, p.Revision
}

// Projection returns the pruned records and the publication counters observed
// under one lock.
func (c *Cache) Projection(names []string) Projection {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.pruneLocked(now)
	out := []Record{}
	wanted := map[string]bool{}
	for _, n := range names {
		wanted[Normalize(n)] = true
	}
	var promotionDeadline time.Time
	for _, p := range c.promotionLog {
		if promotionDeadline.IsZero() || p.at.Before(promotionDeadline) {
			promotionDeadline = p.at
		}
	}
	for name, r := range c.records {
		if len(names) > 0 && !wanted[name] {
			continue
		}
		r.Addresses = append([]Address{}, r.Addresses...)
		r.OpeningAt, r.OpeningUntil = recordOpening(r, now)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return Projection{Records: out, Revision: c.revision, Promotions: c.promotions, PromotionDeadline: promotionDeadline}
}

// Deadlines reports when publication work is next due without carrying the
// records, so an idle scheduler can decide whether to act without copying and
// sorting the cache. OpeningAt and OpeningUntil mirror the nearest Projection
// opening window; PromotionDeadline is the earliest unacknowledged reserve
// promotion.
type Deadlines struct {
	PromotionDeadline time.Time
	OpeningAt         time.Time
	OpeningUntil      time.Time
}

// DeadlineMetadata reads Deadlines for names accepted by match under one lock
// and prunes expired addresses, so a promotion that just became visible is
// reported even when no caller builds a full projection. A nil match accepts
// every name. Records and address slices are never copied, and match must not
// call back into the cache.
func (c *Cache) DeadlineMetadata(match func(name string) bool) Deadlines {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.pruneLocked(now)
	var out Deadlines
	for _, p := range c.promotionLog {
		if out.PromotionDeadline.IsZero() || p.at.Before(out.PromotionDeadline) {
			out.PromotionDeadline = p.at
		}
	}
	for name, r := range c.records {
		if match != nil && !match(name) {
			continue
		}
		at, until := recordOpening(r, now)
		if at.IsZero() {
			continue
		}
		if out.OpeningAt.IsZero() || at.Before(out.OpeningAt) {
			out.OpeningAt = at
		}
		if out.OpeningUntil.IsZero() || until.Before(out.OpeningUntil) {
			out.OpeningUntil = until
		}
	}
	return out
}

// recordOpening reports the earliest expiry of a published address that frees
// a slot while some reserve address is still live, plus the earliest expiry
// among reserve entries that could be promoted at that opening. A reserve
// expiring at the same time or earlier is not publishable at that opening, and
// a later opening cannot help it either, so only the nearest expiry needs
// checking. The second value bounds how long the write may be coalesced: every
// reserve that can be promoted at the opening lives at least until it.
func recordOpening(r Record, now time.Time) (at, until time.Time) {
	var last time.Time
	for _, a := range r.overflow {
		if a.ExpiresAt.After(now) && a.ExpiresAt.After(last) {
			last = a.ExpiresAt
		}
	}
	if last.IsZero() {
		return time.Time{}, time.Time{}
	}
	for _, a := range r.Addresses {
		if a.ExpiresAt.After(now) && a.ExpiresAt.Before(last) && (at.IsZero() || a.ExpiresAt.Before(at)) {
			at = a.ExpiresAt
		}
	}
	if at.IsZero() {
		return time.Time{}, time.Time{}
	}
	for _, a := range r.overflow {
		if a.ExpiresAt.After(at) && (until.IsZero() || a.ExpiresAt.Before(until)) {
			until = a.ExpiresAt
		}
	}
	if until.IsZero() {
		return time.Time{}, time.Time{}
	}
	return at, until
}
