package daemon

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestDomainsObserveAndReconcile(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"example.com"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	m := new(dns.Msg)
	rr, _ := dns.NewRR("www.example.com. 60 IN A 203.0.113.9")
	m.Answer = []dns.RR{rr}
	d.observeDomain("www.example.com.", m, time.Now())
	d.flushDomains()
	if len(d.Domains().Records) != 1 {
		t.Fatal("observation lost")
	}
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json"))
	if err != nil || !strings.Contains(string(raw), "203.0.113.9") {
		t.Fatalf("%s %v", raw, err)
	}
	changed := &model.Config{Groups: []model.Group{{Name: "other", Target: "direct", Entries: []string{"other.test"}}}}
	d.live.Store(changed)
	d.cfg = changed
	d.flushDomains()
	if len(d.Domains().Records) != 0 {
		t.Fatal("old group observations exposed")
	}
	if _, err = d.RefreshDomains(context.Background(), []string{"example.com"}, false); err == nil {
		t.Fatal("refresh of removed domain accepted")
	}
}

func TestLongObservedCNAMEPublishesAliasRuleSet(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "alias", Target: "direct", Entries: []string{"alias.test"}}}}
	d.cfg = cfg
	d.live.Store(cfg)
	const hops = 16
	owner := "alias.test."
	msg := new(dns.Msg)
	for i := range hops {
		target := fmt.Sprintf("hop%d.other.test.", i)
		msg.Answer = append(msg.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 30},
			Target: target,
		})
		owner = target
	}
	msg.Answer = append(msg.Answer, dnsAnswer(owner, 60, "203.0.113.42").Answer...)
	d.observeDomain("alias.test.", msg, time.Now())
	d.flushDomains()

	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json"))
	if err != nil || !strings.Contains(string(raw), "203.0.113.42/32") {
		t.Fatalf("alias rule set did not receive the terminal IPv4: %s, %v", raw, err)
	}
}

func TestDomainPreviewDoesNotPopulateActiveCache(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.DNS.Upstreams = []string{"udp://127.0.0.1:1"}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.RefreshDomains(ctx, []string{"draft.test"}, true); err == nil {
		t.Fatal("cancellation ignored")
	}
	if len(d.Domains().Records) != 0 {
		t.Fatal("preview escaped into active cache")
	}
}

func TestDomainRefreshDue(t *testing.T) {
	now := time.Unix(1000, 0)
	live := []domaincache.Address{{IP: "203.0.113.9", ExpiresAt: now.Add(time.Minute)}}
	for _, tc := range []struct {
		name string
		r    domaincache.Record
		want bool
	}{
		{"recent error with live addresses", domaincache.Record{Error: "DNS failure", HadAddresses: true, Addresses: live, RenewAt: now.Add(time.Minute), AttemptedAt: now.Add(-29 * time.Second)}, false},
		{"error retry at floor with live addresses", domaincache.Record{Error: "DNS failure", HadAddresses: true, Addresses: live, RenewAt: now.Add(time.Minute), AttemptedAt: now.Add(-30 * time.Second)}, true},
		{"recent empty answer", domaincache.Record{AttemptedAt: now.Add(-29 * time.Second)}, false},
		{"empty answer at floor", domaincache.Record{AttemptedAt: now.Add(-30 * time.Second)}, true},
		{"known positive before renewal", domaincache.Record{HadAddresses: true, Addresses: live, RenewAt: now.Add(5 * time.Second)}, false},
		{"known positive at renewal", domaincache.Record{HadAddresses: true, Addresses: live, RenewAt: now}, true},
		{"positive without renewal metadata", domaincache.Record{HadAddresses: true, Addresses: live}, true},
		{"never attempted", domaincache.Record{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := domainRefreshDue(tc.r, now); got != tc.want {
				t.Fatalf("due = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDomainRefreshQueueOrdersByDeadlineAndReservesRetry(t *testing.T) {
	now := time.Unix(1000, 0)
	live := []domaincache.Address{{IP: "203.0.113.9", ExpiresAt: now.Add(time.Minute)}}
	existing := map[string]domaincache.Record{
		"short.test":       {HadAddresses: true, RenewAt: now, AnswerExpiresAt: now.Add(500 * time.Millisecond)},
		"earlier.test":     {HadAddresses: true, RenewAt: now.Add(-time.Second), AnswerExpiresAt: now.Add(4 * time.Second)},
		"long.test":        {HadAddresses: true, RenewAt: now.Add(time.Minute)},
		"error.test":       {Error: "DNS: SERVFAIL", HadAddresses: true, Addresses: live, RenewAt: now.Add(time.Minute), AttemptedAt: now.Add(-31 * time.Second)},
		"empty.test":       {HadAddresses: false, AttemptedAt: now.Add(-31 * time.Second)},
		"fresh-empty.test": {HadAddresses: false, AttemptedAt: now.Add(-10 * time.Second)},
		"never.test":       {},
	}
	names := []string{"short.test", "earlier.test", "long.test", "error.test", "empty.test", "fresh-empty.test", "never.test"}
	queue := domainRefreshQueue(names, existing, nil, now)
	want := []string{"short.test", "earlier.test", "empty.test", "error.test", "never.test"}
	if !slices.Equal(queue, want) {
		t.Fatalf("queue = %v, want %v", queue, want)
	}
	// Two free slots filled by live records still leave one for a due retry.
	picked := pickDomainRefreshes(queue, existing, 2, false)
	if wantPicked := []string{"short.test", "empty.test"}; !slices.Equal(picked, wantPicked) {
		t.Fatalf("picked = %v, want %v", picked, wantPicked)
	}
	// A retry already inside the wave is not displaced.
	picked = pickDomainRefreshes(queue, existing, 3, false)
	if wantPicked := []string{"short.test", "earlier.test", "empty.test"}; !slices.Equal(picked, wantPicked) {
		t.Fatalf("picked = %v, want %v", picked, wantPicked)
	}
	// When one slot frees up, a retry already in flight satisfies the reservation.
	if picked := pickDomainRefreshes(queue, existing, 1, true); !slices.Equal(picked, []string{"short.test"}) {
		t.Fatalf("picked = %v, want the shortest remaining TTL", picked)
	}
}

func TestShortDomainTTLRefreshesBeforeExpiry(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	addr, err := dns.NewRR("cdn.test. 4 IN A 203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	alias, err := dns.NewRR("short.test. 60 IN CNAME cdn.test.")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg).SetReply(req)
		if req.Question[0].Name == "short.test." {
			resp.Answer = []dns.RR{alias, addr}
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()

	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test", "empty.test"}}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	d.live.Store(cfg)
	d.cfg = cfg
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	initial, err := d.RefreshDomains(ctx, []string{"short.test", "empty.test"}, false)
	if err != nil || len(initial.Records) != 2 || len(initial.Records[0].Addresses) != 0 || len(initial.Records[1].Addresses) != 1 {
		t.Fatalf("initial DNS records: %+v, %v", initial.Records, err)
	}
	before := initial.Records[1].Addresses[0].ExpiresAt
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	go d.runDomains(ctx)
	for {
		select {
		case <-ctx.Done():
			t.Fatal("four-second DNS answer was not refreshed before it expired")
		case <-ticker.C:
			records := d.Domains().Records
			if !records[0].AttemptedAt.Equal(initial.Records[0].AttemptedAt) {
				t.Fatal("empty answer retried before the retry interval")
			}
			if len(records[1].Addresses) == 0 || !time.Now().Before(before) {
				t.Fatal("four-second DNS answer was not refreshed before it expired")
			}
			if records[1].Addresses[0].ExpiresAt.After(before) {
				return
			}
		}
	}
}

func TestDomainSchedulerRefreshesDueNameDuringSlowQuery(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	var slowQueries, fastQueries atomic.Int32
	release := make(chan struct{})
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		name := req.Question[0].Name
		ttl := uint32(60)
		if name == "slow.test." {
			slowQueries.Add(1)
			select {
			case <-time.After(3 * time.Second):
			case <-release:
			}
		} else {
			fastQueries.Add(1)
			ttl = 4
		}
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR(fmt.Sprintf("%s %d IN A 203.0.113.9", name, ttl))
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	defer close(release)

	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"slow.test", "fast.test"}}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	seed := func(name string, ttl uint32) {
		m := new(dns.Msg)
		rr, _ := dns.NewRR(fmt.Sprintf("%s %d IN A 203.0.113.9", name, ttl))
		m.Answer = []dns.RR{rr}
		d.domains.Observe(name, m, "observed")
	}
	start := time.Now()
	seed("slow.test", 2) // due after one second, answer takes longer
	seed("fast.test", 4) // due two seconds later, answer is immediate
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	go d.runDomains(ctx)

	deadline := start.Add(4 * time.Second)
	for {
		refreshed := false
		for _, r := range d.Domains().Records {
			if r.Name == "fast.test" && r.AttemptedAt.After(start.Add(500*time.Millisecond)) {
				refreshed = true
			}
		}
		if refreshed {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("due name was not refreshed while the slow query was still running")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if slowQueries.Load() != 1 || fastQueries.Load() != 1 {
		t.Fatalf("queries: slow=%d fast=%d, want one each", slowQueries.Load(), fastQueries.Load())
	}
}

func TestDomainSchedulerRefreshesOneSecondTTLBetweenScans(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR("short.test. 1 IN A 203.0.113.9")
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()

	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	// Install the configuration and deliver the answer between periodic scans.
	time.Sleep(700 * time.Millisecond)
	d.mu.Lock()
	d.cfg = cfg
	d.live.Store(cfg)
	d.mu.Unlock()
	m := new(dns.Msg)
	rr, _ := dns.NewRR("short.test. 1 IN A 203.0.113.9")
	m.Answer = []dns.RR{rr}
	observed := time.Now()
	d.observeDomain("short.test.", m, time.Now())
	baseline := observed
	for _, r := range d.Domains().Records {
		if r.Name == "short.test" {
			baseline = r.AttemptedAt
		}
	}
	deadline := observed.Add(time.Second)
	for {
		refreshed := false
		for _, r := range d.Domains().Records {
			if r.Name == "short.test" && r.AttemptedAt.After(baseline) {
				refreshed = true
			}
		}
		if refreshed {
			if !time.Now().Before(deadline) {
				t.Fatal("one-second answer was only renewed after it expired")
			}
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatal("one-second answer was not renewed before it expired")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRefreshStopsUnusedObservedNames(t *testing.T) {
	now := time.Now()
	cfg := &model.Config{Groups: []model.Group{{Entries: []string{"example.com"}}}}
	records := []domaincache.Record{{Name: "old.example.com", ObservedAt: now.Add(-11 * time.Minute)}, {Name: "new.example.com", ObservedAt: now.Add(-time.Minute)}}
	names := refreshDomainNames(cfg, records, now)
	if containsName(names, "old.example.com") || !containsName(names, "new.example.com") || !containsName(names, "example.com") {
		t.Fatal(names)
	}
}
func TestSameDomainDifferentGroupsIsConflict(t *testing.T) {
	cfg := &model.Config{Groups: []model.Group{{Name: "one", Target: "direct", Entries: []string{"example.com"}}, {Name: "two", Target: "block", Entries: []string{"example.com"}}}}
	records := []domaincache.Record{{Name: "example.com", Addresses: []domaincache.Address{{IP: "203.0.113.1"}}}}
	if len(domainConflicts(cfg, records)["203.0.113.1"]) != 2 {
		t.Fatal("same name hides group ambiguity")
	}
	note := dnsRouteNote(cfg, records, compile.DomainTag(cfg.Groups[0]), "203.0.113.1")
	if !strings.Contains(note, "example.com") || !strings.Contains(note, "ambiguous") {
		t.Fatal(note)
	}
}

func TestDomainResolutionInFlightCancellation(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	received := make(chan struct{}, 4)
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, _, err := socket.ReadFrom(buf); err != nil {
				return
			}
			received <- struct{}{}
		}
	}()
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.RefreshDomains(ctx, []string{"one.test", "two.test", "three.test", "four.test"}, true)
		done <- err
	}()
	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("no DNS request")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled resolution succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight DNS did not cancel")
	}
	if len(d.domainSlots) != 0 {
		t.Fatal("resolution slots leaked")
	}
}

func TestCommitDomainStartsTTLAtReceipt(t *testing.T) {
	var clock atomic.Int64
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	base := time.Unix(1000, 0)
	cache := domaincache.New(now)
	d := New(Options{RuleSetDir: t.TempDir()})
	d.resetDomainGeneration()
	g := d.domainGeneration.Load()
	defer g.cancel()
	answer := func(ttl uint32) *dns.Msg {
		rr, _ := dns.NewRR(fmt.Sprintf("slow.test. %d IN A 203.0.113.9", ttl))
		m := new(dns.Msg)
		m.Answer = []dns.RR{rr}
		return m
	}
	for _, tc := range []struct {
		name    string
		ttl     uint32
		elapsed time.Duration
		live    bool
	}{
		{"reply expired behind the lock", 1, 2 * time.Second, false},
		{"reply still live behind the lock", 30, 2 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock.Store(base.UnixNano())
			received := now()
			d.mu.Lock()
			done := make(chan struct{})
			go func() {
				d.commitDomain(g, cache, "slow.test", answer(tc.ttl), "", received)
				close(done)
			}()
			clock.Store(base.Add(tc.elapsed).UnixNano())
			d.mu.Unlock()
			<-done
			records := cache.Snapshot([]string{"slow.test"})
			if len(records) != 1 {
				t.Fatalf("records = %d, want one attempt", len(records))
			}
			r := records[0]
			if got := r.AnswerExpiresAt.Sub(received); got != time.Duration(tc.ttl)*time.Second {
				t.Fatalf("answer expiry starts %v after receipt, want %v from the wire", got, time.Duration(tc.ttl)*time.Second)
			}
			if !tc.live {
				if len(r.Addresses) != 0 {
					t.Fatalf("published %d addresses after the reply expired behind the lock", len(r.Addresses))
				}
				return
			}
			if len(r.Addresses) != 1 || r.Addresses[0].ExpiresAt.Sub(received) != time.Duration(tc.ttl)*time.Second {
				t.Fatalf("addresses = %+v, want one with the receipt-based expiry", r.Addresses)
			}
		})
	}
}

func TestPickSaturatedRefreshes(t *testing.T) {
	existing := map[string]domaincache.Record{"kept.test": {HadAddresses: true, RenewAt: time.Unix(999, 0)}}
	due := []string{"kept.test", "new.test", "other.test"}
	for _, tc := range []struct {
		name      string
		free      int
		probeDue  bool
		want      []string
		wantProbe bool
	}{
		{"retained renewal keeps the last slot", 1, false, []string{"kept.test"}, false},
		{"retained renewal beats a due probe", 1, true, []string{"kept.test"}, false},
		{"freed slot admits one unknown", 2, true, []string{"kept.test", "new.test"}, true},
		{"unknowns stay out while the probe is gated", 2, false, []string{"kept.test"}, false},
		{"only one unknown per probe", 4, true, []string{"kept.test", "new.test"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			picked, probed := pickSaturatedRefreshes(due, existing, tc.free, false, tc.probeDue)
			if !slices.Equal(picked, tc.want) || probed != tc.wantProbe {
				t.Fatalf("picked = %v, probed = %v, want %v, %v", picked, probed, tc.want, tc.wantProbe)
			}
		})
	}
}

func TestDomainSchedulerPacesAdmissionWhenCacheFull(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	var probeQueries, renewalQueries atomic.Int32
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		name := domaincache.Normalize(req.Question[0].Name)
		if name == "zzz-probe.test" {
			probeQueries.Add(1)
		} else {
			renewalQueries.Add(1)
		}
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR(name + ". 300 IN A 203.0.113.9")
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()

	// More configured names than the cache retains, all answered with a
	// healthy TTL by a fast local resolver.
	names := make([]string, 0, domaincache.MaxRecords+1)
	for i := 0; i < domaincache.MaxRecords; i++ {
		names = append(names, fmt.Sprintf("n%04d.example.test", i))
	}
	names = append(names, "zzz-probe.test")
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: names}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	// This test covers scheduler admission, so rule-set writes stay disabled;
	// rebuilding 4097 entries against 4096 records would only dominate it.
	answer := func(name string, ttl uint32) *dns.Msg {
		rr, _ := dns.NewRR(fmt.Sprintf("%s. %d IN A 203.0.113.9", name, ttl))
		m := new(dns.Msg)
		m.Answer = []dns.RR{rr}
		return m
	}
	for _, name := range names[:domaincache.MaxRecords] {
		d.domains.Observe(name, answer(name, 300), "resolved")
	}
	// A retained short-TTL name must keep renewing even while admission of
	// unknown names is paced.
	d.domains.Observe(names[0], answer(names[0], 1), "resolved")
	if d.domains.Size() != domaincache.MaxRecords {
		t.Fatalf("seeded cache size = %d", d.domains.Size())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	go d.runDomains(ctx)
	deadline := start.Add(3 * time.Second)
	for time.Now().Before(deadline) && (probeQueries.Load() == 0 || renewalQueries.Load() == 0) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := probeQueries.Load(); got != 1 {
		t.Fatalf("saturated cache probed %d unknown names, want exactly one", got)
	}
	if renewalQueries.Load() == 0 {
		t.Fatal("retained short-TTL name was not renewed while the cache was full")
	}
	// Completing the probe must not start an evict/resolve loop for the
	// configured names that do not fit in the cache.
	time.Sleep(300 * time.Millisecond)
	if got := probeQueries.Load(); got != 1 {
		t.Fatalf("saturated cache probed %d unknown names, want one", got)
	}
	if got := renewalQueries.Load(); got > 1 {
		t.Fatalf("retained name renewed %d times, want one", got)
	}
	if got := d.domains.Size(); got != domaincache.MaxRecords {
		t.Fatalf("cache size = %d after paced admission, want %d", got, domaincache.MaxRecords)
	}

	// The cached children still match the new suffix but were never observed:
	// only the two explicitly configured names should compete for renewals.
	newNames := []string{"example.test", "other.test"}
	newCfg := &model.Config{Groups: []model.Group{{Name: "new", Target: "direct", Entries: newNames}}}
	newCfg.DNS = cfg.DNS
	d.mu.Lock()
	d.live.Store(newCfg)
	d.resetDomainGeneration()
	d.mu.Unlock()
	d.wakeDomains()
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		if records := d.domains.Snapshot(newNames); len(records) == 2 &&
			len(records[0].Addresses) == 1 && len(records[1].Addresses) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("new configuration did not warm both names: %+v", d.domains.Snapshot(newNames))
}

// dnsAnswer builds a successful A answer for name with one address.
func dnsAnswer(name string, ttl uint32, ip string) *dns.Msg {
	rr, _ := dns.NewRR(fmt.Sprintf("%s %d IN A %s", name, ttl, ip))
	m := new(dns.Msg)
	m.Answer = []dns.RR{rr}
	return m
}

// waitRuleSetIP waits until the written rule set contains ip.
func waitRuleSetIP(t *testing.T, path, ip string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && strings.Contains(string(raw), ip) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	raw, err := os.ReadFile(path)
	t.Fatalf("rule set %s did not contain %s within %v (read %q: %v)", path, ip, within, raw, err)
}

// A changed one-second device answer must reach the written rule set well
// before the one-second periodic cadence; refreshing the cache is not enough.
func TestShortTTLDeviceAnswerPublishesRuleSetBeforePeriodicFlush(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	d.observeDomain("short.test.", dnsAnswer("short.test.", 300, "203.0.113.1"), time.Now())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.1", 2*time.Second)
	// This answer lands just after a rebuild, so the old periodic gate would
	// wait nearly a full second before publishing it.
	d.observeDomain("short.test.", dnsAnswer("short.test.", 1, "203.0.113.10"), time.Now())
	waitRuleSetIP(t, path, "203.0.113.10", 800*time.Millisecond)

	// A long service reply is already cached but has not reached the file.
	// Observing the same IP with a short TTL must advance that pending write.
	d.commitDomain(d.domainGeneration.Load(), d.domains, "short.test", dnsAnswer("short.test.", 300, "203.0.113.30"), "", time.Now())
	d.observeDomain("short.test.", dnsAnswer("short.test.", 1, "203.0.113.30"), time.Now())
	waitRuleSetIP(t, path, "203.0.113.30", 800*time.Millisecond)
}

func TestShortTTLAnswerPublishesAddressPromotedByAnotherSnapshot(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	start := time.Now()
	var clock atomic.Int64
	clock.Store(start.UnixNano())
	d.domains = domaincache.New(func() time.Time { return time.Unix(0, clock.Load()) })
	full := new(dns.Msg)
	for i := 1; i <= 32; i++ {
		full.Answer = append(full.Answer, dnsAnswer("short.test.", 4, fmt.Sprintf("198.51.100.%d", i)).Answer[0])
	}
	d.domains.ObserveAt("short.test", full, "observed", start)
	d.domains.ObserveAt("short.test", dnsAnswer("short.test.", 30, "203.0.113.50"), "observed", start.Add(time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "198.51.100.1", 2*time.Second)

	now := start.Add(4 * time.Second)
	clock.Store(now.UnixNano())
	// A status read may promote the reserve before the short reply reaches
	// ObserveAt. This must not look like an already-published IP.
	records := d.domains.Snapshot(nil)
	if len(records) != 1 || len(records[0].Addresses) != 1 || records[0].Addresses[0].IP != "203.0.113.50" {
		t.Fatalf("status snapshot did not promote the reserved IP: %+v", records)
	}
	d.observeDomain("short.test.", dnsAnswer("short.test.", 1, "203.0.113.50"), now)
	waitRuleSetIP(t, path, "203.0.113.50", 800*time.Millisecond)
}

// A background refresh that changes a short-TTL routing union must publish
// without waiting for the periodic flush.
func TestResolvedShortTTLAnswerPublishesRuleSetBeforePeriodicFlush(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	d.domains.ObserveAt("short.test", dnsAnswer("short.test.", 300, "203.0.113.1"), "resolved", time.Now())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.1", 2*time.Second)
	gen := d.domainGeneration.Load()
	if gen == nil {
		t.Fatal("missing domain generation")
	}
	d.commitDomain(gen, d.domains, "short.test", dnsAnswer("short.test.", 1, "203.0.113.20"), "", time.Now())
	waitRuleSetIP(t, path, "203.0.113.20", 800*time.Millisecond)
}

func TestAppliedRefreshPublishesShortTTLBeforeBatchCompletes(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	release := make(chan struct{})
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		name := req.Question[0].Name
		if name == "slow.test." {
			<-release
		}
		resp := new(dns.Msg).SetReply(req)
		resp.Answer = dnsAnswer(name, 1, "203.0.113.40").Answer
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	defer close(release)

	d := New(Options{RuleSetDir: t.TempDir()})
	names := []string{"short.test", "slow.test"}
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: names}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	d.live.Store(cfg)
	d.cfg = cfg
	for _, name := range names {
		d.domains.Observe(name, dnsAnswer(name+".", 300, "203.0.113.1"), "resolved")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.1", 2*time.Second)
	done := make(chan error, 1)
	go func() {
		_, err := d.RefreshDomains(ctx, names, false)
		done <- err
	}()
	waitRuleSetIP(t, path, "203.0.113.40", 800*time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("refresh batch ended before the slow reply was released: %v", err)
	default:
	}
}

// A cache full of records from an old configuration must not throttle the
// replacement list: inactive records are reclaimed before admission is paced.
func TestDomainSchedulerReclaimsInactiveCacheAtCapacity(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	var queries atomic.Int32
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR(req.Question[0].Name + " 300 IN A 203.0.113.9")
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()

	names := make([]string, 0, domaincache.MaxRecords+1)
	for i := range domaincache.MaxRecords {
		names = append(names, fmt.Sprintf("n%04d.new.test", i))
	}
	names = append(names, "zzz-new.test")
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: names}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	for i := range domaincache.MaxRecords {
		name := fmt.Sprintf("old%04d.stale.test", i)
		d.domains.Observe(name, dnsAnswer(name+".", 300, "203.0.113.1"), "resolved")
	}
	if d.domains.Size() != domaincache.MaxRecords {
		t.Fatalf("seeded cache size = %d, want %d", d.domains.Size(), domaincache.MaxRecords)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && queries.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	// The old saturated path admitted exactly one probe per 30 seconds while
	// stale records held every slot.
	if got := queries.Load(); got < 2 {
		t.Fatalf("scheduler admitted %d replacement names immediately, want at least two", got)
	}
}

// Retention must decide eligibility from live records: a matching child
// observed after the scheduler snapshot stays, while old or unrelated names go.
func TestRetainScheduledKeepsRecentlyObservedChildren(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"parent.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	now := time.Now()
	d.domains.ObserveAt("child.parent.test", dnsAnswer("child.parent.test.", 60, "203.0.113.3"), "observed", now)
	d.domains.ObserveAt("old.parent.test", dnsAnswer("old.parent.test.", 60, "203.0.113.4"), "observed", now.Add(-11*time.Minute))
	d.domains.ObserveAt("live.parent.test", dnsAnswer("live.parent.test.", 3600, "203.0.113.6"), "observed", now.Add(-11*time.Minute))
	d.domains.ObserveAt("stale.test", dnsAnswer("stale.test.", 60, "203.0.113.5"), "resolved", now)
	gen := d.domainGeneration.Load()
	if gen == nil {
		t.Fatal("missing domain generation")
	}
	if !d.retainScheduled(gen, cfg) {
		t.Fatal("retention skipped for the current generation")
	}
	var names []string
	for _, r := range d.domains.Snapshot(nil) {
		names = append(names, r.Name)
	}
	if want := []string{"child.parent.test", "live.parent.test"}; !slices.Equal(names, want) {
		t.Fatalf("retained names = %v, want %v", names, want)
	}
}

// A device reply received before a newer resolved answer must keep that
// answer's routable address even when the device reply commits later.
func TestOlderObservedEmptyAnswerKeepsNewerResolvedAddress(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"race.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	newer := time.Now().Add(-time.Second)
	older := newer.Add(-time.Second)
	gen := d.domainGeneration.Load()
	if gen == nil {
		t.Fatal("missing domain generation")
	}
	d.commitDomain(gen, d.domains, "race.test", dnsAnswer("race.test.", 30, "203.0.113.9"), "", newer)
	d.observeDomain("race.test.", new(dns.Msg), older)
	records := d.domains.Snapshot([]string{"race.test"})
	if len(records) != 1 || len(records[0].Addresses) != 1 || records[0].Addresses[0].IP != "203.0.113.9" {
		t.Fatalf("older empty device reply replaced the newer resolved answer: %+v", records)
	}
	if !records[0].HadAddresses {
		t.Fatal("older empty reply cleared the successful-answer state")
	}
	if !records[0].CheckedAt.Equal(newer) {
		t.Fatalf("commit time = %v, want the newer receipt %v", records[0].CheckedAt, newer)
	}
}

// A reserve address must reach the real rule file when an expiring visible
// address frees its slot, without another DNS answer or a status read. All
// resolver slots stay busy, so the write cannot ride on a query completion.
func TestReservedAddressPublishedWhenSlotOpens(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	for range cap(d.domainSlots) {
		d.domainSlots <- struct{}{}
	}
	defer func() {
		for range cap(d.domainSlots) {
			<-d.domainSlots
		}
	}()
	start := time.Now()
	full := new(dns.Msg)
	for i := 1; i <= 32; i++ {
		full.Answer = append(full.Answer, dnsAnswer("short.test.", 5, fmt.Sprintf("198.51.100.%d", i)).Answer[0])
	}
	d.domains.ObserveAt("short.test", full, "observed", start.Add(-4500*time.Millisecond))
	reserveAt := start.Add(-2500 * time.Millisecond)
	d.domains.ObserveAt("short.test", dnsAnswer("short.test.", 4, "203.0.113.77"), "observed", reserveAt)
	reserveExpiry := reserveAt.Add(4 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "198.51.100.1", 2*time.Second)
	waitRuleSetIP(t, path, "203.0.113.77", time.Until(reserveExpiry))
	if !time.Now().Before(reserveExpiry) {
		t.Fatal("reserve address was published only after it expired")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && !strings.Contains(string(raw), "203.0.113.77") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("expired reserve address stayed in the rule set")
}

// A long original TTL that route journaling left with under a second of life
// must still wake the scheduler; its reserve address has to be written at the
// slot opening before it expires, long before the next periodic scan.
func TestDelayedLongTTLReserveWakesPublication(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	time.Sleep(20 * time.Millisecond)
	now := time.Now()
	full := new(dns.Msg)
	for i := 1; i <= 32; i++ {
		full.Answer = append(full.Answer, dnsAnswer("short.test.", 5, fmt.Sprintf("198.51.100.%d", i)).Answer[0])
	}
	d.domains.ObserveAt("short.test", full, "observed", now.Add(-4500*time.Millisecond))
	// The upstream TTL is long, but the delayed delivery leaves 0.9 seconds.
	reserveAt := now.Add(-299100 * time.Millisecond)
	expiry := reserveAt.Add(300 * time.Second)
	d.observeDomain("short.test.", dnsAnswer("short.test.", 300, "203.0.113.79"), reserveAt)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.79", time.Until(expiry))
	if !time.Now().Before(expiry) {
		t.Fatal("delayed reserve address was published after it expired")
	}
}

// With one reclaimed name slot and several missing roots, only one background
// query may leave. The matching child with a live client address, last observed
// eleven minutes ago, must survive retention, admission and the commit.
func TestBackgroundAdmissionFillsOneFreedSlot(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	started := make(chan struct{}, 16)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		started <- struct{}{}
		<-release
		resp := new(dns.Msg).SetReply(req)
		rr, _ := dns.NewRR(req.Question[0].Name + " 300 IN A 203.0.113.9")
		resp.Answer = []dns.RR{rr}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer func() {
		releaseAll()
		_ = server.Shutdown()
	}()

	names := make([]string, 0, 4097)
	for i := range 4094 {
		names = append(names, fmt.Sprintf("r%04d.test", i))
	}
	names = append(names, "parent.test", "missing0.test", "missing1.test")
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: names}}}
	cfg.DNS.Upstreams = []string{"udp://" + socket.LocalAddr().String()}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	now := time.Now()
	for i := range 4094 {
		name := fmt.Sprintf("r%04d.test", i)
		d.domains.ObserveAt(name, dnsAnswer(name+".", 300, "203.0.113.1"), "resolved", now)
	}
	d.domains.ObserveAt("stale.test", dnsAnswer("stale.test.", 300, "203.0.113.2"), "resolved", now)
	d.domains.ObserveAt("child.parent.test", dnsAnswer("child.parent.test.", 3600, "203.0.113.77"), "observed", now.Add(-11*time.Minute))
	if got := d.domains.Size(); got != domaincache.MaxRecords {
		t.Fatalf("seeded cache size = %d, want %d", got, domaincache.MaxRecords)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("scheduler did not dispatch the reclaimed slot")
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("scheduler dispatched %d names for one freed slot", got)
	}
	for range 3 {
		d.wakeDomains()
		time.Sleep(30 * time.Millisecond)
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("waking the scheduler dispatched additional probes: %d", got)
	}
	releaseAll()
	admitted := ""
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		for _, name := range []string{"missing0.test", "missing1.test", "parent.test"} {
			if records := d.domains.Snapshot([]string{name}); len(records) == 1 && len(records[0].Addresses) == 1 {
				admitted = name
			}
		}
		if admitted != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if admitted == "" {
		t.Fatal("the admitted query never committed")
	}
	if got := d.domains.Size(); got != domaincache.MaxRecords {
		t.Fatalf("cache size after commit = %d, want %d", got, domaincache.MaxRecords)
	}
	child := d.domains.Snapshot([]string{"child.parent.test"})
	if len(child) != 1 || len(child[0].Addresses) != 1 || child[0].Addresses[0].IP != "203.0.113.77" {
		t.Fatalf("protected child route did not survive admission: %+v", child)
	}
	if len(d.domains.Snapshot([]string{"stale.test"})) != 0 {
		t.Fatal("stale record survived retention")
	}
	d.flushDomains()
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json"))
	if err != nil || !strings.Contains(string(raw), "203.0.113.77") {
		t.Fatalf("protected child route missing from the rule set: %q, %v", raw, err)
	}
}

// A failed opening write must not confirm the projection. The startup write
// succeeds first; the directory is broken only for the opening write, and the
// reserve expires before the next ordinary flush. Only the 100 ms retry floor
// can publish it in time.
func TestReservePublicationRetriesAfterWriteError(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	for range cap(d.domainSlots) {
		d.domainSlots <- struct{}{}
	}
	defer func() {
		for range cap(d.domainSlots) {
			<-d.domainSlots
		}
	}()
	start := time.Now()
	full := new(dns.Msg)
	for i := 1; i <= 32; i++ {
		full.Answer = append(full.Answer, dnsAnswer("short.test.", 5, fmt.Sprintf("198.51.100.%d", i)).Answer[0])
	}
	d.domains.ObserveAt("short.test", full, "observed", start.Add(-4500*time.Millisecond))
	// The reserve is live when the published addresses expire at +500 ms and
	// gone before the next ordinary flush at about +1 s.
	d.domains.ObserveAt("short.test", dnsAnswer("short.test.", 1, "203.0.113.78"), "observed", start.Add(-100*time.Millisecond))
	reserveExpiry := start.Add(900 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(dir, compile.DomainTag(cfg.Groups[0])+".json")
	// Let the startup write succeed before breaking the directory, so the
	// reported error can only belong to the opening write.
	waitRuleSetIP(t, path, "198.51.100.1", 400*time.Millisecond)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := start.Add(950 * time.Millisecond)
	for {
		d.domainMu.Lock()
		failed := d.domainError
		d.domainMu.Unlock()
		if failed != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("opening write failure was not reported")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Repair only after the opening write has failed. The retry is paced by the
	// 100 ms floor and must land before the reserve expires.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	waitRuleSetIP(t, path, "203.0.113.78", time.Until(reserveExpiry))
	if !time.Now().Before(reserveExpiry) {
		t.Fatal("retry published the reserve only after it expired")
	}
}

// A routine long-TTL completion must not rebuild the rule files ahead of the
// periodic cadence; only the cadence, an urgent short-TTL request, or an armed
// slot-opening deadline publishes.
func TestLongSuccessCompletionWaitsForPeriodicPublication(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"long.test"}}}}
	cfg.DNS.Fallback = ""
	d.live.Store(cfg)
	d.cfg = cfg
	d.domains.Observe("long.test", dnsAnswer("long.test.", 300, "203.0.113.1"), "resolved")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.runDomains(ctx)
	path := filepath.Join(d.opt.RuleSetDir, compile.DomainTag(cfg.Groups[0])+".json")
	waitRuleSetIP(t, path, "203.0.113.1", 2*time.Second)
	res, ok := d.domains.Reserve("long.test", false)
	if !ok {
		t.Fatal("existing name reservation refused")
	}
	gen := d.domainGeneration.Load()
	if gen == nil {
		t.Fatal("missing domain generation")
	}
	d.commitScheduledDomain(gen, res, dnsAnswer("long.test.", 300, "203.0.113.2"), "", time.Now())
	d.wakeDomains()
	time.Sleep(200 * time.Millisecond)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "203.0.113.2") {
		t.Fatal("routine completion published before the periodic cadence")
	}
	waitRuleSetIP(t, path, "203.0.113.2", 2*time.Second)
}

// A result from a replaced configuration generation must release its promise
// and leave the cache usable for the next generation.
func TestStaleGenerationCommitReleasesReservation(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"generation.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	old := d.domainGeneration.Load()
	if old == nil {
		t.Fatal("missing domain generation")
	}
	res, ok := d.domains.Reserve("generation.test", false)
	if !ok {
		t.Fatal("reservation missing")
	}
	d.resetDomainGeneration()
	d.commitScheduledDomain(old, res, dnsAnswer("generation.test.", 60, "203.0.113.9"), "", time.Now())
	if got := d.domains.Size(); got != 0 {
		t.Fatalf("stale generation stored %d records", got)
	}
	if _, ok := d.domains.Reserve("generation.test", false); !ok {
		t.Fatal("stale commit leaked the reservation")
	}
}

// A publication deadline inside the coalescing pause bypasses it; a later
// deadline waits for the 100 ms floor.
func TestUrgentWriteAtBypassesCoalescingForShortWindow(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	for _, tc := range []struct {
		name      string
		lastFlush time.Time
		deadline  time.Time
		want      time.Time
	}{
		{"deadline inside floor", t0, t0.Add(60 * time.Millisecond), now},
		{"deadline after floor", t0, t0.Add(500 * time.Millisecond), t0.Add(domainUrgentFlushInterval)},
		{"expired notification covers live requests", t0, t0.Add(-time.Second), now},
		{"no deadline", t0, time.Time{}, t0.Add(domainUrgentFlushInterval)},
		{"no previous flush", time.Time{}, t0.Add(5 * time.Second), now},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := urgentWriteAt(tc.lastFlush, tc.deadline, now); !got.Equal(tc.want) {
				t.Fatalf("urgentWriteAt = %v, want %v", got, tc.want)
			}
		})
	}
}

// A failed write paces every later attempt, including an expired notification.
func TestCapWriteAtRetryFloor(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	retry := t0.Add(domainUrgentFlushInterval)
	for _, tc := range []struct {
		name    string
		at      time.Time
		retryAt time.Time
		want    time.Time
	}{
		{"attempt before retry floor", now, retry, retry},
		{"attempt after retry floor", retry.Add(time.Millisecond), retry, retry.Add(time.Millisecond)},
		{"no failed write", now, time.Time{}, now},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := capWriteAt(tc.at, tc.retryAt); !got.Equal(tc.want) {
				t.Fatalf("capWriteAt = %v, want %v", got, tc.want)
			}
		})
	}
}

// A fresher record with the same opening time but a shorter reserve window must
// replace the armed opening because its computed write is earlier.
func TestSelectOpeningRecomputesShorterWindow(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	opening := t0.Add(40 * time.Millisecond)
	for _, tc := range []struct {
		name               string
		armedAt, armedTill time.Time
		freshAt, freshTill time.Time
		wantAt, wantTill   time.Time
	}{
		{"same opening shorter window", opening, t0.Add(5 * time.Second), opening, t0.Add(70 * time.Millisecond), opening, t0.Add(70 * time.Millisecond)},
		{"later fresh window", opening, t0.Add(5 * time.Second), opening.Add(160 * time.Millisecond), t0.Add(5 * time.Second), opening, t0.Add(5 * time.Second)},
		{"armed empty adopts fresh", time.Time{}, time.Time{}, opening, t0.Add(5 * time.Second), opening, t0.Add(5 * time.Second)},
		{"fresh empty keeps armed", opening, t0.Add(5 * time.Second), time.Time{}, time.Time{}, opening, t0.Add(5 * time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, until := selectOpening(tc.armedAt, tc.armedTill, tc.freshAt, tc.freshTill, t0, now)
			if !at.Equal(tc.wantAt) || !until.Equal(tc.wantTill) {
				t.Fatalf("selectOpening = %v until %v, want %v until %v", at, until, tc.wantAt, tc.wantTill)
			}
		})
	}
}

// Opening writes coalesce to the floor while the reserve survives it, but not
// past a shorter publication window.
func TestOpeningFlushCoalescesWhileReserveLives(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	for _, tc := range []struct {
		name         string
		lastFlush    time.Time
		openingAt    time.Time
		openingUntil time.Time
		want         time.Time
	}{
		{"reserve outlives floor", t0, t0.Add(20 * time.Millisecond), t0.Add(5 * time.Second), t0.Add(domainUrgentFlushInterval)},
		{"window shorter than floor", t0, t0.Add(20 * time.Millisecond), t0.Add(50 * time.Millisecond), t0.Add(20 * time.Millisecond)},
		{"floor already passed", t0.Add(-time.Second), t0.Add(20 * time.Millisecond), t0.Add(5 * time.Second), t0.Add(20 * time.Millisecond)},
		{"no opening", t0, time.Time{}, time.Time{}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := openingFlushAt(tc.openingAt, tc.openingUntil, tc.lastFlush, now); !got.Equal(tc.want) {
				t.Fatalf("openingFlushAt = %v, want %v", got, tc.want)
			}
		})
	}
}

// Promotions are forced only when the periodic cadence would miss them.
func TestPromotionUrgencyOnlyWhenCadenceMissesDeadline(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0.Add(10 * time.Millisecond)
	nextFlush := t0.Add(time.Second)
	for _, tc := range []struct {
		name     string
		deadline time.Time
		want     time.Time
	}{
		{"cadence early enough", t0.Add(time.Minute), time.Time{}},
		{"cadence misses deadline", t0.Add(500 * time.Millisecond), t0.Add(domainUrgentFlushInterval)},
		{"deadline inside floor", t0.Add(60 * time.Millisecond), now},
		{"expired earliest does not mask later live", t0.Add(-time.Second), now},
		{"no deadline", time.Time{}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := promotionUrgentAt(nextFlush, t0, tc.deadline, now); !got.Equal(tc.want) {
				t.Fatalf("promotionUrgentAt = %v, want %v", got, tc.want)
			}
		})
	}
}

// An observation of a newly visible address with a short window carries that
// deadline to the publisher, not just an unqualified urgent signal.
func TestObserveDomainCarriesPublicationDeadline(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Groups: []model.Group{{Name: "test", Target: "direct", Entries: []string{"short.test"}}}}
	d.live.Store(cfg)
	d.cfg = cfg
	start := time.Now()
	received := start.Add(-299900 * time.Millisecond)
	d.observeDomain("short.test.", dnsAnswer("short.test.", 300, "203.0.113.1"), received)
	d.domainUrgentMu.Lock()
	deadline := d.domainUrgentAt
	d.domainUrgentMu.Unlock()
	want := received.Add(300 * time.Second)
	if deadline.IsZero() || !deadline.Equal(want) {
		t.Fatalf("publication deadline = %v, want %v", deadline, want)
	}
}
