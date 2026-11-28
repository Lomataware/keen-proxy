package daemon

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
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
	d.observeDomain("www.example.com.", m)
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
	addresses := []domaincache.Address{{IP: "203.0.113.9", ExpiresAt: now.Add(time.Minute)}}
	for _, tc := range []struct {
		name string
		r    domaincache.Record
		want bool
	}{
		{"recent error with address", domaincache.Record{Error: "DNS failure", HadAddresses: true, Addresses: addresses, AttemptedAt: now.Add(-29 * time.Second)}, false},
		{"error at retry boundary", domaincache.Record{Error: "DNS failure", HadAddresses: true, Addresses: addresses, AttemptedAt: now.Add(-30 * time.Second)}, true},
		{"recent empty answer", domaincache.Record{AttemptedAt: now.Add(-29 * time.Second)}, false},
		{"empty answer at retry boundary", domaincache.Record{AttemptedAt: now.Add(-30 * time.Second)}, true},
		{"pruned expired answer", domaincache.Record{HadAddresses: true, AttemptedAt: now.Add(-time.Second)}, true},
		{"fresh answer", domaincache.Record{HadAddresses: true, Addresses: addresses, CheckedAt: now}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := domainRefreshDue(tc.r, now); got != tc.want {
				t.Fatalf("due = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDueDomainRefreshesPrioritizesExpiryWithoutStarvingRetries(t *testing.T) {
	now := time.Unix(1000, 0)
	names := []string{"never.test"}
	records := make(map[string]domaincache.Record)
	for i := range 100 {
		name := fmt.Sprintf("long-%d.test", i)
		names = append(names, name)
		records[name] = domaincache.Record{
			HadAddresses: true, CheckedAt: now.Add(-596 * time.Second), AttemptedAt: now.Add(-596 * time.Second),
			Addresses: []domaincache.Address{{ExpiresAt: now.Add(4 * time.Second)}},
		}
	}
	names = append(names, "short.test")
	records["short.test"] = domaincache.Record{
		HadAddresses: true, CheckedAt: now.Add(-2 * time.Second), AttemptedAt: now.Add(-2 * time.Second),
		Addresses: []domaincache.Address{{ExpiresAt: now.Add(2 * time.Second)}},
	}
	due := dueDomainRefreshes(names, records, now)
	if len(due) != 100 || due[0] != "short.test" || due[99] != "never.test" {
		t.Fatalf("want a 100-name batch with the short TTL first and a retry slot, got %v", due)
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
