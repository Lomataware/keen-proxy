package dnsfront

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func finalizeTestMessage(t *testing.T, query string, lines ...string) *dns.Msg {
	t.Helper()
	return finalizeTypedMessage(t, query, dns.TypeA, lines...)
}

func finalizeTypedMessage(t *testing.T, query string, qtype uint16, lines ...string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(query, qtype)
	for _, line := range lines {
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	return m
}

func answerTTL(m *dns.Msg) uint32 {
	for _, rr := range m.Answer {
		return rr.Header().Ttl
	}
	return 0
}

func firstATTL(m *dns.Msg) uint32 {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.Hdr.Ttl
		}
	}
	return 0
}

// The wire TTL is the remaining lifetime from the upstream receipt, floored,
// without extending a sub-second remainder and without touching EDNS flags.
func TestFinalizeAnswerTTLs(t *testing.T) {
	received := time.Unix(1000, 0)
	for _, tc := range []struct {
		name  string
		lines []string
		now   time.Time
		ok    bool
		ttl   uint32
	}{
		{
			name:  "partially aged answer",
			lines: []string{"www.example.com. 30 IN A 203.0.113.1"},
			now:   received.Add(10 * time.Second),
			ok:    true,
			ttl:   20,
		},
		{
			name:  "live remainder under one second floors to zero",
			lines: []string{"www.example.com. 1 IN A 203.0.113.1"},
			now:   received.Add(500 * time.Millisecond),
			ok:    true,
			ttl:   0,
		},
		{
			name:  "exact expiry is not fresh",
			lines: []string{"www.example.com. 1 IN A 203.0.113.1"},
			now:   received.Add(time.Second),
			ok:    false,
		},
		{
			name:  "expired CNAME invalidates a live address",
			lines: []string{"www.example.com. 1 IN CNAME cdn.example.net.", "cdn.example.net. 30 IN A 203.0.113.1"},
			now:   received.Add(2 * time.Second),
			ok:    false,
		},
		{
			name:  "original zero TTL stays for this transaction",
			lines: []string{"www.example.com. 0 IN A 203.0.113.1"},
			now:   received.Add(5 * time.Second),
			ok:    true,
			ttl:   0,
		},
		{
			name:  "CNAME chain aged once",
			lines: []string{"www.example.com. 30 IN CNAME cdn.example.net.", "cdn.example.net. 30 IN A 203.0.113.1"},
			now:   received.Add(10 * time.Second),
			ok:    true,
			ttl:   20,
		},
		{
			name:  "zero A does not suppress an expired CNAME",
			lines: []string{"www.example.com. 1 IN CNAME cdn.example.net.", "cdn.example.net. 0 IN A 203.0.113.1"},
			now:   received.Add(2 * time.Second),
			ok:    false,
		},
		{
			name:  "zero CNAME does not suppress an expired A",
			lines: []string{"www.example.com. 0 IN CNAME cdn.example.net.", "cdn.example.net. 1 IN A 203.0.113.1"},
			now:   received.Add(2 * time.Second),
			ok:    false,
		},
		{
			name:  "zero CNAME leaves a positive A lifetime",
			lines: []string{"www.example.com. 0 IN CNAME cdn.example.net.", "cdn.example.net. 30 IN A 203.0.113.1"},
			now:   received.Add(2 * time.Second),
			ok:    true,
			ttl:   28,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := finalizeTestMessage(t, "www.example.com.", tc.lines...)
			if ok := finalizeAnswerTTLs(m, received, tc.now); ok != tc.ok {
				t.Fatalf("finalize = %v, want %v", ok, tc.ok)
			}
			if tc.ok && firstATTL(m) != tc.ttl {
				t.Fatalf("A TTL = %d, want %d", firstATTL(m), tc.ttl)
			}
		})
	}
}

// The EDNS OPT pseudo-record uses its TTL field for flags, not a lifetime.
func TestFinalizeAnswerTTLsLeavesEDNS(t *testing.T) {
	received := time.Unix(1000, 0)
	m := finalizeTestMessage(t, "www.example.com.", "www.example.com. 30 IN A 203.0.113.1")
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	opt.SetDo()
	before := opt.Hdr.Ttl
	m.Extra = append(m.Extra, opt)
	if !finalizeAnswerTTLs(m, received, received.Add(10*time.Second)) {
		t.Fatal("live answer rejected")
	}
	if opt.Hdr.Ttl != before || !opt.Do() {
		t.Fatalf("EDNS flags changed: %#x -> %#x", before, opt.Hdr.Ttl)
	}
	if got := answerTTL(m); got != 20 {
		t.Fatalf("address TTL = %d, want 20", got)
	}
}

// upstreamWithResponse serves build(request) over UDP and TCP.
func upstreamWithResponse(t *testing.T, build func(*dns.Msg) *dns.Msg) model.Upstream {
	t.Helper()
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		_ = w.WriteMsg(build(r))
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	udp := &dns.Server{PacketConn: pc, Handler: h}
	tcp := &dns.Server{Listener: ln, Handler: h}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
	})
	return model.Upstream{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: uint16(pc.LocalAddr().(*net.UDPAddr).Port)}
}

// upstreamWithAnswer serves build(question name) over UDP and TCP.
func upstreamWithAnswer(t *testing.T, build func(name string) []dns.RR) model.Upstream {
	t.Helper()
	return upstreamWithResponse(t, func(r *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = build(r.Question[0].Name)
		return m
	})
}

// negativeUpstream answers NXDOMAIN with an SOA in the authority section.
func negativeUpstream(t *testing.T, ttl uint32) model.Upstream {
	t.Helper()
	return upstreamWithResponse(t, func(r *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeNameError)
		m.Ns = []dns.RR{&dns.SOA{
			Hdr:     dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
			Ns:      "ns.example.com.",
			Mbox:    "host.example.com.",
			Serial:  1,
			Refresh: 2,
			Retry:   3,
			Expire:  4,
			Minttl:  ttl,
		}}
		return m
	})
}

// fixedUpstream serves one A answer with the given TTL over UDP and TCP.
func fixedUpstream(t *testing.T, ttl uint32) model.Upstream {
	t.Helper()
	return upstreamWithAnswer(t, func(name string) []dns.RR {
		return []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP("203.0.113.1")}}
	})
}

// A LAN reply over both transports carries the remaining TTL after a delayed
// route callback or observer, while the observer still sees the upstream TTL.
func TestLANReplyAgesTTLAfterCallback(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		for _, observe := range []bool{false, true} {
			stage := "route"
			if observe {
				stage = "observe"
			}
			t.Run(network+"/"+stage, func(t *testing.T) {
				entered := make(chan struct{}, 1)
				release := make(chan struct{})
				observedTTL := make(chan uint32, 1)
				delay := func() {
					entered <- struct{}{}
					<-release
				}
				cfg := Config{Upstreams: []model.Upstream{fakeUpstream(t, "203.0.113.1")}}
				if observe {
					cfg.Observe = func(_ string, m *dns.Msg, _ time.Time) {
						observedTTL <- answerTTL(m)
						delay()
					}
				} else {
					cfg.OnRoute = func(string) { delay() }
				}
				s := startServer(t, cfg)
				client := &dns.Client{Net: network, Timeout: 5 * time.Second}
				req := new(dns.Msg)
				req.SetQuestion("example.com.", dns.TypeA)
				type result struct {
					msg *dns.Msg
					err error
				}
				done := make(chan result, 1)
				go func() {
					msg, _, err := client.Exchange(req, s.Addr())
					done <- result{msg, err}
				}()
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("callback was not reached")
				}
				time.Sleep(300 * time.Millisecond)
				close(release)
				r := <-done
				if r.err != nil {
					t.Fatal(r.err)
				}
				a, ok := r.msg.Answer[0].(*dns.A)
				if !ok {
					t.Fatalf("answer = %v", r.msg.Answer)
				}
				if a.Hdr.Ttl >= 300 || a.Hdr.Ttl < 295 {
					t.Fatalf("LAN TTL = %d, want the remaining lifetime", a.Hdr.Ttl)
				}
				if observe {
					select {
					case got := <-observedTTL:
						if got != 300 {
							t.Fatalf("observer saw an aged TTL %d", got)
						}
					default:
						t.Fatal("observation callback missing")
					}
				}
			})
		}
	}
}

// A reply whose one-second path expires behind the observer must reach the LAN
// client as SERVFAIL, not as an address with TTL 0 that is safe to connect to.
func TestLANReplyExpiredPathFails(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fixedUpstream(t, 1)},
		Observe: func(string, *dns.Msg, time.Time) {
			entered <- struct{}{}
			<-release
		},
	})
	client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	done := make(chan *dns.Msg, 1)
	go func() {
		resp, _, _ := client.Exchange(req, s.Addr())
		done <- resp
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("observer was not reached")
	}
	time.Sleep(1050 * time.Millisecond)
	close(release)
	resp := <-done
	if resp == nil || resp.Rcode != dns.RcodeServerFailure || len(resp.Answer) != 0 {
		t.Fatalf("expired path reached the client: %v", resp)
	}
}

// A zero-TTL CNAME still reaches the client for the current transaction; only
// the cache association is excluded.
func TestLANReplyZeroCNAMEPasses(t *testing.T) {
	upstream := upstreamWithAnswer(t, func(name string) []dns.RR {
		return []dns.RR{
			&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 0}, Target: "cdn.example.net."},
			&dns.A{Hdr: dns.RR_Header{Name: "cdn.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("203.0.113.1")},
		}
	})
	s := startServer(t, Config{Upstreams: []model.Upstream{upstream}})
	for _, network := range []string{"udp", "tcp"} {
		resp := query(t, s.Addr(), network, "www.example.com", dns.TypeA)
		if resp.Rcode != dns.RcodeSuccess || firstA(resp) != "203.0.113.1" {
			t.Fatalf("%s: zero-TTL CNAME was not forwarded: %v", network, resp)
		}
	}
}

// A zero-TTL CNAME must not hide the expiry of the one-second A it leads to.
func TestLANReplyExpiredZeroMixedChainFails(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	s := startServer(t, Config{
		Upstreams: []model.Upstream{upstreamWithAnswer(t, func(name string) []dns.RR {
			return []dns.RR{
				&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 0}, Target: "cdn.example.net."},
				&dns.A{Hdr: dns.RR_Header{Name: "cdn.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.ParseIP("203.0.113.1")},
			}
		})},
		Observe: func(string, *dns.Msg, time.Time) {
			entered <- struct{}{}
			<-release
		},
	})
	client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	done := make(chan *dns.Msg, 1)
	go func() {
		resp, _, _ := client.Exchange(req, s.Addr())
		done <- resp
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("observer was not reached")
	}
	time.Sleep(1050 * time.Millisecond)
	close(release)
	resp := <-done
	if resp == nil || resp.Rcode != dns.RcodeServerFailure || len(resp.Answer) != 0 {
		t.Fatalf("expired zero-mixed chain reached the client: %v", resp)
	}
}

// A link beyond the old cache bound can still determine wire expiry.
func TestFinalizeAnswerTTLsRejectsExpiredLongChain(t *testing.T) {
	received := time.Unix(1000, 0)
	now := received.Add(2 * time.Second)
	if !finalizeAnswerTTLs(finalizeTestMessage(t, "www.example.com.", longChainLines(0)...), received, now) {
		t.Fatal("all-live long chain was rejected")
	}
	if finalizeAnswerTTLs(finalizeTestMessage(t, "www.example.com.", longChainLines(17)...), received, now) {
		t.Fatal("long chain with an expired 17th link was accepted")
	}
}

func longChainLines(shortHop int) []string {
	const hops = 17
	lines := make([]string, 0, hops+1)
	prev := "www.example.com."
	for i := 1; i <= hops; i++ {
		next := fmt.Sprintf("c%d.example.net.", i)
		ttl := 30
		if i == shortHop {
			ttl = 1
		}
		lines = append(lines, fmt.Sprintf("%s %d IN CNAME %s", prev, ttl, next))
		prev = next
	}
	return append(lines, prev+" 30 IN A 203.0.113.1")
}

func TestLANReplyLiveLongCNAMEPasses(t *testing.T) {
	lines := longChainLines(0)
	answers := make([]dns.RR, 0, len(lines))
	for _, line := range lines {
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		answers = append(answers, rr)
	}
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			upstream := upstreamWithAnswer(t, func(string) []dns.RR {
				out := make([]dns.RR, len(answers))
				for i, rr := range answers {
					out[i] = dns.Copy(rr)
				}
				return out
			})
			s := startServer(t, Config{Upstreams: []model.Upstream{upstream}})
			// The long answer exceeds the classic 512-byte UDP size; ask
			// for a 4096-byte reply so both the resolver hop and the LAN
			// client see the whole chain instead of a truncation.
			client := &dns.Client{Net: network, Timeout: 3 * time.Second}
			req := new(dns.Msg)
			req.SetQuestion("www.example.com.", dns.TypeA)
			req.SetEdns0(4096, false)
			resp, _, err := client.Exchange(req, s.Addr())
			if err != nil {
				t.Fatal(err)
			}
			if resp.Rcode != dns.RcodeSuccess || firstA(resp) != "203.0.113.1" {
				t.Fatalf("live long chain was not forwarded: %v", resp)
			}
		})
	}
}

// A non-address response, or an A query that issues no address, must be aged
// and forwarded even when its CNAME chain is long.
func TestFinalizeAnswerTTLsAcceptsNonAddressChain(t *testing.T) {
	received := time.Unix(1000, 0)
	lines := longChainLines(17)
	lines[len(lines)-1] = "c17.example.net. 30 IN TXT \"ok\""
	for _, qtype := range []uint16{dns.TypeTXT, dns.TypeA} {
		m := finalizeTypedMessage(t, "www.example.com.", qtype, lines...)
		if !finalizeAnswerTTLs(m, received, received.Add(2*time.Second)) {
			t.Fatalf("qtype %d: non-address chain was rejected", qtype)
		}
		for _, rr := range m.Answer {
			if txt, ok := rr.(*dns.TXT); ok && txt.Hdr.Ttl != 28 {
				t.Fatalf("qtype %d: TXT TTL = %d, want 28", qtype, txt.Hdr.Ttl)
			}
		}
	}
}

// A negative upstream answer still carries the remaining SOA lifetime.
func TestLANReplyAgesNegativeAuthority(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	s := startServer(t, Config{
		Upstreams: []model.Upstream{negativeUpstream(t, 10)},
		OnRoute: func(string) {
			entered <- struct{}{}
			<-release
		},
	})
	client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	done := make(chan *dns.Msg, 1)
	go func() {
		resp, _, _ := client.Exchange(req, s.Addr())
		done <- resp
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("route callback was not reached")
	}
	time.Sleep(300 * time.Millisecond)
	close(release)
	resp := <-done
	if resp == nil || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("response = %v, want NXDOMAIN", resp)
	}
	var soa *dns.SOA
	for _, rr := range resp.Ns {
		if record, ok := rr.(*dns.SOA); ok {
			soa = record
		}
	}
	if soa == nil || soa.Hdr.Ttl >= 10 || soa.Hdr.Ttl < 8 {
		t.Fatalf("SOA TTL = %v, want the remaining lifetime", soa)
	}
}
