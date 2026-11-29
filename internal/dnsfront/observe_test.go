package dnsfront

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestResolveObservationAndRaw(t *testing.T) {
	seen := 0
	s := New(Config{Blocked: func(string) bool { return true }, Observe: func(string, *dns.Msg, time.Time) { seen++ }})
	req := new(dns.Msg)
	req.SetQuestion("blocked.test.", dns.TypeA)
	if r := s.Resolve(context.Background(), req); r.Rcode != dns.RcodeSuccess || seen != 0 {
		t.Fatal("local blocking response must not be observed")
	}
	if r, _ := s.ResolveRaw(context.Background(), req); r.Rcode != dns.RcodeServerFailure {
		t.Fatal("raw query incorrectly used block response")
	}
}

func TestObserveSuccessfulUpstream(t *testing.T) {
	var seen atomic.Int32
	s := startServer(t, Config{Upstreams: []model.Upstream{fakeUpstream(t, "203.0.113.1")}, Observe: func(name string, m *dns.Msg, receivedAt time.Time) {
		if name != "example.com." || firstA(m) != "203.0.113.1" {
			t.Error("wrong observation")
		}
		if receivedAt.IsZero() {
			t.Error("missing receipt time")
		}
		seen.Add(1)
	}})
	query(t, s.Addr(), "tcp", "example.com", dns.TypeA)
	if seen.Load() != 1 {
		t.Fatal("observation count", seen.Load())
	}
}

// OnRoute may journal synchronously before Resolve returns, so the receipt time
// must be taken right after the winning exchange: after the upstream answered
// and before route journaling began.
func TestObserveTimestampBeforeRouteCallback(t *testing.T) {
	served := make(chan time.Time, 1)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("203.0.113.1")}}
		served <- time.Now() // The answer becomes available right after this point.
		if err := w.WriteMsg(m); err != nil {
			t.Error(err)
		}
	})}
	go upstream.ActivateAndServe()
	t.Cleanup(func() { upstream.Shutdown() })
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	routeBegan := make(chan time.Time, 1)
	routeRelease := make(chan struct{})
	observed := make(chan time.Time, 1)
	s := New(Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: port}},
		OnRoute: func(string) {
			routeBegan <- time.Now()
			<-routeRelease
		},
		Observe: func(_ string, _ *dns.Msg, receivedAt time.Time) { observed <- receivedAt },
	})
	released := false
	defer func() {
		if !released {
			close(routeRelease)
		}
	}()
	wait := func(ch <-chan time.Time, what string) time.Time {
		t.Helper()
		select {
		case v := <-ch:
			return v
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s", what)
			return time.Time{}
		}
	}

	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	done := make(chan *dns.Msg, 1)
	go func() { done <- s.Resolve(context.Background(), req) }()

	servedAt := wait(served, "the upstream reply")
	routeAt := wait(routeBegan, "route journaling")
	close(routeRelease)
	released = true
	var resp *dns.Msg
	select {
	case resp = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("resolve did not return after route journaling")
	}
	receivedAt := wait(observed, "the observation callback")
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("resolve failed: %v", resp)
	}
	if !receivedAt.After(servedAt) {
		t.Fatalf("receipt %v predates the upstream reply at %v", receivedAt, servedAt)
	}
	if !receivedAt.Before(routeAt) {
		t.Fatalf("receipt %v does not precede route journaling at %v", receivedAt, routeAt)
	}
}
