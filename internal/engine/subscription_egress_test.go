package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestSubscriptionEgressRegistryRejectsLocalDestination(t *testing.T) {
	e := &Engine{}
	t.Cleanup(func() { e.Close() })
	_, err := e.Apply([]byte(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"subscription-egress","tag":"guard"}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	out, ctx, ok := e.Outbound("guard")
	if !ok {
		t.Fatal("missing subscription egress")
	}
	dst := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 443)
	for _, network := range []string{"tcp", "udp"} {
		conn, err := out.DialContext(ctx, network, dst)
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, errSubscriptionDestination) {
			t.Errorf("%s loopback: got %v, want the destination policy error", network, err)
		}
	}
	packets, err := out.ListenPacket(ctx, dst)
	if packets != nil {
		packets.Close()
	}
	if !errors.Is(err, errSubscriptionDestination) {
		t.Errorf("packet listener loopback: got %v, want the destination policy error", err)
	}
}

func TestSubscriptionEgressChecksEveryResolvedDial(t *testing.T) {
	privateIP := netip.MustParseAddr("192.168.1.2")
	public := M.SocksaddrFrom(netip.MustParseAddr("8.8.8.8"), 443)
	dns := &subscriptionDNS{ips: []netip.Addr{privateIP, public.Addr}}
	ctx := service.ContextWith[adapter.DNSRouter](t.Context(), dns)
	base := new(recordingPublicSockets)
	guard := &publicSocketDialer{base: base}
	resolver := dialer.NewResolveDialer(ctx, guard, false, "", adapter.DNSQueryOptions{}, 0)
	host := M.Socksaddr{Fqdn: "member.example", Port: public.Port}

	if _, err := resolver.DialContext(ctx, "tcp", host); err != nil {
		t.Fatal(err)
	}
	dns.ips = []netip.Addr{privateIP}
	if _, err := resolver.DialContext(ctx, "tcp", host); !errors.Is(err, errSubscriptionDestination) {
		t.Fatalf("changed DNS result: got %v", err)
	}
	if _, err := resolver.DialContext(ctx, "udp", M.SocksaddrFrom(privateIP, 443)); !errors.Is(err, errSubscriptionDestination) {
		t.Fatalf("private UDP: got %v", err)
	}
	conn, err := resolver.DialContext(ctx, "udp", public)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.(syscall.Conn); ok {
		t.Fatal("connected UDP exposes its raw socket")
	}
	if _, ok := conn.(net.PacketConn); ok {
		t.Fatal("connected UDP exposes per-packet destinations")
	}
	if _, ok := conn.(interface{ Upstream() any }); ok {
		t.Fatal("connected UDP exposes its unguarded upstream")
	}
	if !slices.Equal(base.dials, []M.Socksaddr{public, public}) {
		t.Fatalf("socket dial destinations: %v", base.dials)
	}
}

func TestSubscriptionEgressPinsPacketDestinationAndGuardsWrites(t *testing.T) {
	privateIP := netip.MustParseAddr("192.168.1.2")
	public := M.SocksaddrFrom(netip.MustParseAddr("8.8.8.8"), 443)
	dns := &subscriptionDNS{ips: []netip.Addr{privateIP, public.Addr}}
	ctx := service.ContextWith[adapter.DNSRouter](t.Context(), dns)
	base := new(recordingPublicSockets)
	guard := &publicSocketDialer{base: base}
	resolver := dialer.NewResolveDialer(ctx, guard, false, "", adapter.DNSQueryOptions{}, 0)
	host := M.Socksaddr{Fqdn: "member.example", Port: public.Port}
	conn, err := resolver.ListenPacket(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(base.listens, []M.Socksaddr{public}) {
		t.Fatalf("socket listen destinations: %v", base.listens)
	}
	dns.ips = []netip.Addr{privateIP}
	if _, err := conn.WriteTo([]byte{1}, host); err != nil {
		t.Fatal(err)
	}
	for _, dst := range []net.Addr{
		M.SocksaddrFrom(privateIP, 443),
		M.Socksaddr{Fqdn: "other.example", Port: 443},
		&net.UDPAddr{},
	} {
		if _, err := conn.WriteTo([]byte{1}, dst); !errors.Is(err, errSubscriptionDestination) {
			t.Fatalf("WriteTo(%v): got %v", dst, err)
		}
	}
	mappedPrivate := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("::ffff:192.168.1.2"), 443))
	if _, err := (&publicPacketConn{PacketConn: &base.packet}).WriteTo([]byte{1}, mappedPrivate); !errors.Is(err, errSubscriptionDestination) {
		t.Fatalf("mapped address WriteTo: got %v", err)
	}
	if !slices.Equal(base.packet.writes, []netip.AddrPort{public.AddrPort()}) {
		t.Fatalf("socket writes: %v", base.packet.writes)
	}
}

type subscriptionDNS struct {
	adapter.DNSRouter
	ips []netip.Addr
}

func (d *subscriptionDNS) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return d.ips, nil
}

type recordingPublicSockets struct {
	dials   []M.Socksaddr
	listens []M.Socksaddr
	packet  recordingPublicPackets
}

func (s *recordingPublicSockets) DialContext(_ context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
	s.dials = append(s.dials, dst)
	return &net.UDPConn{}, nil
}

func (s *recordingPublicSockets) ListenPacket(_ context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	s.listens = append(s.listens, dst)
	return &s.packet, nil
}

type recordingPublicPackets struct {
	net.PacketConn
	writes []netip.AddrPort
}

func (c *recordingPublicPackets) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writes = append(c.writes, addr.(*net.UDPAddr).AddrPort())
	return len(p), nil
}
