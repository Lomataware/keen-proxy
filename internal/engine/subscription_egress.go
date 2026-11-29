package engine

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	soption "github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/ordo-systems/keen-proxy/internal/publicip"
)

const subscriptionEgressType = "subscription-egress"

var errSubscriptionDestination = errors.New("subscription proxy destination is not public")

type subscriptionEgressOptions struct {
	ConnectTimeout soption.Duration      `json:"connect_timeout,omitempty"`
	TCPFastOpen    bool                  `json:"tcp_fast_open,omitempty"`
	TCPMultiPath   bool                  `json:"tcp_multi_path,omitempty"`
	UDPFragment    *bool                 `json:"udp_fragment,omitempty"`
	DomainStrategy option.DomainStrategy `json:"domain_strategy,omitempty"`
}

type subscriptionEgress struct {
	outbound.Adapter
	N.Dialer
}

func registerSubscriptionEgress(registry *outbound.Registry) {
	outbound.Register(registry, subscriptionEgressType, newSubscriptionEgress)
}

func newSubscriptionEgress(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts subscriptionEgressOptions) (adapter.Outbound, error) {
	base, err := dialer.NewDefault(ctx, option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{
		ConnectTimeout: opts.ConnectTimeout,
		TCPFastOpen:    opts.TCPFastOpen,
		TCPMultiPath:   opts.TCPMultiPath,
		UDPFragment:    opts.UDPFragment,
	}})
	if err != nil {
		return nil, err
	}
	query, err := dialer.NewDNSQueryOptions(ctx, nil, false)
	if err != nil {
		return nil, err
	}
	if strategy := C.DomainStrategy(opts.DomainStrategy); strategy != C.DomainStrategyAsIS {
		query.Strategy = strategy
	}
	// Resolve inside the detour, leaving the original hostname in the proxy's
	// TLS and transport settings. Only the numeric socket dial sees this guard.
	return &subscriptionEgress{
		Adapter: outbound.NewAdapter(subscriptionEgressType, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		Dialer:  dialer.NewResolveDialer(ctx, &publicSocketDialer{base: base}, !opts.TCPFastOpen, "", query, 0),
	}, nil
}

// publicSocketDialer is deliberately not a ParallelNetworkDialer. The sing-box
// resolver must submit each resolved address to the guard before trying it.
type publicSocketDialer struct{ base N.Dialer }

func (d *publicSocketDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	kind := N.NetworkName(network)
	if kind != N.NetworkTCP && kind != N.NetworkUDP {
		return nil, N.ErrUnknownNetwork
	}
	if dst.IsDomain() || dst.Port == 0 || !publicip.Allowed(dst.Addr) {
		return nil, errSubscriptionDestination
	}
	dst.Addr = dst.Addr.Unmap()
	conn, err := d.base.DialContext(ctx, network, dst)
	if err != nil {
		return nil, err
	}
	if kind == N.NetworkUDP {
		// Keep connected UDP usable for QUIC, but hide raw socket access and
		// destination-changing APIs. Native consumers such as Cronet can relay
		// through this net.Conn instead of taking over the socket descriptor.
		return &connectedPublicUDP{Conn: conn}, nil
	}
	return conn, nil
}

type connectedPublicUDP struct{ net.Conn }

func (d *publicSocketDialer) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	if dst.IsDomain() || !publicip.Allowed(dst.Addr) {
		return nil, errSubscriptionDestination
	}
	dst.Addr = dst.Addr.Unmap()
	conn, err := d.base.ListenPacket(ctx, dst)
	if err != nil {
		return nil, err
	}
	return &publicPacketConn{PacketConn: conn}, nil
}

// Expose no raw connection or batch-write interface that can skip WriteTo.
type publicPacketConn struct{ net.PacketConn }

func (c *publicPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	switch dst := addr.(type) {
	case *net.UDPAddr:
		if dst == nil || dst.Zone != "" || dst.Port <= 0 || dst.Port > 65535 || !publicip.Allowed(dst.AddrPort().Addr()) {
			return 0, errSubscriptionDestination
		}
	case M.Socksaddr:
		if dst.IsDomain() || dst.Port == 0 || !publicip.Allowed(dst.Addr) {
			return 0, errSubscriptionDestination
		}
		dst.Addr = dst.Addr.Unmap()
		addr = dst.UDPAddr()
	default:
		return 0, errSubscriptionDestination
	}
	return c.PacketConn.WriteTo(p, addr)
}
