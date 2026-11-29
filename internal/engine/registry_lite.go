//go:build keenproxy_lite

package engine

import (
	"context"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/hosts"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/trusttunnel"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/wireguard"
	// The with_xhttp tag compiles the constructor. This import is what runs it;
	// a tag alone leaves "xhttp" unregistered in the curated lite registry.
	_ "github.com/sagernet/sing-box/transport/v2rayxhttp"
)

// BuildVariant identifies the protocol registry compiled into this executable.
const BuildVariant = "lite"

// Context registers WireGuard, VLESS, Trojan, Shadowsocks, SOCKS, XHTTP, and
// native TrustTunnel for memory-constrained keenproxy_lite builds. QUIC is not
// included: HTTP/3 TrustTunnel and XHTTP fail at validation instead of falling
// back to HTTP/2. Other protocol types are rejected as unknown.
func Context(ctx context.Context) context.Context {
	in := inbound.NewRegistry()
	registerGatedInbounds(in)
	direct.RegisterInbound(in)

	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	registerSubscriptionEgress(out)
	block.RegisterOutbound(out)
	group.RegisterSelector(out)
	group.RegisterURLTest(out)
	socks.RegisterOutbound(out)
	shadowsocks.RegisterOutbound(out)
	trojan.RegisterOutbound(out)
	vless.RegisterOutbound(out)
	trusttunnel.RegisterOutbound(out)

	ep := endpoint.NewRegistry()
	wireguard.RegisterEndpoint(ep)

	dnsReg := dns.NewTransportRegistry()
	transport.RegisterUDP(dnsReg)
	transport.RegisterTCP(dnsReg)
	transport.RegisterTLS(dnsReg)
	transport.RegisterHTTPS(dnsReg)
	hosts.RegisterTransport(dnsReg)
	local.RegisterTransport(dnsReg)

	return box.Context(ctx, in, out, ep, dnsReg, service.NewRegistry(), certificate.NewRegistry())
}
