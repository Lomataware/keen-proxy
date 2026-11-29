//go:build !keenproxy_lite

package engine

import (
	"context"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/protocol/direct"
)

// BuildVariant identifies the protocol registry compiled into this executable.
const BuildVariant = "full"

// Context registers the protocols available to sing-box.
//
// Outbounds, endpoints, and DNS transports use the full sing-box include set.
// Build tags (see Makefile TAGS) determine supported protocols; excluded
// protocols register stubs that return explanatory errors. with_xhttp blank-imports
// the XHTTP constructor, and with_trusttunnel registers the native outbound.
//
// Inbounds are limited to interception and DNS; server protocols are unnecessary.
func Context(ctx context.Context) context.Context {
	in := inbound.NewRegistry()
	registerGatedInbounds(in)
	direct.RegisterInbound(in)
	out := include.OutboundRegistry()
	registerSubscriptionEgress(out)

	return box.Context(ctx, in,
		out,
		include.EndpointRegistry(),
		include.DNSTransportRegistry(),
		service.NewRegistry(),
		certificate.NewRegistry())
}
