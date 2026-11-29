package compile

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strconv"

	"github.com/ordo-systems/keen-proxy/internal/awg"
	"github.com/ordo-systems/keen-proxy/internal/links"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// connOut collects protocol objects and runtime dependencies for all connections.
type connOut struct {
	outbounds []obj
	endpoints []obj
	servers   []netip.Addr      // IPv4 server addresses excluded from LAN interception
	hosts     map[string]string // connection ID to server address or hostname for country lookup
}

// connections assigns stable tags and collects server addresses for interception bypass.
func connections(c *model.Config) (connOut, error) {
	out := connOut{hosts: map[string]string{}}
	var current string
	addServer := func(host string) {
		if _, seen := out.hosts[current]; !seen && host != "" {
			out.hosts[current] = host
		}
		if a, err := netip.ParseAddr(host); err == nil {
			a = a.Unmap()
			if a.Is4() {
				out.servers = append(out.servers, a)
			}
		}
	}
	for _, cn := range c.Connections {
		if cn.Disabled || c.FeedDisabled(cn.Subscription) {
			continue
		}
		current = cn.ID
		switch cn.Type {
		case model.ConnWireGuard:
			out.endpoints = append(out.endpoints, wireGuard(cn))
			host, _, _ := net.SplitHostPort(cn.WireGuard.Peer.Endpoint)
			addServer(host)
		case model.ConnAmneziaWG:
			e, err := awg.Parse(cn.AmneziaWG)
			if err != nil {
				return out, fmt.Errorf("connection %q: amneziawg: %w", cn.ID, err)
			}
			e["tag"] = cn.ID
			out.endpoints = append(out.endpoints, e)
			for _, peer := range e["peers"].([]map[string]any) {
				addServer(peer["address"].(string))
			}
		case model.ConnLink:
			o, err := links.Parse(cn.Link)
			if err != nil {
				return out, fmt.Errorf("connection %q: %w", cn.ID, err)
			}
			o["tag"] = cn.ID
			out.outbounds = append(out.outbounds, o)
			if host, ok := o["server"].(string); ok {
				addServer(host)
			}
		case model.ConnSingBox:
			if cn.Outbound != nil {
				o := maps.Clone(cn.Outbound)
				o["tag"] = cn.ID
				out.outbounds = append(out.outbounds, o)
				if host, ok := o["server"].(string); ok {
					addServer(host)
				}
			} else {
				e := maps.Clone(cn.Endpoint)
				e["tag"] = cn.ID
				out.endpoints = append(out.endpoints, e)
				peers, _ := e["peers"].([]any)
				for _, p := range peers {
					if pm, ok := p.(map[string]any); ok {
						if host, ok := pm["address"].(string); ok {
							addServer(host)
						}
					}
				}
			}
		}
	}
	return out, nil
}

// wireGuard translates a validated tunnel into a sing-box userspace endpoint.
func wireGuard(cn model.Connection) obj {
	wg := cn.WireGuard
	host, port, _ := net.SplitHostPort(wg.Peer.Endpoint)
	p, _ := strconv.Atoi(port)
	allowed := wg.Peer.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	peer := obj{"address": host, "port": p, "public_key": wg.Peer.PublicKey, "allowed_ips": allowed}
	if wg.Peer.PresharedKey != "" {
		peer["pre_shared_key"] = wg.Peer.PresharedKey
	}
	if wg.Peer.Keepalive > 0 {
		peer["persistent_keepalive_interval"] = wg.Peer.Keepalive
	}
	ep := obj{"type": "wireguard", "tag": cn.ID, "address": wg.Address, "private_key": wg.PrivateKey, "peers": []obj{peer}}
	if wg.MTU > 0 {
		ep["mtu"] = wg.MTU
	}
	return ep
}
