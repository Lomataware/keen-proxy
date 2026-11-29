package subscription

import (
	"strconv"
	"strings"
)

// Remote feeds are untrusted input: the parser decodes them into proxy
// profiles with an explicit type and field allowlist instead of forwarding
// provider-owned maps to the engine. sing-box registers outbounds whose
// options launch local processes or read local files (tor, for example);
// accepting arbitrary JSON would let a feed execute code with daemon
// privileges on the next automatic refresh.

// proxyFields lists the accepted top-level fields per proxy outbound type.
// server, server_port, tls, transport and multiplex are shared and added by
// sanitizeOutbound. Anything outside these lists is dropped, so a feed cannot
// smuggle engine options through a supported protocol.
var proxyFields = map[string][]string{
	"shadowsocks": {"method", "password", "udp_over_tcp", "udp_over_tcp_version"},
	"vmess":       {"uuid", "security", "alter_id", "global_padding", "authenticated_length", "packet_encoding"},
	"vless":       {"uuid", "flow", "packet_encoding", "encryption"},
	"trojan":      {"password"},
	"hysteria": {
		"up", "down", "up_mbps", "down_mbps", "obfs", "obfs_password", "auth", "auth_str",
		"recv_window_conn", "recv_window", "disable_mtu_discovery", "server_ports", "hop_interval",
	},
	"hysteria2": {
		"up_mbps", "down_mbps", "obfs", "obfs_password", "password", "brutal_debug",
		"server_ports", "hop_interval",
	},
	"tuic": {
		"uuid", "password", "congestion_control", "udp_relay_mode", "udp_over_stream",
		"zero_rtt_handshake",
	},
	"anytls":    {"password", "idle_session_check_interval", "idle_session_timeout", "min_idle_session"},
	"shadowtls": {"password", "version"},
	"naive":     {"username", "password", "quic", "insecure_concurrency"},
	"socks":     {"version", "username", "password", "udp_over_tcp", "udp_over_tcp_version"},
	"http":      {"username", "password", "path", "headers"},
}

// sharedProxyFields are dial options every accepted proxy profile may carry.
var sharedProxyFields = []string{
	"server", "server_port", "connect_timeout", "tcp_fast_open", "tcp_multi_path",
	"udp_fragment", "domain_strategy", "tls", "transport", "multiplex",
}

var tlsFields = []string{
	"enabled", "server_name", "insecure", "alpn", "min_version", "max_version",
	"cipher_suites", "curve_preferences", "certificate", "certificate_public_key_sha256",
	"client_certificate", "client_key", "ech", "fragment", "fragment_fallback_delay",
	"record_fragment", "disable_sni", "utls", "reality",
}

var utlsFields = []string{"enabled", "fingerprint"}

var realityFields = []string{"enabled", "public_key", "short_id", "key_share"}

// echFields keeps inline ECH configs only. config_path makes the engine read a
// provider-selected local file with daemon privileges, so it is never accepted.
var echFields = []string{"enabled", "config", "query_server_name"}

var multiplexFields = []string{"enabled", "protocol", "max_connections", "min_streams", "max_streams", "padding"}

// transportFields lists accepted fields per transport type.
var transportFields = map[string][]string{
	"ws":          {"type", "path", "headers", "max_early_data", "early_data_header_name"},
	"grpc":        {"type", "service_name", "idle_timeout", "permit_without_stream", "ping_timeout"},
	"http":        {"type", "host", "path", "method", "headers", "idle_timeout", "ping_timeout"},
	"httpupgrade": {"type", "host", "path", "headers"},
	"xhttp": {
		"type", "host", "path", "mode", "headers", "no_grpc_header",
		"x_padding_bytes", "x_padding_obfs_mode", "x_padding_key", "x_padding_header",
		"x_padding_placement", "x_padding_method", "uplink_http_method",
		"uplink_data_placement", "uplink_data_key", "uplink_chunk_size",
		"session_placement", "session_key", "seq_placement", "seq_key",
		"session_table", "session_length", "sc_max_each_post_bytes",
		"sc_min_posts_interval_ms", "xmux",
	},
}

var xmuxFields = []string{
	"max_concurrency", "max_connections", "c_max_reuse_times",
	"h_max_request_times", "h_max_reusable_secs", "h_keep_alive_period",
}

// SanitizeOutbound rebuilds a subscription-owned JSON outbound from allowlisted
// fields only. It rejects unsupported types, malformed endpoints and unsafe
// transport options. It is not intended for standalone user-owned outbounds.
func SanitizeOutbound(o map[string]any) (map[string]any, bool) {
	typ, _ := o["type"].(string)
	fields, ok := proxyFields[typ]
	if !ok {
		return nil, false
	}
	// SIP003 options can name local files. Dropping only the fields would
	// silently change the requested transport, so reject the entry instead.
	if typ == "shadowsocks" {
		for _, field := range []string{"plugin", "plugin_opts"} {
			if value := o[field]; value != nil && value != "" {
				return nil, false
			}
		}
	}
	host, _ := o["server"].(string)
	if host == "" {
		return nil, false
	}
	basePort, hasBasePort := o["server_port"]
	port, validPort := portNumber(basePort)
	if hasBasePort && !validPort {
		return nil, false
	}
	ports, hasPorts := o["server_ports"]
	if typ == "hysteria" || typ == "hysteria2" {
		switch p := ports.(type) {
		case nil:
			hasPorts = false
		case []string:
			hasPorts = len(p) != 0
		case []any:
			hasPorts = len(p) != 0
		}
		if hasPorts && !ValidHysteriaServerPorts(ports) || !hasPorts && !validPort {
			return nil, false
		}
	} else if !validPort {
		return nil, false
	}
	out := map[string]any{"type": typ, "server": host}
	if validPort {
		out["server_port"] = port
	}
	allowed := make(map[string]bool, len(fields)+len(sharedProxyFields))
	for _, f := range fields {
		allowed[f] = true
	}
	for _, f := range sharedProxyFields {
		allowed[f] = true
	}
	for name, val := range o {
		if !allowed[name] || name == "type" || name == "server" || name == "server_port" {
			continue
		}
		switch name {
		case "tls":
			t, ok := sanitizeNested(val, tlsFields)
			if !ok {
				return nil, false
			}
			if t != nil {
				for _, nested := range [...]struct {
					name   string
					fields []string
				}{{"utls", utlsFields}, {"reality", realityFields}, {"ech", echFields}} {
					value, ok := sanitizeNested(t[nested.name], nested.fields)
					if !ok {
						return nil, false
					}
					if value == nil {
						delete(t, nested.name)
					} else {
						t[nested.name] = value
					}
				}
				out["tls"] = t
			}
		case "transport":
			tr, ok := sanitizeTransport(val)
			if !ok {
				return nil, false
			}
			if tr != nil {
				out["transport"] = tr
			}
		case "multiplex":
			m, ok := sanitizeNested(val, multiplexFields)
			if !ok {
				return nil, false
			}
			if m != nil {
				out["multiplex"] = m
			}
		default:
			out[name] = val
		}
	}
	return out, true
}

// sanitizeNested keeps allowlisted fields of an optional object option.
// A nil value stays nil; a non-object value rejects the profile.
func sanitizeNested(val any, fields []string) (map[string]any, bool) {
	if val == nil {
		return nil, true
	}
	m, ok := val.(map[string]any)
	if !ok {
		return nil, false
	}
	allowed := make(map[string]bool, len(fields))
	for _, f := range fields {
		allowed[f] = true
	}
	out := map[string]any{}
	for name, v := range m {
		if allowed[name] {
			out[name] = v
		}
	}
	return out, true
}

func sanitizeTransport(val any) (map[string]any, bool) {
	if val == nil {
		return nil, true
	}
	m, ok := val.(map[string]any)
	if !ok {
		return nil, false
	}
	typ, _ := m["type"].(string)
	fields, ok := transportFields[typ]
	if !ok || !validSubscriptionXHTTP(m) {
		return nil, false
	}
	out, ok := sanitizeNested(m, fields)
	if !ok {
		return nil, false
	}
	if x, ok := sanitizeNested(out["xmux"], xmuxFields); ok && x != nil {
		out["xmux"] = x
	} else {
		delete(out, "xmux")
	}
	return out, true
}

// ValidLinkOutbound checks resource limits on an outbound parsed from a
// subscription link, without applying the raw JSON field allowlist to it.
func ValidLinkOutbound(o map[string]any) bool {
	switch o["type"] {
	case "hysteria", "hysteria2":
		if ports, present := o["server_ports"]; present && !ValidHysteriaServerPorts(ports) {
			return false
		}
	}
	transport, _ := o["transport"].(map[string]any)
	return validSubscriptionXHTTP(transport)
}

// ValidHysteriaServerPorts checks a subscription's nonempty Hysteria or Hysteria2
// server_ports value (a string or list of strings) without expanding its ranges.
// Both clients count overlaps, so MaxServers members can contribute at most
// 65,536 hopping ports per subscription.
func ValidHysteriaServerPorts(value any) bool {
	const maxPorts = 256
	remaining := maxPorts
	addRange := func(s string) bool {
		lo, hi, ok := strings.Cut(s, ":")
		if !ok {
			return false
		}
		first, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || first == 0 {
			return false
		}
		last := uint64(65535) // Native syntax permits an omitted upper bound.
		if hi != "" {
			last, err = strconv.ParseUint(hi, 10, 16)
			if err != nil || last < first {
				return false
			}
		}
		count := int(last - first + 1)
		remaining -= count
		return remaining >= 0
	}
	switch ports := value.(type) {
	case string:
		return addRange(ports)
	case []string: // Parsed links and in-memory profiles.
		for _, port := range ports {
			if !addRange(port) {
				return false
			}
		}
	case []any: // Decoded JSON and YAML profiles.
		for _, item := range ports {
			port, ok := item.(string)
			if !ok || !addRange(port) {
				return false
			}
		}
	}
	return remaining < maxPorts
}

// XHTTP allocates padding per request and session IDs per connection, and
// sc_max_each_post_bytes bounds the pending upload buffer. Keep remote
// profiles within router-friendly limits, leaving room for the engine's
// defaults (100-1000-byte padding, UUID session ID, 1,000,000-byte POSTs).
func validSubscriptionXHTTP(m map[string]any) bool {
	if m["type"] != "xhttp" {
		return true
	}
	for _, limit := range [...]struct {
		name     string
		min, max int
	}{
		{"x_padding_bytes", 0, 4 << 10},
		{"session_length", 1, 256},
		{"sc_max_each_post_bytes", 0, 1 << 20},
	} {
		v, present := m[limit.name]
		if !present {
			continue
		}
		s, ok := v.(string) // Both share links and engine JSON use strings here.
		if !ok {
			return false
		}
		s = strings.TrimSpace(s)
		if s == "" {
			continue // The engine uses its default.
		}
		// The engine accepts either a scalar or a range and sorts reversed
		// endpoints. Check both bounds without rewriting the profile.
		lo, hi, hasMax := strings.Cut(s, "-")
		n, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil || n < limit.min || n > limit.max {
			return false
		}
		if hasMax {
			n, err := strconv.Atoi(strings.TrimSpace(hi))
			if err != nil || n < limit.min || n > limit.max {
				return false
			}
		}
	}
	return true
}

// portNumber accepts decoded and in-memory integers in the valid range.
func portNumber(v any) (int, bool) {
	var n float64
	switch x := v.(type) {
	case float64:
		n = x
	case int:
		n = float64(x)
	default:
		return 0, false
	}
	if n < 1 || n > 65535 || n != float64(int(n)) {
		return 0, false
	}
	return int(n), true
}
