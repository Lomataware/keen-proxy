package subscription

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
	"shadowsocks": {"method", "password", "plugin", "plugin_opts", "udp_over_tcp", "udp_over_tcp_version"},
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
		"zero_rtt_handshake", "heartbeat",
	},
	"anytls":     {"password", "idle_session_check_interval", "idle_session_timeout", "min_idle_session"},
	"shadowtls":  {"password", "version"},
	"naive":      {"username", "password", "quic", "insecure_concurrency"},
	"socks":      {"version", "username", "password", "udp_over_tcp", "udp_over_tcp_version"},
	"http":       {"username", "password", "path", "headers"},
}

// sharedProxyFields are dial options every accepted proxy profile may carry.
var sharedProxyFields = []string{
	"server", "server_port", "connect_timeout", "tcp_fast_open", "tcp_multi_path",
	"udp_fragment", "domain_strategy", "tls", "transport", "multiplex",
}

var tlsFields = []string{
	"enabled", "server_name", "insecure", "alpn", "min_version", "max_version",
	"cipher_suites", "curve_preferences", "certificate", "ech", "fragment",
	"record_fragment", "disable_sni", "utls", "reality",
}

var utlsFields = []string{"enabled", "fingerprint"}

var realityFields = []string{"enabled", "public_key", "short_id"}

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

// sanitizeOutbound rebuilds one JSON outbound from allowlisted fields only.
// It reports false for unsupported types and malformed endpoints so a feed
// with a few usable entries still refreshes while hostile ones are skipped.
func sanitizeOutbound(o map[string]any) (map[string]any, bool) {
	typ, _ := o["type"].(string)
	fields, ok := proxyFields[typ]
	if !ok {
		return nil, false
	}
	host, _ := o["server"].(string)
	if host == "" {
		return nil, false
	}
	port, ok := portNumber(o["server_port"])
	if !ok {
		return nil, false
	}
	out := map[string]any{"type": typ, "server": host, "server_port": port}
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
				if u, ok := sanitizeNested(t["utls"], utlsFields); ok && u != nil {
					t["utls"] = u
				} else {
					delete(t, "utls")
				}
				if r, ok := sanitizeNested(t["reality"], realityFields); ok && r != nil {
					t["reality"] = r
				} else {
					delete(t, "reality")
				}
				if e, ok := sanitizeNested(t["ech"], echFields); ok && e != nil {
					t["ech"] = e
				} else {
					delete(t, "ech")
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
	if !ok {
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

// portNumber accepts JSON numbers and numeric strings in the valid range.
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

