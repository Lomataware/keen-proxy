// Package subscription fetches VPN subscription payloads and parses them into
// connection profiles. Supported formats are base64-encoded link lists, plain
// link lists, and sing-box JSON outbound collections.
package subscription

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/ordo-systems/keen-proxy/internal/links"
)

// MaxServers bounds one subscription so a hostile or misconfigured feed cannot
// exhaust router memory with outbounds and health probes.
const MaxServers = 256

// Server is one parsed subscription entry: either a connection link or a raw
// sing-box outbound. Exactly one representation is populated.
type Server struct {
	Name     string         `json:"name"`
	Link     string         `json:"link,omitempty"`
	Outbound map[string]any `json:"outbound,omitempty"`
}

// Parse decodes a subscription body into ordered, deduplicated servers.
// Unparseable lines are skipped so provider status banners do not fail a feed;
// an empty result is an error.
func Parse(body []byte) ([]Server, error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if text == "" {
		return nil, fmt.Errorf("subscription response is empty")
	}
	if lower := strings.ToLower(text); strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") {
		return nil, fmt.Errorf("provider returned a web page instead of a subscription; check the URL or try again")
	}
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return parseJSON(text)
	}
	if decoded, ok := decodeBase64(text); ok {
		text = decoded
	}
	if strings.Contains(text, "proxies:") {
		return nil, fmt.Errorf("Clash YAML subscriptions are not supported; use a link list or sing-box JSON")
	}
	var out []Server
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if !strings.Contains(line, "://") {
			continue
		}
		o, err := links.Parse(line)
		if err != nil {
			continue
		}
		fp := outboundFingerprint(o)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, Server{Name: links.Name(line), Link: line})
		if len(out) >= MaxServers {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("subscription contains no supported server links")
	}
	return out, nil
}

// decodeBase64 accepts standard and URL alphabets with or without padding,
// ignoring the whitespace some providers insert. It only accepts a decoding
// that looks like a link list.
func decodeBase64(text string) (string, bool) {
	stripped := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, text)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		raw, err := enc.DecodeString(stripped)
		if err != nil || !utf8.Valid(raw) {
			continue
		}
		decoded := string(raw)
		if strings.Contains(decoded, "://") {
			return decoded, true
		}
	}
	return "", false
}

// groupTypes are sing-box outbound types that never describe a proxy server.
var groupTypes = map[string]bool{
	"direct": true, "block": true, "dns": true, "selector": true, "urltest": true, "wireguard": true,
}

func parseJSON(text string) ([]Server, error) {
	var doc any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("subscription JSON: %w", err)
	}
	var items []any
	switch v := doc.(type) {
	case []any:
		items = v
	case map[string]any:
		items, _ = v["outbounds"].([]any)
		if items == nil {
			return nil, fmt.Errorf("subscription JSON has no outbounds array")
		}
	default:
		return nil, fmt.Errorf("subscription JSON must be an outbound array or an object with outbounds")
	}
	var out []Server
	seen := map[string]bool{}
	for _, item := range items {
		o, ok := item.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := o["type"].(string)
		if typ == "" || groupTypes[typ] {
			continue
		}
		name, _ := o["tag"].(string)
		delete(o, "tag")
		raw, err := json.Marshal(o)
		if err != nil {
			continue
		}
		fp := fingerprint(string(raw))
		if seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, Server{Name: name, Outbound: o})
		if len(out) >= MaxServers {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("subscription JSON contains no supported outbounds")
	}
	return out, nil
}

// ParseOutbound returns the sing-box outbound for one server without a tag;
// the compiler assigns tags from connection IDs.
func (s Server) ParseOutbound() (links.Outbound, error) {
	if s.Link != "" {
		return links.Parse(s.Link)
	}
	if s.Outbound == nil {
		return nil, fmt.Errorf("server has neither link nor outbound")
	}
	return s.Outbound, nil
}

// Fingerprint identifies compiled server content for stable IDs and change
// detection. Link fragments and parameter order do not affect it, so provider
// renames do not churn connection IDs.
func (s Server) Fingerprint() string {
	if s.Link != "" {
		if o, err := links.Parse(s.Link); err == nil {
			return outboundFingerprint(o)
		}
		return fingerprint(s.Link)
	}
	return outboundFingerprint(s.Outbound)
}

func outboundFingerprint(o map[string]any) string {
	raw, _ := json.Marshal(o)
	return fingerprint(string(raw))
}

func fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}
