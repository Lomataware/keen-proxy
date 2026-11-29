// Package subscription fetches VPN subscription payloads and parses them into
// connection profiles. Supported formats are base64-encoded link lists, plain
// link lists, and sing-box JSON outbound collections.
package subscription

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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
	// Scan line by line so the server cap bounds work on hostile feeds too;
	// splitting the whole body first would allocate one entry per line.
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if !strings.Contains(line, "://") {
			continue
		}
		o, err := links.Parse(line)
		if err != nil || !ValidLinkOutbound(o) {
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
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("subscription link list could not be read: %w", err)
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

// maxJSONEntries bounds how many entries one feed may make the parser scan,
// so a hostile document cannot burn CPU far beyond the server cap.
const maxJSONEntries = 4096

// Bound the data decoded into a Go object tree independently of the feed cap.
const maxJSONEntryBytes = 256 << 10

// parseJSON streams one outbound at a time through the profile allowlist.
// Decoding the whole document first would let an 8 MiB feed allocate far more
// than its wire size in router memory; unsupported types are skipped, never
// forwarded to the engine.
func parseJSON(text string) ([]Server, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("subscription JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil, fmt.Errorf("subscription JSON must be an outbound array or an object with outbounds")
	}
	switch delim {
	case '[':
		servers, err := parseJSONEntries(dec)
		if err != nil {
			return nil, err
		}
		if err := requireJSONEOF(dec); err != nil {
			return nil, err
		}
		return servers, nil
	case '{':
		var servers []Server
		found := false
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("subscription JSON: %w", err)
			}
			key, _ := keyTok.(string)
			if key == "outbounds" {
				arrTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("subscription JSON: %w", err)
				}
				if d, ok := arrTok.(json.Delim); !ok || d != '[' {
					return nil, fmt.Errorf("subscription JSON outbounds must be an array")
				}
				servers, err = parseJSONEntries(dec)
				if err != nil {
					return nil, err
				}
				found = true
				continue
			}
			if err := skipJSONValue(dec); err != nil {
				return nil, fmt.Errorf("subscription JSON: %w", err)
			}
		}
		// Validate the enclosing object too: a document truncated after the
		// outbounds array must not pass as a complete feed.
		closer, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("subscription JSON is truncated: %w", err)
		}
		if d, ok := closer.(json.Delim); !ok || d != '}' {
			return nil, fmt.Errorf("subscription JSON object is not closed")
		}
		if err := requireJSONEOF(dec); err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("subscription JSON has no outbounds array")
		}
		return servers, nil
	default:
		return nil, fmt.Errorf("subscription JSON must be an outbound array or an object with outbounds")
	}
}

func parseJSONEntries(dec *json.Decoder) ([]Server, error) {
	var out []Server
	seen := map[string]bool{}
	scanned := 0
	capped := false
	var item json.RawMessage
	for dec.More() {
		if scanned >= maxJSONEntries || len(out) >= MaxServers {
			capped = true
			break
		}
		scanned++
		if err := dec.Decode(&item); err != nil {
			return nil, fmt.Errorf("subscription JSON: %w", err)
		}
		if len(item) > maxJSONEntryBytes {
			return nil, fmt.Errorf("subscription JSON profile exceeds %d bytes", maxJSONEntryBytes)
		}
		if item[0] != '{' {
			continue
		}
		var o map[string]any
		if err := json.Unmarshal(item, &o); err != nil {
			// The raw entry is already valid JSON, but a number outside
			// float64's range can still fail to decode into an interface value.
			if _, ok := err.(*json.UnmarshalTypeError); ok {
				continue
			}
			return nil, fmt.Errorf("subscription JSON: %w", err)
		}
		name, _ := o["tag"].(string)
		clean, ok := SanitizeOutbound(o)
		if !ok {
			continue
		}
		fp := outboundFingerprint(clean)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, Server{Name: name, Outbound: clean})
	}
	// Consume any remaining entries past the cap, then require the closing
	// delimiter. dec.More() reports false on EOF as well as on ']', so a
	// response truncated after one complete outbound must fail here rather
	// than replace the working list with a single server.
	if capped {
		for dec.More() {
			if err := skipJSONValue(dec); err != nil {
				return nil, fmt.Errorf("subscription JSON: %w", err)
			}
		}
	}
	closer, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("subscription JSON is truncated: %w", err)
	}
	if d, ok := closer.(json.Delim); !ok || d != ']' {
		return nil, fmt.Errorf("subscription JSON array is not closed")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("subscription JSON contains no supported proxy outbounds")
	}
	return out, nil
}

// requireJSONEOF rejects trailing data after a complete top-level value.
func requireJSONEOF(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		if err != nil {
			return fmt.Errorf("subscription JSON: %w", err)
		}
		return fmt.Errorf("subscription JSON has trailing data")
	}
	return nil
}

// skipJSONValue advances past one value without materializing it.
func skipJSONValue(dec *json.Decoder) error {
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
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
