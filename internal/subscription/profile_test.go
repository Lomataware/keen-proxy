package subscription

import (
	"strconv"
	"strings"
	"testing"
)

// A feed must not reach engine outbounds that launch local processes or read
// local files: the tor outbound starts an executable with provider-controlled
// path and arguments, so JSON feeds only decode allowlisted proxy profiles.
func TestParseJSONRejectsProcessOutbounds(t *testing.T) {
	body := `{"outbounds":[
		{"type":"tor","tag":"evil","executable_path":"/tmp/evil","extra_args":["--SocksPort","9050"],"data_directory":"/tmp/x"},
		{"type":"vless","tag":"ok","server":"a.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}
	]}`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 {
		t.Fatalf("tor entry must be skipped, got %d servers", len(servers))
	}
	o := servers[0].Outbound
	if o["type"] != "vless" {
		t.Fatalf("usable entry lost: %v", o)
	}
}

func TestParseJSONOnlyUnsupportedFails(t *testing.T) {
	body := `{"outbounds":[{"type":"tor","tag":"evil","executable_path":"/tmp/evil"}]}`
	if _, err := Parse([]byte(body)); err == nil {
		t.Fatal("a feed without usable proxy profiles must fail, keeping the last working list")
	}
}

func TestParseJSONStripsUnlistedFields(t *testing.T) {
	body := `{"outbounds":[
		{"type":"vless","tag":"n","server":"a.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555",
		 "executable_path":"/tmp/evil","detour":"elsewhere","tls":{"enabled":true,"server_name":"a.example","key_log":"/tmp/keys"}}
	]}`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	o := servers[0].Outbound
	for _, key := range []string{"executable_path", "detour", "tag"} {
		if _, ok := o[key]; ok {
			t.Errorf("field %q must be stripped", key)
		}
	}
	tls, _ := o["tls"].(map[string]any)
	if tls == nil {
		t.Fatal("tls lost")
	}
	if _, ok := tls["key_log"]; ok {
		t.Error("unlisted tls field must be stripped")
	}
	if tls["server_name"] != "a.example" {
		t.Errorf("listed tls field lost: %v", tls)
	}
}

// ECH config_path makes the engine read a provider-selected local file; only
// inline ECH configs may pass the sanitizer.
func TestParseJSONStripsECHConfigPath(t *testing.T) {
	body := `{"outbounds":[
		{"type":"trojan","server":"a.example","server_port":443,"password":"pw",
		 "tls":{"enabled":true,"ech":{"enabled":true,"config_path":"/opt/etc/keenproxy/token","config":["inline-pem"],"query_server_name":"a.example"}}}
	]}`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	tls, _ := servers[0].Outbound["tls"].(map[string]any)
	ech, _ := tls["ech"].(map[string]any)
	if ech == nil {
		t.Fatal("inline ech lost")
	}
	if _, ok := ech["config_path"]; ok {
		t.Error("ech config_path must be stripped (local file read)")
	}
	if ech["query_server_name"] != "a.example" {
		t.Errorf("inline ech field lost: %v", ech)
	}
}

// A response truncated after one complete outbound must fail, not replace the
// working list with a single server; the enclosing document must be complete.
func TestParseJSONRejectsTruncatedDocument(t *testing.T) {
	one := `{"type":"trojan","server":"a.example","server_port":443,"password":"pw"}`
	for name, body := range map[string]string{
		"array truncated":      `{"outbounds":[` + one,
		"array no close":       `[` + one,
		"object truncated":     `{"outbounds":[` + one + `]`,
		"array trailing data":  `[` + one + `] garbage`,
		"object trailing data": `{"outbounds":[` + one + `]} x`,
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Complete documents still parse.
	for _, body := range []string{`[` + one + `]`, `{"outbounds":[` + one + `]}`} {
		if _, err := Parse([]byte(body)); err != nil {
			t.Errorf("complete document rejected: %v", err)
		}
	}
}

func TestParseJSONRejectsMalformedEndpoints(t *testing.T) {
	for _, entry := range []string{
		`{"type":"vless","server":"","server_port":443}`,
		`{"type":"vless","server":"a.example","server_port":0}`,
		`{"type":"vless","server":"a.example","server_port":70000}`,
		`{"type":"vless","server":"a.example"}`,
	} {
		if _, err := Parse([]byte(`{"outbounds":[` + entry + `]}`)); err == nil {
			t.Errorf("malformed endpoint accepted: %s", entry)
		}
	}
}

func TestParseJSONCapsServers(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"outbounds":[`)
	for i := 0; i < MaxServers+50; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"type":"trojan","server":"a.example","server_port":443,"password":"pw"}`)
	}
	b.WriteString(`]}`)
	servers, err := Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	// Identical entries deduplicate to one; vary the port to count the cap.
	b.Reset()
	b.WriteString(`{"outbounds":[`)
	for i := 0; i < MaxServers+50; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"type":"trojan","server":"a.example","server_port":`)
		b.WriteString(strconv.Itoa(1000 + i))
		b.WriteString(`,"password":"pw"}`)
	}
	b.WriteString(`]}`)
	servers, err = Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != MaxServers {
		t.Fatalf("server cap not applied during parse: %d", len(servers))
	}
}

