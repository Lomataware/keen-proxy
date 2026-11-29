package subscription

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const vlessLink = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=tcp#Server%20One"
const trojanLink = "trojan://password@example.net:443?security=tls#Server%20Two"

func TestParsePlainLinks(t *testing.T) {
	body := "# provider banner\n" + vlessLink + "\n\n" + trojanLink + "\n// comment\nnot a link\n"
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("got %d servers, want 2", len(servers))
	}
	if servers[0].Name != "Server One" || servers[0].Link != vlessLink {
		t.Errorf("first server: %+v", servers[0])
	}
	if servers[1].Name != "Server Two" {
		t.Errorf("second server: %+v", servers[1])
	}
}

func TestParseLinksRejectsUnsafeXHTTPAllocationRanges(t *testing.T) {
	const prefix = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp"
	const safe = prefix + "&xPaddingBytes=0-4096&sessionTable=hex&sessionLength=16-256"
	const post = prefix + "&scMaxEachPostBytes=1048577"
	const padding = prefix + "&xPaddingBytes=4097"
	const session = prefix + "&extra=%7B%22sessionTable%22%3A%22hex%22%2C%22sessionLength%22%3A%5B16%2C257%5D%7D"
	const invalid = prefix + "&xPaddingBytes=100--1"
	body := strings.Join([]string{padding, session, invalid, post, safe}, "\n")
	servers, err := Parse([]byte(body))
	if err != nil || len(servers) != 1 || servers[0].Link != safe {
		t.Fatalf("expected only the unchanged bounded link, got %v, %v", servers, err)
	}
}

func TestParseLinksHysteria2ServerPorts(t *testing.T) {
	const prefix = "hysteria2://test@a.example:"
	const valid = prefix + "20000-20127,20127-20254"
	const implicitUpperBound = prefix + "65280-"
	const base = prefix + "443"
	body := strings.Join([]string{
		prefix + "20000-20256",
		prefix + "20000-20127,20127-20255",
		prefix + "20255-20000",
		valid, implicitUpperBound, base,
	}, "\n")
	servers, err := Parse([]byte(body))
	if err != nil || len(servers) != 3 {
		t.Fatalf("expected the two bounded hopping links and the base link, got %v, %v", servers, err)
	}
	for i, want := range []string{valid, implicitUpperBound, base} {
		if servers[i].Link != want {
			t.Errorf("link %d = %q, want %q", i, servers[i].Link, want)
		}
	}
}

func TestParseBase64(t *testing.T) {
	list := vlessLink + "\n" + trojanLink + "\n"
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		body := enc.EncodeToString([]byte(list))
		servers, err := Parse([]byte(body))
		if err != nil {
			t.Fatalf("%v: %v", enc, err)
		}
		if len(servers) != 2 {
			t.Fatalf("%v: got %d servers", enc, len(servers))
		}
	}
}

func TestParseDeduplicates(t *testing.T) {
	renamed := strings.Replace(vlessLink, "#Server%20One", "#Renamed", 1)
	servers, err := Parse([]byte(vlessLink + "\n" + renamed + "\n" + trojanLink))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("rename must not create a second server, got %d", len(servers))
	}
}

func TestParseSingBoxJSON(t *testing.T) {
	body := `{"outbounds":[
		{"type":"vless","tag":"Node A","server":"a.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"},
		{"type":"selector","tag":"auto","outbounds":["Node A"]},
		{"type":"direct","tag":"direct"},
		{"type":"shadowsocks","tag":"Node B","server":"b.example","server_port":8388,"method":"aes-128-gcm","password":"x"}
	]}`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("got %d servers, want 2 (groups excluded)", len(servers))
	}
	if servers[0].Name != "Node A" || servers[0].Link != "" {
		t.Errorf("first: %+v", servers[0])
	}
	if _, tagged := servers[0].Outbound["tag"]; tagged {
		t.Error("tag must be stripped; the compiler assigns it from the connection ID")
	}
}

func TestParseBareArray(t *testing.T) {
	body := `[{"type":"trojan","tag":"T","server":"t.example","server_port":443,"password":"p"}]`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0].Name != "T" {
		t.Fatalf("got %+v", servers)
	}
}

func TestParseRejectsEmptyAndClash(t *testing.T) {
	if _, err := Parse([]byte("   ")); err == nil {
		t.Error("empty body accepted")
	}
	if _, err := Parse([]byte("proxies:\n  - name: x")); err == nil {
		t.Error("Clash YAML accepted")
	}
	if _, err := Parse([]byte("no links here")); err == nil {
		t.Error("body without links accepted")
	}
	_, err := Parse([]byte("<!DOCTYPE html><html><body>login</body></html>"))
	if err == nil || !strings.Contains(err.Error(), "web page") {
		t.Errorf("HTML page: %v", err)
	}
}

func TestFingerprintStableAcrossRenames(t *testing.T) {
	a := Server{Link: vlessLink}
	b := Server{Link: strings.Replace(vlessLink, "#Server%20One", "#Other", 1)}
	if a.Fingerprint() != b.Fingerprint() {
		t.Error("fragment rename changed the fingerprint")
	}
	c := Server{Link: strings.Replace(vlessLink, "example.com:443", "example.com:8443", 1)}
	if a.Fingerprint() == c.Fingerprint() {
		t.Error("port change kept the fingerprint")
	}
}

func TestParseUserinfo(t *testing.T) {
	u := ParseUserinfo("upload=100; download=200; total=1000; expire=1700000000")
	if u == nil || u.Upload != 100 || u.Download != 200 || u.Total != 1000 || u.Expire != 1700000000 {
		t.Fatalf("got %+v", u)
	}
	if ParseUserinfo("") != nil {
		t.Error("empty header parsed")
	}
	if ParseUserinfo("garbage") != nil {
		t.Error("unrecognized header parsed")
	}
	partial := ParseUserinfo("download=5; total=10")
	if partial == nil || partial.Download != 5 || partial.Upload != -1 {
		t.Fatalf("partial: %+v", partial)
	}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("missing User-Agent")
		}
		w.Header().Set("subscription-userinfo", "upload=1; download=2; total=3")
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(vlessLink))))
	}))
	defer srv.Close()
	body, ui, err := Fetch(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if ui == nil || ui.Total != 3 {
		t.Fatalf("userinfo: %+v", ui)
	}
	servers, err := Parse(body)
	if err != nil || len(servers) != 1 {
		t.Fatalf("parse: %v %d", err, len(servers))
	}
}

func TestFetchErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer srv.Close()
	if _, _, err := Fetch(context.Background(), srv.URL); err == nil {
		t.Error("HTTP 403 accepted")
	}
	if _, _, err := Fetch(context.Background(), "ftp://example.com"); err == nil {
		t.Error("non-HTTP scheme accepted")
	}
}

func TestFetchErrorDoesNotLeakURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _, err := Fetch(ctx, srv.URL+"/sub/TOKEN-SECRET-123?token=TOKEN-SECRET-123")
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	// The error outlives the URL in the status API, journal, and exports.
	if strings.Contains(err.Error(), "TOKEN-SECRET-123") {
		t.Errorf("fetch error leaks the provider token: %v", err)
	}
}
