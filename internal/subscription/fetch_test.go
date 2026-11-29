package subscription

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Provider tokens live in the feed URL; a redirect must not hand them to
// another host through Referer, and the chain stays bounded.
func TestFetchRedirectStripsReferer(t *testing.T) {
	var sawReferer string
	var hops int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawReferer = r.Header.Get("Referer")
		w.Write([]byte(vlessLink))
	}))
	defer target.Close()
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops++
		http.Redirect(w, r, target.URL+"/feed?token=secret", http.StatusFound)
	}))
	defer feed.Close()

	body, _, err := Fetch(context.Background(), feed.URL+"/sub?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	if len(body) == 0 {
		t.Fatal("redirected feed body lost")
	}
	if hops != 1 {
		t.Fatalf("redirect not followed once: %d", hops)
	}
	if sawReferer != "" {
		t.Errorf("Referer leaked the feed URL to the redirect target: %q", sawReferer)
	}
}

func TestFetchRedirectLimit(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, server.URL+"/next", http.StatusFound)
	}))
	defer server.Close()
	_, _, err := Fetch(context.Background(), server.URL+"/sub")
	if err == nil {
		t.Fatal("endless redirect chain accepted")
	}
	if strings.Contains(err.Error(), server.URL) {
		t.Errorf("error echoes the feed URL: %v", err)
	}
}

// A malformed provider Location must not reach the status API or the journal:
// the raw parse error embeds the full redirect URL with its token.
func TestFetchMalformedRedirectErrorIsSafe(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://other.example/redirect?token=supersecret\nbad")
		w.WriteHeader(http.StatusFound)
	}))
	defer feed.Close()
	_, _, err := Fetch(context.Background(), feed.URL+"/sub?token=supersecret")
	if err == nil {
		t.Fatal("malformed redirect accepted")
	}
	for _, leak := range []string{"supersecret", "other.example", "token="} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
	}
}

func TestFetchHTTPErrorIsSafe(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer feed.Close()
	_, _, err := Fetch(context.Background(), feed.URL+"/sub?token=supersecret")
	if err == nil {
		t.Fatal("HTTP 403 accepted")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Errorf("error leaks the token: %v", err)
	}
	if !strings.Contains(err.Error(), "403") {
		t.Errorf("status lost: %v", err)
	}
}