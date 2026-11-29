package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestSubscriptionPreview(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("subscription-userinfo", "upload=1; download=2; total=3")
		list := "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A\ntrojan://pw@b.example:443#B\n"
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(list))))
	}))
	defer feed.Close()

	s, _ := newServer()
	h := s.Handler()
	body := `{"url":"` + feed.URL + `"}`
	w := do(t, h, "POST", "/api/subscriptions/preview", body, "secret", lan)
	if w.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Servers  []map[string]any `json:"servers"`
		Userinfo *struct {
			Total int64 `json:"total"`
		} `json:"userinfo"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Servers) != 2 {
		t.Fatalf("servers: %v", out.Servers)
	}
	if out.Servers[0]["protocol"] != "vless" || out.Servers[0]["server"] != "a.example" {
		t.Errorf("metadata: %v", out.Servers[0])
	}
	if out.Userinfo == nil || out.Userinfo.Total != 3 {
		t.Errorf("userinfo: %+v", out.Userinfo)
	}
}

func TestSubscriptionPreviewBadURL(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "POST", "/api/subscriptions/preview", `{"url":"ftp://x"}`, "secret", lan)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad scheme: %d", w.Code)
	}
}

func TestSubscriptionRefresh(t *testing.T) {
	s, d := newServer()
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub"}}
	h := s.Handler()
	if w := do(t, h, "POST", "/api/subscriptions/refresh", `{"id":"feed"}`, "secret", lan); w.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, h, "POST", "/api/subscriptions/refresh", `{"id":"missing"}`, "secret", lan); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown id: %d", w.Code)
	}
	if w := do(t, h, "POST", "/api/subscriptions/refresh", `{"id":"feed"}`, "", lan); w.Code != http.StatusUnauthorized {
		t.Fatalf("without token: %d", w.Code)
	}
}

func TestSubscriptionApply(t *testing.T) {
	s, d := newServer()
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub"}}
	h := s.Handler()
	if w := do(t, h, "POST", "/api/subscriptions/apply", `{"id":"feed"}`, "secret", lan); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("no pending update: %d %s", w.Code, w.Body.String())
	}
	d.pendingApply, d.pendingRevision = "feed", "rev-1"
	if w := do(t, h, "POST", "/api/subscriptions/apply", `{"id":"feed","revision":"rev-1"}`, "secret", lan); w.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, h, "POST", "/api/subscriptions/apply", `{"id":"feed","revision":"rev-old"}`, "secret", lan); w.Code != http.StatusConflict {
		t.Fatalf("stale revision: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, h, "POST", "/api/subscriptions/apply", `{"id":"feed"}`, "secret", lan); w.Code != http.StatusConflict {
		t.Fatalf("missing revision: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, h, "POST", "/api/subscriptions/apply", `{"id":"missing","revision":"rev-1"}`, "secret", lan); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown id: %d", w.Code)
	}
}

func TestSubscriptionRequestGuards(t *testing.T) {
	s, d := newServer()
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub"}}
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	for _, path := range []string{"/api/subscriptions/preview", "/api/subscriptions/refresh", "/api/subscriptions/apply"} {
		body := `{"id":"feed"}`
		if path == "/api/subscriptions/preview" {
			body = `{"url":"ftp://x"}`
		}
		// A cross-origin page on a trusted-network client must never reach
		// the fetch/refresh path, even though s.auth admits the peer tokenless.
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.RemoteAddr = lan
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://evil.example")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s cross-origin: %d %s", path, w.Code, w.Body.String())
		}
		// Non-JSON media types are rejected before any body decoding.
		r = httptest.NewRequest("POST", path, strings.NewReader(body))
		r.RemoteAddr = lan
		r.Header.Set("Content-Type", "text/plain")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s text/plain: %d %s", path, w.Code, w.Body.String())
		}
		// Same-origin tokenless LAN requests still pass the guard.
		if w := do(t, h, "POST", path, body, "", lan); w.Code == http.StatusForbidden || w.Code == http.StatusUnsupportedMediaType {
			t.Errorf("%s trusted LAN blocked: %d %s", path, w.Code, w.Body.String())
		}
	}
}