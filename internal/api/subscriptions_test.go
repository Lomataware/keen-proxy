package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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