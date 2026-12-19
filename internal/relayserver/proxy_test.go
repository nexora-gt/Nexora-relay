package relayserver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestResolveClientIP(t *testing.T) {
	trusted := parseTrustedProxies([]string{"127.0.0.1/32", "::1/128", "172.16.0.0/12"})
	tests := []struct {
		name       string
		remoteAddr string
		headers    map[string]string
		want       string
	}{
		{"untrusted", "203.0.113.10:1234", map[string]string{"CF-Connecting-IP": "198.51.100.7"}, "203.0.113.10"},
		{"loopback CF", "127.0.0.1:5555", map[string]string{"CF-Connecting-IP": "203.0.113.9"}, "203.0.113.9"},
		{"ipv6 CF", "[::1]:5555", map[string]string{"CF-Connecting-IP": "2001:db8::10"}, "2001:db8::10"},
		{"docker bridge CF", "172.18.0.2:4444", map[string]string{"CF-Connecting-IP": "198.51.100.20"}, "198.51.100.20"},
		{"xff fallback", "127.0.0.1:5555", map[string]string{"X-Forwarded-For": "198.51.100.30, 172.18.0.2"}, "198.51.100.30"},
		{"forwarded fallback", "127.0.0.1:5555", map[string]string{"Forwarded": "for=198.51.100.40;proto=https"}, "198.51.100.40"},
		{"x-real-ip fallback", "127.0.0.1:5555", map[string]string{"X-Real-IP": "198.51.100.50"}, "198.51.100.50"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://relay.example/healthz", nil)
			req.RemoteAddr = tc.remoteAddr
			for key, value := range tc.headers {
				req.Header.Set(key, value)
			}
			if got := resolveClientIP(req, trusted); got != tc.want {
				t.Fatalf("resolveClientIP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRelayTrustedProxyClientIPInAdmin(t *testing.T) {
	tr := startTestRelay(t, func(cfg *Config) {
		cfg.AdminToken = "admin-secret"
	})
	token := tr.register("https://a.example", "A")

	req, err := http.NewRequest(http.MethodPost, tr.http.URL+"/relay/v1/connect", strings.NewReader(`{"wait_seconds":0}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("CF-Connecting-IP", "203.0.113.55")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("connect status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}

	status, _, data := tr.request(http.MethodGet, "/relay/v1/admin/overview", "admin-secret", nil)
	if status != http.StatusOK {
		t.Fatalf("overview status = %d body=%s", status, data)
	}
	var overview struct {
		Instances []struct {
			Origin       string `json:"origin"`
			LastClientIP string `json:"lastClientIp"`
		} `json:"instances"`
	}
	if err := json.Unmarshal(data, &overview); err != nil {
		t.Fatalf("decode overview: %v: %s", err, data)
	}
	if len(overview.Instances) != 1 || overview.Instances[0].LastClientIP != "203.0.113.55" {
		t.Fatalf("unexpected instance presence: %+v", overview.Instances)
	}
}

func TestConnectResponseByteBudget(t *testing.T) {
	tr := startTestRelay(t, func(cfg *Config) {
		cfg.MaxConnectBytes = 900
	})
	tokenA := tr.register("https://a.example", "A")
	tokenB := tr.register("https://b.example", "B")

	type senderResult struct {
		status int
		body   []byte
	}
	results := make(chan senderResult, 2)
	for i := 0; i < 2; i++ {
		i := i
		go func() {
			status, _, body := tr.request(http.MethodPost, "/relay/v1/tunnel/request", tokenA, map[string]any{
				"target":     "https://b.example",
				"method":     "POST",
				"path":       "/federation/v1/inbox?batch=" + string(rune('0'+i)),
				"body":       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), 400)),
				"timeout_ms": 3000,
			})
			results <- senderResult{status: status, body: body}
		}()
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		tr.server.mu.Lock()
		pending := len(tr.server.requests)
		tr.server.mu.Unlock()
		if pending == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending requests = %d, want 2", pending)
		}
		time.Sleep(10 * time.Millisecond)
	}

	var deliveredIDs []string
	for batch := 0; batch < 2; batch++ {
		status, _, data := tr.request(http.MethodPost, "/relay/v1/connect", tokenB, map[string]any{"wait_seconds": 1})
		if status != http.StatusOK {
			t.Fatalf("connect %d status=%d body=%s", batch, status, data)
		}
		var delivered struct {
			Requests []struct {
				ID string `json:"id"`
			} `json:"requests"`
		}
		if err := json.Unmarshal(data, &delivered); err != nil {
			t.Fatalf("decode connect: %v: %s", err, data)
		}
		if len(delivered.Requests) != 1 {
			t.Fatalf("connect %d delivered %d requests, want 1 (budget should split batches)", batch, len(delivered.Requests))
		}
		deliveredIDs = append(deliveredIDs, delivered.Requests[0].ID)
	}
	for _, id := range deliveredIDs {
		status, _, data := tr.request(http.MethodPost, "/relay/v1/tunnel/response", tokenB, map[string]any{
			"id": id, "status": 200, "headers": map[string][]string{"Content-Type": {"text/plain"}}, "body": base64.StdEncoding.EncodeToString([]byte("ok")),
		})
		if status != http.StatusNoContent {
			t.Fatalf("response %s status=%d body=%s", id, status, data)
		}
	}
	for i := 0; i < 2; i++ {
		select {
		case res := <-results:
			if res.status != http.StatusOK {
				t.Fatalf("sender status=%d body=%s", res.status, res.body)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for senders")
		}
	}
}

func TestConfigCloudflareLimits(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LongPollSeconds = 120
	cfg.RequestTimeoutSeconds = 120
	cfg.MaxConnectBytes = 0
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	if cfg.LongPollSeconds != 60 || cfg.RequestTimeoutSeconds != 60 {
		t.Fatalf("timeouts not capped for Cloudflare: longPoll=%d request=%d", cfg.LongPollSeconds, cfg.RequestTimeoutSeconds)
	}
	if cfg.MaxConnectBytes != 16<<20 {
		t.Fatalf("MaxConnectBytes = %d", cfg.MaxConnectBytes)
	}
	if len(cfg.TrustedProxies) != 2 || cfg.TrustedProxies[0] != "127.0.0.1/32" || cfg.TrustedProxies[1] != "::1/128" {
		t.Fatalf("TrustedProxies = %#v", cfg.TrustedProxies)
	}
	cfg.TrustedProxies = []string{"not-an-ip"}
	if err := cfg.Normalize(); err == nil {
		t.Fatal("expected invalid trusted proxy error")
	}
}
