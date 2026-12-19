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

type testRelay struct {
	t      *testing.T
	server *Server
	http   *httptest.Server
	tokenA string
	tokenB string
}

func startTestRelay(t *testing.T, mutate func(*Config)) *testRelay {
	t.Helper()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.ExternalURL = "http://relay.test"
	cfg.LongPollSeconds = 2
	cfg.RequestTimeoutSeconds = 2
	cfg.RegistrationToken = "join-secret"
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	server, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("new relay: %v", err)
	}
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	return &testRelay{t: t, server: server, http: ts}
}

func (tr *testRelay) request(method, path, token string, body any) (int, http.Header, []byte) {
	tr.t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			tr.t.Fatal(err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, tr.http.URL+path, reader)
	if err != nil {
		tr.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tr.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, data
}

func (tr *testRelay) register(origin, name string) string {
	tr.t.Helper()
	status, _, data := tr.request(http.MethodPost, "/relay/v1/instances/register", "", map[string]any{
		"origin": origin, "name": name, "registration_token": "join-secret",
	})
	if status != http.StatusCreated {
		tr.t.Fatalf("register %s status=%d body=%s", origin, status, data)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(data, &out); err != nil || !strings.HasPrefix(out.Token, "nrel_") {
		tr.t.Fatalf("register response invalid: %s", data)
	}
	return out.Token
}

func decodeErrorCode(t *testing.T, data []byte) string {
	t.Helper()
	var out struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("decode error: %v: %s", err, data)
	}
	return out.Error.Code
}

func TestRegisterStatusAndTokenRotation(t *testing.T) {
	tr := startTestRelay(t, nil)

	status, _, body := tr.request(http.MethodGet, "/", "", nil)
	if status != http.StatusOK || !strings.Contains(string(body), "np-relay/1") {
		t.Fatalf("root status=%d body=%s", status, body)
	}
	status, _, _ = tr.request(http.MethodPost, "/relay/v1/instances/register", "", map[string]any{
		"origin": "https://a.example", "name": "A", "registration_token": "wrong",
	})
	if status != http.StatusForbidden {
		t.Fatalf("wrong registration token status = %d", status)
	}
	status, _, body = tr.request(http.MethodPost, "/relay/v1/instances/register", "", map[string]any{
		"origin": "https://a.example/path", "name": "A", "registration_token": "join-secret",
	})
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("invalid origin status=%d body=%s", status, body)
	}
	tr.tokenA = tr.register("https://a.example", "Instance A")
	tr.tokenB = tr.register("https://b.example", "Instance B")
	status, _, body = tr.request(http.MethodPost, "/relay/v1/instances/register", "", map[string]any{
		"origin": "https://a.example", "name": "Duplicate", "registration_token": "join-secret",
	})
	if status != http.StatusConflict || decodeErrorCode(t, body) != "origin_already_registered" {
		t.Fatalf("duplicate register status=%d body=%s", status, body)
	}
	if tr.server.RegisteredInstances() != 2 {
		t.Fatalf("registered instances = %d", tr.server.RegisteredInstances())
	}

	status, _, _ = tr.request(http.MethodPost, "/relay/v1/connect", "", map[string]any{"wait_seconds": 0})
	if status != http.StatusUnauthorized {
		t.Fatalf("connect without token status = %d", status)
	}
	status, _, body = tr.request(http.MethodGet, "/relay/v1/status", "", nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"instances":2`) {
		t.Fatalf("status=%d body=%s", status, body)
	}

	status, _, data := tr.request(http.MethodPost, "/relay/v1/instances/rotate-token", tr.tokenA, map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("rotate token status=%d body=%s", status, data)
	}
	var rotated struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(data, &rotated); err != nil || rotated.Token == "" || rotated.Token == tr.tokenA {
		t.Fatalf("rotate response invalid: %s", data)
	}
	status, _, _ = tr.request(http.MethodPost, "/relay/v1/connect", tr.tokenA, map[string]any{"wait_seconds": 0})
	if status != http.StatusUnauthorized {
		t.Fatalf("old token after rotation status = %d", status)
	}
	status, _, _ = tr.request(http.MethodPost, "/relay/v1/connect", rotated.Token, map[string]any{"wait_seconds": 0})
	if status != http.StatusOK {
		t.Fatalf("new token after rotation status = %d", status)
	}
	tr.tokenA = rotated.Token
}

func TestTunnelRoundTrip(t *testing.T) {
	tr := startTestRelay(t, nil)
	tr.tokenA = tr.register("https://a.example", "A")
	tr.tokenB = tr.register("https://b.example", "B")

	type senderResult struct {
		status int
		header http.Header
		body   []byte
	}
	resultCh := make(chan senderResult, 1)
	go func() {
		status, header, body := tr.request(http.MethodPost, "/relay/v1/tunnel/request", tr.tokenA, map[string]any{
			"target": "https://b.example",
			"method": "POST",
			"path":   "/federation/v1/inbox?trace=1",
			"headers": map[string][]string{
				"Content-Type":             {"application/np+json"},
				"Signature-Input":          {"sig1=(...)"},
				"X-Nexora-Actor-Signature": {"sig1=:abc:"},
				"Authorization":            {"Bearer target-capability"},
				"X-Nexora-Relay-Result":    {"spoof"},
			},
			"body":       base64.StdEncoding.EncodeToString([]byte(`{"hello":"relay"}`)),
			"timeout_ms": 2000,
		})
		resultCh <- senderResult{status: status, header: header, body: body}
	}()

	status, _, data := tr.request(http.MethodPost, "/relay/v1/connect", tr.tokenB, map[string]any{"wait_seconds": 2})
	if status != http.StatusOK {
		t.Fatalf("connect status=%d body=%s", status, data)
	}
	var delivered struct {
		Requests []struct {
			ID      string              `json:"id"`
			Sender  string              `json:"sender"`
			Method  string              `json:"method"`
			Path    string              `json:"path"`
			Headers map[string][]string `json:"headers"`
			Body    string              `json:"body"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(data, &delivered); err != nil || len(delivered.Requests) != 1 {
		t.Fatalf("connect response=%s err=%v", data, err)
	}
	req := delivered.Requests[0]
	if req.Sender != "https://a.example" || req.Method != "POST" || req.Path != "/federation/v1/inbox?trace=1" {
		t.Fatalf("delivered request = %+v", req)
	}
	if req.Headers["Content-Type"][0] != "application/np+json" || req.Headers["Signature-Input"][0] != "sig1=(...)" || req.Headers["X-Nexora-Actor-Signature"][0] != "sig1=:abc:" {
		t.Fatalf("delivered headers = %+v", req.Headers)
	}
	if req.Headers["Authorization"][0] != "Bearer target-capability" {
		t.Fatalf("target Authorization header not preserved: %+v", req.Headers)
	}
	if _, exists := req.Headers["X-Nexora-Relay-Result"]; exists {
		t.Fatalf("relay result header leaked to target: %+v", req.Headers)
	}
	body, _ := base64.StdEncoding.DecodeString(req.Body)
	if string(body) != `{"hello":"relay"}` {
		t.Fatalf("delivered body = %q", body)
	}

	// Wrong instance cannot complete the request.
	status, _, data = tr.request(http.MethodPost, "/relay/v1/tunnel/response", tr.tokenA, map[string]any{
		"id": req.ID, "status": 200, "headers": map[string][]string{}, "body": "",
	})
	if status != http.StatusNotFound {
		t.Fatalf("wrong responder status=%d body=%s", status, data)
	}
	status, _, data = tr.request(http.MethodPost, "/relay/v1/tunnel/response", tr.tokenB, map[string]any{
		"id":      req.ID,
		"status":  202,
		"headers": map[string][]string{"Content-Type": {"application/json"}, "X-Relay-Test": {"ok"}},
		"body":    base64.StdEncoding.EncodeToString([]byte(`{"accepted":true}`)),
	})
	if status != http.StatusNoContent {
		t.Fatalf("tunnel response status=%d body=%s", status, data)
	}

	select {
	case result := <-resultCh:
		if result.status != http.StatusAccepted {
			t.Fatalf("sender status = %d body=%s", result.status, result.body)
		}
		if result.header.Get(RelayResultHeader) != RelayResultProxied {
			t.Fatalf("sender relay result header = %q", result.header.Get(RelayResultHeader))
		}
		if result.header.Get("X-Relay-Test") != "ok" {
			t.Fatalf("sender missing target header: %v", result.header)
		}
		if string(result.body) != `{"accepted":true}` {
			t.Fatalf("sender body = %q", result.body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tunneled response")
	}

	// Second connect returns immediately with no requests.
	status, _, data = tr.request(http.MethodPost, "/relay/v1/connect", tr.tokenB, map[string]any{"wait_seconds": 0})
	if status != http.StatusOK || !strings.Contains(string(data), `"requests":[]`) {
		t.Fatalf("idle connect status=%d data=%s", status, data)
	}
}

func TestTunnelErrorsAndTimeout(t *testing.T) {
	tr := startTestRelay(t, nil)
	tr.tokenA = tr.register("https://a.example", "A")
	tr.tokenB = tr.register("https://b.example", "B")

	// Unknown target.
	status, header, data := tr.request(http.MethodPost, "/relay/v1/tunnel/request", tr.tokenA, map[string]any{
		"target": "https://unknown.example", "method": "GET", "path": "/.well-known/nexora",
	})
	if status != http.StatusNotFound || header.Get(RelayResultHeader) != RelayResultError || decodeErrorCode(t, data) != "target_not_registered" {
		t.Fatalf("unknown target status=%d header=%v body=%s", status, header, data)
	}
	// Self target.
	status, _, data = tr.request(http.MethodPost, "/relay/v1/tunnel/request", tr.tokenA, map[string]any{
		"target": "https://a.example", "method": "GET", "path": "/healthz",
	})
	if status != http.StatusUnprocessableEntity || decodeErrorCode(t, data) != "self_target" {
		t.Fatalf("self target status=%d body=%s", status, data)
	}
	// Invalid method.
	status, _, data = tr.request(http.MethodPost, "/relay/v1/tunnel/request", tr.tokenA, map[string]any{
		"target": "https://b.example", "method": "CONNECT", "path": "/",
	})
	if status != http.StatusUnprocessableEntity || decodeErrorCode(t, data) != "invalid_method" {
		t.Fatalf("invalid method status=%d body=%s", status, data)
	}
	// Offline target times out.
	start := time.Now()
	status, header, data = tr.request(http.MethodPost, "/relay/v1/tunnel/request", tr.tokenA, map[string]any{
		"target": "https://b.example", "method": "GET", "path": "/healthz", "timeout_ms": 1000,
	})
	if status != http.StatusGatewayTimeout || header.Get(RelayResultHeader) != RelayResultError || decodeErrorCode(t, data) != "target_timeout" {
		t.Fatalf("offline target status=%d header=%v body=%s", status, header, data)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("timeout took too long: %s", time.Since(start))
	}
	// Request body limit.
	status, _, data = tr.request(http.MethodPost, "/relay/v1/tunnel/request", tr.tokenA, map[string]any{
		"target": "https://b.example",
		"method": "POST",
		"path":   "/federation/v1/inbox",
		"body":   base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), 33<<20)),
	})
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d body=%s", status, data)
	}
}

func TestInstanceRegistryPersistence(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.ExternalURL = "http://relay.test"
	cfg.RegistrationToken = ""
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	first, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(first.Handler())
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/relay/v1/instances/register", strings.NewReader(`{"origin":"https://persist.example","name":"Persist"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reg)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || reg.Token == "" {
		t.Fatalf("register status=%d token=%q", resp.StatusCode, reg.Token)
	}

	second, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("reload relay: %v", err)
	}
	if second.RegisteredInstances() != 1 {
		t.Fatalf("persisted instances = %d", second.RegisteredInstances())
	}
	if _, ok := second.store.LookupTokenHash(hashToken(reg.Token)); !ok {
		t.Fatal("persisted token hash missing after reload")
	}
}
