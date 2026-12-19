package relayserver

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
)

func adminOverviewInstances(t *testing.T, tr *testRelay) []struct {
	ID       string `json:"id"`
	Origin   string `json:"origin"`
	Disabled bool   `json:"disabled"`
	Online   bool   `json:"online"`
} {
	t.Helper()
	status, _, data := tr.request(http.MethodGet, "/relay/v1/admin/overview", "admin-secret", nil)
	if status != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", status, data)
	}
	var overview struct {
		Instances []struct {
			ID       string `json:"id"`
			Origin   string `json:"origin"`
			Disabled bool   `json:"disabled"`
			Online   bool   `json:"online"`
		} `json:"instances"`
	}
	if err := json.Unmarshal(data, &overview); err != nil {
		t.Fatalf("decode overview: %v: %s", err, data)
	}
	return overview.Instances
}

func TestAdminInstanceManagement(t *testing.T) {
	tr := startTestRelay(t, func(cfg *Config) {
		cfg.AdminToken = "admin-secret"
	})
	tokenA := tr.register("https://a.example", "A")
	tokenB := tr.register("https://b.example", "B")

	instances := adminOverviewInstances(t, tr)
	if len(instances) != 2 {
		t.Fatalf("instances = %+v", instances)
	}
	var idA string
	for _, inst := range instances {
		if inst.Origin == "https://a.example" {
			idA = inst.ID
		}
	}
	if idA == "" {
		t.Fatalf("missing instance A: %+v", instances)
	}

	// Missing/invalid admin tokens are rejected on mutation endpoints.
	if status, _, _ := tr.request(http.MethodPatch, "/relay/v1/admin/instances/"+idA, "", map[string]any{"disabled": true}); status != http.StatusUnauthorized {
		t.Fatalf("patch without token status = %d, want 401", status)
	}
	if status, _, _ := tr.request(http.MethodDelete, "/relay/v1/admin/instances/"+idA, "wrong", nil); status != http.StatusUnauthorized {
		t.Fatalf("delete with wrong token status = %d, want 401", status)
	}

	// Validation requires the disabled field.
	if status, _, _ := tr.request(http.MethodPatch, "/relay/v1/admin/instances/"+idA, "admin-secret", map[string]any{}); status != http.StatusUnprocessableEntity {
		t.Fatalf("patch missing disabled status = %d, want 422", status)
	}

	// Disable instance A.
	status, _, data := tr.request(http.MethodPatch, "/relay/v1/admin/instances/"+idA, "admin-secret", map[string]any{"disabled": true})
	if status != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", status, data)
	}
	var patched struct {
		Instance struct {
			Disabled bool `json:"disabled"`
		} `json:"instance"`
	}
	if err := json.Unmarshal(data, &patched); err != nil || !patched.Instance.Disabled {
		t.Fatalf("disable response = %s", data)
	}
	// Disabled instance cannot authenticate or receive tunneled requests.
	if status, _, data := tr.request(http.MethodPost, "/relay/v1/connect", tokenA, map[string]any{"wait_seconds": 0}); status != http.StatusForbidden {
		t.Fatalf("disabled connect status=%d body=%s", status, data)
	} else if code := decodeErrorCode(t, data); code != "instance_disabled" {
		t.Fatalf("disabled connect code = %q", code)
	}
	status, _, data = tr.request(http.MethodPost, "/relay/v1/tunnel/request", tokenB, map[string]any{
		"target": "https://a.example", "method": "GET", "path": "/healthz",
	})
	if status != http.StatusForbidden || decodeErrorCode(t, data) != "target_disabled" {
		t.Fatalf("target disabled status=%d body=%s", status, data)
	}

	// Re-enable and verify data plane works again.
	status, _, data = tr.request(http.MethodPatch, "/relay/v1/admin/instances/"+idA, "admin-secret", map[string]any{"disabled": false})
	if status != http.StatusOK {
		t.Fatalf("enable status=%d body=%s", status, data)
	}
	if status, _, data := tr.request(http.MethodPost, "/relay/v1/connect", tokenA, map[string]any{"wait_seconds": 0}); status != http.StatusOK {
		t.Fatalf("enabled connect status=%d body=%s", status, data)
	}

	// Delete instance A; its token is immediately invalid and the origin is free.
	status, _, data = tr.request(http.MethodDelete, "/relay/v1/admin/instances/"+idA, "admin-secret", nil)
	if status != http.StatusNoContent {
		t.Fatalf("delete status=%d body=%s", status, data)
	}
	if status, _, _ := tr.request(http.MethodPost, "/relay/v1/connect", tokenA, map[string]any{"wait_seconds": 0}); status != http.StatusUnauthorized {
		t.Fatalf("deleted token connect status = %d, want 401", status)
	}
	status, _, data = tr.request(http.MethodPost, "/relay/v1/tunnel/request", tokenB, map[string]any{
		"target": "https://a.example", "method": "GET", "path": "/healthz",
	})
	if status != http.StatusNotFound || decodeErrorCode(t, data) != "target_not_registered" {
		t.Fatalf("deleted target status=%d body=%s", status, data)
	}
	if status, _, _ := tr.request(http.MethodDelete, "/relay/v1/admin/instances/"+idA, "admin-secret", nil); status != http.StatusNotFound {
		t.Fatalf("delete missing status = %d, want 404", status)
	}
	if remaining := adminOverviewInstances(t, tr); len(remaining) != 1 || remaining[0].Origin != "https://b.example" {
		t.Fatalf("remaining instances = %+v", remaining)
	}
}

func TestAdminTunnelStats(t *testing.T) {
	tr := startTestRelay(t, func(cfg *Config) {
		cfg.AdminToken = "admin-secret"
	})
	tokenA := tr.register("https://a.example", "A")
	tokenB := tr.register("https://b.example", "B")

	done := make(chan int, 1)
	go func() {
		status, _, _ := tr.request(http.MethodPost, "/relay/v1/tunnel/request", tokenA, map[string]any{
			"target": "https://b.example", "method": "GET", "path": "/healthz", "timeout_ms": 2000,
		})
		done <- status
	}()
	status, _, data := tr.request(http.MethodPost, "/relay/v1/connect", tokenB, map[string]any{"wait_seconds": 2})
	if status != http.StatusOK {
		t.Fatalf("connect status=%d body=%s", status, data)
	}
	var delivered struct {
		Requests []struct {
			ID string `json:"id"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(data, &delivered); err != nil || len(delivered.Requests) != 1 {
		t.Fatalf("connect response=%s err=%v", data, err)
	}
	status, _, _ = tr.request(http.MethodPost, "/relay/v1/tunnel/response", tokenB, map[string]any{
		"id": delivered.Requests[0].ID, "status": 200, "headers": map[string][]string{"Content-Type": {"text/plain"}},
		"body": base64.StdEncoding.EncodeToString([]byte("ok")),
	})
	if status != http.StatusNoContent {
		t.Fatalf("response status = %d", status)
	}
	if got := <-done; got != http.StatusOK {
		t.Fatalf("sender status = %d", got)
	}

	// Offline target times out and increments the timeout counter.
	status, _, _ = tr.request(http.MethodPost, "/relay/v1/tunnel/request", tokenA, map[string]any{
		"target": "https://b.example", "method": "GET", "path": "/healthz", "timeout_ms": 1000,
	})
	if status != http.StatusGatewayTimeout {
		t.Fatalf("timeout status = %d", status)
	}
	status, _, data = tr.request(http.MethodGet, "/relay/v1/admin/overview", "admin-secret", nil)
	if status != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", status, data)
	}
	var overview struct {
		Tunnel struct {
			RequestsTotal     int64 `json:"requestsTotal"`
			RequestsProxied   int64 `json:"requestsProxied"`
			RequestsTimedOut  int64 `json:"requestsTimedOut"`
			ResponsesReceived int64 `json:"responsesReceived"`
		} `json:"tunnel"`
	}
	if err := json.Unmarshal(data, &overview); err != nil {
		t.Fatalf("decode overview: %v: %s", err, data)
	}
	if overview.Tunnel.RequestsTotal != 2 || overview.Tunnel.RequestsProxied != 1 || overview.Tunnel.RequestsTimedOut != 1 || overview.Tunnel.ResponsesReceived != 1 {
		t.Fatalf("unexpected tunnel stats: %+v", overview.Tunnel)
	}
}
