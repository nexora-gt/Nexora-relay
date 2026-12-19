package relayserver

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestAdminOverviewAndPage(t *testing.T) {
	tr := startTestRelay(t, func(cfg *Config) {
		cfg.AdminToken = "admin-secret"
	})
	tr.register("https://a.example", "Instance A")

	resp, err := http.Get(tr.http.URL + "/admin")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Nexora Relay Admin") {
		t.Fatalf("admin page status=%d body=%s", resp.StatusCode, page)
	}

	status, _, _ := tr.request(http.MethodGet, "/relay/v1/admin/overview", "", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("overview without token status = %d, want 401", status)
	}
	status, _, _ = tr.request(http.MethodGet, "/relay/v1/admin/overview", "wrong", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("overview with wrong token status = %d, want 401", status)
	}
	status, _, data := tr.request(http.MethodGet, "/relay/v1/admin/overview", "admin-secret", nil)
	if status != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", status, data)
	}
	var overview struct {
		Protocol string `json:"protocol"`
		CPU      struct {
			SystemPercent  float64 `json:"systemPercent"`
			ProcessPercent float64 `json:"processPercent"`
			Cores          int     `json:"cores"`
		} `json:"cpu"`
		Memory struct {
			TotalBytes uint64  `json:"totalBytes"`
			Percent    float64 `json:"percent"`
		} `json:"memory"`
		Network struct {
			RxBytes int64 `json:"rxBytes"`
			TxBytes int64 `json:"txBytes"`
		} `json:"network"`
		Instances []struct {
			Origin string `json:"origin"`
			Name   string `json:"name"`
		} `json:"instances"`
		InstanceCount int `json:"instanceCount"`
	}
	if err := json.Unmarshal(data, &overview); err != nil {
		t.Fatalf("decode overview: %v: %s", err, data)
	}
	if overview.Protocol != "np-relay/1" || overview.InstanceCount != 1 || len(overview.Instances) != 1 || overview.Instances[0].Origin != "https://a.example" {
		t.Fatalf("unexpected overview: %+v", overview)
	}
	if overview.CPU.Cores <= 0 || overview.Memory.TotalBytes == 0 || overview.Network.TxBytes <= 0 {
		t.Fatalf("missing metrics: %+v", overview)
	}
	// A second call computes network rates from the sample delta.
	status, _, data = tr.request(http.MethodGet, "/relay/v1/admin/overview", "admin-secret", nil)
	if status != http.StatusOK {
		t.Fatalf("second overview status = %d", status)
	}
	if err := json.Unmarshal(data, &overview); err != nil {
		t.Fatal(err)
	}
	if overview.Network.RxBytes <= 0 || overview.Network.TxBytes <= 0 {
		t.Fatalf("traffic counters not populated: %+v", overview.Network)
	}
}

func TestAdminNotConfigured(t *testing.T) {
	tr := startTestRelay(t, nil)
	status, _, data := tr.request(http.MethodGet, "/relay/v1/admin/overview", "anything", nil)
	if status != http.StatusServiceUnavailable || !strings.Contains(string(data), "admin_not_configured") {
		t.Fatalf("admin not configured status=%d body=%s", status, data)
	}
}
