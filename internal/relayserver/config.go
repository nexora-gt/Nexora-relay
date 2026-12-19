package relayserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const Version = "0.1.0"

// Config is the runtime configuration for a Nexora relay server.
type Config struct {
	ListenAddr            string   `json:"listen_addr"`
	ExternalURL           string   `json:"external_url"`
	DataDir               string   `json:"data_dir"`
	RegistrationToken     string   `json:"registration_token"`
	AdminToken            string   `json:"admin_token"`
	LongPollSeconds       int      `json:"long_poll_seconds"`
	RequestTimeoutSeconds int      `json:"request_timeout_seconds"`
	RequestTTLSeconds     int      `json:"request_ttl_seconds"`
	MaxBodyBytes          int64    `json:"max_body_bytes"`
	MaxResponseBytes      int64    `json:"max_response_bytes"`
	MaxPendingRequests    int      `json:"max_pending_requests"`
	MaxConnectBytes       int64    `json:"max_connect_bytes"`
	TrustedProxies        []string `json:"trusted_proxies"`
}

// DefaultConfig returns development-friendly defaults.
func DefaultConfig() Config {
	return Config{
		ListenAddr:            "127.0.0.1:19090",
		ExternalURL:           "http://localhost:19090",
		DataDir:               "data",
		LongPollSeconds:       25,
		RequestTimeoutSeconds: 20,
		RequestTTLSeconds:     120,
		MaxBodyBytes:          32 << 20,
		MaxResponseBytes:      32 << 20,
		MaxPendingRequests:    10000,
		MaxConnectBytes:       16 << 20,
		TrustedProxies:        []string{"127.0.0.1/32", "::1/128"},
	}
}

// LoadConfig reads a JSON config file, applies NEXORA_RELAY_* overrides, and
// validates the result.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %s: %w", path, err)
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	applyEnv(&cfg)
	if err := cfg.Normalize(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("NEXORA_RELAY_LISTEN_ADDR"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("NEXORA_RELAY_EXTERNAL_URL"); v != "" {
		cfg.ExternalURL = v
	}
	if v := os.Getenv("NEXORA_RELAY_DATA_DIR"); v != "" {
		cfg.DataDir = v
	}
	if v := os.Getenv("NEXORA_RELAY_REGISTRATION_TOKEN"); v != "" {
		cfg.RegistrationToken = v
	}
	if v := os.Getenv("NEXORA_RELAY_ADMIN_TOKEN"); v != "" {
		cfg.AdminToken = v
	}
	if v, ok := lookupInt("NEXORA_RELAY_LONG_POLL_SECONDS"); ok {
		cfg.LongPollSeconds = v
	}
	if v, ok := lookupInt("NEXORA_RELAY_REQUEST_TIMEOUT_SECONDS"); ok {
		cfg.RequestTimeoutSeconds = v
	}
	if v, ok := lookupInt("NEXORA_RELAY_REQUEST_TTL_SECONDS"); ok {
		cfg.RequestTTLSeconds = v
	}
	if v, ok := lookupInt("NEXORA_RELAY_MAX_BODY_BYTES"); ok {
		cfg.MaxBodyBytes = int64(v)
	}
	if v, ok := lookupInt("NEXORA_RELAY_MAX_RESPONSE_BYTES"); ok {
		cfg.MaxResponseBytes = int64(v)
	}
	if v, ok := lookupInt("NEXORA_RELAY_MAX_PENDING_REQUESTS"); ok {
		cfg.MaxPendingRequests = v
	}
	if v, ok := lookupInt("NEXORA_RELAY_MAX_CONNECT_BYTES"); ok {
		cfg.MaxConnectBytes = int64(v)
	}
	if v, ok := os.LookupEnv("NEXORA_RELAY_TRUSTED_PROXIES"); ok {
		cfg.TrustedProxies = splitProxyList(v)
	}
}

func splitProxyList(value string) []string {
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func lookupInt(name string) (int, bool) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return 0, false
	}
	parsed, err := strconv.Atoi(v)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

// Normalize fills defaults and validates fields.
func (c *Config) Normalize() error {
	c.ListenAddr = strings.TrimSpace(c.ListenAddr)
	if c.ListenAddr == "" {
		return errors.New("listen_addr must not be empty")
	}
	c.ExternalURL = strings.TrimRight(strings.TrimSpace(c.ExternalURL), "/")
	if c.ExternalURL == "" {
		host := c.ListenAddr
		if strings.HasPrefix(host, ":") {
			host = "localhost" + host
		}
		c.ExternalURL = "http://" + host
	}
	u, err := url.Parse(c.ExternalURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid external_url %q", c.ExternalURL)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("external_url must not contain a path: %q", c.ExternalURL)
	}
	c.ExternalURL = u.Scheme + "://" + u.Host
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("data_dir must not be empty")
	}
	c.DataDir = filepath.Clean(c.DataDir)
	if c.LongPollSeconds <= 0 {
		c.LongPollSeconds = 25
	}
	// Stay comfortably under Cloudflare's roughly 100-second edge timeout so
	// long polls and tunneled requests get a clean relay response instead of 524.
	if c.LongPollSeconds > 60 {
		c.LongPollSeconds = 60
	}
	if c.RequestTimeoutSeconds <= 0 {
		c.RequestTimeoutSeconds = 20
	}
	if c.RequestTimeoutSeconds > 60 {
		c.RequestTimeoutSeconds = 60
	}
	if c.RequestTTLSeconds <= c.RequestTimeoutSeconds {
		c.RequestTTLSeconds = c.RequestTimeoutSeconds + 30
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = 32 << 20
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = 32 << 20
	}
	if c.MaxPendingRequests <= 0 {
		c.MaxPendingRequests = 10000
	}
	if c.MaxConnectBytes <= 0 {
		c.MaxConnectBytes = 16 << 20
	}
	trusted, err := NormalizeTrustedProxies(c.TrustedProxies)
	if err != nil {
		return err
	}
	c.TrustedProxies = trusted
	return nil
}

// NormalizeTrustedProxies validates IP addresses and CIDRs and returns
// canonical CIDR strings.
func NormalizeTrustedProxies(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, network, err := net.ParseCIDR(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted_proxies entry %q: %w", entry, err)
			}
			out = append(out, network.String())
			continue
		}
		ip := net.ParseIP(entry)
		if ip == nil {
			return nil, fmt.Errorf("invalid trusted_proxies entry %q: not an IP address or CIDR", entry)
		}
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4.String()+"/32")
		} else {
			out = append(out, ip.String()+"/128")
		}
	}
	return out, nil
}

// EnsureDataDir creates the configured data directory.
func (c Config) EnsureDataDir() error {
	if err := os.MkdirAll(c.DataDir, 0o755); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	return nil
}
