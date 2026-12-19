package relayserver

import (
	"context"
	"net"
	"net/http"
	"strings"
)

type clientIPContextKey struct{}

func parseTrustedProxies(entries []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, network, err := net.ParseCIDR(entry); err == nil {
				out = append(out, network)
			}
			continue
		}
		ip := net.ParseIP(entry)
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			out = append(out, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}
	return out
}

func ipInNetworks(ip net.IP, networks []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, network := range networks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// resolveClientIP honors forwarding headers only from trusted proxies
// (cloudflared on loopback by default). Cloudflare's CF-Connecting-IP is
// preferred, followed by X-Forwarded-For (right to left), Forwarded, and
// X-Real-IP.
func resolveClientIP(r *http.Request, trusted []*net.IPNet) string {
	remote := remoteHost(r.RemoteAddr)
	remoteIP := net.ParseIP(remote)
	if remoteIP == nil || !ipInNetworks(remoteIP, trusted) {
		return remote
	}
	for _, header := range []string{"CF-Connecting-IP", "True-Client-IP"} {
		if ip := parseHeaderIP(r.Header.Get(header)); ip != "" {
			return ip
		}
	}
	if values := r.Header.Values("X-Forwarded-For"); len(values) > 0 {
		var chain []string
		for _, value := range values {
			chain = append(chain, strings.Split(value, ",")...)
		}
		for i := len(chain) - 1; i >= 0; i-- {
			ipStr := parseHeaderIP(chain[i])
			if ipStr == "" {
				continue
			}
			if ip := net.ParseIP(ipStr); ip != nil && ipInNetworks(ip, trusted) {
				continue
			}
			return ipStr
		}
	}
	if forwarded := r.Header.Get("Forwarded"); forwarded != "" {
		for _, element := range strings.Split(forwarded, ",") {
			for _, parameter := range strings.Split(element, ";") {
				key, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(key), "for") {
					continue
				}
				if ip := parseHeaderIP(value); ip != "" {
					return ip
				}
			}
		}
	}
	if ip := parseHeaderIP(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	return remote
}

func parseHeaderIP(raw string) string {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, `"`)
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") {
		return ""
	}
	if ip := net.ParseIP(value); ip != nil {
		return ip.String()
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		host = strings.Trim(host, "[]")
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
	}
	trimmed := strings.Trim(value, "[]")
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.String()
	}
	return ""
}

func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}

func withClientIP(r *http.Request, ip string) *http.Request {
	if ip == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), clientIPContextKey{}, ip))
}

func clientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPContextKey{}).(string); ok && ip != "" {
		return ip
	}
	return remoteHost(r.RemoteAddr)
}
