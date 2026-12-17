package mcpguard

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// SSRFOptions controls CheckURL behavior.
type SSRFOptions struct {
	AllowHTTP      bool
	AllowLocalhost bool
}

var blockedMetadataHosts = map[string]struct{}{
	"metadata.google.internal":        {},
	"metadata.goog":                   {},
	"169.254.169.254":                 {},
	"100.100.100.200":                 {},
	"fd00:ec2::254":                   {},
	"instance-data":                   {},
	"metadata.azure.internal":         {},
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// CheckURL rejects non-HTTP(S) schemes, loopback, RFC1918, link-local/cloud
// metadata IPs, CGNAT, and IPv4-mapped IPv6 bypasses.
func CheckURL(rawURL string, opts SSRFOptions) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("invalid URL %q", rawURL)}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(opts.AllowHTTP && scheme == "http") {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("disallowed URL scheme %q", u.Scheme)}
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return &Violation{Code: CodeSSRF, Detail: "empty hostname"}
	}
	if !opts.AllowLocalhost && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("loopback host %q blocked", host)}
	}
	if _, blocked := blockedMetadataHosts[host]; blocked {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("metadata host %q blocked", host)}
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		if !opts.AllowLocalhost && unmapped.IsLoopback() {
			return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("loopback IP %s blocked", addr)}
		}
		if unmapped.IsPrivate() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
			return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("non-public IP %s blocked", addr)}
		}
		if unmapped.Is4() && cgnatPrefix.Contains(unmapped) {
			return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("CGNAT IP %s blocked", addr)}
		}
	}
	return nil
}
