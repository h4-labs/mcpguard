package mcpguard

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// SSRFOptions controls CheckURL, CheckIP, and SafeHTTPClient behavior.
type SSRFOptions struct {
	AllowHTTP      bool
	AllowLocalhost bool
}

const maxSafeRedirects = 5

var blockedMetadataHosts = map[string]struct{}{
	"metadata.google.internal": {},
	"metadata.goog":            {},
	"169.254.169.254":          {},
	"100.100.100.200":          {},
	"fd00:ec2::254":            {},
	"instance-data":            {},
	"metadata.azure.internal":  {},
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// CheckIP rejects loopback (unless AllowLocalhost), RFC1918, link-local,
// cloud metadata, CGNAT, unspecified, multicast, and IPv4-mapped IPv6 variants.
func CheckIP(ip netip.Addr, opts SSRFOptions) error {
	unmapped := ip.Unmap()
	if !opts.AllowLocalhost && unmapped.IsLoopback() {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("loopback IP %s blocked", ip)}
	}
	if unmapped.IsPrivate() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("non-public IP %s blocked", ip)}
	}
	if unmapped.Is4() && cgnatPrefix.Contains(unmapped) {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("CGNAT IP %s blocked", ip)}
	}
	return nil
}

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
		return CheckIP(addr, opts)
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func stripSensitiveHeaders(h http.Header) {
	h.Del("Authorization")
	h.Del("Cookie")
	h.Del("Proxy-Authorization")
}

// SafeHTTPClient returns an *http.Client that validates every resolved IP via
// CheckIP before dialing (preventing DNS rebinding), re-runs CheckURL on every
// redirect hop (max 5 redirects), and strips sensitive credentials when
// crossing origins.
func SafeHTTPClient(opts SSRFOptions) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("invalid dial address %q: %v", address, err)}
			}
			host = strings.TrimSuffix(host, ".")
			var addrs []netip.Addr
			if ip, err := netip.ParseAddr(host); err == nil {
				addrs = []netip.Addr{ip}
			} else {
				resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if err != nil {
					return nil, err
				}
				addrs = resolved
			}
			if len(addrs) == 0 {
				return nil, &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("host %q resolved to no addresses", host)}
			}
			for _, ip := range addrs {
				if err := CheckIP(ip, opts); err != nil {
					return nil, err
				}
			}
			var lastErr error
			for _, ip := range addrs {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxSafeRedirects {
				return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("exceeded maximum redirects (%d)", maxSafeRedirects)}
			}
			if err := CheckURL(req.URL.String(), opts); err != nil {
				return err
			}
			if len(via) > 0 && !sameOrigin(via[len(via)-1].URL, req.URL) {
				stripSensitiveHeaders(req.Header)
			}
			return nil
		},
	}
}
