package mcpguard

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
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
	"169.254.170.2":            {},
	"100.100.100.200":          {},
	"fd00:ec2::254":            {},
	"instance-data":            {},
	"metadata.azure.internal":  {},
}

var (
	thisNetV4Prefix   = netip.MustParsePrefix("0.0.0.0/8")
	ietfProtoV4Prefix = netip.MustParsePrefix("192.0.0.0/24")
	reservedV4Prefix  = netip.MustParsePrefix("240.0.0.0/4")
	docV6Prefix       = netip.MustParsePrefix("2001:db8::/32")
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	siteLocal6Prefix  = netip.MustParsePrefix("fec0::/10")
	nat64WellKnown    = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUse     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix   = netip.MustParsePrefix("2002::/16")
	teredoPrefix      = netip.MustParsePrefix("2001::/32")
	benchV4Prefix     = netip.MustParsePrefix("198.18.0.0/15")
	docV4Prefix1      = netip.MustParsePrefix("192.0.2.0/24")
	docV4Prefix2      = netip.MustParsePrefix("198.51.100.0/24")
	docV4Prefix3      = netip.MustParsePrefix("203.0.113.0/24")
)

// CheckIP rejects loopback (unless AllowLocalhost), RFC1918, link-local,
// cloud metadata, CGNAT, NAT64, benchmarking/TEST-NET, site-local IPv6,
// unspecified, multicast, IPv4-mapped, IPv4-translated, and deprecated IPv4-compatible IPv6 variants.
func CheckIP(ip netip.Addr, opts SSRFOptions) error {
	unmapped := ip.WithZone("").Unmap()
	if !unmapped.IsValid() {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("invalid IP %s blocked", ip)}
	}
	if unmapped.Is6() {
		b := unmapped.As16()
		leadZero8 := b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0
		// RFC 2765 IPv4-translated (::ffff:0:0:0/96)
		if leadZero8 && b[8] == 0xff && b[9] == 0xff && b[10] == 0 && b[11] == 0 {
			return CheckIP(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), opts)
		}
		// Deprecated IPv4-compatible (::/96, excluding :: and ::1)
		if leadZero8 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 && (b[12] != 0 || b[13] != 0 || b[14] != 0 || b[15] > 1) {
			return CheckIP(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), opts)
		}
	}
	if !opts.AllowLocalhost && unmapped.IsLoopback() {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("loopback IP %s blocked", ip)}
	}
	if unmapped.IsPrivate() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("non-public IP %s blocked", ip)}
	}
	if thisNetV4Prefix.Contains(unmapped) ||
		ietfProtoV4Prefix.Contains(unmapped) ||
		reservedV4Prefix.Contains(unmapped) ||
		docV6Prefix.Contains(unmapped) ||
		cgnatPrefix.Contains(unmapped) ||
		siteLocal6Prefix.Contains(unmapped) ||
		nat64WellKnown.Contains(unmapped) ||
		nat64LocalUse.Contains(unmapped) ||
		sixToFourPrefix.Contains(unmapped) ||
		teredoPrefix.Contains(unmapped) ||
		benchV4Prefix.Contains(unmapped) ||
		docV4Prefix1.Contains(unmapped) ||
		docV4Prefix2.Contains(unmapped) ||
		docV4Prefix3.Contains(unmapped) {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("reserved/non-public IP %s blocked", ip)}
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

	if u.User != nil {
		return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("userinfo embedded in URL %q blocked", rawURL)}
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
	if addr, ok := parseLegacyIPv4(host); ok {
		return CheckIP(addr, opts)
	}
	return nil
}

// parseLegacyIPv4 parses decimal integer, hex, octal, and shorthand IPv4 host
// forms (e.g. 2852039166, 0xa9fea9fe, 0251.0376.0251.0376, 127.1) accepted by
// legacy libc inet_aton resolvers so CheckURL cannot be bypassed statically.
func parseLegacyIPv4(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var ip uint32
	switch len(vals) {
	case 1:
		ip = uint32(vals[0])
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return netip.Addr{}, false
			}
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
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
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxSafeRedirects {
				return &Violation{Code: CodeSSRF, Detail: fmt.Sprintf("exceeded maximum redirects (%d)", maxSafeRedirects)}
			}
			if err := CheckURL(req.URL.String(), opts); err != nil {
				return err
			}
			if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
				stripSensitiveHeaders(req.Header)
			}
			return nil
		},
	}
}
