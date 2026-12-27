package audit

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

var (
	auditPrefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	auditPrefixSiteLocal6 = netip.MustParsePrefix("fec0::/10")
	auditPrefixNAT64Well  = netip.MustParsePrefix("64:ff9b::/96")
	auditPrefixNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	auditPrefixV4Compat6  = netip.MustParsePrefix("::/96")
	auditPrefixV4Trans6   = netip.MustParsePrefix("::ffff:0:0:0/96")
	auditPrefix6to4       = netip.MustParsePrefix("2002::/16")
	auditPrefixTeredo     = netip.MustParsePrefix("2001::/32")
	auditAWSIMDSv4        = netip.MustParseAddr("169.254.169.254")
	auditAWSECSMeta       = netip.MustParseAddr("169.254.170.2")
	auditAWSIMDSv6        = netip.MustParseAddr("fd00:ec2::254")
)

func isAuditMetadataIP(ip netip.Addr) bool {
	return ip == auditAWSIMDSv4 || ip == auditAWSECSMeta || ip == auditAWSIMDSv6 ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func isAuditNonPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	return auditPrefixCGNAT.Contains(ip) || auditPrefixSiteLocal6.Contains(ip) ||
		auditPrefixNAT64Well.Contains(ip) || auditPrefixNAT64Local.Contains(ip) ||
		auditPrefixV4Compat6.Contains(ip) || auditPrefixV4Trans6.Contains(ip) ||
		auditPrefix6to4.Contains(ip) || auditPrefixTeredo.Contains(ip)
}

// classifyMCPURLRisk flags dangerous URL schemes, cloud IMDS targets,
// unspecified hosts, and alternate-encoded non-public IPs while leaving
// canonical localhost/127.0.0.1/::1 and standard LAN dev URLs noise-free.
func classifyMCPURLRisk(rawURL string) (reason string, risky bool) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || rePureEnvRef.MatchString(trimmed) {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "file", "gopher", "dict", "ftp", "ldap", "ldaps", "php", "jar", "netdoc", "expect":
		return fmt.Sprintf("dangerous URL scheme %q in MCP endpoint", scheme), true
	case "http", "https", "ws", "wss":
	default:
		return "", false
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", false
	}
	if host == "metadata.google.internal" || host == "metadata.goog" ||
		host == "metadata.azure.internal" || host == "instance-data" {
		return fmt.Sprintf("cloud metadata host %q in MCP endpoint", host), true
	}

	if ip, ok := parseAuditAnyIP(host); ok {
		unmapped := ip.WithZone("").Unmap()
		if isAuditMetadataIP(unmapped) {
			return fmt.Sprintf("cloud metadata or link-local IP %s (%q) in MCP endpoint", unmapped.String(), host), true
		}
		if unmapped.IsUnspecified() {
			return fmt.Sprintf("unspecified IP %s (%q) in MCP endpoint", unmapped.String(), host), true
		}
		if isAuditNonPublicIP(unmapped) && host != unmapped.String() {
			return fmt.Sprintf("alternate-encoded non-public IP %s (%q) in MCP endpoint", unmapped.String(), host), true
		}
	}
	return "", false
}

func parseAuditAnyIP(host string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip, true
	}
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
