package mcpguard

import (
	"net/netip"
	"testing"
)

func TestCheckIPReservedRanges(t *testing.T) {
	blocked := []string{
		"0.1.2.3",
		"0.255.255.255",
		"2002:a9fe:a9fe::1",
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2",
		"::ffff:169.254.169.254",
		"0:0:0:0:0:ffff:169.254.169.254",
		"0:0:0:0:0:0:0:1",
		"0:0:0:0:0:0:0:0",
		"::ffff:0:a9fe:a9fe",
		"::169.254.169.254",
		"::127.0.0.1",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if err := CheckIP(ip, SSRFOptions{}); err == nil {
			t.Errorf("expected reserved IP %s to be blocked", raw)
		}
	}
	if err := CheckIP(netip.MustParseAddr("93.184.216.34"), SSRFOptions{}); err != nil {
		t.Errorf("expected public IP allowed, got %v", err)
	}
}
