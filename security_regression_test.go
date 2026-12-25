package mcpguard

import "testing"

func TestCheckURLBlocksNAT64AndUserinfo(t *testing.T) {
	cases := []string{
		"https://[64:ff9b::169.254.169.254]/latest/meta-data/",
		"https://[64:ff9b:1::1]/secret",
		"https://[fec0::1]/internal",
		"https://198.18.0.1/bench",
		"https://user:pass@example.com/mcp",
		"https://169.254.43518/latest/meta-data/",
		"https://127.1/admin",
	}
	for _, u := range cases {
		if err := CheckURL(u, SSRFOptions{}); err == nil {
			t.Errorf("expected SSRF violation for %q, got nil", u)
		}
	}
}

func TestCheckPathBlocksDoubleEncodedTraversal(t *testing.T) {
	for _, p := range []string{
		"%252e%252e%252fetc/passwd",
		"%2525252e%2525252e/etc/shadow",
	} {
		if err := CheckPath(p, []string{"/srv/workspace"}); err == nil {
			t.Fatalf("expected path traversal violation for encoded traversal %q", p)
		}
	}
}

func FuzzCheckURLAndPath(f *testing.F) {
	f.Add("https://example.com/mcp", "safe/file.txt")
	f.Add("https://[64:ff9b::a9fe:a9fe]/", "%252e%252e%252fsecret")
	f.Fuzz(func(t *testing.T, rawURL, rawPath string) {
		_ = CheckURL(rawURL, SSRFOptions{})
		_ = CheckPath(rawPath, []string{"/srv/workspace"})
		_ = CheckShellArg(rawPath)
	})
}
