package mcpguard

import "testing"

func FuzzCheckURLAndSSRF(f *testing.F) {
	f.Add("https://0.1.2.3/mcp")
	f.Add("https://[2002:a9fe:a9fe::1]/latest/meta-data")
	f.Add("https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/")
	f.Add("https://[::ffff:169.254.169.254]/")
	f.Add("https://0251.0376.0251.0376/")
	f.Add("https://example.com/api")
	f.Fuzz(func(t *testing.T, raw string) {
		_ = CheckURL(raw, SSRFOptions{})
	})
}
