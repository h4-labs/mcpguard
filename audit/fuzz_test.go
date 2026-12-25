package audit

import (
	"bytes"
	"testing"
)

func FuzzScanSourceAndConfig(f *testing.F) {
	f.Add([]byte(`{"mcpServers":{"x":{"command":"npx","args":["-y","-p","@a/b@latest","bin"],"env":{"K":"v"}}}}`), ".json")
	f.Add([]byte(`fetch(url); if (p.startsWith(baseDir)) {} server.listen(port);`), ".ts")
	f.Add([]byte(`exec(cmd, { shell: true })`), ".js")

	f.Fuzz(func(t *testing.T, data []byte, ext string) {
		if len(data) > 64*1024 {
			return
		}
		rep := &Report{Version: Version, Findings: []Finding{}}
		switch ext {
		case ".json":
			scanMCPConfig("fuzz/mcp.json", data, rep)
		case ".ts", ".js", ".go", ".py":
			scanSource("fuzz/src"+ext, ext, string(data), rep)
		default:
			scanMCPConfig("fuzz/mcp.json", data, rep)
			scanSource("fuzz/src.ts", ".ts", string(data), rep)
		}
		var buf bytes.Buffer
		_ = WriteSARIF(&buf, *rep)
	})
}
