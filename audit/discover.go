package audit

import (
	"os"
	"path/filepath"
	"runtime"
)

// DiscoverConfigs locates standard MCP client configuration files present on
// the local machine in read-only mode. Missing files are ignored.
func DiscoverConfigs() []string {
	var candidates []string

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".cursor", "mcp.json"),
			filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
			filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
			filepath.Join(home, ".claude.json"),
			filepath.Join(home, ".codex", "config.toml"),
			filepath.Join(home, ".gemini", "settings.json"),
			filepath.Join(home, ".config", "zed", "settings.json"),
			filepath.Join(home, ".config", "opencode", "opencode.json"),
			filepath.Join(home, ".kiro", "settings", "mcp.json"),
			filepath.Join(home, ".trae", "mcp.json"),
			filepath.Join(home, ".aws", "amazonq", "mcp.json"),
		)
		switch runtime.GOOS {
		case "darwin":
			candidates = append(candidates,
				filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
				filepath.Join(home, "Library", "Application Support", "Zed", "settings.json"),
			)
		case "windows":
			if appData := os.Getenv("APPDATA"); appData != "" {
				candidates = append(candidates,
					filepath.Join(appData, "Claude", "claude_desktop_config.json"),
					filepath.Join(appData, "Zed", "settings.json"),
				)
			}
		}
	}

	candidates = append(candidates,
		filepath.Join(".vscode", "mcp.json"),
		"opencode.json",
		".mcp.json",
	)

	var found []string
	seen := map[string]bool{}
	for _, p := range candidates {
		clean := filepath.Clean(p)
		if seen[clean] {
			continue
		}
		if info, err := os.Stat(clean); err == nil && info.Mode().IsRegular() {
			seen[clean] = true
			found = append(found, clean)
		}
	}
	return found
}
