package mcpguard

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// CheckPath ensures rawPath contains no NUL bytes, encoded traversal sequences,
// or relative/symlink-like escapes outside allowedRoots.
func CheckPath(rawPath string, allowedRoots []string) error {
	if len(allowedRoots) == 0 {
		return nil
	}
	if strings.ContainsRune(rawPath, 0) || strings.TrimSpace(rawPath) == "" {
		return &Violation{Code: CodePathTraversal, Detail: "empty or NUL-byte path argument"}
	}
	// Reject URL-encoded slashes or dots before normalization hides them.
	lower := strings.ToLower(rawPath)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		if decoded, err := url.PathUnescape(rawPath); err == nil && decoded != rawPath {
			return &Violation{Code: CodePathTraversal, Detail: fmt.Sprintf("encoded path delimiter rejected in %q", rawPath)}
		}
	}
	if strings.Contains(rawPath, "\x00") {
		return &Violation{Code: CodePathTraversal, Detail: "NUL byte in path"}
	}

	// Normalize Windows-style backslashes when checking segment escapes on POSIX too.
	norm := strings.ReplaceAll(rawPath, "\\", string(filepath.Separator))
	absTarget, err := filepath.Abs(filepath.Clean(norm))
	if err != nil {
		return &Violation{Code: CodePathTraversal, Detail: fmt.Sprintf("invalid path %q: %v", rawPath, err)}
	}

	for _, root := range allowedRoots {
		absRoot, err := filepath.Abs(filepath.Clean(root))
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(absRoot, absTarget)
		if err != nil {
			continue
		}
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return nil
		}
	}

	return &Violation{
		Code:   CodePathTraversal,
		Detail: fmt.Sprintf("path %q resolves outside allowed roots", rawPath),
	}
}
