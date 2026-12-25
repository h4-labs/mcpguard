package mcpguard

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

func isWithinDir(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// evalSymlinksOrNearestParent resolves symlinks for target or, when trailing
// path segments do not yet exist (e.g. file creation/save targets), resolves
// the nearest existing ancestor and re-attaches the remaining segments.
func evalSymlinksOrNearestParent(target string) (string, error) {
	cur := filepath.Clean(target)
	var pending []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(pending) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, pending[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		pending = append(pending, filepath.Base(cur))
		cur = parent
	}
}

// CheckPath ensures rawPath contains no NUL bytes, encoded traversal sequences,
// or relative/symlink escapes outside allowedRoots. When an allowed root exists
// on disk, both the root and target (or its nearest existing ancestor for
// non-existent write targets) are resolved canonically before checking containment.
func CheckPath(rawPath string, allowedRoots []string) error {
	if len(allowedRoots) == 0 {
		return nil
	}
	if strings.ContainsRune(rawPath, 0) || strings.TrimSpace(rawPath) == "" {
		return &Violation{Code: CodePathTraversal, Detail: "empty or NUL-byte path argument"}
	}
	// Reject URL-encoded (including multi-layer encoded) slashes or dots before normalization hides them.
	curDec := rawPath
	for i := 0; i < 16; i++ {
		lower := strings.ToLower(curDec)
		if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			if decoded, err := url.PathUnescape(curDec); err == nil && decoded != curDec {
				return &Violation{Code: CodePathTraversal, Detail: fmt.Sprintf("encoded path delimiter rejected in %q", rawPath)}
			}
		}
		decoded, err := url.PathUnescape(curDec)
		if err != nil || decoded == curDec {
			break
		}
		curDec = decoded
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
		if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
			realTarget, err := evalSymlinksOrNearestParent(absTarget)
			if err != nil {
				continue
			}
			if isWithinDir(realRoot, realTarget) {
				return nil
			}
			continue
		}
		// Fallback for virtual roots that do not exist on disk.
		if isWithinDir(absRoot, absTarget) {
			return nil
		}
	}

	return &Violation{
		Code:   CodePathTraversal,
		Detail: fmt.Sprintf("path %q resolves outside allowed roots", rawPath),
	}
}
