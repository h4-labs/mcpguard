package mcpguard

import (
	"fmt"
	"net/url"
	"os"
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

// resolvePathNoPreClean resolves symlinks (including dangling leaf/intermediate symlinks)
// component-by-component without collapsing ".." before symlink expansion.
func resolvePathNoPreClean(absTarget string) (string, error) {
	const maxHops = 16
	cur := absTarget
	for hop := 0; hop < maxHops; hop++ {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Clean(resolved), nil
		}
		vol := filepath.VolumeName(cur)
		rest := strings.TrimPrefix(cur, vol)
		hasLeadSep := strings.HasPrefix(rest, string(filepath.Separator))
		parts := strings.Split(rest, string(filepath.Separator))
		rebuilt := vol
		if hasLeadSep {
			rebuilt += string(filepath.Separator)
		}
		redirected := false
		for i, seg := range parts {
			if seg == "" || seg == "." {
				continue
			}
			if seg == ".." {
				rebuilt = filepath.Dir(rebuilt)
				continue
			}
			next := filepath.Join(rebuilt, seg)
			info, lerr := os.Lstat(next)
			if lerr == nil && info.Mode()&os.ModeSymlink != 0 {
				linkDst, rerr := os.Readlink(next)
				if rerr != nil {
					return "", rerr
				}
				if !filepath.IsAbs(linkDst) {
					linkDst = filepath.Join(rebuilt, linkDst)
				}
				for _, rem := range parts[i+1:] {
					if rem != "" {
						linkDst = filepath.Join(linkDst, rem)
					}
				}
				cur = linkDst
				redirected = true
				break
			}
			// Canonicalize existing non-symlink segments (e.g., Windows 8.3 short names like RUNNER~1).
			if lerr == nil {
				if resolved, rerr := filepath.EvalSymlinks(next); rerr == nil {
					rebuilt = resolved
					continue
				}
			}
			rebuilt = next
		}
		if !redirected {
			return filepath.Clean(rebuilt), nil
		}
	}
	return "", fmt.Errorf("too many symlink hops resolving %q", absTarget)
}

// CheckPath ensures rawPath contains no NUL bytes, encoded traversal sequences,
// or relative/symlink escapes outside allowedRoots (including link/.. and dangling symlinks).
func CheckPath(rawPath string, allowedRoots []string) error {
	if len(allowedRoots) == 0 {
		return nil
	}
	if strings.ContainsRune(rawPath, 0) || strings.TrimSpace(rawPath) == "" {
		return &Violation{Code: CodePathTraversal, Detail: "empty or NUL-byte path argument"}
	}
	curDec := rawPath
	for i := 0; i < 16; i++ {
		decoded, err := url.PathUnescape(curDec)
		if err != nil || decoded == curDec {
			break
		}
		curDec = decoded
	}
	for _, cand := range []string{rawPath, curDec} {
		lower := strings.ToLower(cand)
		if strings.ContainsRune(cand, 0) || strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
			return &Violation{Code: CodePathTraversal, Detail: fmt.Sprintf("encoded path delimiter or NUL rejected in %q", rawPath)}
		}
	}

	// Preserve raw ".." relative to symlinks (do not Clean before resolving symlinks).
	norm := strings.ReplaceAll(curDec, "\\", string(filepath.Separator))
	var absTarget string
	if filepath.IsAbs(norm) {
		absTarget = norm
	} else {
		cwd, err := os.Getwd()
		if err != nil {
			return &Violation{Code: CodePathTraversal, Detail: fmt.Sprintf("resolve cwd: %v", err)}
		}
		absTarget = cwd + string(filepath.Separator) + norm
	}

	for _, root := range allowedRoots {
		absRoot, err := filepath.Abs(filepath.Clean(root))
		if err != nil {
			continue
		}
		if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
			realTarget, err := resolvePathNoPreClean(absTarget)
			if err != nil {
				continue
			}
			if isWithinDir(realRoot, realTarget) {
				return nil
			}
			continue
		}
		// Fallback for virtual roots that do not exist on disk.
		if isWithinDir(absRoot, filepath.Clean(absTarget)) {
			return nil
		}
	}

	return &Violation{
		Code:   CodePathTraversal,
		Detail: fmt.Sprintf("path %q resolves outside allowed roots", rawPath),
	}
}
