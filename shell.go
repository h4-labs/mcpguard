package mcpguard

import (
	"fmt"
	"strings"
)

// CheckShellArg rejects common shell metacharacters and command-chaining tokens.
func CheckShellArg(val string) error {
	if strings.ContainsRune(val, 0) {
		return &Violation{Code: CodeShellInjection, Detail: "NUL byte in command argument"}
	}
	const metachars = ";|&`><\n\r"
	if idx := strings.IndexAny(val, metachars); idx >= 0 {
		return &Violation{Code: CodeShellInjection, Detail: fmt.Sprintf("disallowed shell metacharacter %q in argument", val[idx])}
	}
	if strings.Contains(val, "$(") || strings.Contains(val, "${") {
		return &Violation{Code: CodeShellInjection, Detail: "shell command/variable expansion sequence rejected"}
	}
	return nil
}
