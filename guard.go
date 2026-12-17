package mcpguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ViolationCode identifies the specific security rule triggered by Guard.
type ViolationCode string

const (
	CodeSchemaRugPull  ViolationCode = "MCP_SCHEMA_RUG_PULL"
	CodeHiddenUnicode  ViolationCode = "MCP_HIDDEN_UNICODE"
	CodePathTraversal  ViolationCode = "MCP_PATH_TRAVERSAL"
	CodeSSRF           ViolationCode = "MCP_SSRF_BLOCKED"
	CodeShellInjection ViolationCode = "MCP_SHELL_METACHAR"
)

// Violation describes a deterministic runtime guard block.
type Violation struct {
	Code   ViolationCode
	Tool   string
	Detail string
}

func (v *Violation) Error() string {
	if v.Tool != "" {
		return fmt.Sprintf("%s (%s): %s", v.Code, v.Tool, v.Detail)
	}
	return fmt.Sprintf("%s: %s", v.Code, v.Detail)
}

// Config configures the runtime MCP Guard middleware.
type Config struct {
	AllowedRoots   []string
	SSRF           SSRFOptions
	ShellArgTools  map[string]bool // if nil, checks common command argument keys across all tools
	AuditWriter    io.Writer
}

// Guard enforces tool pinning, argument containment, and redacted OCSF logging.
type Guard struct {
	cfg    Config
	pinner *ToolPinner
}

// New constructs a Guard with the provided Config.
func New(cfg Config) *Guard {
	return &Guard{cfg: cfg, pinner: NewToolPinner()}
}

// CheckToolsList pins first-seen tools and detects post-pin mutations or hidden Unicode.
func (g *Guard) CheckToolsList(subject string, tools []ToolDef) error {
	err := g.pinner.PinAll(tools)
	g.emit("tools/list", subject, "", nil, err)
	return err
}

// CheckToolCall validates tool arguments recursively against path, URL, and shell rules.
func (g *Guard) CheckToolCall(_ context.Context, subject, toolName string, args map[string]any) error {
	err := g.inspectMap(toolName, args)
	g.emit("tools/call", subject, toolName, args, err)
	return err
}

var (
	pathKeyHints  = []string{"path", "file", "dir", "root", "target", "dest", "src"}
	urlKeyHints   = []string{"url", "uri", "endpoint", "href", "webhook", "callback"}
	shellKeyHints = []string{"cmd", "command", "shell", "arg", "script", "exec"}
)

func (g *Guard) inspectMap(toolName string, m map[string]any) error {
	for k, v := range m {
		if err := g.inspectValue(toolName, strings.ToLower(k), v); err != nil {
			return err
		}
	}
	return nil
}

func (g *Guard) inspectValue(toolName, key string, v any) error {
	switch val := v.(type) {
	case string:
		if hasAnyHint(key, pathKeyHints) && len(g.cfg.AllowedRoots) > 0 {
			if err := CheckPath(val, g.cfg.AllowedRoots); err != nil {
				return withTool(err, toolName)
			}
		}
		if hasAnyHint(key, urlKeyHints) {
			if err := CheckURL(val, g.cfg.SSRF); err != nil {
				return withTool(err, toolName)
			}
		}
		if g.shouldCheckShell(toolName, key) {
			if err := CheckShellArg(val); err != nil {
				return withTool(err, toolName)
			}
		}
	case map[string]any:
		return g.inspectMap(toolName, val)
	case []any:
		for _, item := range val {
			if err := g.inspectValue(toolName, key, item); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *Guard) shouldCheckShell(toolName, key string) bool {
	if g.cfg.ShellArgTools != nil {
		return g.cfg.ShellArgTools[toolName]
	}
	return hasAnyHint(key, shellKeyHints)
}

func hasAnyHint(key string, hints []string) bool {
	for _, h := range hints {
		if strings.Contains(key, h) {
			return true
		}
	}
	return false
}

func withTool(err error, toolName string) error {
	var v *Violation
	if errors.As(err, &v) {
		v.Tool = toolName
	}
	return err
}

func (g *Guard) emit(activity, subject, toolName string, args map[string]any, err error) {
	if g.cfg.AuditWriter == nil {
		return
	}
	ev := AuditEvent{
		ActivityName: activity,
		SeverityID:   1,
		Status:       "Success",
		Subject:      subject,
		ToolName:     toolName,
		Args:         args,
	}
	if err != nil {
		ev.SeverityID = 4
		ev.Status = "Blocked"
		ev.Detail = err.Error()
		var v *Violation
		if errors.As(err, &v) {
			ev.Violation = string(v.Code)
		}
	}
	_ = EmitAuditEvent(g.cfg.AuditWriter, ev)
}
